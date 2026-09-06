package pipeline

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/bradlnz/kiwidefender/internal/model"
)

type Sink interface {
	WriteEvent(model.Event) error
	Flush() error
	Close() error
}

type Pipeline struct {
	queue     chan model.Event
	mu        sync.Mutex
	closed    bool
	failed    atomic.Bool
	accepted  atomic.Uint64
	dropped   atomic.Uint64
	persisted atomic.Uint64
	sequence  atomic.Uint64
	runID     string
	bootID    string
	done      chan error
}

func New(s Sink, capacity int, bootID string) (*Pipeline, error) {
	if capacity < 1 || capacity > 1_000_000 {
		return nil, fmt.Errorf("invalid queue capacity")
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	p := &Pipeline{queue: make(chan model.Event, capacity), bootID: bootID, runID: hex.EncodeToString(nonce[:]), done: make(chan error, 1)}
	go p.run(s)
	return p, nil
}

func (p *Pipeline) Event(kind string, data any) model.Event {
	return model.Event{SchemaVersion: 1, ID: fmt.Sprintf("%s:%d", p.runID, p.sequence.Add(1)), ObservedAt: time.Now().UTC(), BootID: p.bootID, Kind: kind, Data: data}
}
func (p *Pipeline) Emit(kind string, data any) { p.Batch([]model.Event{p.Event(kind, data)}) }

// Batch either admits the entire batch or none. Producers never wait for disk.
// The queue is bounded; rejected events are counted rather than silently lost.
func (p *Pipeline) Batch(events []model.Event) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed || p.failed.Load() || len(events) > cap(p.queue)-len(p.queue) {
		p.dropped.Add(uint64(len(events)))
		return false
	}
	for _, e := range events {
		p.queue <- e
	}
	p.accepted.Add(uint64(len(events)))
	return true
}

func (p *Pipeline) Ready() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return !p.closed && !p.failed.Load()
}
func (p *Pipeline) Stats() map[string]uint64 {
	return map[string]uint64{"accepted": p.accepted.Load(), "dropped": p.dropped.Load(), "written": p.persisted.Load(), "queue_depth": uint64(len(p.queue)), "queue_capacity": uint64(cap(p.queue))}
}
func (p *Pipeline) Done() <-chan error { return p.done }
func (p *Pipeline) Close() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.closed {
		p.closed = true
		close(p.queue)
	}
}

func (p *Pipeline) run(s Sink) {
	var result error
	defer func() {
		if err := s.Close(); result == nil {
			result = err
		}
		if result != nil {
			p.failed.Store(true)
		}
		p.done <- result
	}()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case e, ok := <-p.queue:
			if !ok {
				return
			}
			if err := s.WriteEvent(e); err != nil {
				result = err
				p.failed.Store(true)
				return
			}
			p.persisted.Add(1)
		case <-ticker.C:
			if err := s.Flush(); err != nil {
				result = err
				p.failed.Store(true)
				return
			}
		}
	}
}
