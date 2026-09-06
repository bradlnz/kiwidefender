package pipeline

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/bradlnz/kiwidefender/internal/model"
)

var (
	// ErrUnavailable means no events from the request were admitted.
	ErrUnavailable = errors.New("event queue unavailable")
	// ErrUncertain means some or all events may have reached storage. Never
	// blindly retry: use trace_id + span_id to reconcile duplicates downstream.
	ErrUncertain = errors.New("persistence outcome unknown")
)

type Sink interface {
	WriteEvent(model.Event) error
	// Flush must synchronize previously written events to durable local storage.
	Flush() error
	Close() error
}

type queuedEvent struct {
	event model.Event
	ack   chan error // only the last event in an acknowledged batch carries this
}

type Pipeline struct {
	queue         chan queuedEvent
	mu            sync.Mutex
	closed        bool
	failed        atomic.Bool
	accepted      atomic.Uint64
	dropped       atomic.Uint64
	written       atomic.Uint64
	synced        atomic.Uint64
	flushes       atomic.Uint64
	lastSync      atomic.Int64
	sequence      atomic.Uint64
	runID, bootID string
	done          chan error
	stopped       chan struct{}
}

func New(s Sink, capacity int, bootID string) (*Pipeline, error) {
	if s == nil || capacity < 1 || capacity > 65536 {
		return nil, errors.New("queue capacity must be 1..65536 and sink must be set")
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	p := &Pipeline{queue: make(chan queuedEvent, capacity), bootID: bootID,
		runID: hex.EncodeToString(nonce[:]), done: make(chan error, 1), stopped: make(chan struct{})}
	go p.run(s)
	return p, nil
}

func (p *Pipeline) Event(kind string, data any) model.Event {
	return model.Event{SchemaVersion: 1, ID: fmt.Sprintf("%s:%d", p.runID, p.sequence.Add(1)),
		ObservedAt: time.Now().UTC(), BootID: p.bootID, Kind: kind, Data: data}
}
func (p *Pipeline) Emit(kind string, data any) { p.Batch([]model.Event{p.Event(kind, data)}) }

// Batch admits the whole batch or none without waiting for disk. Used for
// best-effort host/container samples. Values must not be mutated after admission.
func (p *Pipeline) Batch(events []model.Event) bool { return p.enqueue(events, nil) }
func (p *Pipeline) enqueue(events []model.Event, ack chan error) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(events) == 0 || p.closed || p.failed.Load() || len(events) > cap(p.queue)-len(p.queue) {
		p.dropped.Add(uint64(len(events)))
		return false
	}
	for i, e := range events {
		var completed chan error
		if i == len(events)-1 {
			completed = ack
		}
		p.queue <- queuedEvent{event: e, ack: completed}
	}
	p.accepted.Add(uint64(len(events)))
	return true
}

// Submit returns nil only after all events in the batch have passed Flush.
// Admission is atomic, disk writes are not transactional. After admission,
// cancellation or storage failure has an uncertain outcome, never "accepted: 0".
func (p *Pipeline) Submit(ctx context.Context, events []model.Event) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	ack := make(chan error, 1)
	if !p.enqueue(events, ack) {
		return ErrUnavailable
	}
	select {
	case err := <-ack:
		if err != nil {
			return fmt.Errorf("%w: %v", ErrUncertain, err)
		}
		return nil
	case <-ctx.Done():
		return fmt.Errorf("%w: %v", ErrUncertain, ctx.Err())
	case <-p.stopped:
		// A completed flush may race with normal shutdown.
		select {
		case err := <-ack:
			if err == nil {
				return nil
			}
		default:
		}
		return ErrUncertain
	}
}

func (p *Pipeline) Ready() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return !p.closed && !p.failed.Load()
}
func (p *Pipeline) Stats() map[string]uint64 {
	return map[string]uint64{"accepted": p.accepted.Load(), "dropped": p.dropped.Load(),
		"written": p.written.Load(), "synced": p.synced.Load(), "flushes": p.flushes.Load(),
		"last_sync_unix_seconds": uint64(p.lastSync.Load()),
		"queue_depth":            uint64(len(p.queue)), "queue_capacity": uint64(cap(p.queue))}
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
	pending := make([]chan error, 0, 8)
	notify := func(err error) {
		for _, ack := range pending {
			ack <- err
		}
		pending = pending[:0]
	}
	flush := func() error {
		if p.written.Load() == p.synced.Load() {
			return nil
		}
		if err := s.Flush(); err != nil {
			return err
		}
		p.synced.Store(p.written.Load())
		p.flushes.Add(1)
		p.lastSync.Store(time.Now().Unix())
		notify(nil)
		return nil
	}
	defer func() {
		if result == nil {
			result = flush()
		}
		if result != nil {
			p.failed.Store(true)
			notify(result)
		}
		if err := s.Close(); result == nil {
			result = err
		}
		if result != nil {
			p.failed.Store(true)
		}
		close(p.stopped)
		p.done <- result
	}()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case first, ok := <-p.queue:
			if !ok {
				return
			}
			e := first
			// Group up to 256 writes per disk synchronization. This is bounded
			// even under a continuously full producer queue.
			for n := 0; ; n++ {
				if e.ack != nil {
					pending = append(pending, e.ack)
				}
				if err := s.WriteEvent(e.event); err != nil {
					result = err
					return
				}
				p.written.Add(1)
				if n == 255 {
					break
				}
				select {
				case next, ok := <-p.queue:
					if !ok {
						return
					}
					e = next
					continue
				default:
				}
				break
			}
			if len(pending) > 0 {
				if err := flush(); err != nil {
					result = err
					return
				}
			}
		case <-ticker.C:
			if err := flush(); err != nil {
				result = err
				return
			}
		}
	}
}
