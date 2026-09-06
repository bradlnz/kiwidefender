package transport

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/bradlnz/kiwidefender/internal/localio"
)

type unixListener struct {
	*net.UnixListener
	lock     *os.File
	path     string
	info     os.FileInfo
	once     sync.Once
	closeErr error
}

// ListenUnix holds an independent socket-path lock. It can recover a stale
// socket after SIGKILL without stealing a listener from another running daemon.
func ListenUnix(path string) (net.Listener, error) {
	if !filepath.IsAbs(path) {
		return nil, errors.New("Unix socket path must be absolute")
	}
	if err := localio.CheckDir(filepath.Dir(path), false); err != nil {
		return nil, err
	}
	lock, err := localio.OpenPrivate(path+".lock", os.O_CREATE|os.O_RDWR)
	if err != nil {
		return nil, err
	}
	success := false
	defer func() {
		if !success {
			lock.Close()
		}
	}()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return nil, errors.New("ingestion socket is already in use")
	}
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSocket == 0 || !localio.Owned(info) {
			return nil, errors.New("refusing to remove an unsafe socket path")
		}
		conn, dialErr := net.DialTimeout("unix", path, 200*time.Millisecond)
		if dialErr == nil {
			conn.Close()
			return nil, errors.New("ingestion socket is already listening")
		}
		if !errors.Is(dialErr, syscall.ECONNREFUSED) {
			return nil, dialErr
		}
		// The parent is not writable by other users; our lock serializes peers.
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0660); err != nil {
		l.Close()
		return nil, err
	}
	info, err := os.Lstat(path)
	if err != nil {
		l.Close()
		return nil, err
	}
	l.SetUnlinkOnClose(false)
	success = true
	return &unixListener{UnixListener: l, lock: lock, path: path, info: info}, nil
}
func (l *unixListener) Close() error {
	l.once.Do(func() {
		l.closeErr = l.UnixListener.Close()
		if current, err := os.Lstat(l.path); err == nil && os.SameFile(l.info, current) {
			l.closeErr = errors.Join(l.closeErr, os.Remove(l.path))
		}
		l.closeErr = errors.Join(l.closeErr, l.lock.Close())
	})
	return l.closeErr
}

type limitedListener struct {
	net.Listener
	slots    chan struct{}
	done     chan struct{}
	once     sync.Once
	closeErr error
}
type limitedConn struct {
	net.Conn
	release func()
	once    sync.Once
}

func (c *limitedConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.release)
	return err
}

// Limit shares a connection budget across all listeners. Closing always unblocks
// an Accept waiting for a slot, even when idle clients hold the entire budget.
func Limit(l net.Listener, slots chan struct{}) net.Listener {
	return &limitedListener{Listener: l, slots: slots, done: make(chan struct{})}
}
func (l *limitedListener) Accept() (net.Conn, error) {
	select {
	case l.slots <- struct{}{}:
	case <-l.done:
		return nil, net.ErrClosed
	}
	c, err := l.Listener.Accept()
	if err != nil {
		<-l.slots
		return nil, err
	}
	return &limitedConn{Conn: c, release: func() { <-l.slots }}, nil
}
func (l *limitedListener) Close() error {
	l.once.Do(func() { close(l.done); l.closeErr = l.Listener.Close() })
	return l.closeErr
}
