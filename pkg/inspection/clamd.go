package inspection

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"path/filepath"
	"strings"
	"time"
)

// Clamd streams bytes over a trusted local Unix socket. It does not execute the
// upload, issue path-based scan commands, download signatures or start clamd.
// Enforce daemon archive/encryption/scan limits and database freshness separately.
type Clamd struct {
	socket  string
	timeout time.Duration
}

func NewClamd(socket string, timeout time.Duration) (*Clamd, error) {
	if !filepath.IsAbs(socket) || strings.ContainsRune(socket, 0) || timeout < time.Millisecond || timeout > 10*time.Second {
		return nil, errors.New("invalid local scanner configuration")
	}
	return &Clamd{socket, timeout}, nil
}
func (c *Clamd) Scan(ctx context.Context, data []byte) (string, error) {
	if len(data) > 8<<20 {
		return "", errors.New("scanner input too large")
	}
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, "unix", c.socket)
	if err != nil {
		return "", errors.New("scanner unavailable")
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	if conn.SetDeadline(deadline) != nil {
		return "", errors.New("scanner deadline unavailable")
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	write := func(b []byte) error {
		for len(b) > 0 {
			n, err := conn.Write(b)
			if err != nil {
				return err
			}
			if n == 0 {
				return io.ErrShortWrite
			}
			b = b[n:]
		}
		return nil
	}
	if err = write([]byte("zINSTREAM\x00")); err != nil {
		return "", errors.New("scanner write failed")
	}
	for pos := 0; pos < len(data); {
		end := pos + 32768
		if end > len(data) {
			end = len(data)
		}
		var size [4]byte
		binary.BigEndian.PutUint32(size[:], uint32(end-pos))
		if write(size[:]) != nil || write(data[pos:end]) != nil {
			return "", errors.New("scanner write failed")
		}
		pos = end
	}
	if write([]byte{0, 0, 0, 0}) != nil {
		return "", errors.New("scanner write failed")
	}
	// INSTREAM is one record. EOF, excess replies, protocol errors and limits are
	// never a clean/no-match response. Deadline bounds waiting for daemon close.
	dataReply, err := io.ReadAll(io.LimitReader(conn, 4097))
	if err != nil || len(dataReply) > 4096 || ctx.Err() != nil {
		return "", errors.New("scanner reply unavailable")
	}
	reader := bufio.NewReader(strings.NewReader(string(dataReply)))
	line, err := reader.ReadString(0)
	if err != nil || reader.Buffered() != 0 {
		return "", errors.New("invalid scanner reply")
	}
	if line == "stream: OK\x00" {
		return "no_match", nil
	}
	if strings.HasPrefix(line, "stream: ") && strings.HasSuffix(line, " FOUND\x00") && len(line) > len("stream:  FOUND\x00") {
		return "found", nil
	}
	return "", errors.New("scanner did not return a verdict")
}
