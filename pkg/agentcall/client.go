// Package agentcall reports explicit agent, model, tool and MCP call metadata.
// It does not intercept traffic, read prompts or automatically discover calls.
package agentcall

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"time"

	"github.com/bradlnz/kiwidefender/internal/ingest"
	"github.com/bradlnz/kiwidefender/internal/localio"
	"github.com/bradlnz/kiwidefender/internal/model"
	"github.com/bradlnz/kiwidefender/internal/procfs"
	"os"
)

type Call = model.Call
type Identity = model.Identity

type Client struct {
	http            *http.Client
	endpoint, token string
	identity        Identity
}

// New accepts an HTTP loopback endpoint or an absolute Unix socket path.
// Example: New("http://127.0.0.1:4319", token, ""). No environment proxy is used.
func New(endpoint, token, unixSocket string) (*Client, error) {
	if !localio.ValidToken(token) {
		return nil, errors.New("invalid ingestion token")
	}
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "http" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return nil, errors.New("endpoint must be an HTTP origin")
	}
	ip := net.ParseIP(u.Hostname())
	if ip == nil || !ip.IsLoopback() {
		return nil, errors.New("endpoint must use a literal loopback address")
	}
	dialer := &net.Dialer{Timeout: 2 * time.Second}
	transport := &http.Transport{DialContext: dialer.DialContext, MaxConnsPerHost: 2, MaxIdleConnsPerHost: 2, IdleConnTimeout: 30 * time.Second}
	if unixSocket != "" {
		if !filepath.IsAbs(unixSocket) {
			return nil, errors.New("Unix socket path must be absolute")
		}
		transport.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "unix", unixSocket)
		}
	}
	reader, err := procfs.New("/proc")
	if err != nil {
		return nil, err
	}
	p, err := reader.Read(os.Getpid())
	if err != nil {
		return nil, err
	}
	return &Client{http: &http.Client{Transport: transport, Timeout: 8 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, endpoint: strings.TrimRight(endpoint, "/") + "/v1/agent-calls", token: token, identity: p.Identity}, nil
}
func (c *Client) Close()             { c.http.CloseIdleConnections() }
func (c *Client) Identity() Identity { return c.identity }

// Send is synchronous, context-cancellable and limited to eight seconds. The
// caller owns its buffering/sampling policy; never spawn an unbounded goroutine
// per event. A successful response means synchronized to the local rolling log (subject to retention), not replicated remotely.
// No automatic retries: a lost HTTP response could otherwise duplicate calls.
func (c *Client) Send(ctx context.Context, calls ...Call) error {
	if len(calls) < 1 || len(calls) > 64 {
		return errors.New("batch must contain 1..64 calls")
	}
	copyCalls := append([]Call(nil), calls...)
	for i := range copyCalls {
		if copyCalls[i].Process.PID == 0 {
			copyCalls[i].Process = c.identity
		}
		if err := ingest.Validate(copyCalls[i], time.Now()); err != nil {
			return err
		}
	}
	body, err := json.Marshal(struct {
		Calls []Call `json:"calls"`
	}{copyCalls})
	if err != nil {
		return err
	}
	if len(body) > 256*1024 {
		return errors.New("batch exceeds ingestion size limit")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Content-Type", "application/json")
	res, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 4096))
	if res.StatusCode != http.StatusAccepted {
		return fmt.Errorf("ingestion returned HTTP %d", res.StatusCode)
	}
	return nil
}

type spanContext struct{ trace, span string }
type contextKey struct{}

// Begin propagates trace and parent-span IDs through a Go context. A returned
// Call is owned by the caller and must not be mutated concurrently.
func Begin(ctx context.Context, operation, name string) (context.Context, Call, error) {
	parent, _ := ctx.Value(contextKey{}).(spanContext)
	trace := parent.trace
	if trace == "" {
		var id [16]byte
		if _, err := rand.Read(id[:]); err != nil {
			return ctx, Call{}, err
		}
		trace = hex.EncodeToString(id[:])
	}
	var id [8]byte
	if _, err := rand.Read(id[:]); err != nil {
		return ctx, Call{}, err
	}
	span := hex.EncodeToString(id[:])
	call := Call{TraceID: trace, SpanID: span, ParentSpanID: parent.span, Operation: operation, Name: name, StartedAt: time.Now().UTC()}
	return context.WithValue(ctx, contextKey{}, spanContext{trace, span}), call, nil
}

func Finish(call *Call, status string) { call.EndedAt = time.Now().UTC(); call.Status = status }
