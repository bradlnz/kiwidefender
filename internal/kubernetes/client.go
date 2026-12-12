package kubernetes

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/bradlnz/kiwidefender/internal/model"
	"github.com/bradlnz/kiwidefender/internal/scanner"
)

type Endpoint struct{ Path, Kind, Namespace string }

var namespaceName = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

func Endpoints(namespaces []string, clusterWide, rbac bool) ([]Endpoint, error) {
	if clusterWide && len(namespaces) > 0 || !clusterWide && len(namespaces) == 0 || len(namespaces) > 8 {
		return nil, errors.New("choose 1..8 explicit namespaces or cluster-wide access")
	}
	if clusterWide {
		namespaces = []string{""}
	}
	var out []Endpoint
	seen := map[string]bool{}
	for _, ns := range namespaces {
		if ns != "" && !namespaceName.MatchString(ns) || seen[ns] {
			return nil, errors.New("invalid or duplicate namespace")
		}
		seen[ns] = true
		prefix := ""
		if ns != "" {
			prefix = "/namespaces/" + ns
		}
		for _, resource := range []struct{ group, path, kind string }{
			{"/api/v1", "pods", "Pod"}, {"/api/v1", "services", "Service"}, {"/api/v1", "events", "Event"},
			{"/apis/apps/v1", "deployments", "Deployment"}, {"/apis/apps/v1", "replicasets", "ReplicaSet"}, {"/apis/apps/v1", "daemonsets", "DaemonSet"}, {"/apis/apps/v1", "statefulsets", "StatefulSet"},
			{"/apis/batch/v1", "jobs", "Job"}, {"/apis/batch/v1", "cronjobs", "CronJob"},
			{"/apis/aquasecurity.github.io/v1alpha1", "vulnerabilityreports", "VulnerabilityReport"}, {"/apis/aquasecurity.github.io/v1alpha1", "configauditreports", "ConfigAuditReport"},
		} {
			out = append(out, Endpoint{resource.group + prefix + "/" + resource.path, resource.kind, ns})
		}
		if rbac {
			for _, v := range []struct{ path, kind string }{{"roles", "Role"}, {"rolebindings", "RoleBinding"}} {
				out = append(out, Endpoint{"/apis/rbac.authorization.k8s.io/v1" + prefix + "/" + v.path, v.kind, ns})
			}
		}
	}
	if clusterWide {
		out = append(out, Endpoint{"/api/v1/nodes", "Node", ""}, Endpoint{"/api/v1/namespaces", "Namespace", ""})
		if rbac {
			out = append(out, Endpoint{"/apis/rbac.authorization.k8s.io/v1/clusterroles", "ClusterRole", ""}, Endpoint{"/apis/rbac.authorization.k8s.io/v1/clusterrolebindings", "ClusterRoleBinding", ""})
		}
	}
	return out, nil
}

// HTTPSClient never follows redirects or uses a proxy for producer credentials.
func HTTPSClient(address, caFile string) (*http.Client, error) {
	u, err := url.Parse(address)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "" && u.Path != "/" {
		return nil, errors.New("use an HTTPS origin without credentials, query or path")
	}
	roots, err := x509.SystemCertPool()
	if err != nil {
		roots = x509.NewCertPool()
	}
	if caFile != "" {
		b, err := os.ReadFile(caFile)
		if err != nil {
			return nil, err
		}
		if !roots.AppendCertsFromPEM(b) {
			return nil, errors.New("invalid CA certificate")
		}
	}
	return &http.Client{Timeout: 6 * time.Minute, Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots}, MaxIdleConns: 128, MaxIdleConnsPerHost: 128}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, nil
}

type cache struct {
	records map[string]scanner.Report
	rv, gap string
	ready   bool
}
type Client struct {
	URL, TokenFile, Cluster string
	HTTP                    *http.Client
	MaxObjects              int
	mu                      sync.Mutex
	caches                  map[string]*cache
}

func New(address, tokenFile, caFile, cluster string, maxObjects int) (*Client, error) {
	if !model.KubernetesID(cluster, 128) || maxObjects < 1 || maxObjects > 192 {
		return nil, errors.New("cluster identity required; object capacity must be 1..192")
	}
	h, err := HTTPSClient(address, caFile)
	if err != nil {
		return nil, err
	}
	return &Client{URL: strings.TrimRight(address, "/"), TokenFile: tokenFile, Cluster: cluster, MaxObjects: maxObjects, HTTP: h, caches: map[string]*cache{}}, nil
}

func (c *Client) request(ctx context.Context, path string, q url.Values) (*http.Response, error) {
	// Kubernetes projected service-account tokens rotate through symlinks.
	f, err := os.Open(c.TokenFile)
	if err != nil {
		return nil, err
	}
	b, err := io.ReadAll(io.LimitReader(f, 16385))
	f.Close()
	token := strings.TrimSpace(string(b))
	if err != nil || len(token) < 16 || len(token) > 16384 || strings.ContainsAny(token, "\r\n \t") {
		return nil, errors.New("invalid Kubernetes service-account token")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.URL+path+"?"+q.Encode(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	res, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	if res.StatusCode != http.StatusOK {
		res.Body.Close()
		return nil, fmt.Errorf("Kubernetes API HTTP %d", res.StatusCode)
	}
	return res, nil
}

func (c *Client) setGap(e Endpoint, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	s := c.caches[e.Path]
	if s == nil {
		s = &cache{records: map[string]scanner.Report{}}
		c.caches[e.Path] = s
	}
	// HTTP status and fixed error text only; never response bodies or credentials.
	s.gap = "API collection unavailable"
	if err != nil && strings.HasPrefix(err.Error(), "Kubernetes API HTTP ") {
		s.gap = err.Error()
	}
}

func (c *Client) totalExcept(path string) int {
	n := 0
	for p, s := range c.caches {
		if p != path {
			n += len(s.records)
		}
	}
	return n
}

func (c *Client) List(ctx context.Context, e Endpoint) error {
	next := map[string]scanner.Report{}
	rv, continuation := "", ""
	pages := map[string]bool{}
	for {
		res, err := c.request(ctx, e.Path, url.Values{"limit": {"100"}, "continue": {continuation}})
		if err != nil {
			return err
		}
		b, err := io.ReadAll(io.LimitReader(res.Body, (8<<20)+1))
		res.Body.Close()
		var page struct {
			Metadata struct{ ResourceVersion, Continue string }
			Items    []json.RawMessage
		}
		if err != nil || len(b) > 8<<20 || json.Unmarshal(b, &page) != nil || !model.KubernetesID(page.Metadata.ResourceVersion, 128) || len(page.Items) > 100 {
			return errors.New("invalid or oversized Kubernetes list")
		}
		if rv != "" && rv != page.Metadata.ResourceVersion {
			return errors.New("Kubernetes pagination changed resource version")
		}
		rv = page.Metadata.ResourceVersion
		for _, raw := range page.Items {
			r, err := project(raw, c.Cluster, e.Kind, e.Namespace, time.Now().UTC())
			if err != nil {
				return err
			}
			next[r.Kubernetes.UID] = r
			if len(next) > c.MaxObjects {
				return errors.New("Kubernetes object capacity reached")
			}
		}
		continuation = page.Metadata.Continue
		if continuation == "" {
			break
		}
		if len(continuation) > 4096 || pages[continuation] {
			return errors.New("invalid Kubernetes pagination")
		}
		pages[continuation] = true
		if len(pages) > c.MaxObjects {
			return errors.New("Kubernetes pagination capacity reached")
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.totalExcept(e.Path)+len(next) > c.MaxObjects {
		return errors.New("Kubernetes object capacity reached")
	}
	c.caches[e.Path] = &cache{records: next, rv: rv, ready: true}
	return nil
}

func (c *Client) Watch(ctx context.Context, e Endpoint) error {
	c.mu.Lock()
	s := c.caches[e.Path]
	rv := s.rv
	c.mu.Unlock()
	res, err := c.request(ctx, e.Path, url.Values{"watch": {"true"}, "resourceVersion": {rv}, "allowWatchBookmarks": {"true"}, "timeoutSeconds": {"240"}})
	if err != nil {
		return err
	}
	defer res.Body.Close()
	// Bound each connection as well as each decoded object; reconnect from its RV.
	d := json.NewDecoder(io.LimitReader(res.Body, 32<<20))
	for {
		var event struct {
			Type   string
			Object json.RawMessage
		}
		if err := d.Decode(&event); err != nil {
			return err
		}
		if event.Type == "ERROR" {
			return errors.New("Kubernetes watch expired; relist required")
		}
		var meta struct {
			Metadata struct{ ResourceVersion string }
		}
		if json.Unmarshal(event.Object, &meta) != nil || !model.KubernetesID(meta.Metadata.ResourceVersion, 128) {
			return errors.New("invalid Kubernetes watch metadata")
		}
		if event.Type == "BOOKMARK" {
			c.mu.Lock()
			c.caches[e.Path].rv = meta.Metadata.ResourceVersion
			c.mu.Unlock()
			continue
		}
		if event.Type != "ADDED" && event.Type != "MODIFIED" && event.Type != "DELETED" {
			return errors.New("invalid Kubernetes watch event")
		}
		r, err := project(event.Object, c.Cluster, e.Kind, e.Namespace, time.Now().UTC())
		if err != nil {
			return err
		}
		c.mu.Lock()
		s = c.caches[e.Path]
		if event.Type == "DELETED" {
			delete(s.records, r.Kubernetes.UID)
		} else {
			if _, exists := s.records[r.Kubernetes.UID]; !exists && c.totalExcept("") >= c.MaxObjects {
				c.mu.Unlock()
				return errors.New("Kubernetes object capacity reached")
			}
			s.records[r.Kubernetes.UID] = r
		}
		s.rv = meta.Metadata.ResourceVersion
		c.mu.Unlock()
	}
}

func (c *Client) Run(ctx context.Context, endpoints []Endpoint) {
	var wg sync.WaitGroup
	for _, e := range endpoints {
		c.setGap(e, nil)
		wg.Add(1)
		go func() {
			defer wg.Done()
			delay := time.Second
			for ctx.Err() == nil {
				err := c.List(ctx, e)
				if err == nil {
					delay = time.Second
					err = c.Watch(ctx, e)
				}
				if ctx.Err() != nil {
					return
				}
				if err != nil && !errors.Is(err, io.EOF) {
					c.setGap(e, err)
				}
				timer := time.NewTimer(delay + time.Duration(rand.Int64N(int64(delay))))
				select {
				case <-ctx.Done():
					timer.Stop()
					return
				case <-timer.C:
				}
				delay = min(30*time.Second, delay*2)
			}
		}()
	}
	wg.Wait()
}

func (c *Client) Snapshot(now time.Time, maxAge time.Duration) ([]scanner.Report, []string, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var records []scanner.Report
	var gaps []string
	complete := len(c.caches) > 0
	for path, s := range c.caches {
		if !s.ready {
			complete = false
		}
		if s.gap != "" {
			gaps = append(gaps, path+": "+s.gap)
		}
		for _, r := range s.records {
			k := *r.Kubernetes
			k.Fresh = s.gap == ""
			k.ObservedAt = now
			if p := k.Report; p != nil {
				copy := *p
				k.Report = &copy
			}
			r.Kubernetes = &k
			records = append(records, r)
		}
	}
	return Reports(records, now, maxAge), gaps, complete
}
