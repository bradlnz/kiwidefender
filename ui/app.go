package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/vugu/vugu"
	"github.com/vugu/vugu/js"
)

// Object keeps optional telemetry fields distinguishable from measured zeroes.
type Object map[string]any

func (o Object) Text(k string) string {
	if o[k] == nil {
		return ""
	}
	return fmt.Sprint(o[k])
}
func (o Object) Number(k string) float64 { n, _ := o[k].(float64); return n }
func (o Object) Bool(k string) bool      { b, _ := o[k].(bool); return b }
func (o Object) Obj(k string) Object {
	switch v := o[k].(type) {
	case map[string]any:
		return Object(v)
	case Object:
		return v
	}
	return Object{}
}
func (o Object) List(k string) []Object {
	var out []Object
	for _, v := range list(o[k]) {
		if m, ok := v.(map[string]any); ok {
			out = append(out, Object(m))
		}
	}
	return out
}
func list(v any) []any    { a, _ := v.([]any); return a }
func pretty(v any) string { b, _ := json.MarshalIndent(v, "", "  "); return string(b) }
func fallback(v, otherwise string) string {
	if v == "" {
		return otherwise
	}
	return v
}
func stamp(v string) string {
	t, e := time.Parse(time.RFC3339Nano, v)
	if e != nil || t.IsZero() {
		return "Not supplied"
	}
	return t.Local().Format("02 Jan 2006 15:04:05 MST")
}
func tags(o Object) string {
	keys := make([]string, 0, len(o))
	for k := range o {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var a []string
	for _, k := range keys {
		a = append(a, k+"="+o.Text(k))
	}
	return strings.Join(a, " ")
}
func byteSize(n float64) string {
	units := []string{"B", "KiB", "MiB", "GiB"}
	i := 0
	for n >= 1024 && i < 3 {
		n /= 1024
		i++
	}
	if i == 0 {
		return fmt.Sprintf("%.0f B", n)
	}
	return fmt.Sprintf("%.1f %s", n, units[i])
}
func numberAttr(n float64) string { return strconv.FormatFloat(n, 'f', -1, 64) }
func statClass(i int) string {
	if i == 0 {
		return "stat urgent"
	}
	if i == 3 {
		return "stat accent"
	}
	return "stat"
}
func (c *Root) PanelClass() string {
	switch c.View {
	case "overview", "processes", "containers", "calls":
		return "screen-panels grid-two"
	}
	return "screen-panels"
}
func labelBool(b bool, yes, no string) string {
	if b {
		return yes
	}
	return no
}
func display(o Object, k string) string { return fallback(o.Text(k), "Not observed") }

type Nav struct {
	ID, Label string
	Admin     bool
}

var navigation = []Nav{{"overview", "Overview", false}, {"findings", "Findings", false}, {"index", "Fleet index", false}, {"security", "Security events", false}, {"code", "Code scans", false}, {"kubernetes", "Kubernetes", false}, {"patches", "OS patches", false}, {"processes", "Local processes", false}, {"containers", "Local containers", false}, {"calls", "Local agent calls", false}, {"integrations", "Integrations", false}, {"users", "Users", true}, {"audit", "Activity log", true}}
var severities = []string{"ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN", "NONE"}
var statuses = []string{"open", "investigating", "accepted_risk", "resolved"}
var recordKinds = []string{"", "package", "scan", "scan.history", "scan.removed", "os.package.changed", "security.indicator", "finding", "process.observed", "process.sample", "process.disappeared", "docker.sample", "docker.event", "agent.call"}

func kindLabel(v string) string { return fallback(v, "All record types") }

type Cell struct {
	Text, Sub, Class string
	Action           func()
	Disabled         bool
}

func text(v any) Cell {
	if v == nil {
		return Cell{Text: "—"}
	}
	return Cell{Text: fmt.Sprint(v)}
}
func lines(a, b string) Cell             { return Cell{Text: a, Sub: b, Class: "ellipsis"} }
func badge(v string) Cell                { return Cell{Text: v, Class: "pill " + strings.ToLower(v)} }
func action(label string, f func()) Cell { return Cell{Text: label, Action: f} }

type GaugeData struct {
	Label, Text string
	Value, Max  float64
	Action      func()
}

func (g GaugeData) Open() {
	if g.Action != nil {
		g.Action()
	}
}

type PanelData struct {
	Title, Description, Empty, Hint, Code string
	Lines                                 []string
	Fields                                [][2]string
	Headers                               []string
	Rows                                  [][]Cell
	Gauges                                []GaugeData
	Offset, Limit, Total                  int
	Previous, Next                        func()
	Packages                              bool
}

func (p *PanelData) PaginationText() string {
	return fmt.Sprintf("Showing %d–%d of %d", p.Offset+1, min(p.Offset+p.Limit, p.Total), p.Total)
}
func (p *PanelData) PreviousLabel() string {
	if p.Packages {
		return "Previous packages"
	}
	return "Previous"
}
func (p *PanelData) NextLabel() string {
	if p.Packages {
		return "Next packages"
	}
	return "Next"
}
func panel(title, description string, headers ...string) *PanelData {
	return &PanelData{Title: title, Description: description, Headers: headers}
}

type Root struct {
	Env                                                   vugu.EventEnv
	Boot, Signed, Setup, AuthBusy, Loading, SearchBusy    bool
	Mode, Username, Password, Confirm, Error, Toast, CSRF string
	User, Data, Result                                    Object
	View, Title, Description, ScreenError                 string
	Query, Severity, Status, RecordKind, Appliance, Tag   string
	Page, searchRequest, epoch                            int
	Stats                                                 [][3]string
	Notices                                               []string
	Panels                                                []*PanelData
	PackageScans                                          []Object
	PackageScan, PackageResult                            Object
	PackageQuery                                          string
	PackageOffset, packageRequest                         int
	PackageBusy                                           bool
	Accounts                                              []Object
	UsersBusy                                             bool
	UserName, UserPassword, UserRole                      string
	UserDisabled                                          bool
	Repo                                                  Object
	RepoPath, RepoResult                                  string
	repoRequest                                           int
	RepoBusy                                              bool
	CodeScan, CodeQuery, CodeCategory, CodeFile           string
	CodeOffset, CodeIssueOffset                           int
	Modal                                                 *ModalData
	hashCallback                                          js.Func
}

func (c *Root) Init(ctx vugu.InitCtx) {
	c.Env = ctx.EventEnv()
	c.Boot = true
	c.View = "overview"
	c.Severity = "ALL"
	c.Status = "ALL"
	c.UserRole = "viewer"
	c.RepoPath = "."
	c.hashCallback = js.FuncOf(func(this js.Value, args []js.Value) any { c.Env.Lock(); c.Route(); c.Env.UnlockRender(); return nil })
	js.Global().Call("addEventListener", "hashchange", c.hashCallback)
	c.Bootstrap()
}
func (c *Root) Destroy() {
	js.Global().Call("removeEventListener", "hashchange", c.hashCallback)
	c.hashCallback.Release()
}
func (c *Root) request(path string, body any, done func(any, error)) {
	token := c.CSRF
	go func() {
		var result any
		var reader io.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			reader = bytes.NewReader(b)
		}
		method := "GET"
		if body != nil {
			method = "POST"
		}
		req, err := http.NewRequest(method, "/api/"+path, reader)
		code := 0
		if err == nil {
			req.Header.Set("js.fetch:credentials", "same-origin")
			if body != nil {
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("X-Kiwi-CSRF", token)
			}
			var resp *http.Response
			resp, err = (&http.Client{Timeout: 30 * time.Second}).Do(req)
			if err == nil {
				code = resp.StatusCode
				raw, e := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
				resp.Body.Close()
				err = e
				if err == nil {
					err = json.Unmarshal(raw, &result)
				}
				if code < 200 || code >= 300 {
					m, _ := result.(map[string]any)
					err = fmt.Errorf("%s", fallback(Object(m).Text("error"), fmt.Sprintf("Request failed (%d)", code)))
				}
			}
		}
		c.Env.Lock()
		defer c.Env.UnlockRender()
		if code == 401 && path != "login" && path != "session" {
			c.signOut()
		}
		done(result, err)
	}()
}
func object(v any) Object { m, _ := v.(map[string]any); return Object(m) }
func (c *Root) Bootstrap() {
	c.Boot = true
	c.Error = ""
	c.request("auth", nil, func(v any, e error) {
		if e != nil {
			c.Error = e.Error()
			return
		}
		a := object(v)
		c.Mode = a.Text("mode")
		c.Setup = a.Bool("setup_required")
		if c.Setup {
			c.Boot = false
			return
		}
		c.request("session", nil, func(v any, e error) {
			if e == nil {
				c.signIn(object(v))
				return
			}
			if c.Mode == "local" {
				c.Login()
			} else {
				c.Boot = false
			}
		})
	})
}
func (c *Root) Login() {
	if c.AuthBusy {
		return
	}
	c.AuthBusy = true
	c.Error = ""
	username, password := c.Username, c.Password
	if c.Setup && password != c.Confirm {
		c.Error = "Passwords do not match"
		c.AuthBusy = false
		return
	}
	login := func() {
		body := Object{"token": password}
		if c.Mode == "users" {
			body = Object{"username": username, "password": password}
		} else if c.Mode == "local" {
			body = Object{}
		}
		c.request("login", body, func(v any, e error) {
			c.AuthBusy = false
			c.Boot = false
			c.Password = ""
			c.Confirm = ""
			if e != nil {
				c.Error = e.Error()
				return
			}
			c.signIn(object(v))
		})
	}
	if c.Setup {
		c.request("setup", Object{"username": username, "password": password}, func(v any, e error) {
			if e != nil {
				c.AuthBusy = false
				c.Error = e.Error()
				return
			}
			c.Setup = false
			login()
		})
	} else {
		login()
	}
}
func (c *Root) signIn(v Object) {
	c.CSRF = v.Text("csrf")
	c.Mode = v.Text("mode")
	c.User = v.Obj("user")
	c.Signed = true
	c.Boot = false
	c.Password = ""
	c.Route()
	c.Load()
}
func (c *Root) signOut() {
	c.epoch++
	c.Signed = false
	c.Data = nil
	c.CSRF = ""
	c.Modal = nil
	c.Boot = false
	c.Loading = false
	c.SearchBusy = false
	c.Panels = nil
	c.PackageScans = nil
	c.Accounts = nil
	c.Result = nil
	c.notify("")
	if c.Mode == "local" && !c.Setup {
		c.Login()
	}
}
func (c *Root) Logout() {
	c.request("logout", Object{}, func(v any, e error) {
		if e != nil {
			c.notify(e.Error())
			return
		}
		c.signOut()
	})
}
func (c *Root) Admin() bool        { return c.User.Text("role") == "admin" }
func (c *Root) Operate() bool      { return c.Admin() || c.User.Text("role") == "operator" }
func (c *Root) AccountLogin() bool { return c.Setup || c.Mode == "users" }
func (c *Root) LoginTitle() string {
	if c.Setup {
		return "Set up your administrator."
	}
	return "Welcome to KiwiDefender."
}
func (c *Root) LoginButton() string {
	if c.Setup {
		return "Create administrator"
	}
	return "Unlock console"
}
func (c *Root) LoginHint() string {
	if c.Setup {
		return "Create the first account with a password of at least 12 characters. No login token is needed."
	}
	if c.Mode == "users" {
		return "Sign in with your KiwiDefender account."
	}
	return "Use the separate portal administrator token."
}
func (c *Root) PasswordLabel() string {
	if c.AccountLogin() {
		return "Password"
	}
	return "Administrator token"
}
func (c *Root) Identity() string {
	if c.Mode == "local" {
		return "Local development"
	}
	return c.User.Text("username") + " · " + c.User.Text("role")
}
func (c *Root) Connection() string {
	if c.Data == nil {
		return "Connecting"
	}
	if c.Fresh() {
		return "Telemetry connected"
	}
	return "Telemetry idle / unavailable"
}
func (c *Root) Fresh() bool {
	t := c.Data.Obj("telemetry")
	at, e := time.Parse(time.RFC3339Nano, t.Text("last_event_at"))
	return t.Bool("source_available") && e == nil && time.Since(at) < 2*time.Minute
}
func (c *Root) Navigate(v string) { js.Global().Get("location").Set("hash", v) }
func (c *Root) Route() {
	v := strings.TrimPrefix(js.Global().Get("location").Get("hash").String(), "#")
	c.View = "overview"
	for _, n := range navigation {
		if n.ID == v {
			c.View = v
		}
	}
	c.epoch++
	c.Page = 0
	c.Query = ""
	c.Result = nil
	c.SearchBusy = false
	c.ScreenError = ""
	c.Modal = nil
	c.Rebuild()
	c.LoadView()
}
func (c *Root) ViewName() string {
	for _, n := range navigation {
		if n.ID == c.View {
			return n.Label
		}
	}
	return "Overview"
}
func (c *Root) NavClass(v string) string {
	if c.View == v {
		return "active"
	}
	return ""
}
func (c *Root) NavCurrent(v string) string {
	if c.View == v {
		return "page"
	}
	return "false"
}
func (c *Root) Load() {
	if c.Loading || !c.Signed {
		return
	}
	c.Loading = true
	c.request("overview", nil, func(v any, e error) {
		c.Loading = false
		if !c.Signed {
			return
		}
		if e != nil {
			c.notify(e.Error())
			c.ScreenError = e.Error()
			return
		}
		c.Data = object(v)
		c.ScreenError = ""
		c.Rebuild()
		c.LoadView()
	})
}
func (c *Root) LoadView() {
	if c.Data == nil {
		return
	}
	switch c.View {
	case "findings", "index", "patches", "security":
		c.Search()
	case "users":
		if c.Admin() {
			c.LoadUsers()
		}
	case "code":
		if c.Operate() && c.Data.Obj("integrations").Bool("repositories_enabled") {
			c.Browse(c.RepoPath)
		}
	}
	if len(c.PackageScans) > 0 {
		c.PackageScan = c.PackageScans[0]
		c.PackageOffset = 0
		c.PackageResult = nil
		c.LoadPackages()
	}
}
func (c *Root) SearchLabel() string {
	if c.View == "findings" {
		return "Search findings"
	}
	return "Search fleet records"
}
func (c *Root) SearchLoadingLabel() string {
	if c.View == "findings" {
		return "Loading findings…"
	}
	return "Loading fleet records…"
}
func (c *Root) SearchInput(e vugu.DOMEvent) {
	c.Query = e.PropString("target", "value")
	if c.View == "findings" {
		c.Page = 0
		c.Search()
	}
}
func (c *Root) Search() {
	c.searchRequest++
	request, epoch := c.searchRequest, c.epoch
	c.SearchBusy = true
	p := url.Values{"q": {c.Query}, "offset": {strconv.Itoa(c.Page * 25)}, "limit": {"25"}}
	switch c.View {
	case "findings":
		p.Set("kind", "finding")
		if c.Severity != "ALL" {
			p.Set("severity", c.Severity)
		}
		if c.Status != "ALL" {
			p.Set("status", c.Status)
		}
	case "security":
		p.Set("kind", "security.indicator")
	case "patches":
		p = url.Values{"kind": {"os.package.changed"}, "limit": {"25"}}
	default:
		if c.RecordKind != "" {
			p.Set("kind", c.RecordKind)
		}
		if c.Appliance != "" {
			p.Set("appliance", c.Appliance)
		}
		if c.Tag != "" {
			p.Set("tag", c.Tag)
		}
	}
	c.request("search?"+p.Encode(), nil, func(v any, e error) {
		if request != c.searchRequest || epoch != c.epoch {
			return
		}
		c.SearchBusy = false
		if e != nil {
			c.ScreenError = e.Error()
			return
		}
		c.Result = object(v)
		c.Rebuild()
	})
}
func (c *Root) paginate(p *PanelData, total int) {
	p.Total = total
	p.Limit = 25
	p.Offset = c.Page * 25
	p.Previous = func() { c.Page--; c.pageChanged() }
	p.Next = func() { c.Page++; c.pageChanged() }
}
func (c *Root) pageChanged() {
	if c.View == "findings" || c.View == "index" || c.View == "security" {
		c.Search()
	} else {
		c.Rebuild()
	}
}
func (c *Root) slice(a []Object) []Object {
	return a[min(c.Page*25, len(a)):min((c.Page+1)*25, len(a))]
}
func (c *Root) findingRows(a []Object, compact bool) [][]Cell {
	var rows [][]Cell
	for _, f := range a {
		review := action("Review →", func() { c.ShowFinding(f) })
		if compact {
			rows = append(rows, []Cell{lines(f.Text("advisory"), f.Text("package")), badge(f.Text("severity")), review})
		} else {
			rows = append(rows, []Cell{lines(f.Text("advisory"), f.Text("title")), badge(f.Text("severity")), lines(f.Text("package"), f.Text("installed")), lines(f.Text("appliance_id"), f.Text("artifact")), text(fallback(f.Text("fixed"), "No fix reported")), text(strings.ReplaceAll(f.Text("status"), "_", " ")), review})
		}
	}
	return rows
}
func (c *Root) findingsPanel(title string, a []Object) *PanelData {
	p := panel(title, "Review coverage before drawing conclusions.", "Advisory", "Severity", "Package / installed", "Appliance / artifact", "Fix version", "Status", "Action")
	p.Rows = c.findingRows(c.slice(a), false)
	if len(a) == 0 {
		p.Empty = "No findings reported"
	}
	c.paginate(p, len(a))
	return p
}
func (c *Root) Rebuild() {
	c.Panels = nil
	c.Notices = nil
	c.Stats = nil
	c.PackageScans = nil
	if c.Data == nil {
		return
	}
	if !c.Data.Bool("storage_healthy") {
		c.Notices = append(c.Notices, "Portal storage is unhealthy. Stop changes and investigate before restarting.")
	}
	if (c.View == "users" || c.View == "audit") && !c.Admin() {
		c.Title = "Administrator access required"
		c.Description = "This view requires an administrator account."
		return
	}
	switch c.View {
	case "overview":
		c.overview()
	case "findings":
		c.findings()
	case "index":
		c.fleet()
	case "security":
		c.security()
	case "patches", "code", "kubernetes":
		c.inventory()
	case "integrations":
		c.integrations()
	case "users":
		c.Title = "Users and permissions."
		c.Description = "Admins manage users. Operators review findings. Viewers have read-only access."
	case "audit":
		c.audit()
	default:
		c.runtime()
	}
}

func (c *Root) notify(message string) {
	c.Toast = message
	go func() {
		time.Sleep(6500 * time.Millisecond)
		c.Env.Lock()
		defer c.Env.UnlockRender()
		if c.Toast == message {
			c.Toast = ""
		}
	}()
}
