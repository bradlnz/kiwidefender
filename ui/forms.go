package main

import (
	"fmt"
	"net/url"
	"path"
	"strconv"
	"time"
)

func (c *Root) LoadUsers() {
	c.UsersBusy = true
	c.Accounts = nil
	epoch := c.epoch
	c.request("users", nil, func(v any, e error) {
		if epoch != c.epoch {
			return
		}
		c.UsersBusy = false
		if e != nil {
			c.ScreenError = e.Error()
			return
		}
		c.setUsers(v)
	})
}
func (c *Root) setUsers(v any) {
	c.Accounts = []Object{}
	for _, a := range list(v) {
		c.Accounts = append(c.Accounts, object(a))
	}
	if len(c.Accounts) == 0 {
		c.UserRole = "admin"
	}
}
func (c *Root) SaveUser() {
	if c.UsersBusy {
		return
	}
	c.UsersBusy = true
	epoch := c.epoch
	c.request("users", Object{"username": c.UserName, "password": c.UserPassword, "role": c.UserRole, "disabled": c.UserDisabled}, func(v any, e error) {
		c.UserPassword = ""
		c.UsersBusy = false
		if epoch != c.epoch {
			return
		}
		if e != nil {
			c.notify(e.Error())
			return
		}
		c.setUsers(v)
		c.notify("User saved")
	})
}
func (c *Root) UsersPanel() *PanelData {
	p := panel("Workspace accounts", "", "Username", "Role", "Status", "Action")
	for _, a := range c.Accounts {
		state := "Active"
		if a.Bool("disabled") {
			state = "Disabled"
		}
		p.Rows = append(p.Rows, []Cell{text(a.Text("username")), text(a.Text("role")), text(state), action("Edit", func() {
			c.UserName = a.Text("username")
			c.UserRole = a.Text("role")
			c.UserDisabled = a.Bool("disabled")
			c.UserPassword = ""
		})})
	}
	return p
}
func (c *Root) Browse(directory string) {
	c.repoRequest++
	request, epoch := c.repoRequest, c.epoch
	c.RepoBusy = true
	c.request("repositories?"+url.Values{"path": {directory}}.Encode(), nil, func(v any, e error) {
		if request != c.repoRequest || epoch != c.epoch {
			return
		}
		c.RepoBusy = false
		if e != nil {
			c.ScreenError = e.Error()
			return
		}
		c.Repo = object(v)
		c.RepoPath = c.Repo.Text("path")
		c.LoadRepositoryJobs()
	})
}
func (c *Root) ParentDirectory() { c.Browse(path.Dir(c.RepoPath)) }
func (c *Root) ScanRepository(directory string) {
	c.RepoBusy = true
	epoch := c.epoch
	c.request("repositories/scan", Object{"path": directory}, func(v any, e error) {
		if epoch != c.epoch {
			return
		}
		c.RepoBusy = false
		if e != nil {
			c.notify(e.Error())
			return
		}
		c.Browse(c.RepoPath)
	})
}
func (c *Root) RepositoryPanel() *PanelData {
	p := panel("Folders", "", "Folder", "Contents", "Open", "Analyze")
	for _, d := range c.Repo.List("directories") {
		kind := "Folder"
		if d.Bool("repository") {
			kind = "Project files detected"
		}
		run := action("Queue scan", func() { c.ScanRepository(d.Text("path")) })
		run.Disabled = c.RepoBusy
		p.Rows = append(p.Rows, []Cell{text(d.Text("name")), text(kind), action("Open", func() { c.Browse(d.Text("path")) }), run})
	}
	if c.Repo.Bool("truncated") {
		p.Lines = []string{"This directory listing is limited to 500 entries. Open a narrower directory."}
	}
	return p
}
func (c *Root) selectPackageScan(scan Object) {
	c.Modal = &ModalData{Label: "Installed packages", Packages: true}
	c.PackageScan = scan
	c.PackageQuery = ""
	c.PackageOffset = 0
	c.PackageResult = nil
	c.LoadPackages()
}
func (c *Root) LoadPackages() {
	if c.PackageScan == nil {
		return
	}
	c.ScreenError = ""
	c.packageRequest++
	request, epoch := c.packageRequest, c.epoch
	c.PackageBusy = true
	p := url.Values{"scan": {c.PackageScan.Text("id")}, "q": {c.PackageQuery}, "offset": {strconv.Itoa(c.PackageOffset)}}
	c.request("packages?"+p.Encode(), nil, func(v any, e error) {
		if epoch != c.epoch || request != c.packageRequest {
			return
		}
		c.PackageBusy = false
		if e != nil {
			c.ScreenError = e.Error()
			return
		}
		c.PackageResult = object(v)
	})
}
func (c *Root) PackagesPanel() *PanelData {
	p := panel("Package inventory", fmt.Sprintf("%.0f packages", c.PackageResult.Number("total")), "Package", "Installed", "Manager", "Architecture", "Details")
	scan := c.PackageScan
	for _, pkg := range c.PackageResult.List("items") {
		p.Rows = append(p.Rows, []Cell{text(pkg.Text("name")), text(pkg.Text("version")), text(fallback(pkg.Text("manager"), "Not reported")), text(fallback(pkg.Text("architecture"), "Not reported")), inspect("Inspect package", func() { c.ShowPackage(scan, pkg, false) })})
	}
	if len(p.Rows) == 0 {
		p.Empty = "No packages match"
		p.Hint = "Inventory may be unavailable; check scan coverage."
	}
	p.Total = int(c.PackageResult.Number("total"))
	p.Offset = c.PackageOffset
	p.Limit = 100
	p.Packages = true
	p.Previous = func() { c.PackageOffset -= 100; c.LoadPackages() }
	p.Next = func() { c.PackageOffset += 100; c.LoadPackages() }
	return p
}

func (c *Root) LoadRepositoryJobs() {
	request, epoch := c.repoRequest, c.epoch
	c.request("repositories/jobs", nil, func(v any, e error) {
		if epoch != c.epoch || request != c.repoRequest || !c.Signed || c.View != "code" {
			return
		}
		if e != nil {
			c.ScreenError = e.Error()
			return
		}
		if c.Repo == nil {
			return
		}
		c.Repo["jobs"] = object(v)["jobs"]
		pending := false
		latest := ""
		for _, job := range c.Repo.List("jobs") {
			switch job.Text("status") {
			case "queued", "scanning", "indexing":
				pending = true
			case "completed":
				latest = job.Text("id")
			}
		}
		if latest != "" && latest != c.RepoResult {
			c.RepoResult = latest
			c.Load()
			return // LoadView restarts polling after refreshing stored results.
		}
		if pending {
			go func() {
				time.Sleep(2 * time.Second)
				c.Env.Lock()
				defer c.Env.UnlockRender()
				if epoch == c.epoch && request == c.repoRequest && c.Signed && c.View == "code" {
					c.LoadRepositoryJobs()
				}
			}()
		}
	})
}

func (c *Root) RepositoryJobsPanel() *PanelData {
	p := panel("Scan jobs", "Scans run in the background. Previous results remain available until new results are stored and indexed.", "Folder", "Status", "Queued", "Finished", "Result")
	jobs := c.Repo.List("jobs")
	for i := len(jobs) - 1; i >= 0; i-- {
		job := jobs[i]
		result := text(job.Text("error"))
		if job.Text("status") == "completed" {
			result = action("View latest results", func() {
				c.CodeScan = "portal-local\x00local-repository:" + job.Text("path")
				c.CodeFile, c.CodeQuery = "", ""
				c.CodeOffset, c.CodeIssueOffset = 0, 0
				c.Load()
			})
		} else if job.Text("status") == "failed" {
			result = action("Retry scan", func() { c.ScanRepository(job.Text("path")) })
		}
		status := job.Text("status")
		if job.Text("error") != "" {
			status += ": " + job.Text("error")
		}
		p.Rows = append(p.Rows, []Cell{text(job.Text("path")), text(status), text(job.Text("queued_at")), text(job.Text("finished_at")), result})
	}
	p.Empty = "No scan jobs yet. Queue a folder to begin."
	return p
}
