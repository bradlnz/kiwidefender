package main

import "github.com/vugu/vugu/js"

// Paint the pane and skeleton before constructing details or starting their requests.
func (c *Root) prepareDetail(label string, fill func()) {
	parent := c.Modal
	pending := &ModalData{Label: label, Loading: true, Parent: parent}
	c.Modal = pending
	painted := false
	var frame js.Func
	frame = js.FuncOf(func(this js.Value, args []js.Value) any {
		if !painted {
			painted = true
			js.Global().Call("requestAnimationFrame", frame)
			return nil
		}
		frame.Release()
		c.Env.Lock()
		defer c.Env.UnlockRender()
		if c.Modal != pending || !c.Signed {
			return nil
		}
		c.Modal = parent
		fill()
		return nil
	})
	js.Global().Call("requestAnimationFrame", frame)
}

func (c *Root) ShowFinding(f Object) { c.prepareDetail("Finding details", func() { c.showFinding(f) }) }
func (c *Root) ShowRecord(record Object) {
	c.prepareDetail("Fleet record details", func() { c.showRecord(record) })
}
func (c *Root) ShowPackage(scan, pkg Object, fetch bool) {
	c.prepareDetail("Package details", func() { c.showPackage(scan, pkg, fetch) })
}
func (c *Root) ShowRuntime(kind string, record Object) {
	c.prepareDetail("Runtime details", func() { c.showRuntime(kind, record) })
}
func (c *Root) SelectPackageScan(scan Object) {
	c.prepareDetail("Installed packages", func() { c.selectPackageScan(scan) })
}
func (c *Root) ShowTrace(trace Object) {
	c.prepareDetail("Trace details", func() { c.showTrace(trace) })
}
func (c *Root) ShowService(service Object) {
	c.prepareDetail("Service performance", func() { c.showService(service) })
}
func (c *Root) ShowClusterResource(scan Object) {
	c.prepareDetail("Cluster resource", func() { c.showClusterResource(scan) })
}
func (c *Root) OpenCodeAnalysis(key string) {
	c.prepareDetail("Code analysis", func() { c.openCodeAnalysis(key) })
}
func (c *Root) ReturnCodeAnalysis() {
	c.prepareDetail("Code analysis", func() { c.returnCodeAnalysis() })
}

func (c *Root) ShowException(ex Object) {
	c.prepareDetail("Exception details", func() { c.showException(ex) })
}

func (c *Root) ShowExceptionIssue(issue Object) {
	c.prepareDetail("Exception issue", func() { c.showExceptionIssue(issue) })
}
