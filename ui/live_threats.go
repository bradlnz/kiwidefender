package main

import "time"

func (c *Root) ThreatPolling() bool {
	return c.Signed && c.View == "security" && c.LiveThreats && !c.Loading && !c.SearchBusy && c.Modal == nil && c.Page == 0
}

func (c *Root) ThreatStatus() string {
	if !c.LiveThreats {
		return "Live feed paused"
	}
	if c.ThreatFeedError {
		return "Feed unavailable — showing the last received evidence; retrying"
	}
	if c.Modal != nil {
		return "Updates paused while inspecting an alert"
	}
	if c.Page > 0 {
		return "Updates paused while viewing older alerts"
	}
	return "Checking incoming evidence every 5 seconds"
}

func (c *Root) ThreatLastCheck() string {
	if c.ThreatCheckedAt.IsZero() {
		return "Waiting for the first successful check"
	}
	return "Last successful check: " + c.ThreatCheckedAt.Local().Format(time.TimeOnly)
}

func (c *Root) ToggleThreatFeed() {
	c.LiveThreats = !c.LiveThreats
	if c.ThreatPolling() {
		c.Search()
	}
}
