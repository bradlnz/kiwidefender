package main

import "testing"

func TestThreatFeedPausesForReviewAndNavigation(t *testing.T) {
	c := Root{Signed: true, View: "security", LiveThreats: true}
	if !c.ThreatPolling() {
		t.Fatal("live feed did not start")
	}
	for _, change := range []func(*Root){func(c *Root) { c.Modal = &ModalData{} }, func(c *Root) { c.Page = 1 }, func(c *Root) { c.SearchBusy = true }, func(c *Root) { c.View = "overview" }, func(c *Root) { c.Signed = false }, func(c *Root) { c.LiveThreats = false }} {
		copy := c
		change(&copy)
		if copy.ThreatPolling() {
			t.Fatal("feed should pause")
		}
	}
	c.ThreatFeedError = true
	if c.ThreatStatus() != "Feed unavailable — showing the last received evidence; retrying" {
		t.Fatal("stale evidence presented as live")
	}
}
