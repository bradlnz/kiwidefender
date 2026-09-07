package main

import "testing"

func TestTagsAndIndexURL(t *testing.T) {
	tags, err := (tagFlags{"environment=production", "region=brisbane"}).Map()
	if err != nil || tags["environment"] != "production" || tags["region"] != "brisbane" {
		t.Fatal(tags, err)
	}
	for _, bad := range []tagFlags{{"missing-value"}, {"9bad=value"}, {"key="}} {
		if _, err := bad.Map(); err == nil {
			t.Fatal("invalid tag accepted", bad)
		}
	}
	for _, target := range []string{"https://index.example:4330", "http://127.0.0.1:4330"} {
		if err := validIndexURL(target); err != nil {
			t.Fatal(target, err)
		}
	}
	if err := validIndexURL("http://index.example:4330"); err == nil {
		t.Fatal("plaintext remote index accepted")
	}
}
