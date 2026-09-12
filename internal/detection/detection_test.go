package detection

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestIntrusionIndicatorsAndPrivacy(t *testing.T) {
	d := Detector{}
	at := time.Now()
	for i := 0; i < 5; i++ {
		x, ok := Journal([]byte(`{"SYSLOG_IDENTIFIER":"sshd","_EXE":"/usr/sbin/sshd","MESSAGE":"Failed password for invalid user demo from 192.0.2.1 port 1234 ssh2"}`))
		if !ok {
			t.Fatal("SSH failure missed")
		}
		out := d.Observe(at.Add(time.Duration(i)*time.Second), x)
		if (len(out) == 2) != (i == 4) {
			t.Fatal("incorrect threshold", out)
		}
	}
	x, _ := Journal([]byte(`{"SYSLOG_IDENTIFIER":"sshd-session","_EXE":"/usr/lib/openssh/sshd-session","MESSAGE":"Accepted publickey for demo from 192.0.2.1 port 1234 ssh2"}`))
	out := d.Observe(at.Add(6*time.Second), x)
	if len(out) != 2 || out[1].Category != "login.success_after_failures" {
		t.Fatal(out)
	}
	if len(d.Observe(at.Add(6*time.Minute), x)) != 1 {
		t.Fatal("expired failure burst retained")
	}
	x, ok := Traefik([]byte(`{"ClientHost":"192.0.2.2","RequestMethod":"GET","RequestPath":"/%252e%252e/etc/passwd?token=DO_NOT_EXPORT","DownstreamStatus":404}`))
	if !ok || x.Rule != "path_traversal" {
		t.Fatal(x)
	}
	b, _ := json.Marshal(x)
	if strings.Contains(string(b), "DO_NOT_EXPORT") || strings.Contains(string(b), "passwd") {
		t.Fatal("raw request leaked")
	}
	if _, ok := Traefik([]byte(`{"ClientHost":"192.0.2.2","RequestMethod":"GET","RequestPath":"/health","DownstreamStatus":200}`)); ok {
		t.Fatal("normal traffic flagged")
	}
	if _, ok := Journal([]byte(`{"SYSLOG_IDENTIFIER":"my-app","MESSAGE":"Failed password for root from 192.0.2.1 port 1234"}`)); ok {
		t.Fatal("unrelated application classified as ssh")
	}
}
