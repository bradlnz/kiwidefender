package portal

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/bradlnz/kiwidefender/internal/model"
)

type ExceptionReview struct {
	Status string    `json:"status"`
	At     time.Time `json:"at"`
}

type ExceptionIssue struct {
	ID               string    `json:"id"`
	ApplianceID      string    `json:"appliance_id"`
	Service          string    `json:"service"`
	ServiceNamespace string    `json:"service_namespace,omitempty"`
	Type             string    `json:"type"`
	Message          string    `json:"message"`
	Count            int       `json:"count"`
	FirstSeen        time.Time `json:"first_seen"`
	LastSeen         time.Time `json:"last_seen"`
	Status           string    `json:"status"`
	Regressed        bool      `json:"regressed"`
}

func exceptionIssueID(appliance string, ex model.Exception) string {
	diagnostic := strings.TrimSpace(strings.ReplaceAll(ex.StackTrace, "\r\n", "\n"))
	if diagnostic == "" {
		diagnostic = ex.Message
	} else if ex.Message != "" {
		// shortcut: exact stacks without message text; add frame parsing when cross-release grouping is needed.
		diagnostic = strings.ReplaceAll(diagnostic, ex.Message, "<message>")
	}
	return hashID("exception-issue-v1", appliance, ex.ServiceNamespace, ex.Service, ex.Type, diagnostic)
}

func exceptionIssues(records []Document, reviews map[string]ExceptionReview, from, now time.Time, appliance string) []ExceptionIssue {
	groups := map[string]*ExceptionIssue{}
	seen := map[string]bool{}
	for _, d := range records {
		if d.Kind != "exception" || (appliance != "" && d.ApplianceID != appliance) || !d.ObservedAt.After(from) || d.ObservedAt.After(now) {
			continue
		}
		var ex model.Exception
		key := d.ApplianceID + "\x00" + d.ID
		if seen[key] || json.Unmarshal(d.Data, &ex) != nil || !validException(ex, now) {
			continue
		}
		seen[key] = true
		id := exceptionIssueID(d.ApplianceID, ex)
		g := groups[id]
		if g == nil {
			g = &ExceptionIssue{ID: id, ApplianceID: d.ApplianceID, Service: ex.Service, ServiceNamespace: ex.ServiceNamespace, Type: ex.Type, Message: ex.Message, FirstSeen: ex.At, LastSeen: ex.At, Status: "open"}
			groups[id] = g
		}
		g.Count++
		if ex.At.Before(g.FirstSeen) {
			g.FirstSeen = ex.At
		}
		if ex.At.After(g.LastSeen) {
			g.LastSeen, g.Message = ex.At, ex.Message
		}
	}
	out := make([]ExceptionIssue, 0, len(groups))
	for id, g := range groups {
		if review, ok := reviews[id]; ok {
			g.Status = review.Status
			if review.Status == "resolved" && g.LastSeen.After(review.At) {
				g.Status, g.Regressed = "open", true
			}
		}
		out = append(out, *g)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].LastSeen.Equal(out[j].LastSeen) {
			return out[i].ID < out[j].ID
		}
		return out[i].LastSeen.After(out[j].LastSeen)
	})
	return out
}

func (s *Store) TriageException(id, appliance, status, actor string) error {
	if status != "open" && status != "resolved" && status != "ignored" {
		return errors.New("invalid exception status")
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC()
	issues := exceptionIssues(s.data.Records, s.data.ExceptionTriage, time.Time{}, now, "")
	next := s.data
	next.ExceptionTriage = map[string]ExceptionReview{}
	found := false
	for _, issue := range issues {
		if review, ok := s.data.ExceptionTriage[issue.ID]; ok {
			next.ExceptionTriage[issue.ID] = review
		}
		if issue.ID == id && issue.ApplianceID == appliance {
			found = true
		}
	}
	if !found {
		return errors.New("exception issue no longer retained")
	}
	next.ExceptionTriage[id] = ExceptionReview{Status: status, At: now}
	next.Audit = append(append([]Audit(nil), next.Audit...), Audit{At: now, Action: "exception." + status, Object: id, Actor: actor})
	if len(next.Audit) > 500 {
		next.Audit = next.Audit[len(next.Audit)-500:]
	}
	return s.commitFleet(next)
}

func (s *Server) observabilityIssue(w http.ResponseWriter, r *http.Request) {
	id, appliance := r.URL.Query().Get("id"), r.URL.Query().Get("appliance")
	decoded, err := hex.DecodeString(id)
	if err != nil || len(decoded) != 32 || !validApplianceID(appliance) {
		problem(w, 400, "issue ID and appliance are required")
		return
	}
	s.store.mu.RLock()
	records, reviews := s.store.data.Records, s.store.data.ExceptionTriage
	s.store.mu.RUnlock()
	now := time.Now().UTC()
	for _, issue := range exceptionIssues(records, reviews, time.Time{}, now, appliance) {
		if issue.ID != id {
			continue
		}
		occurrences := []ObservedException{}
		seen := map[string]bool{}
		for _, d := range records {
			if d.Kind != "exception" || d.ApplianceID != appliance || d.ObservedAt.After(now) || seen[d.ID] {
				continue
			}
			var ex model.Exception
			if json.Unmarshal(d.Data, &ex) != nil || !validException(ex, now) || exceptionIssueID(appliance, ex) != id {
				continue
			}
			seen[d.ID] = true
			ex.StackTrace = ""
			occurrences = append(occurrences, ObservedException{Exception: ex, ID: d.ID, ApplianceID: appliance})
		}
		sort.Slice(occurrences, func(i, j int) bool { return occurrences[i].At.After(occurrences[j].At) })
		jsonResponse(w, 200, map[string]any{"issue": issue, "occurrences": occurrences[:min(len(occurrences), 50)]})
		return
	}
	problem(w, 404, "issue is no longer in retained history")
}
