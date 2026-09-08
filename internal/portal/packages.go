package portal

import (
	"errors"
	"net/url"
	"strconv"
	"strings"

	"github.com/bradlnz/kiwidefender/internal/scanner"
)

func (s *Store) Packages(q url.Values) (any, error) {
	for key, values := range q {
		if len(values) != 1 || (key != "scan" && key != "q" && key != "name" && key != "offset") {
			return nil, errors.New("invalid package query")
		}
	}
	if q.Get("scan") == "" || len(q.Encode()) > 2048 {
		return nil, errors.New("a scan ID and bounded query are required")
	}
	offset := 0
	if q.Has("offset") {
		var err error
		offset, err = strconv.Atoi(q.Get("offset"))
		if err != nil || offset < 0 || offset > 10000 {
			return nil, errors.New("invalid package offset")
		}
	}
	s.mu.RLock()
	scans := s.data.Scans
	s.mu.RUnlock()
	for _, scan := range scans {
		if scan.ID != q.Get("scan") {
			continue
		}
		items := []scanner.Package{}
		total := 0
		for _, p := range scan.Inventory {
			if q.Has("name") && p.Name != q.Get("name") || !strings.Contains(strings.ToLower(p.Name), strings.ToLower(q.Get("q"))) {
				continue
			}
			if total >= offset && len(items) < 100 {
				items = append(items, p)
			}
			total++
		}
		return map[string]any{"items": items, "total": total, "offset": offset, "limit": 100}, nil
	}
	return nil, errors.New("scan was replaced or removed; refresh the workspace")
}
