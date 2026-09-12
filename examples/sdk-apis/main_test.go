package main

import (
	"context"
	"github.com/bradlnz/kiwidefender/pkg/agentcall"
	"net/http/httptest"
	"testing"
)

func TestSDKAPIsSuccessExceptionsAndAdmission(t *testing.T) {
	for _, tc := range []struct {
		service, method, path, errorType string
		status                           int
	}{{"catalog", "GET", "/items", "", 200}, {"payments", "POST", "/charge", "DemoPaymentError", 500}, {"inventory", "GET", "/stock", "DemoInventoryPanic", 500}} {
		t.Run(tc.service, func(t *testing.T) {
			calls := []agentcall.Call{}
			h, err := handler(tc.service, func(_ context.Context, c ...agentcall.Call) error { calls = append(calls, c...); return nil })
			if err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, httptest.NewRequest(tc.method, tc.path, nil))
			if w.Code != tc.status || len(calls) != 1 || calls[0].ErrorType != tc.errorType || calls[0].EndedAt.IsZero() || w.Header().Get("X-Kiwi-Telemetry") != "accepted" {
				t.Fatalf("response %d, calls %+v", w.Code, calls)
			}
			if (calls[0].Status == "error") != (tc.status == 500) {
				t.Fatal("incorrect error telemetry")
			}
			// A recovered exception must leave the server usable.
			w = httptest.NewRecorder()
			h.ServeHTTP(w, httptest.NewRequest("GET", "/ok", nil))
			if w.Code != 200 || len(calls) != 2 || calls[1].Status != "ok" {
				t.Fatal("recovery failed")
			}
			w = httptest.NewRecorder()
			h.ServeHTTP(w, httptest.NewRequest("DELETE", tc.path, nil))
			if w.Code != 403 || len(calls) != 2 {
				t.Fatal("SDK admitted unconfigured action", w.Code)
			}
		})
	}
}
