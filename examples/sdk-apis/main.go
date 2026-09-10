// Three synthetic APIs exercise real KiwiDefender admission and call telemetry.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/bradlnz/kiwidefender/pkg/agentcall"
	"github.com/bradlnz/kiwidefender/pkg/protection"
)

func handler(service string, send func(context.Context, ...agentcall.Call) error) (http.Handler, error) {
	if service != "catalog" && service != "payments" && service != "inventory" {
		return nil, errors.New("service must be catalog, payments or inventory")
	}
	engine, err := protection.New("demo." + service)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	policy := protection.Policy{Version: 1, Application: "demo." + service, Generation: 1, NotBefore: now.Add(-time.Minute).Unix(), ExpiresAt: now.Add(365 * 24 * time.Hour).Unix(), Mode: "enforce", Blocked: []protection.Block{}, Rate: protection.Rate{Limit: 120, WindowSeconds: 60, MaxSubjects: 1}}
	routes := map[string]string{"/health": "health", "/ok": "ok"}
	switch service {
	case "catalog":
		routes["/items"] = "items"
	case "payments":
		routes["/charge"] = "charge"
	case "inventory":
		routes["/stock"] = "stock"
	}
	for _, resource := range routes {
		method := "GET"
		if resource == "charge" {
			method = "POST"
		}
		policy.Rules = append(policy.Rules, protection.Rule{ID: resource, Effect: "allow", Operation: "http.request", Action: method, Resource: resource, Scope: "demo:use"})
	}
	encoded, err := json.Marshal(policy)
	if err != nil {
		return nil, err
	}
	if err := engine.Activate(encoded); err != nil {
		return nil, err
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		resource, ok := routes[r.URL.Path]
		if !ok {
			http.Error(w, "unknown demo route", 404)
			return
		}
		// These public endpoints expose only synthetic data. Authority is fixed by
		// the server; no client headers or body grant scopes or select real targets.
		decision := engine.Decide(protection.Input{Principal: protection.Principal{Tenant: "demo", Subject: "public-demo", Scopes: []string{"demo:use"}, ExpiresAt: time.Now().Add(time.Minute).Unix()}, TargetTenant: "demo", Operation: "http.request", Action: r.Method, Resource: resource})
		select {
		case <-engine.Events():
		default:
		}
		if !decision.Allowed {
			w.WriteHeader(decision.Status)
			json.NewEncoder(w).Encode(map[string]any{"error": decision.Reason})
			return
		}
		ctx, call, err := agentcall.Begin(r.Context(), "execute_tool", service+"."+resource)
		if err != nil {
			http.Error(w, "trace unavailable", 503)
			return
		}
		call.Agent = "sdk-demo." + service
		call.Tool = service + "." + resource
		status := 200
		result := any(map[string]any{"service": service, "ok": true})
		func() {
			defer func() {
				if recover() != nil {
					status = 500
					call.ErrorType = "DemoInventoryPanic"
					result = map[string]string{"error": "deliberate inventory exception"}
				}
			}()
			switch resource {
			case "items":
				result = map[string]any{"items": []string{"kiwi", "apple", "pear"}}
			case "charge":
				status = 500
				call.ErrorType = "DemoPaymentError"
				result = map[string]string{"error": "deliberate payment failure; no payment attempted"}
			case "stock":
				panic("synthetic inventory failure")
			}
		}()
		outcome := "ok"
		if status >= 500 {
			outcome = "error"
		}
		agentcall.Finish(&call, outcome)
		// ponytail: synchronous, bounded export for these small test APIs. Add a
		// bounded durable queue if this demo is adapted to production traffic.
		exportCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
		err = send(exportCtx, call)
		cancel()
		w.Header().Set("X-Kiwi-Trace-ID", call.TraceID)
		if err != nil {
			w.Header().Set("X-Kiwi-Telemetry", "unavailable")
			log.Printf("%s telemetry export failed: %v", service, err)
		} else {
			w.Header().Set("X-Kiwi-Telemetry", "accepted")
		}
		w.WriteHeader(status)
		json.NewEncoder(w).Encode(result)
	}), nil
}

func main() {
	service := flag.String("service", "catalog", "catalog, payments or inventory")
	listen := flag.String("listen", "127.0.0.1:8081", "literal IP:port for synthetic demo API")
	tokenFile := flag.String("token-file", "/etc/kiwidefender/token", "collector token file")
	socket := flag.String("socket", "/run/kiwidefender/ingest.sock", "local collector Unix socket")
	flag.Parse()
	host, _, err := net.SplitHostPort(*listen)
	if err != nil || net.ParseIP(host) == nil {
		log.Fatal("listen must use a literal IP address")
	}
	token, err := os.ReadFile(*tokenFile)
	if err != nil {
		log.Fatal(err)
	}
	client, err := agentcall.New("http://127.0.0.1:4319", strings.TrimSpace(string(token)), *socket)
	if err != nil {
		log.Fatal(err)
	}
	defer client.Close()
	h, err := handler(*service, client.Send)
	if err != nil {
		log.Fatal(err)
	}
	server := &http.Server{Addr: *listen, Handler: h, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8192}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		server.Shutdown(ctx)
	}()
	fmt.Printf("SDK demo %s listening on %s\n", *service, *listen)
	if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
}
