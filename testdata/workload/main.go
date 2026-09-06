// Integration-test workload: an explicitly instrumented process in a real container.
package main

import (
	"context"
	"flag"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/bradlnz/kiwidefender/pkg/agentcall"
)

func main() {
	once := flag.Bool("once", false, "emit one call then exit")
	flag.Parse()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	client, err := agentcall.New("http://127.0.0.1:4319", os.Getenv("KIWIDEFENDER_TOKEN"), "/collector/ingest.sock")
	if err != nil {
		log.Fatal(err)
	}
	defer client.Close()
	// Give the host collector a chance to observe this PID before sending its call.
	select {
	case <-ctx.Done():
		return
	case <-time.After(2 * time.Second):
	}
	spanCtx, call, err := agentcall.Begin(ctx, "execute_tool", "docker.integration")
	if err != nil {
		log.Fatal(err)
	}
	call.Tool = "docker.integration"
	agentcall.Finish(&call, "ok")
	if err := client.Send(spanCtx, call); err != nil {
		log.Fatal(err)
	}
	log.Print("call persisted")
	if !*once {
		<-ctx.Done()
	}
}
