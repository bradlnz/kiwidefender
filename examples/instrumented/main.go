package main

import (
	"context"
	"github.com/bradlnz/kiwidefender/pkg/agentcall"
	"log"
	"os"
	"time"
)

func main() {
	client, err := agentcall.New("http://127.0.0.1:4319", os.Getenv("KIWIDEFENDER_TOKEN"), os.Getenv("KIWIDEFENDER_SOCKET"))
	if err != nil {
		log.Fatal(err)
	}
	defer client.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ctx, agent, err := agentcall.Begin(ctx, "invoke_agent", "demo")
	if err != nil {
		log.Fatal(err)
	}
	agent.Agent = "kiwi-demo"
	_, tool, err := agentcall.Begin(ctx, "execute_tool", "workspace.search")
	if err != nil {
		log.Fatal(err)
	}
	tool.Tool = "workspace.search"
	// Place the actual tool invocation here. Never attach arguments or results.
	agentcall.Finish(&tool, "ok")
	agentcall.Finish(&agent, "ok")
	if err := client.Send(ctx, tool, agent); err != nil {
		log.Fatal(err)
	}
	log.Print("two call records synchronized to collector local storage")
}
