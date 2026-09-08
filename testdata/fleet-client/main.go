// Disposable Docker lab HTTP client. Requests and credentials arrive on stdin.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/bradlnz/kiwidefender/pkg/agentcall"
)

func main() {
	var input struct {
		URL, Method, TokenFile string
		Headers                map[string]string
		Body                   json.RawMessage
		Record                 bool
	}
	if err := json.NewDecoder(os.Stdin).Decode(&input); err != nil {
		log.Fatal(err)
	}
	if input.Method == "" {
		input.Method = "GET"
	}
	req, err := http.NewRequest(input.Method, input.URL, bytes.NewReader(input.Body))
	if err != nil {
		log.Fatal(err)
	}
	for k, v := range input.Headers {
		req.Header.Set(k, v)
	}
	var token string
	if input.TokenFile != "" {
		b, err := os.ReadFile(input.TokenFile)
		if err != nil {
			log.Fatal(err)
		}
		token = strings.TrimSpace(string(b))
		req.Header.Set("Authorization", "Bearer "+token)
	}
	ctx, call, err := agentcall.Begin(context.Background(), "execute_tool", "docker-fleet-validation")
	if err != nil {
		log.Fatal(err)
	}
	call.Tool = "collector.health"
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: nil}}
	response, err := client.Do(req)
	if err != nil {
		log.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, 16<<20))
	if err != nil {
		log.Fatal(err)
	}
	if input.Record {
		if response.StatusCode != 200 {
			log.Fatal("health operation failed")
		}
		agentcall.Finish(&call, "ok")
		sender, err := agentcall.New("http://127.0.0.1:4319", token, "/collector/ingest.sock")
		if err != nil {
			log.Fatal(err)
		}
		defer sender.Close()
		if err := sender.Send(ctx, call); err != nil {
			log.Fatal(err)
		}
	}
	if err := json.NewEncoder(os.Stdout).Encode(struct {
		Status  int         `json:"status"`
		Headers http.Header `json:"headers"`
		Body    string      `json:"body"`
	}{response.StatusCode, response.Header, string(body)}); err != nil {
		log.Fatal(err)
	}
}
