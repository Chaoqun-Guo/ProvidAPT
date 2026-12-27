// Copyright (c) 2026 Chaoqun-Guo
// SPDX-License-Identifier: Apache-2.0

package export

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"sync"
	"time"
)

// ═══════════════════════════════════════════════════════════════
// Client — sends telemetry to central server
// ═══════════════════════════════════════════════════════════════

// ClientConfig for the gRPC/HTTP export client.
type ClientConfig struct {
	ServerAddr string        // central server address
	AgentID    string        // this agent's unique ID
	BatchSize  int           // events per batch (default 100)
	FlushEvery time.Duration // flush interval (default 10s)
	EnableHTTP bool          // use HTTP instead of gRPC
}

const (
	exportMaxBuffer   = 10000
	exportHTTPTimeout = 30 * time.Second
)

// Client handles exporting events to the central server.
type Client struct {
	mu        sync.Mutex
	startOnce sync.Once
	stopOnce  sync.Once
	wg        sync.WaitGroup
	cfg       ClientConfig
	host      string
	buffer    []*SocketEvent
	client    *http.Client
	stopCh    chan struct{}
}

// NewClient creates an export client.
func NewClient(cfg ClientConfig) *Client {
	if cfg.BatchSize <= 0 {
		cfg.BatchSize = 100
	}
	if cfg.FlushEvery <= 0 {
		cfg.FlushEvery = 10 * time.Second
	}
	host, _ := os.Hostname()
	if cfg.AgentID == "" {
		cfg.AgentID = host
	}

	return &Client{
		cfg:    cfg,
		host:   host,
		buffer: make([]*SocketEvent, 0, cfg.BatchSize),
		client: &http.Client{Timeout: exportHTTPTimeout},
		stopCh: make(chan struct{}),
	}
}

// Start begins the background flush goroutine.
func (c *Client) Start() {
	c.startOnce.Do(func() {
		c.wg.Add(1)
		go c.loop()
		log.Printf("[export] client started → %s (agent=%s, batch=%d, interval=%v)",
			c.cfg.ServerAddr, c.cfg.AgentID, c.cfg.BatchSize, c.cfg.FlushEvery)
	})
}

// ReportSocketEvent queues a socket event for export.
func (c *Client) ReportSocketEvent(evt *SocketEvent) {
	evt.AgentID = c.cfg.AgentID
	evt.Hostname = c.host

	c.mu.Lock()
	if len(c.buffer) >= exportMaxBuffer {
		copy(c.buffer, c.buffer[1:])
		c.buffer[len(c.buffer)-1] = evt
	} else {
		c.buffer = append(c.buffer, evt)
	}
	shouldFlush := len(c.buffer) >= c.cfg.BatchSize
	c.mu.Unlock()

	if shouldFlush {
		c.flush()
	}
}

// flush sends buffered events to the server.
func (c *Client) flush() {
	c.mu.Lock()
	if len(c.buffer) == 0 {
		c.mu.Unlock()
		return
	}
	batch := c.buffer
	c.buffer = make([]*SocketEvent, 0, c.cfg.BatchSize)
	c.mu.Unlock()

	if err := c.sendBatch(batch); err != nil {
		log.Printf("[export] send error: %v (queued %d events)", err, len(batch))
		// Re-queue for retry within buffer cap
		c.mu.Lock()
		space := exportMaxBuffer - len(c.buffer)
		if space > 0 {
			if len(batch) > space {
				batch = batch[len(batch)-space:]
			}
			c.buffer = append(batch, c.buffer...)
		}
		c.mu.Unlock()
	}
}

func (c *Client) sendBatch(batch []*SocketEvent) error {
	url := c.cfg.ServerAddr + "/api/v1/socket-events"
	data, err := json.Marshal(batch)
	if err != nil {
		return fmt.Errorf("json marshal: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), exportHTTPTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(data))
	if err != nil {
		return fmt.Errorf("create request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	client := c.client
	if client == nil {
		client = http.DefaultClient
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("http post: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if _, err := io.Copy(io.Discard, resp.Body); err != nil {
		return fmt.Errorf("drain response body: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("server returned %d", resp.StatusCode)
	}
	return nil
}

func (c *Client) loop() {
	defer c.wg.Done()
	ticker := time.NewTicker(c.cfg.FlushEvery)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			c.flush()
		case <-c.stopCh:
			c.flush()
			return
		}
	}
}

// Stop gracefully shuts down the client.
// Safe to call multiple times — subsequent calls are no-ops.
func (c *Client) Stop() {
	c.stopOnce.Do(func() {
		close(c.stopCh)
	})
	c.wg.Wait()
	log.Printf("[export] client stopped")
}
