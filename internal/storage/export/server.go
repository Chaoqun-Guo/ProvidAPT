// Copyright (c) 2026 Chaoqun-Guo
// SPDX-License-Identifier: Apache-2.0

package export

import (
	"encoding/json"
	"log"
	"net/http"
	"sync"
	"time"
)

// ═══════════════════════════════════════════════════════════════
// Server — central collector that receives telemetry from agents
// ═══════════════════════════════════════════════════════════════

const (
	serverMaxBodyBytes    = 4 << 20 // 4 MiB
	serverMaxSocketEvents = 10000
	serverMaxStitchedEdge = 10000
)

// Server receives telemetry from multiple agents and runs the
// cross-host correlation engine.
type Server struct {
	addr string

	mu            sync.RWMutex
	socketEvents  []*SocketEvent
	recentSockets map[string][]*SocketEvent // agentID → events (last 5 min)
	stitchedEdges []*CrossHostEdge
	stitchEnabled bool
	stitcher      *Stitcher

	mux    *http.ServeMux
	stopCh chan struct{}
}

// NewServer creates a central correlation server.
func NewServer(addr string) *Server {
	s := &Server{
		addr:          addr,
		recentSockets: make(map[string][]*SocketEvent),
		stitchedEdges: make([]*CrossHostEdge, 0),
		stitchEnabled: true,
		stitcher:      NewStitcher(),
		stopCh:        make(chan struct{}),
	}
	s.mux = s.router()
	return s
}

func (s *Server) router() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/socket-events", s.handleSocketEvents)
	mux.HandleFunc("GET /api/v1/stitched-graph", s.handleStitchedGraph)
	mux.HandleFunc("GET /api/v1/stats", s.handleStats)
	return mux
}

// Start begins listening.
func (s *Server) Start() error {
	log.Printf("[export/server] listening on %s (stitching=%v)", s.addr, s.stitchEnabled)
	srv := &http.Server{
		Addr:              s.addr,
		Handler:           s.mux,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	return srv.ListenAndServe()
}

// ── Handlers ────────────────────────────────────────────────

func (s *Server) handleSocketEvents(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, serverMaxBodyBytes)
	var batch []*SocketEvent
	if err := json.NewDecoder(r.Body).Decode(&batch); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	cutoff := time.Now().Add(-5 * time.Minute).UnixNano()
	s.mu.Lock()
	s.socketEvents = append(s.socketEvents, batch...)
	if len(s.socketEvents) > serverMaxSocketEvents {
		s.socketEvents = append([]*SocketEvent(nil), s.socketEvents[len(s.socketEvents)-serverMaxSocketEvents:]...)
	}
	for _, evt := range batch {
		key := evt.AgentID
		s.recentSockets[key] = append(s.recentSockets[key], evt)
	}
	for key, events := range s.recentSockets {
		for len(events) > 0 && events[0].Timestamp < cutoff {
			events = events[1:]
		}
		if len(events) == 0 {
			delete(s.recentSockets, key)
		} else {
			s.recentSockets[key] = events
		}
	}
	s.mu.Unlock()

	// Run lateral movement stitching using the persistent stitcher.
	if s.stitchEnabled {
		s.stitchEvents(batch)
	}

	if err := json.NewEncoder(w).Encode(ReportAck{
		Received: len(batch),
		Status:   "ok",
	}); err != nil {
		log.Printf("[export] encode ack: %v", err)
	}
}

func (s *Server) handleStitchedGraph(w http.ResponseWriter, r *http.Request) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if err := json.NewEncoder(w).Encode(map[string]interface{}{
		"stitched_edges": s.stitchedEdges,
		"total_agents":   len(s.recentSockets),
	}); err != nil {
		log.Printf("[export] encode stitched graph: %v", err)
	}
}

func (s *Server) handleStats(w http.ResponseWriter, r *http.Request) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if err := json.NewEncoder(w).Encode(map[string]interface{}{
		"total_events":   len(s.socketEvents),
		"active_agents":  len(s.recentSockets),
		"stitched_edges": len(s.stitchedEdges),
	}); err != nil {
		log.Printf("[export] encode stats: %v", err)
	}
}
