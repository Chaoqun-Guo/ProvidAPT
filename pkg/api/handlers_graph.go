// Copyright (c) 2026 Chaoqun-Guo
// SPDX-License-Identifier: Apache-2.0

// Package api provides a lightweight HTTP API for the ProvidAPT
// provenance graph, supporting Cytoscape.js-compatible graph export,
// interactive node backtracking, and alert SVG snapshots.
//
// All endpoints return JSON (except SVG which returns image/svg+xml).
package api

import (
	"bufio"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Chaoqun-Guo/ProvidAPT/internal/engine/backtrace"
	"github.com/Chaoqun-Guo/ProvidAPT/internal/engine/provenance"
	"github.com/Chaoqun-Guo/ProvidAPT/internal/engine/query"
)

func (s *Server) handleGraphQuery(w http.ResponseWriter, r *http.Request) error {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return json.NewEncoder(w).Encode(map[string]string{"error": "method not allowed"})
	}
	rawQuery := strings.TrimSpace(r.URL.Query().Get("q"))
	if rawQuery == "" && r.Method == http.MethodPost {
		var req struct {
			Query string `json:"query"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return json.NewEncoder(w).Encode(map[string]string{"error": fmt.Sprintf("decode query: %v", err)})
		}
		rawQuery = strings.TrimSpace(req.Query)
	}
	if rawQuery == "" {
		w.WriteHeader(http.StatusBadRequest)
		return json.NewEncoder(w).Encode(map[string]string{"error": "query parameter q is required"})
	}
	if s.graph == nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return json.NewEncoder(w).Encode(map[string]string{"error": "provenance graph not initialized"})
	}
	result, err := query.NewExecutor(s.graph).Execute(rawQuery)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
	}
	return json.NewEncoder(w).Encode(result)
}

func (s *Server) handleExport(w http.ResponseWriter, r *http.Request) error {
	q := r.URL.Query()
	nodes := s.graph.Nodes()
	edges := s.graph.Edges()

	if pid := q.Get("pid"); pid != "" {
		pidPrefix := "p:" + pid
		nodes, edges = filterByPID(nodes, edges, pidPrefix)
	}

	return writeCytoscape(w, nodes, edges)
}

//  Node operations: /api/v1/graph/node/{id}/backward or /forward

func (s *Server) handleNode(w http.ResponseWriter, r *http.Request) error {
	// Parse path: /api/v1/graph/node/<id>/<action>
	path := strings.TrimPrefix(r.URL.Path, "/api/v1/graph/node/")
	parts := strings.SplitN(path, "/", 2)
	if len(parts) < 2 {
		return fmt.Errorf("usage: /api/v1/graph/node/<id>/backward|forward")
	}
	nodeID := parts[0]
	action := parts[1]
	depth := queryInt(r, "depth", 5)

	switch action {
	case "backward":
		return s.backward(w, nodeID, depth)
	case "forward":
		return s.forward(w, nodeID, depth)
	default:
		return fmt.Errorf("unknown action: %s (use backward or forward)", action)
	}
}

func (s *Server) backward(w http.ResponseWriter, nodeID string, depth int) error {
	result, err := s.backtracer.Trace(&backtrace.TraceRequest{
		StartID:  nodeID,
		MaxDepth: depth,
	})
	if err != nil {
		return fmt.Errorf("trace: %w", err)
	}
	var nodes []*provenance.Node
	var edges []*provenance.Edge
	for _, seg := range result.Segments {
		nodes = append(nodes, seg.Nodes...)
		edges = append(edges, seg.Edges...)
	}
	return writeCytoscape(w, nodes, edges)
}

func (s *Server) forward(w http.ResponseWriter, nodeID string, depth int) error {
	seen := make(map[string]bool)
	var nodes []*provenance.Node
	var edges []*provenance.Edge
	queue := []string{nodeID}

	for d := 0; len(queue) > 0 && d < depth; d++ {
		var next []string
		for _, id := range queue {
			if seen[id] {
				continue
			}
			seen[id] = true
			if n, ok := s.graph.LookupNode(id); ok && n != nil {
				nodes = append(nodes, n)
			}
			for _, e := range s.graph.Edges() {
				if e.Source == id && !seen[e.Target] {
					edges = append(edges, e)
					next = append(next, e.Target)
				}
			}
		}
		queue = next
	}
	return writeCytoscape(w, nodes, edges)
}

func (s *Server) handleInvestigationReport(w http.ResponseWriter, r *http.Request) error {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return json.NewEncoder(w).Encode(map[string]string{"error": "method not allowed"})
	}
	startNode := strings.TrimSpace(r.URL.Query().Get("node"))
	if startNode == "" {
		if pid := strings.TrimSpace(r.URL.Query().Get("pid")); pid != "" {
			startNode = "p:" + pid
		}
	}
	if startNode == "" {
		return fmt.Errorf("node or pid is required")
	}
	direction := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("direction")))
	if direction == "" {
		direction = "backward"
	}
	depth := queryInt(r, "depth", 5)
	nodes, edges, err := s.traceNodesAndEdges(startNode, direction, depth)
	if err != nil {
		return err
	}
	report := buildInvestigationReport(startNode, direction, depth, nodes, edges)
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	if format == "markdown" {
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		_, err := w.Write([]byte(renderInvestigationMarkdown(report)))
		return err
	}
	if format == "bundle" {
		w.Header().Set("Content-Disposition", "attachment; filename=\"providapt-investigation-"+safeDownloadName(startNode)+".json\"")
		return json.NewEncoder(w).Encode(buildInvestigationBundle(report))
	}
	return json.NewEncoder(w).Encode(report)
}

func (s *Server) traceNodesAndEdges(nodeID, direction string, depth int) ([]*provenance.Node, []*provenance.Edge, error) {
	if depth <= 0 {
		depth = 1
	}
	switch direction {
	case "backward":
		result, err := s.backtracer.Trace(&backtrace.TraceRequest{
			StartID:  nodeID,
			MaxDepth: depth,
		})
		if err != nil {
			return nil, nil, fmt.Errorf("trace: %w", err)
		}
		var nodes []*provenance.Node
		var edges []*provenance.Edge
		for _, seg := range result.Segments {
			nodes = append(nodes, seg.Nodes...)
			edges = append(edges, seg.Edges...)
		}
		return dedupeNodes(nodes), dedupeEdges(edges), nil
	case "forward":
		nodes, edges := s.collectForwardTrace(nodeID, depth)
		return nodes, edges, nil
	default:
		return nil, nil, fmt.Errorf("unknown direction: %s (use backward or forward)", direction)
	}
}

func (s *Server) collectForwardTrace(nodeID string, depth int) ([]*provenance.Node, []*provenance.Edge) {
	seen := make(map[string]bool)
	var nodes []*provenance.Node
	var edges []*provenance.Edge
	queue := []string{nodeID}
	for d := 0; len(queue) > 0 && d < depth; d++ {
		var next []string
		for _, id := range queue {
			if seen[id] {
				continue
			}
			seen[id] = true
			if n, ok := s.graph.LookupNode(id); ok && n != nil {
				nodes = append(nodes, n)
			}
			for _, e := range s.graph.Edges() {
				if e.Source == id && !seen[e.Target] {
					edges = append(edges, e)
					next = append(next, e.Target)
				}
			}
		}
		queue = next
	}
	return dedupeNodes(nodes), dedupeEdges(edges)
}

//  Alerts: /api/v1/alerts

func (s *Server) handleAlerts(w http.ResponseWriter, r *http.Request) error {
	alerts := loadAlerts(s.alertLogPath)
	// Check for /alerts/{id}/svg sub-path
	if rest := strings.TrimPrefix(r.URL.Path, "/api/v1/alerts"); rest != "" && rest != "/" {
		return s.handleAlertSVG(w, r, strings.TrimPrefix(rest, "/"))
	}
	return json.NewEncoder(w).Encode(map[string]interface{}{
		"alerts": alerts,
		"count":  len(alerts),
	})
}

func (s *Server) handleAlertSVG(w http.ResponseWriter, r *http.Request, path string) error {
	// Parse: <id>/svg or <id>/svg/view
	parts := strings.Split(path, "/")
	if len(parts) < 2 || parts[1] != "svg" {
		return fmt.Errorf("usage: /api/v1/alerts/<id>/svg")
	}
	alertID := parts[0]
	if decoded, err := url.PathUnescape(alertID); err == nil {
		alertID = decoded
	}
	if len(parts) >= 3 && parts[2] == "view" {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Disposition", "inline")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store, max-age=0")
		_, err := w.Write(renderTraceSVGViewer(alertID))
		return err
	}

	layout := r.URL.Query().Get("layout")
	svg, cacheStatus := s.cachedAlertSVG(alertID, layout)
	w.Header().Set("Content-Type", "image/svg+xml; charset=utf-8")
	w.Header().Set("Content-Disposition", "inline")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-ProvidAPT-SVG-Cache", cacheStatus)
	w.Header().Set("Cache-Control", "private, max-age=60")
	_, err := w.Write(svg)
	return err
}

func (s *Server) cachedAlertSVG(alertID, layout string) ([]byte, string) {
	const ttl = time.Minute
	mode := normalizeSVGLayoutMode(layout)
	key := alertID + "\x00" + mode
	now := time.Now()
	s.alertSVGCacheMu.RLock()
	if cached, ok := s.alertSVGCache[key]; ok && now.Before(cached.expiresAt) {
		body := append([]byte(nil), cached.body...)
		s.alertSVGCacheMu.RUnlock()
		return body, "hit"
	}
	s.alertSVGCacheMu.RUnlock()

	body := generateAlertSVGWithLayout(alertID, s.graph, mode)
	s.alertSVGCacheMu.Lock()
	if len(s.alertSVGCache) > 128 {
		s.alertSVGCache = make(map[string]cachedAlertSVG)
	}
	s.alertSVGCache[key] = cachedAlertSVG{
		body:      append([]byte(nil), body...),
		expiresAt: now.Add(ttl),
	}
	s.alertSVGCacheMu.Unlock()
	return body, "miss"
}

//  Admin: /api/v1/admin/reload

// handleReload triggers a config reload of all components.
// POST only; returns 405 for other methods.
type cytoGraph struct {
	Data     cytoMeta      `json:"data"`
	Elements []cytoElement `json:"elements"`
}

type cytoMeta struct {
	Generated string `json:"generated"`
	NodeCount int    `json:"node_count"`
	EdgeCount int    `json:"edge_count"`
}

type cytoElement struct {
	Group string       `json:"group"`
	Data  cytoElemData `json:"data"`
}

type cytoElemData struct {
	ID         string                 `json:"id,omitempty"`
	Source     string                 `json:"source,omitempty"`
	Target     string                 `json:"target,omitempty"`
	Label      string                 `json:"label,omitempty"`
	NodeType   string                 `json:"type,omitempty"`
	Class      string                 `json:"class,omitempty"`
	Attributes map[string]interface{} `json:"attributes,omitempty"`
}

func writeCytoscape(w http.ResponseWriter, nodes []*provenance.Node, edges []*provenance.Edge) error {
	g := cytoGraph{
		Data: cytoMeta{
			Generated: time.Now().UTC().Format(time.RFC3339Nano),
			NodeCount: len(nodes),
			EdgeCount: len(edges),
		},
	}
	for _, n := range nodes {
		l := n.Label
		if l == "" {
			l = n.ID
		}
		g.Elements = append(g.Elements, cytoElement{
			Group: "nodes",
			Data: cytoElemData{
				ID: n.ID, Label: l, NodeType: n.Subtype,
				Class: n.Subtype, Attributes: cloneAttributes(n.Attributes),
			},
		})
	}
	for _, e := range edges {
		attrs := cloneAttributes(e.Attributes)
		if attrs == nil {
			attrs = make(map[string]interface{}, 3)
		}
		attrs["relation"] = e.Relation
		attrs["count"] = e.Count
		attrs["timestamp"] = e.Timestamp.Format(time.RFC3339Nano)
		g.Elements = append(g.Elements, cytoElement{
			Group: "edges",
			Data: cytoElemData{
				ID: e.ID, Source: e.Source, Target: e.Target,
				Label: shortRel(e.Relation),
				Class: "edge-" + shortRel(e.Relation), Attributes: attrs,
			},
		})
	}
	return json.NewEncoder(w).Encode(g)
}

func cloneAttributes(attrs map[string]interface{}) map[string]interface{} {
	if len(attrs) == 0 {
		return nil
	}
	out := make(map[string]interface{}, len(attrs))
	for k, v := range attrs {
		out[k] = v
	}
	return out
}

func shortRel(rel string) string {
	switch rel {
	case "prov:used":
		return "used"
	case "prov:wasGeneratedBy":
		return "created"
	case "prov:wasInformedBy":
		return "forked"
	case "prov:wasDerivedFrom":
		return "derived"
	case "prov:hadSecurityContext":
		return "context"
	}
	return rel
}

func buildInvestigationReport(startNode, direction string, depth int, nodes []*provenance.Node, edges []*provenance.Edge) InvestigationReport {
	report := InvestigationReport{
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
		StartNode:   startNode,
		Direction:   direction,
		Depth:       depth,
		NodeCount:   len(nodes),
		EdgeCount:   len(edges),
		Nodes:       make([]InvestigationNode, 0, len(nodes)),
		Edges:       make([]InvestigationEdge, 0, len(edges)),
	}
	for _, node := range nodes {
		if node == nil {
			continue
		}
		switch node.Subtype {
		case "process":
			report.ProcessCount++
		case "file":
			report.FileCount++
		case "network":
			report.NetworkCount++
		}
		report.Nodes = append(report.Nodes, InvestigationNode{
			ID:        node.ID,
			Label:     node.Label,
			Type:      node.Subtype,
			ProvType:  node.ProvType,
			FirstSeen: formatAPITime(node.FirstSeen),
			LastSeen:  formatAPITime(node.LastSeen),
			Attrs:     node.Attributes,
		})
	}
	for _, edge := range edges {
		if edge == nil {
			continue
		}
		report.Edges = append(report.Edges, InvestigationEdge{
			ID:        edge.ID,
			Source:    edge.Source,
			Target:    edge.Target,
			Relation:  shortRel(edge.Relation),
			Timestamp: formatAPITime(edge.Timestamp),
			Count:     edge.Count,
			Attrs:     edge.Attributes,
		})
	}
	sort.Slice(report.Nodes, func(i, j int) bool {
		if report.Nodes[i].FirstSeen == report.Nodes[j].FirstSeen {
			return report.Nodes[i].ID < report.Nodes[j].ID
		}
		return report.Nodes[i].FirstSeen < report.Nodes[j].FirstSeen
	})
	sort.Slice(report.Edges, func(i, j int) bool {
		if report.Edges[i].Timestamp == report.Edges[j].Timestamp {
			return report.Edges[i].ID < report.Edges[j].ID
		}
		return report.Edges[i].Timestamp < report.Edges[j].Timestamp
	})
	report.RiskSummary, report.KeyObservations = investigationSummary(report)
	return report
}

func investigationSummary(report InvestigationReport) (string, []string) {
	var observations []string
	if report.NodeCount == 0 {
		return "No provenance nodes were found for the requested starting point.", []string{"Verify the node ID or PID and confirm the agent has ingested matching events."}
	}
	if report.FileCount > 0 {
		observations = append(observations, fmt.Sprintf("%d file node(s) are connected to the trace.", report.FileCount))
	}
	if report.NetworkCount > 0 {
		observations = append(observations, fmt.Sprintf("%d network node(s) are connected to the trace.", report.NetworkCount))
	}
	if report.ProcessCount > 1 {
		observations = append(observations, fmt.Sprintf("%d process node(s) indicate process lineage or impact.", report.ProcessCount))
	}
	if report.EdgeCount == 0 {
		observations = append(observations, "The trace contains no connecting edges at the selected depth.")
	}
	if len(observations) == 0 {
		observations = append(observations, "Trace is narrow; increase depth or switch direction for more context.")
	}
	level := "Low"
	if report.NetworkCount > 0 || report.ProcessCount >= 3 {
		level = "Medium"
	}
	if report.NetworkCount > 0 && report.FileCount > 0 && report.ProcessCount >= 2 {
		level = "High"
	}
	return fmt.Sprintf("%s investigation scope: %d node(s), %d edge(s), direction=%s.", level, report.NodeCount, report.EdgeCount, report.Direction), observations
}

func renderInvestigationMarkdown(report InvestigationReport) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# ProvidAPT Investigation Report\n\n")
	fmt.Fprintf(&b, "| Field | Value |\n|---|---|\n")
	fmt.Fprintf(&b, "| Generated At | %s |\n", escapeMarkdownCell(report.GeneratedAt))
	fmt.Fprintf(&b, "| Start Node | `%s` |\n", escapeMarkdownCell(report.StartNode))
	fmt.Fprintf(&b, "| Direction | `%s` |\n", escapeMarkdownCell(report.Direction))
	fmt.Fprintf(&b, "| Depth | %d |\n", report.Depth)
	fmt.Fprintf(&b, "| Nodes | %d |\n", report.NodeCount)
	fmt.Fprintf(&b, "| Edges | %d |\n", report.EdgeCount)
	fmt.Fprintf(&b, "| Risk Summary | %s |\n\n", escapeMarkdownCell(report.RiskSummary))
	fmt.Fprintf(&b, "## Key Observations\n\n")
	for _, observation := range report.KeyObservations {
		fmt.Fprintf(&b, "- %s\n", observation)
	}
	fmt.Fprintf(&b, "\n## Timeline\n\n")
	fmt.Fprintf(&b, "| Time | Type | ID | Label |\n|---|---|---|---|\n")
	for _, node := range report.Nodes {
		fmt.Fprintf(&b, "| %s | %s | `%s` | %s |\n", escapeMarkdownCell(node.FirstSeen), escapeMarkdownCell(node.Type), escapeMarkdownCell(node.ID), escapeMarkdownCell(node.Label))
	}
	fmt.Fprintf(&b, "\n## Relations\n\n")
	fmt.Fprintf(&b, "| Time | Relation | Source | Target | Count |\n|---|---|---|---|---|\n")
	for _, edge := range report.Edges {
		fmt.Fprintf(&b, "| %s | %s | `%s` | `%s` | %d |\n", escapeMarkdownCell(edge.Timestamp), escapeMarkdownCell(edge.Relation), escapeMarkdownCell(edge.Source), escapeMarkdownCell(edge.Target), edge.Count)
	}
	paths := suspiciousPathSummary(report)
	fmt.Fprintf(&b, "\n## Suspicious Path Summary\n\n")
	for _, item := range paths {
		fmt.Fprintf(&b, "- %s\n", escapeMarkdownCell(item))
	}
	return b.String()
}

func buildInvestigationBundle(report InvestigationReport) InvestigationReportBundle {
	encodedNode := url.QueryEscape(report.StartNode)
	svgBase := "/api/v1/alerts/" + strings.ReplaceAll(encodedNode, "+", "%20") + "/svg"
	aggregations := map[string]int{
		"processes": report.ProcessCount,
		"files":     report.FileCount,
		"networks":  report.NetworkCount,
		"nodes":     report.NodeCount,
		"edges":     report.EdgeCount,
	}
	return InvestigationReportBundle{
		Schema:      "providapt.investigation_report_bundle.v1",
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
		Report:      report,
		Markdown:    renderInvestigationMarkdown(report),
		SVG: map[string]string{
			"tree":     svgBase + "?layout=tree",
			"compact":  svgBase + "?layout=compact",
			"timeline": svgBase + "?layout=timeline",
			"grouped":  svgBase + "?layout=grouped",
			"viewer":   svgBase + "/view",
		},
		PNG: map[string]string{
			"browser_capture": svgBase + "/view#export-png",
		},
		KeyNodes:        keyInvestigationNodes(report, 10),
		Timeline:        investigationTimeline(report, 20),
		SuspiciousPaths: suspiciousPathSummary(report),
		Aggregations:    aggregations,
		AnalystSteps: []string{
			"Review process lineage and parent-child edges first.",
			"Check network edges for external destinations and repeated sessions.",
			"Inspect file nodes for suspicious writes, deletes, or persistence paths.",
			"Record true positive, false positive, duplicate, or benign feedback after triage.",
		},
		ExportPackage: "json+markdown+svg+png-hint+key-nodes+timeline+suspicious-paths",
	}
}

func keyInvestigationNodes(report InvestigationReport, limit int) []InvestigationNode {
	nodes := make([]InvestigationNode, 0, len(report.Nodes))
	for _, node := range report.Nodes {
		if node.ID == report.StartNode || node.Type == "process" || node.Type == "network" {
			nodes = append(nodes, node)
		}
	}
	if len(nodes) == 0 {
		nodes = append(nodes, report.Nodes...)
	}
	if len(nodes) > limit {
		return nodes[:limit]
	}
	return nodes
}

func investigationTimeline(report InvestigationReport, limit int) []InvestigationNode {
	timeline := make([]InvestigationNode, 0, len(report.Nodes))
	for _, node := range report.Nodes {
		if node.FirstSeen != "" || node.LastSeen != "" {
			timeline = append(timeline, node)
		}
	}
	if len(timeline) == 0 {
		timeline = append(timeline, report.Nodes...)
	}
	if len(timeline) > limit {
		return timeline[:limit]
	}
	return timeline
}

func suspiciousPathSummary(report InvestigationReport) []string {
	summary := make([]string, 0, 4)
	if report.ProcessCount > 1 {
		summary = append(summary, fmt.Sprintf("Process chain contains %d process node(s); inspect parent-child lineage around %s.", report.ProcessCount, report.StartNode))
	}
	if report.NetworkCount > 0 {
		summary = append(summary, fmt.Sprintf("Trace reaches %d network node(s); review remote endpoints and session timing.", report.NetworkCount))
	}
	if report.FileCount > 0 {
		summary = append(summary, fmt.Sprintf("Trace touches %d file node(s); check writes, deletes, and persistence-sensitive paths.", report.FileCount))
	}
	if len(summary) == 0 {
		summary = append(summary, "No high-signal process, file, or network aggregation was found at the selected depth.")
	}
	return summary
}

func safeDownloadName(value string) string {
	replacer := strings.NewReplacer(":", "-", "/", "-", "\\", "-", " ", "-")
	cleaned := replacer.Replace(strings.TrimSpace(value))
	cleaned = strings.Trim(cleaned, "-._")
	if cleaned == "" {
		return "trace"
	}
	return cleaned
}

func dedupeNodes(nodes []*provenance.Node) []*provenance.Node {
	seen := make(map[string]bool, len(nodes))
	out := make([]*provenance.Node, 0, len(nodes))
	for _, node := range nodes {
		if node == nil || seen[node.ID] {
			continue
		}
		seen[node.ID] = true
		out = append(out, node)
	}
	return out
}

func dedupeEdges(edges []*provenance.Edge) []*provenance.Edge {
	seen := make(map[string]bool, len(edges))
	out := make([]*provenance.Edge, 0, len(edges))
	for _, edge := range edges {
		if edge == nil || seen[edge.ID] {
			continue
		}
		seen[edge.ID] = true
		out = append(out, edge)
	}
	return out
}

func formatAPITime(value time.Time) string {
	if value.IsZero() {
		return ""
	}
	return value.UTC().Format(time.RFC3339Nano)
}

func escapeMarkdownCell(value string) string {
	value = strings.ReplaceAll(value, "\r\n", " ")
	value = strings.ReplaceAll(value, "\n", " ")
	return strings.ReplaceAll(value, "|", "\\|")
}

// Helpers

func queryInt(r *http.Request, key string, def int) int {
	s := r.URL.Query().Get(key)
	if s == "" {
		return def
	}
	v, err := strconv.Atoi(s)
	if err != nil {
		return def
	}
	return v
}

func filterByPID(nodes []*provenance.Node, edges []*provenance.Edge, prefix string) ([]*provenance.Node, []*provenance.Edge) {
	keepNode := make(map[string]bool)
	for _, n := range nodes {
		if strings.HasPrefix(n.ID, prefix) || strings.HasPrefix(n.ID, prefix+"#") {
			keepNode[n.ID] = true
		}
	}
	var keptEdges []*provenance.Edge
	edgeSet := make(map[string]bool)
	for _, e := range edges {
		if keepNode[e.Source] || keepNode[e.Target] {
			edgeSet[e.ID] = true
			keepNode[e.Source] = true
			keepNode[e.Target] = true
			keptEdges = append(keptEdges, e)
		}
	}
	var keptNodes []*provenance.Node
	for _, n := range nodes {
		if keepNode[n.ID] {
			keptNodes = append(keptNodes, n)
		}
	}
	return keptNodes, keptEdges
}

func loadAlerts(path string) []map[string]interface{} {
	if path == "" {
		path = "/var/log/providapt/alerts.ndjson"
	}
	paths := alertLogPaths(path)
	alerts := make([]map[string]interface{}, 0)
	for _, candidate := range paths {
		alerts = append(alerts, readAlertRecords(candidate)...)
	}
	return alerts
}

func alertLogPaths(path string) []string {
	ext := filepath.Ext(path)
	base := strings.TrimSuffix(path, ext)
	var paths []string
	if matches, err := filepath.Glob(base + "-*" + ext); err == nil {
		sort.Slice(matches, func(i, j int) bool {
			iInfo, iErr := os.Stat(matches[i])
			jInfo, jErr := os.Stat(matches[j])
			if iErr == nil && jErr == nil && !iInfo.ModTime().Equal(jInfo.ModTime()) {
				return iInfo.ModTime().Before(jInfo.ModTime())
			}
			return matches[i] < matches[j]
		})
		paths = append(paths, matches...)
	}
	paths = append(paths, path)
	if strings.HasSuffix(path, ".ndjson") {
		paths = append(paths, strings.TrimSuffix(path, ".ndjson")+".json")
	}
	return paths
}

func readAlertRecords(path string) []map[string]interface{} {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" {
		return nil
	}
	if strings.HasPrefix(trimmed, "[") {
		var alerts []map[string]interface{}
		if err := json.Unmarshal([]byte(trimmed), &alerts); err != nil {
			return nil
		}
		return alerts
	}
	var alerts []map[string]interface{}
	for _, line := range strings.Split(trimmed, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var alert map[string]interface{}
		if err := json.Unmarshal([]byte(line), &alert); err == nil {
			alerts = append(alerts, alert)
		}
	}
	return alerts
}

func (s *Server) handleGroundTruth(w http.ResponseWriter, r *http.Request) error {
	switch r.Method {
	case http.MethodGet:
		limit := queryInt(r, "limit", 200)
		resp := loadGroundTruthRecords(s.groundTruthDir(), limit)
		return json.NewEncoder(w).Encode(resp)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
		return json.NewEncoder(w).Encode(map[string]string{"error": "method not allowed"})
	}
}

func (s *Server) handleGroundTruthCorrelation(w http.ResponseWriter, r *http.Request) error {
	switch r.Method {
	case http.MethodGet:
		limit := queryInt(r, "limit", 100)
		if limit <= 0 || limit > 500 {
			limit = 100
		}
		resp := s.correlateGroundTruth(limit)
		return json.NewEncoder(w).Encode(resp)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
		return json.NewEncoder(w).Encode(map[string]string{"error": "method not allowed"})
	}
}

func (s *Server) correlateGroundTruth(limit int) GroundTruthCorrelation {
	gt := loadGroundTruthRecords(s.groundTruthDir(), limit)
	out := GroundTruthCorrelation{
		UpdatedAt: time.Now().UTC().Format(time.RFC3339),
		RunID:     gt.RunID,
		Total:     gt.Total,
		Malicious: gt.Malicious,
		Benign:    gt.Benign,
		Records:   []GroundTruthCorrelationRecord{},
	}
	alerts := loadAlertWorkflowItems(s.alertLogPath, "", "")
	eventDir := s.eventLogDir()
	eventCandidates, _ := recentGroundTruthEvents(eventDir, 5000, 8*1024*1024)
	for _, record := range gt.Records {
		row := GroundTruthCorrelationRecord{
			GroundTruth: record,
			TraceNode:   groundTruthTraceNode(record),
			Status:      "unmatched",
		}
		row.EventMatches = groundTruthEventMatches(eventCandidates, record, 5)
		row.AlertMatches = groundTruthAlertMatches(alerts, record, 5)
		if len(row.EventMatches) > 0 {
			out.EventMatches++
		}
		if len(row.AlertMatches) > 0 {
			out.AlertMatches++
		}
		if row.TraceNode != "" {
			out.Traceable++
		}
		switch {
		case len(row.EventMatches) > 0 && len(row.AlertMatches) > 0:
			row.Status = "event_and_alert_match"
			out.MatchedRecords++
		case len(row.EventMatches) > 0:
			row.Status = "event_match"
			out.MatchedRecords++
		case len(row.AlertMatches) > 0:
			row.Status = "alert_match"
			out.MatchedRecords++
		default:
			row.Reason = "No event or alert text matched actor/object/event tokens in current retention window."
		}
		out.Records = append(out.Records, row)
	}
	if out.Total > 0 {
		out.CoveragePercent = float64(out.MatchedRecords) * 100 / float64(out.Total)
	}
	return out
}

func (s *Server) eventLogDir() string {
	if strings.TrimSpace(s.alertLogPath) != "" {
		return filepath.Dir(s.alertLogPath)
	}
	return resolveOutputDir()
}

func recentGroundTruthEvents(dir string, limit int, maxBytesPerFile int64) ([]EventRecord, error) {
	files, err := findEventFiles(dir)
	if err != nil {
		return nil, err
	}
	var out []EventRecord
	for i := len(files) - 1; i >= 0 && len(out) < limit; i-- {
		records, err := tailEventFileWindow(files[i], limit-len(out), maxBytesPerFile)
		if err != nil {
			continue
		}
		out = append(out, records...)
	}
	return out, nil
}

func tailEventFileWindow(path string, limit int, maxBytes int64) ([]EventRecord, error) {
	if limit <= 0 {
		return nil, nil
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	offset := int64(0)
	if maxBytes > 0 && info.Size() > maxBytes {
		offset = info.Size() - maxBytes
	}
	if _, err := file.Seek(offset, 0); err != nil {
		return nil, err
	}
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 0, 64*1024), 256*1024)
	if offset > 0 {
		_ = scanner.Scan()
	}
	var records []EventRecord
	for scanner.Scan() {
		var raw map[string]interface{}
		if err := json.Unmarshal(scanner.Bytes(), &raw); err != nil {
			continue
		}
		records = append(records, mapToRecord(raw))
		if len(records) > limit {
			records = records[1:]
		}
	}
	return records, scanner.Err()
}

func groundTruthEventMatches(events []EventRecord, record GroundTruthRecord, max int) []EventRecord {
	queries := groundTruthQueries(record)
	seen := map[string]bool{}
	var out []EventRecord
	for _, item := range events {
		if !groundTruthEventTypeMatches(record.ExpectedEvent, item.Type, item.Subtype) {
			continue
		}
		haystack := strings.ToLower(strings.Join([]string{
			item.Type,
			item.Subtype,
			item.Label,
			item.Comm,
			strconv.FormatUint(uint64(item.PID), 10),
			fmt.Sprint(item.Raw),
		}, " "))
		for _, query := range queries {
			if query == "" || !strings.Contains(haystack, strings.ToLower(query)) {
				continue
			}
			key := fmt.Sprintf("%s/%d/%s/%s", item.Timestamp, item.PID, item.Comm, item.Label)
			if !seen[key] {
				seen[key] = true
				out = append(out, item)
			}
			break
		}
		if len(out) >= max {
			return out
		}
	}
	return out
}

func groundTruthEventTypeMatches(expected, eventType, subtype string) bool {
	expected = strings.ToLower(strings.TrimSpace(expected))
	if expected == "" {
		return true
	}
	actual := strings.ToLower(strings.TrimSpace(strings.Join([]string{eventType, subtype}, " ")))
	switch expected {
	case "file_write", "write":
		return strings.Contains(actual, "write") || strings.Contains(actual, "create") || strings.Contains(actual, "rename")
	case "file_open", "file_read", "read":
		return strings.Contains(actual, "open") || strings.Contains(actual, "read")
	case "process_exec", "proc_exec", "exec":
		return strings.Contains(actual, "exec") || strings.Contains(actual, "fork") || strings.Contains(actual, "spawn")
	case "network_connect", "connect":
		return strings.Contains(actual, "connect") || strings.Contains(actual, "net") || strings.Contains(actual, "socket")
	default:
		return strings.Contains(actual, expected)
	}
}

func groundTruthAlertMatches(alerts []AlertWorkflowItem, record GroundTruthRecord, max int) []AlertWorkflowItem {
	queries := groundTruthQueries(record)
	var out []AlertWorkflowItem
	for _, alert := range alerts {
		haystack := strings.ToLower(strings.Join([]string{alert.ID, alert.Pattern, alert.Headline, alert.Reason, alert.Source}, " "))
		for _, query := range queries {
			if query != "" && strings.Contains(haystack, strings.ToLower(query)) {
				out = append(out, alert)
				break
			}
		}
		if len(out) >= max {
			return out
		}
	}
	return out
}

func groundTruthQueries(record GroundTruthRecord) []string {
	candidates := []string{
		record.Actor,
		record.Object,
		filepath.Base(record.Object),
		record.ExpectedEvent,
		record.ExpectedRelation,
		record.Command,
	}
	var out []string
	seen := map[string]bool{}
	for _, candidate := range candidates {
		candidate = strings.TrimSpace(strings.TrimPrefix(candidate, "pid:"))
		if candidate == "" || candidate == "." || len(candidate) < 2 || seen[candidate] {
			continue
		}
		seen[candidate] = true
		out = append(out, candidate)
	}
	return out
}

func groundTruthTraceNode(record GroundTruthRecord) string {
	object := strings.TrimSpace(record.Object)
	if strings.HasPrefix(object, "p:") {
		return object
	}
	if strings.HasPrefix(object, "pid:") {
		pid := strings.TrimSpace(strings.TrimPrefix(object, "pid:"))
		if pid != "" {
			return "p:" + pid
		}
	}
	return ""
}

func (s *Server) groundTruthDir() string {
	if strings.TrimSpace(s.alertLogPath) != "" {
		return filepath.Join(filepath.Dir(s.alertLogPath), "ground-truth")
	}
	return "/var/log/providapt/ground-truth"
}

func loadGroundTruthRecords(dir string, limit int) GroundTruthResponse {
	if limit <= 0 {
		limit = 200
	}
	resp := GroundTruthResponse{
		UpdatedAt:  time.Now().UTC().Format(time.RFC3339),
		Files:      []string{},
		Phases:     map[string]int{},
		Records:    []GroundTruthRecord{},
		SourceHint: dir,
	}
	matches, err := filepath.Glob(filepath.Join(dir, "*.jsonl"))
	if err != nil || len(matches) == 0 {
		return resp
	}
	sort.Slice(matches, func(i, j int) bool {
		iInfo, iErr := os.Stat(matches[i])
		jInfo, jErr := os.Stat(matches[j])
		if iErr == nil && jErr == nil && !iInfo.ModTime().Equal(jInfo.ModTime()) {
			return iInfo.ModTime().After(jInfo.ModTime())
		}
		return matches[i] > matches[j]
	})
	for _, path := range matches {
		if len(resp.Records) >= limit {
			break
		}
		resp.Files = append(resp.Files, filepath.Base(path))
		for _, record := range readGroundTruthFile(path, limit-len(resp.Records)) {
			if resp.RunID == "" {
				resp.RunID = record.RunID
			}
			resp.Total++
			if record.Malicious {
				resp.Malicious++
			} else {
				resp.Benign++
			}
			if record.Phase != "" {
				resp.Phases[record.Phase]++
			}
			resp.Records = append(resp.Records, record)
			if len(resp.Records) >= limit {
				break
			}
		}
	}
	return resp
}

func readGroundTruthFile(path string, limit int) []GroundTruthRecord {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var records []GroundTruthRecord
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if limit > 0 && len(records) >= limit {
			break
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var raw map[string]interface{}
		if err := json.Unmarshal([]byte(line), &raw); err != nil {
			continue
		}
		records = append(records, groundTruthRecordFromMap(raw, filepath.Base(path)))
	}
	return records
}

func groundTruthRecordFromMap(raw map[string]interface{}, sourceFile string) GroundTruthRecord {
	record := GroundTruthRecord{
		Schema:           stringFromMap(raw, "schema"),
		RunID:            stringFromMap(raw, "run_id"),
		Timestamp:        stringFromMap(raw, "timestamp"),
		Category:         stringFromMap(raw, "category"),
		StepIndex:        intFromMap(raw, "step_index"),
		StepID:           stringFromMap(raw, "step_id"),
		StepName:         stringFromMap(raw, "step_name"),
		Phase:            stringFromMap(raw, "phase"),
		Tactic:           stringFromMap(raw, "tactic"),
		TacticID:         stringFromMap(raw, "tactic_id"),
		TacticName:       stringFromMap(raw, "tactic_name"),
		Technique:        stringFromMap(raw, "technique"),
		TechniqueID:      stringFromMap(raw, "technique_id"),
		TechniqueName:    stringFromMap(raw, "technique_name"),
		MITREURL:         stringFromMap(raw, "mitre_url"),
		Command:          stringFromMap(raw, "command"),
		ExpectedEvent:    stringFromMap(raw, "expected_event"),
		ExpectedRelation: stringFromMap(raw, "expected_relation"),
		Actor:            stringFromMap(raw, "actor"),
		Object:           stringFromMap(raw, "object"),
		Malicious:        boolFromMap(raw, "malicious"),
		SourceFile:       sourceFile,
		Extra:            map[string]interface{}{},
	}
	known := map[string]bool{
		"schema": true, "run_id": true, "timestamp": true, "category": true, "step_index": true,
		"step_id": true, "step_name": true, "phase": true, "tactic": true,
		"tactic_id": true, "tactic_name": true, "technique": true,
		"technique_id": true, "technique_name": true, "mitre_url": true, "command": true,
		"expected_event": true, "expected_relation": true, "actor": true,
		"object": true, "malicious": true,
	}
	for key, value := range raw {
		if !known[key] {
			record.Extra[key] = value
		}
	}
	if len(record.Extra) == 0 {
		record.Extra = nil
	}
	return record
}

func stringFromMap(raw map[string]interface{}, key string) string {
	value, ok := raw[key]
	if !ok || value == nil {
		return ""
	}
	return strings.TrimSpace(fmt.Sprint(value))
}

func intFromMap(raw map[string]interface{}, key string) int {
	value, ok := raw[key]
	if !ok || value == nil {
		return 0
	}
	switch typed := value.(type) {
	case float64:
		return int(typed)
	case int:
		return typed
	case json.Number:
		n, _ := typed.Int64()
		return int(n)
	default:
		n, _ := strconv.Atoi(strings.TrimSpace(fmt.Sprint(value)))
		return n
	}
}

func boolFromMap(raw map[string]interface{}, key string) bool {
	value, ok := raw[key]
	if !ok || value == nil {
		return false
	}
	switch v := value.(type) {
	case bool:
		return v
	case string:
		return strings.EqualFold(strings.TrimSpace(v), "true")
	default:
		return false
	}
}

func loadAlertWorkflowItems(path, statusFilter, assigneeFilter string) []AlertWorkflowItem {
	records := loadAlerts(path)
	items := make([]AlertWorkflowItem, 0, len(records))
	for _, record := range records {
		item := alertRecordToWorkflowItem(record)
		if item.ID == "" && item.Pattern == "" && item.Headline == "" {
			continue
		}
		if !matchesWorkflowFilter(item, statusFilter, assigneeFilter) {
			continue
		}
		items = append(items, item)
	}
	sort.SliceStable(items, func(i, j int) bool {
		return items[i].LastSeen < items[j].LastSeen
	})
	return items
}

func alertRecordToWorkflowItem(record map[string]interface{}) AlertWorkflowItem {
	status := lowerString(firstRecordValue(record, "status", "Status"))
	if status == "" {
		status = "open"
	}
	firstSeen := recordTimeString(firstRecordValue(record, "first_seen", "FirstSeen", "detected_at", "DetectedAt", "timestamp", "Timestamp"))
	lastSeen := recordTimeString(firstRecordValue(record, "last_seen", "LastSeen", "detected_at", "DetectedAt", "timestamp", "Timestamp"))
	count := intFromRecord(firstRecordValue(record, "count", "Count"), 1)
	if count <= 0 {
		count = 1
	}
	details := map[string]string{}
	for _, key := range []string{"AlertNodeID", "alert_node_id", "node_id", "source", "Source"} {
		if value := strings.TrimSpace(fmt.Sprint(firstRecordValue(record, key))); value != "" && value != "<nil>" {
			details[strings.ToLower(key)] = value
		}
	}
	return AlertWorkflowItem{
		ID:        firstString(record, "id", "ID", "alert_id", "AlertID", "AlertNodeID", "alert_node_id"),
		Severity:  normalizeAlertSeverity(firstRecordValue(record, "severity", "Severity")),
		Pattern:   firstString(record, "pattern", "Pattern"),
		Headline:  firstString(record, "headline", "Headline", "message", "Message"),
		Reason:    firstString(record, "reason", "Reason"),
		Source:    firstString(record, "source", "Source"),
		Status:    status,
		Assignee:  firstString(record, "assignee", "Assignee"),
		Count:     count,
		FirstSeen: firstSeen,
		LastSeen:  lastSeen,
		Details:   details,
	}
}

func summarizeAlertWorkflowItems(items []AlertWorkflowItem) AlertWorkflowSummary {
	var summary AlertWorkflowSummary
	for _, item := range items {
		summary.Total++
		switch lowerString(item.Status) {
		case "assigned":
			summary.Assigned++
		case "suppressed", "silenced":
			summary.Suppressed++
		case "closed":
			summary.Closed++
		default:
			summary.Open++
		}
	}
	return summary
}

func matchesWorkflowFilter(item AlertWorkflowItem, statusFilter, assigneeFilter string) bool {
	if statusFilter = strings.TrimSpace(strings.ToLower(statusFilter)); statusFilter != "" && lowerString(item.Status) != statusFilter {
		return false
	}
	if assigneeFilter = strings.TrimSpace(assigneeFilter); assigneeFilter != "" && item.Assignee != assigneeFilter {
		return false
	}
	return true
}

func (s *Server) feedbackPath() string {
	if strings.TrimSpace(s.alertFeedbackPath) != "" {
		return s.alertFeedbackPath
	}
	if strings.TrimSpace(s.alertLogPath) != "" {
		return filepath.Join(filepath.Dir(s.alertLogPath), "alert-feedback.ndjson")
	}
	return "/var/log/providapt/alert-feedback.ndjson"
}

func (s *Server) persistAlertFeedbackAction(req AlertWorkflowActionRequest) (AlertWorkflowItem, error) {
	alertID := strings.TrimSpace(req.AlertID)
	if alertID == "" {
		return AlertWorkflowItem{}, fmt.Errorf("alert_id is required")
	}
	action := normalizeAlertFeedbackAction(req.Action)
	if action == "" {
		return AlertWorkflowItem{}, fmt.Errorf("unsupported alert workflow fallback action %q", req.Action)
	}
	classification := ""
	if action == "annotate" {
		classification = normalizeAlertFeedbackClassification(req.Classification)
		if classification == "" {
			return AlertWorkflowItem{}, fmt.Errorf("classification must be true_positive, false_positive, benign, duplicate, or needs_review")
		}
	}
	now := time.Now().UTC()
	entry := AlertFeedbackEntry{
		Schema:         "providapt.alert_feedback.v1",
		ID:             stableFeedbackID(alertID, action, now),
		AlertID:        alertID,
		Action:         action,
		Classification: classification,
		Assignee:       strings.TrimSpace(req.Assignee),
		Note:           strings.TrimSpace(req.Note),
		Actor:          strings.TrimSpace(req.Actor),
		Role:           strings.TrimSpace(req.Role),
		CreatedAt:      now.Format(time.RFC3339),
	}
	if err := appendAlertFeedbackEntry(s.feedbackPath(), entry); err != nil {
		return AlertWorkflowItem{}, err
	}
	item := findAlertWorkflowItem(loadAlertWorkflowItems(s.alertLogPath, "", ""), alertID)
	if item.ID == "" {
		item = AlertWorkflowItem{ID: alertID, Status: "open", Count: 1}
	}
	return applyAlertFeedback(item, entry), nil
}

func normalizeAlertFeedbackAction(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "annotate", "assign", "close", "reopen", "silence", "unsilence":
		return strings.ToLower(strings.TrimSpace(value))
	default:
		return ""
	}
}

func normalizeAlertFeedbackClassification(value string) string {
	normalized := strings.ToLower(strings.TrimSpace(value))
	normalized = strings.ReplaceAll(normalized, "-", "_")
	normalized = strings.ReplaceAll(normalized, " ", "_")
	switch normalized {
	case "tp", "true_positive":
		return "true_positive"
	case "fp", "false_positive":
		return "false_positive"
	case "benign":
		return "benign"
	case "duplicate":
		return "duplicate"
	case "needs_review", "review":
		return "needs_review"
	default:
		return ""
	}
}

func stableFeedbackID(alertID, action string, at time.Time) string {
	clean := strings.NewReplacer("/", "_", "\\", "_", ":", "_", " ", "_").Replace(alertID)
	if len(clean) > 48 {
		clean = clean[:48]
	}
	return fmt.Sprintf("af-%s-%s-%d", clean, action, at.UnixNano())
}

func appendAlertFeedbackEntry(path string, entry AlertFeedbackEntry) error {
	if strings.TrimSpace(path) == "" {
		return fmt.Errorf("alert feedback path is not configured")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return fmt.Errorf("create alert feedback dir: %w", err)
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0640)
	if err != nil {
		return fmt.Errorf("open alert feedback ledger: %w", err)
	}
	defer func() { _ = file.Close() }()
	if err := json.NewEncoder(file).Encode(entry); err != nil {
		return fmt.Errorf("write alert feedback ledger: %w", err)
	}
	return nil
}

func loadAlertFeedbackEntries(path string, limit int) []AlertFeedbackEntry {
	if limit <= 0 {
		limit = 500
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var entries []AlertFeedbackEntry
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var entry AlertFeedbackEntry
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			continue
		}
		if entry.AlertID == "" {
			continue
		}
		entries = append(entries, entry)
		if len(entries) > limit {
			entries = entries[1:]
		}
	}
	return entries
}

func loadAlertFeedbackLatest(path string) map[string]AlertFeedbackEntry {
	return alertFeedbackLatest(loadAlertFeedbackEntries(path, 10000))
}

func alertFeedbackLatest(entries []AlertFeedbackEntry) map[string]AlertFeedbackEntry {
	latest := map[string]AlertFeedbackEntry{}
	for _, entry := range entries {
		if entry.AlertID == "" {
			continue
		}
		current, ok := latest[entry.AlertID]
		if !ok || entry.CreatedAt >= current.CreatedAt {
			latest[entry.AlertID] = entry
		}
	}
	return latest
}

func alertFeedbackLatestAsMap(entries []AlertFeedbackEntry) map[string]interface{} {
	latest := alertFeedbackLatest(entries)
	out := make(map[string]interface{}, len(latest))
	for alertID, entry := range latest {
		out[alertID] = entry
	}
	return out
}

func mergeAlertFeedback(items []AlertWorkflowItem, latest map[string]AlertFeedbackEntry) []AlertWorkflowItem {
	if len(items) == 0 || len(latest) == 0 {
		return items
	}
	for i := range items {
		if entry, ok := latest[items[i].ID]; ok {
			items[i] = applyAlertFeedback(items[i], entry)
		}
	}
	return items
}

func applyAlertFeedback(item AlertWorkflowItem, entry AlertFeedbackEntry) AlertWorkflowItem {
	if item.Details == nil {
		item.Details = map[string]string{}
	}
	if entry.Classification != "" {
		item.Details["classification"] = entry.Classification
		item.Details["classification_updated_at"] = entry.CreatedAt
	}
	if entry.Action != "" {
		item.Details["last_feedback_action"] = entry.Action
		item.Details["last_feedback_at"] = entry.CreatedAt
	}
	if entry.Actor != "" {
		item.Details["last_feedback_actor"] = entry.Actor
	}
	if entry.Note != "" {
		item.Note = entry.Note
	}
	switch entry.Action {
	case "assign":
		if entry.Assignee != "" {
			item.Assignee = entry.Assignee
		} else if entry.Actor != "" && item.Assignee == "" {
			item.Assignee = entry.Actor
		}
		item.Status = "assigned"
	case "close":
		item.Status = "closed"
	case "reopen":
		item.Status = "open"
	case "silence":
		item.Status = "suppressed"
	case "unsilence":
		item.Status = "open"
	}
	return item
}

func findAlertWorkflowItem(items []AlertWorkflowItem, alertID string) AlertWorkflowItem {
	for _, item := range items {
		if item.ID == alertID {
			return item
		}
	}
	return AlertWorkflowItem{}
}

func filterAlertWorkflowItems(items []AlertWorkflowItem, statusFilter, assigneeFilter string) []AlertWorkflowItem {
	if strings.TrimSpace(statusFilter) == "" && strings.TrimSpace(assigneeFilter) == "" {
		return items
	}
	filtered := make([]AlertWorkflowItem, 0, len(items))
	for _, item := range items {
		if matchesWorkflowFilter(item, statusFilter, assigneeFilter) {
			filtered = append(filtered, item)
		}
	}
	return filtered
}

func summarizeAlertFeedback(entries []AlertFeedbackEntry) AlertFeedbackSummary {
	summary := AlertFeedbackSummary{
		ByAction: map[string]int{},
		ByClass:  map[string]int{},
	}
	for _, entry := range entries {
		summary.Total++
		if entry.Action != "" {
			summary.ByAction[entry.Action]++
		}
		classification := normalizeAlertFeedbackClassification(entry.Classification)
		if classification == "" {
			classification = "needs_review"
		}
		summary.ByClass[classification]++
		if classification == "needs_review" {
			summary.NeedsReview++
		} else {
			summary.Reviewed++
		}
		if entry.CreatedAt > summary.LatestEntryAt {
			summary.LatestEntryAt = entry.CreatedAt
		}
	}
	return summary
}

func writeAlertFeedbackCSV(w http.ResponseWriter, feed AlertFeedbackFeed) error {
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="providapt-alert-feedback.csv"`)
	writer := csv.NewWriter(w)
	if err := writer.Write([]string{"id", "alert_id", "action", "classification", "assignee", "actor", "role", "note", "created_at"}); err != nil {
		return err
	}
	for _, entry := range feed.Entries {
		if err := writer.Write([]string{entry.ID, entry.AlertID, entry.Action, entry.Classification, entry.Assignee, entry.Actor, entry.Role, entry.Note, entry.CreatedAt}); err != nil {
			return err
		}
	}
	writer.Flush()
	return writer.Error()
}

func firstRecordValue(record map[string]interface{}, keys ...string) interface{} {
	for _, key := range keys {
		if value, ok := record[key]; ok && value != nil {
			return value
		}
	}
	return nil
}

func firstString(record map[string]interface{}, keys ...string) string {
	value := firstRecordValue(record, keys...)
	if value == nil {
		return ""
	}
	text := strings.TrimSpace(fmt.Sprint(value))
	if text == "<nil>" {
		return ""
	}
	return text
}

func lowerString(value interface{}) string {
	if value == nil {
		return ""
	}
	text := strings.TrimSpace(fmt.Sprint(value))
	if text == "<nil>" {
		return ""
	}
	return strings.ToLower(text)
}

func normalizeAlertSeverity(value interface{}) string {
	switch v := value.(type) {
	case float64:
		switch int(v) {
		case 10:
			return "INFO"
		case 20:
			return "LOW"
		case 30:
			return "MEDIUM"
		case 40:
			return "HIGH"
		case 50:
			return "CRITICAL"
		default:
			return fmt.Sprintf("%.0f", v)
		}
	default:
		text := strings.TrimSpace(fmt.Sprint(value))
		if text == "" || text == "<nil>" {
			return "UNKNOWN"
		}
		return strings.ToUpper(text)
	}
}

func intFromRecord(value interface{}, fallback int) int {
	switch v := value.(type) {
	case float64:
		return int(v)
	case int:
		return v
	case string:
		if parsed, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
			return parsed
		}
	}
	return fallback
}

func recordTimeString(value interface{}) string {
	text := strings.TrimSpace(fmt.Sprint(value))
	if text == "" || text == "<nil>" {
		return ""
	}
	if ts, err := time.Parse(time.RFC3339Nano, text); err == nil {
		return ts.UTC().Format(time.RFC3339)
	}
	return text
}
