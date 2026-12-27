// Copyright (c) 2026 Chaoqun-Guo
// SPDX-License-Identifier: Apache-2.0

// Package api provides a lightweight HTTP API for the ProvidAPT
// provenance graph, supporting Cytoscape.js-compatible graph export,
// interactive node backtracking, and alert SVG snapshots.
//
// All endpoints return JSON (except SVG which returns image/svg+xml).
package api

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

func (s *Server) handleClusterOverview(w http.ResponseWriter, r *http.Request) error {
	overview := ClusterOverview{
		UpdatedAt: time.Now().UTC().Format(time.RFC3339),
		Agents:    []ClusterAgent{},
	}
	if s.clusterFn != nil {
		overview = s.clusterFn()
		if overview.UpdatedAt == "" {
			overview.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
		}
		if overview.Agents == nil {
			overview.Agents = []ClusterAgent{}
		}
	}
	if tenant := CurrentTenant(r); tenant != "" && CurrentRole(r) != RoleAdmin {
		overview = filterClusterOverviewForTenant(overview, tenant)
	}
	return json.NewEncoder(w).Encode(overview)
}

func (s *Server) handleHAStatus(w http.ResponseWriter, _ *http.Request) error {
	status := HAStatus{
		UpdatedAt:     time.Now().UTC().Format(time.RFC3339),
		Mode:          "standalone",
		Healthy:       true,
		StateBackend:  "local",
		FailoverReady: false,
	}
	if s.haFn != nil {
		status = s.haFn()
		if status.UpdatedAt == "" {
			status.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
		}
	}
	return json.NewEncoder(w).Encode(status)
}

func (s *Server) requireLeaderForControlWrite(w http.ResponseWriter) bool {
	if s.haFn == nil {
		return true
	}
	status := s.haFn()
	mode := strings.ToLower(strings.TrimSpace(status.Mode))
	if mode == "" || mode == "standalone" {
		return true
	}
	role := strings.ToLower(strings.TrimSpace(status.Role))
	if role != "leader" {
		leaderEndpoint := leaderEndpointFromHAStatus(status)
		w.WriteHeader(http.StatusConflict)
		_ = json.NewEncoder(w).Encode(map[string]string{
			"error":           "control-plane write rejected: current node is not leader",
			"mode":            status.Mode,
			"role":            status.Role,
			"node_id":         status.NodeID,
			"leader_id":       status.LeaderID,
			"leader_endpoint": leaderEndpoint,
		})
		return false
	}
	if !status.Healthy {
		w.WriteHeader(http.StatusServiceUnavailable)
		_ = json.NewEncoder(w).Encode(map[string]string{
			"error":     "control-plane write rejected: leader is not healthy",
			"mode":      status.Mode,
			"role":      status.Role,
			"node_id":   status.NodeID,
			"leader_id": status.LeaderID,
		})
		return false
	}
	return true
}

func leaderEndpointFromHAStatus(status HAStatus) string {
	leaderID := strings.TrimSpace(status.LeaderID)
	if leaderID == "" {
		return ""
	}
	for _, peer := range status.Peers {
		trimmed := strings.TrimSpace(peer)
		if trimmed == "" {
			continue
		}
		id, endpoint := splitPeerEndpoint(trimmed)
		if id == leaderID {
			return endpoint
		}
	}
	return ""
}

func splitPeerEndpoint(peer string) (string, string) {
	if strings.Contains(peer, "=") {
		parts := strings.SplitN(peer, "=", 2)
		return strings.TrimSpace(parts[0]), normalizePeerEndpoint(parts[1])
	}
	if strings.Contains(peer, "@") {
		parts := strings.SplitN(peer, "@", 2)
		return strings.TrimSpace(parts[0]), normalizePeerEndpoint(parts[1])
	}
	host := peer
	if idx := strings.LastIndex(peer, ":"); idx > 0 {
		host = peer[:idx]
	}
	return strings.TrimSpace(host), normalizePeerEndpoint(peer)
}

func normalizePeerEndpoint(endpoint string) string {
	endpoint = strings.TrimSpace(endpoint)
	if endpoint == "" {
		return ""
	}
	if strings.HasPrefix(endpoint, "http://") || strings.HasPrefix(endpoint, "https://") {
		return endpoint
	}
	return "http://" + endpoint
}

func (s *Server) handleFleet(w http.ResponseWriter, r *http.Request) error {
	switch r.Method {
	case http.MethodGet:
		group := strings.TrimSpace(r.URL.Query().Get("group"))
		tag := strings.TrimSpace(r.URL.Query().Get("tag"))
		if tenant := CurrentTenant(r); tenant != "" && CurrentRole(r) != RoleAdmin {
			scope := tenantScopeList(tenant)
			if group != "" && !tenantScopeContains(scope, group) {
				w.WriteHeader(http.StatusForbidden)
				return json.NewEncoder(w).Encode(map[string]string{"error": "forbidden: tenant scope mismatch"})
			}
			if group == "" && len(scope) == 1 {
				group = scope[0]
			}
		}
		fleet := FleetList{
			UpdatedAt: time.Now().UTC().Format(time.RFC3339),
			Group:     group,
			Tag:       tag,
			Agents:    []ClusterAgent{},
		}
		if s.fleetListFn != nil {
			fleet = s.fleetListFn(group, tag)
			if fleet.UpdatedAt == "" {
				fleet.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
			}
			if fleet.Agents == nil {
				fleet.Agents = []ClusterAgent{}
			}
		}
		if tenant := CurrentTenant(r); tenant != "" && CurrentRole(r) != RoleAdmin {
			fleet = filterFleetForTenant(fleet, tenant)
		}
		return json.NewEncoder(w).Encode(fleet)
	case http.MethodPost:
		if s.fleetSetFn == nil {
			w.WriteHeader(http.StatusNotImplemented)
			return json.NewEncoder(w).Encode(map[string]string{"error": "fleet updates not enabled"})
		}
		if !s.requireLeaderForControlWrite(w) {
			return nil
		}
		var update FleetUpdate
		if err := json.NewDecoder(r.Body).Decode(&update); err != nil {
			return fmt.Errorf("decode fleet update: %w", err)
		}
		update.Role = CurrentRole(r)
		if update.Actor == "" {
			update.Actor = CurrentActor(r)
		}
		if tenant := CurrentTenant(r); tenant != "" && CurrentRole(r) != RoleAdmin {
			scope := tenantScopeList(tenant)
			if strings.TrimSpace(update.Group) != "" && !tenantScopeContains(scope, update.Group) {
				w.WriteHeader(http.StatusForbidden)
				return json.NewEncoder(w).Encode(map[string]string{"error": "forbidden: tenant scope mismatch"})
			}
			if strings.TrimSpace(update.Group) == "" && len(scope) == 1 {
				update.Group = scope[0]
			}
			if strings.TrimSpace(update.Group) == "" && len(scope) > 1 {
				w.WriteHeader(http.StatusBadRequest)
				return json.NewEncoder(w).Encode(map[string]string{"error": "tenant-scoped fleet updates require a target group"})
			}
		}
		agentIDs := normalizedFleetUpdateAgentIDs(update)
		if len(agentIDs) == 0 {
			return fmt.Errorf("agent_id is required")
		}
		result := FleetUpdateResult{
			Status:  "ok",
			Results: make([]FleetUpdateItemResult, 0, len(agentIDs)),
		}
		for _, agentID := range agentIDs {
			item := update
			item.AgentID = agentID
			item.AgentIDs = nil
			result.Processed++
			if err := s.fleetSetFn(item); err != nil {
				result.Failed++
				result.Results = append(result.Results, FleetUpdateItemResult{AgentID: agentID, Status: "failed", Message: err.Error()})
				continue
			}
			result.Succeeded++
			result.Results = append(result.Results, FleetUpdateItemResult{AgentID: agentID, Status: "ok"})
		}
		if result.Failed > 0 {
			result.Status = "partial"
			if result.Succeeded == 0 {
				result.Status = "failed"
				w.WriteHeader(http.StatusBadRequest)
			}
		}
		return json.NewEncoder(w).Encode(result)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
		return json.NewEncoder(w).Encode(map[string]string{"error": "method not allowed"})
	}
}

func filterClusterOverviewForTenant(overview ClusterOverview, tenant string) ClusterOverview {
	scope := tenantScopeList(tenant)
	filtered := overview
	filtered.Tenant = tenantScopeLabel(scope)
	filtered.Agents = []ClusterAgent{}
	filtered.TotalAgents = 0
	filtered.HealthyAgents = 0
	filtered.DegradedAgents = 0
	for _, agent := range overview.Agents {
		if !agentMatchesTenantScope(agent, scope) {
			continue
		}
		filtered.Agents = append(filtered.Agents, agent)
		if strings.EqualFold(agent.Status, "healthy") || strings.EqualFold(agent.Status, "online") {
			filtered.HealthyAgents++
		} else {
			filtered.DegradedAgents++
		}
	}
	filtered.TotalAgents = len(filtered.Agents)
	return filtered
}

func filterFleetForTenant(fleet FleetList, tenant string) FleetList {
	scope := tenantScopeList(tenant)
	fleet.Group = firstNonEmpty(fleet.Group, tenantScopeLabel(scope))
	filtered := make([]ClusterAgent, 0, len(fleet.Agents))
	for _, agent := range fleet.Agents {
		if agentMatchesTenantScope(agent, scope) {
			filtered = append(filtered, agent)
		}
	}
	fleet.Agents = filtered
	fleet.History = filterControlAuditForTenantScope(fleet.History, scope)
	return fleet
}

func normalizedFleetUpdateAgentIDs(update FleetUpdate) []string {
	seen := map[string]bool{}
	var out []string
	add := func(agentID string) {
		agentID = strings.TrimSpace(agentID)
		if agentID == "" || seen[agentID] {
			return
		}
		seen[agentID] = true
		out = append(out, agentID)
	}
	add(update.AgentID)
	for _, agentID := range update.AgentIDs {
		add(agentID)
	}
	return out
}

func normalizedAlertActionIDs(req AlertWorkflowActionRequest) []string {
	seen := map[string]bool{}
	var out []string
	add := func(alertID string) {
		alertID = strings.TrimSpace(alertID)
		if alertID == "" || seen[alertID] {
			return
		}
		seen[alertID] = true
		out = append(out, alertID)
	}
	add(req.AlertID)
	for _, alertID := range req.AlertIDs {
		add(alertID)
	}
	return out
}

func diffPolicySummaries(current, draft PolicySummary) []PolicyDiff {
	var diff []PolicyDiff
	add := func(field string, before, after interface{}) {
		if fmt.Sprint(before) == fmt.Sprint(after) {
			return
		}
		diff = append(diff, PolicyDiff{Field: field, Before: before, After: after, Status: "changed"})
	}
	add("active_rules", current.ActiveRules, draft.ActiveRules)
	add("sigma_rule_ids", strings.Join(current.SigmaRuleIDs, ","), strings.Join(draft.SigmaRuleIDs, ","))
	add("whitelist_count", current.WhitelistCount, draft.WhitelistCount)
	add("taint_source_count", current.TaintSourceCount, draft.TaintSourceCount)
	add("notes", current.Notes, draft.Notes)
	if len(diff) == 0 {
		diff = append(diff, PolicyDiff{Field: "policy", Status: "unchanged"})
	}
	return diff
}

func filterAuditFeedForTenant(feed AuditFeed, tenant string) AuditFeed {
	scope := tenantScopeList(tenant)
	feed.Tenant = tenantScopeLabel(scope)
	filtered := make([]AuditEntry, 0, len(feed.Entries))
	for _, entry := range feed.Entries {
		if auditEntryMatchesTenantScope(entry, scope) {
			filtered = append(filtered, entry)
		}
	}
	feed.Entries = filtered
	return feed
}

func agentMatchesTenantScope(agent ClusterAgent, scope []string) bool {
	if len(scope) == 0 {
		return true
	}
	for _, tenant := range scope {
		if strings.EqualFold(strings.TrimSpace(agent.Group), tenant) {
			return true
		}
		for _, tag := range agent.Tags {
			if strings.EqualFold(strings.TrimSpace(tag), tenant) {
				return true
			}
		}
	}
	return false
}

func auditEntryMatchesTenantScope(entry AuditEntry, scope []string) bool {
	if len(scope) == 0 {
		return true
	}
	for _, tenant := range scope {
		for _, key := range []string{"tenant", "group", "target_group"} {
			if value, ok := entry.Details[key]; ok && strings.EqualFold(strings.TrimSpace(fmt.Sprint(value)), tenant) {
				return true
			}
		}
		if value, ok := entry.Details["tags"]; ok {
			for _, tag := range strings.Split(fmt.Sprint(value), ",") {
				if strings.EqualFold(strings.TrimSpace(tag), tenant) {
					return true
				}
			}
		}
	}
	return false
}

func filterControlAuditForTenantScope(history []ControlActionAudit, scope []string) []ControlActionAudit {
	if len(scope) == 0 || len(history) == 0 {
		return history
	}
	filtered := make([]ControlActionAudit, 0, len(history))
	for _, item := range history {
		if tenantTextMentionsScope(scope, item.TargetID) || tenantTextMentionsScope(scope, item.Note) || tenantTextMentionsScope(scope, item.Message) {
			filtered = append(filtered, item)
		}
	}
	return filtered
}

func tenantScopeList(tenant string) []string {
	var scope []string
	for _, item := range strings.FieldsFunc(tenant, func(r rune) bool { return r == ',' || r == ';' }) {
		if trimmed := strings.TrimSpace(item); trimmed != "" {
			scope = append(scope, trimmed)
		}
	}
	return scope
}

func tenantScopeLabel(scope []string) string {
	return strings.Join(scope, ",")
}

func tenantScopeContains(scope []string, value string) bool {
	value = strings.TrimSpace(value)
	if value == "" {
		return false
	}
	for _, tenant := range scope {
		if strings.EqualFold(value, strings.TrimSpace(tenant)) {
			return true
		}
	}
	return false
}

func tenantTextMentionsScope(scope []string, value string) bool {
	value = strings.ToLower(strings.TrimSpace(value))
	if value == "" {
		return false
	}
	for _, tenant := range scope {
		if strings.Contains(value, strings.ToLower(strings.TrimSpace(tenant))) {
			return true
		}
	}
	return false
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if trimmed := strings.TrimSpace(value); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

func (s *Server) handleSupportBundles(w http.ResponseWriter, r *http.Request) error {
	switch r.Method {
	case http.MethodGet:
		summary := SupportBundleSummary{}
		if s.supportFn != nil {
			summary = s.supportFn()
			if summary.History == nil {
				summary.History = []ControlActionAudit{}
			}
		}
		return json.NewEncoder(w).Encode(summary)
	case http.MethodPost:
		if s.supportAct == nil {
			w.WriteHeader(http.StatusNotImplemented)
			return json.NewEncoder(w).Encode(map[string]string{"error": "support bundle actions not enabled"})
		}
		if !s.requireLeaderForControlWrite(w) {
			return nil
		}
		var req SupportBundleActionRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			return fmt.Errorf("decode support bundle action: %w", err)
		}
		req.Role = CurrentRole(r)
		if req.Actor == "" {
			req.Actor = CurrentActor(r)
		}
		result, err := s.supportAct(req)
		if err != nil {
			return err
		}
		return json.NewEncoder(w).Encode(result)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
		return json.NewEncoder(w).Encode(map[string]string{"error": "method not allowed"})
	}
}

func (s *Server) handleSupportBundleDownload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusMethodNotAllowed)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "method not allowed"})
		return
	}
	if s.supportDl == nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotImplemented)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "support bundle downloads not enabled"})
		return
	}
	download, err := s.supportDl(CurrentActor(r), CurrentRole(r))
	if err != nil {
		log.Printf("[api] support bundle download error: %v", err)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}
	fileName := strings.TrimSpace(download.FileName)
	if fileName == "" {
		fileName = filepath.Base(download.Path)
	}
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", fileName))
	http.ServeFile(w, r, download.Path)
}

func (s *Server) handleBackups(w http.ResponseWriter, r *http.Request) error {
	switch r.Method {
	case http.MethodGet:
		summary := BackupSummary{}
		if s.backupFn != nil {
			summary = s.backupFn()
			if summary.History == nil {
				summary.History = []ControlActionAudit{}
			}
		}
		return json.NewEncoder(w).Encode(summary)
	case http.MethodPost:
		if s.backupAct == nil {
			w.WriteHeader(http.StatusNotImplemented)
			return json.NewEncoder(w).Encode(map[string]string{"error": "backup actions not enabled"})
		}
		if !s.requireLeaderForControlWrite(w) {
			return nil
		}
		var req BackupActionRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			return fmt.Errorf("decode backup action: %w", err)
		}
		req.Role = CurrentRole(r)
		if req.Actor == "" {
			req.Actor = CurrentActor(r)
		}
		result, err := s.backupAct(req)
		if err != nil {
			return err
		}
		return json.NewEncoder(w).Encode(result)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
		return json.NewEncoder(w).Encode(map[string]string{"error": "method not allowed"})
	}
}

func (s *Server) handleBackupDownload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusMethodNotAllowed)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "method not allowed"})
		return
	}
	if s.backupDl == nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotImplemented)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "backup downloads not enabled"})
		return
	}
	download, err := s.backupDl(CurrentActor(r), CurrentRole(r))
	if err != nil {
		log.Printf("[api] backup download error: %v", err)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}
	fileName := strings.TrimSpace(download.FileName)
	if fileName == "" {
		fileName = filepath.Base(download.Path)
	}
	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", fileName))
	http.ServeFile(w, r, download.Path)
}

func (s *Server) handleSecurity(w http.ResponseWriter, r *http.Request) error {
	switch r.Method {
	case http.MethodGet:
		status := SecurityStatus{
			UpdatedAt: time.Now().UTC().Format(time.RFC3339),
			History:   []ControlActionAudit{},
		}
		if s.securityFn != nil {
			status = s.securityFn()
			if status.UpdatedAt == "" {
				status.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
			}
			if status.History == nil {
				status.History = []ControlActionAudit{}
			}
		}
		return json.NewEncoder(w).Encode(status)
	case http.MethodPost:
		if s.securityAct == nil {
			w.WriteHeader(http.StatusNotImplemented)
			return json.NewEncoder(w).Encode(map[string]string{"error": "security actions not enabled"})
		}
		if !s.requireLeaderForControlWrite(w) {
			return nil
		}
		var req SecurityActionRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			return fmt.Errorf("decode security action: %w", err)
		}
		req.Role = CurrentRole(r)
		if req.Actor == "" {
			req.Actor = CurrentActor(r)
		}
		result, err := s.securityAct(req)
		if err != nil {
			return err
		}
		return json.NewEncoder(w).Encode(result)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
		return json.NewEncoder(w).Encode(map[string]string{"error": "method not allowed"})
	}
}

func (s *Server) handleAuditFeed(w http.ResponseWriter, r *http.Request) error {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return json.NewEncoder(w).Encode(map[string]string{"error": "method not allowed"})
	}
	limit := 20
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		if parsed, err := strconv.Atoi(raw); err == nil && parsed > 0 {
			limit = parsed
		}
	}
	feed := AuditFeed{
		UpdatedAt: time.Now().UTC().Format(time.RFC3339),
		Category:  strings.TrimSpace(r.URL.Query().Get("category")),
		Source:    strings.TrimSpace(r.URL.Query().Get("source")),
		Entries:   []AuditEntry{},
	}
	if s.auditFn != nil {
		feed = s.auditFn(feed.Category, feed.Source, limit)
		if feed.UpdatedAt == "" {
			feed.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
		}
		if feed.Entries == nil {
			feed.Entries = []AuditEntry{}
		}
	}
	if tenant := CurrentTenant(r); tenant != "" && CurrentRole(r) != RoleAdmin {
		feed = filterAuditFeedForTenant(feed, tenant)
	}
	if strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("format")), "csv") {
		return writeAuditFeedCSV(w, feed)
	}
	return json.NewEncoder(w).Encode(feed)
}

func writeAuditFeedCSV(w http.ResponseWriter, feed AuditFeed) error {
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="providapt-audit.csv"`)
	writer := csv.NewWriter(w)
	if err := writer.Write([]string{"id", "timestamp", "category", "severity", "source", "message", "details"}); err != nil {
		return err
	}
	for _, entry := range feed.Entries {
		details := ""
		if len(entry.Details) > 0 {
			data, err := json.Marshal(entry.Details)
			if err != nil {
				return err
			}
			details = string(data)
		}
		if err := writer.Write([]string{
			entry.ID,
			entry.Timestamp,
			entry.Category,
			entry.Severity,
			entry.Source,
			entry.Message,
			details,
		}); err != nil {
			return err
		}
	}
	writer.Flush()
	return writer.Error()
}

func (s *Server) handleCompliance(w http.ResponseWriter, r *http.Request) error {
	switch r.Method {
	case http.MethodGet:
		status := ComplianceStatus{
			UpdatedAt:          time.Now().UTC().Format(time.RFC3339),
			RecommendedActions: []string{},
		}
		if s.complianceFn != nil {
			status = s.complianceFn()
			if status.UpdatedAt == "" {
				status.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
			}
			if status.RecommendedActions == nil {
				status.RecommendedActions = []string{}
			}
		}
		if tenant := CurrentTenant(r); tenant != "" && CurrentRole(r) != RoleAdmin {
			status.Tenant = tenant
		}
		return json.NewEncoder(w).Encode(status)
	case http.MethodPost:
		if s.complianceAct == nil {
			w.WriteHeader(http.StatusNotImplemented)
			return json.NewEncoder(w).Encode(map[string]string{"error": "compliance actions not enabled"})
		}
		if !s.requireLeaderForControlWrite(w) {
			return nil
		}
		var req ComplianceActionRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			return fmt.Errorf("decode compliance action: %w", err)
		}
		req.Role = CurrentRole(r)
		if req.Actor == "" {
			req.Actor = CurrentActor(r)
		}
		result, err := s.complianceAct(req)
		if err != nil {
			return err
		}
		return json.NewEncoder(w).Encode(result)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
		return json.NewEncoder(w).Encode(map[string]string{"error": "method not allowed"})
	}
}

func (s *Server) handleUpgradeReadiness(w http.ResponseWriter, r *http.Request) error {
	switch r.Method {
	case http.MethodGet:
		status := UpgradeReadiness{
			UpdatedAt: time.Now().UTC().Format(time.RFC3339),
			History:   []ControlActionAudit{},
		}
		if s.upgradeFn != nil {
			status = s.upgradeFn()
			if status.UpdatedAt == "" {
				status.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
			}
			if status.History == nil {
				status.History = []ControlActionAudit{}
			}
		}
		return json.NewEncoder(w).Encode(status)
	case http.MethodPost:
		if s.upgradeAct == nil {
			w.WriteHeader(http.StatusNotImplemented)
			return json.NewEncoder(w).Encode(map[string]string{"error": "upgrade actions not enabled"})
		}
		if !s.requireLeaderForControlWrite(w) {
			return nil
		}
		var req UpgradeActionRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			return fmt.Errorf("decode upgrade action: %w", err)
		}
		req.Role = CurrentRole(r)
		if req.Actor == "" {
			req.Actor = CurrentActor(r)
		}
		result, err := s.upgradeAct(req)
		if err != nil {
			return err
		}
		return json.NewEncoder(w).Encode(result)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
		return json.NewEncoder(w).Encode(map[string]string{"error": "method not allowed"})
	}
}

func (s *Server) handlePolicies(w http.ResponseWriter, r *http.Request) error {
	switch r.Method {
	case http.MethodGet:
		center := PolicyCenter{
			UpdatedAt: time.Now().UTC().Format(time.RFC3339),
			History:   []PolicySummary{},
		}
		if s.policyFn != nil {
			center = s.policyFn()
			if center.UpdatedAt == "" {
				center.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
			}
			if center.History == nil {
				center.History = []PolicySummary{}
			}
		}
		if len(center.Diff) == 0 {
			center.Diff = diffPolicySummaries(center.Current, center.Draft)
		}
		return json.NewEncoder(w).Encode(center)
	case http.MethodPost:
		if s.policyActFn == nil {
			w.WriteHeader(http.StatusNotImplemented)
			return json.NewEncoder(w).Encode(map[string]string{"error": "policy actions not enabled"})
		}
		if !s.requireLeaderForControlWrite(w) {
			return nil
		}
		var req PolicyActionRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			return fmt.Errorf("decode policy action: %w", err)
		}
		req.Role = CurrentRole(r)
		if req.Actor == "" {
			req.Actor = CurrentActor(r)
		}
		result, err := s.policyActFn(req)
		if err != nil {
			return err
		}
		return json.NewEncoder(w).Encode(result)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
		return json.NewEncoder(w).Encode(map[string]string{"error": "method not allowed"})
	}
}

func (s *Server) handlePolicyBundleDownload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusMethodNotAllowed)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "method not allowed"})
		return
	}
	if s.policyDlFn == nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotImplemented)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "policy bundle downloads not enabled"})
		return
	}
	version := 0
	if raw := strings.TrimSpace(r.URL.Query().Get("version")); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed <= 0 {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid policy bundle version"})
			return
		}
		version = parsed
	}
	download, err := s.policyDlFn(version, CurrentActor(r), CurrentRole(r))
	if err != nil {
		log.Printf("[api] policy bundle download error: %v", err)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}
	fileName := strings.TrimSpace(download.FileName)
	if fileName == "" {
		fileName = filepath.Base(download.Path)
	}
	w.Header().Set("Content-Type", "application/json")
	if strings.TrimSpace(download.SHA256) != "" {
		w.Header().Set("X-Policy-Bundle-SHA256", strings.TrimSpace(download.SHA256))
	}
	if download.Version > 0 {
		w.Header().Set("X-Policy-Version", strconv.Itoa(download.Version))
	}
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", fileName))
	http.ServeFile(w, r, download.Path)
}

func (s *Server) handleAlertWorkflow(w http.ResponseWriter, r *http.Request) error {
	switch r.Method {
	case http.MethodGet:
		workflow := AlertWorkflow{
			UpdatedAt: time.Now().UTC().Format(time.RFC3339),
			Alerts:    []AlertWorkflowItem{},
		}
		if s.alertsFn != nil {
			workflow = s.alertsFn(r.URL.Query().Get("status"), r.URL.Query().Get("assignee"))
			if workflow.UpdatedAt == "" {
				workflow.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
			}
			if workflow.Alerts == nil {
				workflow.Alerts = []AlertWorkflowItem{}
			}
		}
		usedDiskAlerts := false
		if len(workflow.Alerts) == 0 {
			diskAlerts := loadAlertWorkflowItems(s.alertLogPath, "", "")
			if len(diskAlerts) > 0 {
				workflow.Alerts = diskAlerts
				usedDiskAlerts = true
			}
		}
		feedback := loadAlertFeedbackLatest(s.feedbackPath())
		workflow.Alerts = mergeAlertFeedback(workflow.Alerts, feedback)
		workflow.Alerts = filterAlertWorkflowItems(workflow.Alerts, r.URL.Query().Get("status"), r.URL.Query().Get("assignee"))
		if usedDiskAlerts || len(feedback) > 0 {
			workflow.Summary = summarizeAlertWorkflowItems(workflow.Alerts)
		}
		return json.NewEncoder(w).Encode(workflow)
	case http.MethodPost:
		if s.alertActFn == nil {
			if strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("fallback")), "disabled") {
				w.WriteHeader(http.StatusNotImplemented)
				return json.NewEncoder(w).Encode(map[string]string{"error": "alert workflow actions not enabled"})
			}
		}
		if !s.requireLeaderForControlWrite(w) {
			return nil
		}
		var req AlertWorkflowActionRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			return fmt.Errorf("decode alert workflow action: %w", err)
		}
		req.Role = CurrentRole(r)
		if req.Actor == "" {
			req.Actor = CurrentActor(r)
		}
		alertIDs := normalizedAlertActionIDs(req)
		if len(alertIDs) > 1 {
			result := AlertWorkflowActionResult{Status: "ok", Alerts: []AlertWorkflowItem{}}
			for _, alertID := range alertIDs {
				itemReq := req
				itemReq.AlertID = alertID
				itemReq.AlertIDs = nil
				result.Processed++
				var (
					item AlertWorkflowItem
					err  error
				)
				if s.alertActFn == nil {
					item, err = s.persistAlertFeedbackAction(itemReq)
				} else {
					item, err = s.alertActFn(itemReq)
				}
				if err != nil {
					result.Failed++
					result.Errors = append(result.Errors, fmt.Sprintf("%s: %v", alertID, err))
					continue
				}
				result.Succeeded++
				result.Alerts = append(result.Alerts, item)
			}
			if result.Failed > 0 {
				result.Status = "partial"
				if result.Succeeded == 0 {
					result.Status = "failed"
					w.WriteHeader(http.StatusBadRequest)
				}
			}
			return json.NewEncoder(w).Encode(result)
		}
		if len(alertIDs) == 1 {
			req.AlertID = alertIDs[0]
		}
		if s.alertActFn == nil {
			result, err := s.persistAlertFeedbackAction(req)
			if err != nil {
				return err
			}
			return json.NewEncoder(w).Encode(result)
		}
		result, err := s.alertActFn(req)
		if err != nil {
			return err
		}
		return json.NewEncoder(w).Encode(result)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
		return json.NewEncoder(w).Encode(map[string]string{"error": "method not allowed"})
	}
}

func (s *Server) handleAlertFeedback(w http.ResponseWriter, r *http.Request) error {
	switch r.Method {
	case http.MethodGet:
		entries := loadAlertFeedbackEntries(s.feedbackPath(), queryInt(r, "limit", 500))
		feed := AlertFeedbackFeed{
			UpdatedAt: time.Now().UTC().Format(time.RFC3339),
			Summary:   summarizeAlertFeedback(entries),
			Entries:   entries,
			Latest:    alertFeedbackLatestAsMap(entries),
		}
		if strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("format")), "csv") {
			return writeAlertFeedbackCSV(w, feed)
		}
		return json.NewEncoder(w).Encode(feed)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
		return json.NewEncoder(w).Encode(map[string]string{"error": "method not allowed"})
	}
}

func (s *Server) handleNotifyDeliveries(w http.ResponseWriter, r *http.Request) error {
	switch r.Method {
	case http.MethodGet:
		center := NotifyDeliveryCenter{
			UpdatedAt:   time.Now().UTC().Format(time.RFC3339),
			Recent:      []NotifyDeliveryRecord{},
			DeadLetters: []NotifyDeliveryRecord{},
		}
		if s.deliveryFn != nil {
			center = s.deliveryFn()
			if center.UpdatedAt == "" {
				center.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
			}
			if center.Recent == nil {
				center.Recent = []NotifyDeliveryRecord{}
			}
			if center.DeadLetters == nil {
				center.DeadLetters = []NotifyDeliveryRecord{}
			}
		}
		return json.NewEncoder(w).Encode(center)
	case http.MethodPost:
		if s.deliveryAct == nil {
			w.WriteHeader(http.StatusNotImplemented)
			return json.NewEncoder(w).Encode(map[string]string{"error": "delivery actions not enabled"})
		}
		if !s.requireLeaderForControlWrite(w) {
			return nil
		}
		var req NotifyDeliveryActionRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			return fmt.Errorf("decode delivery action: %w", err)
		}
		req.Role = CurrentRole(r)
		if req.Actor == "" {
			req.Actor = CurrentActor(r)
		}
		result, err := s.deliveryAct(req)
		if err != nil {
			return err
		}
		return json.NewEncoder(w).Encode(result)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
		return json.NewEncoder(w).Encode(map[string]string{"error": "method not allowed"})
	}
}
