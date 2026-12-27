// Copyright (c) 2026 Chaoqun-Guo
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package main

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Chaoqun-Guo/ProvidAPT/internal/storage/grpcexport"
	"github.com/Chaoqun-Guo/ProvidAPT/internal/version"
	"github.com/Chaoqun-Guo/ProvidAPT/pkg/api"
	"github.com/Chaoqun-Guo/ProvidAPT/pkg/audit"
	"github.com/Chaoqun-Guo/ProvidAPT/pkg/config"
)

func parseTimeOrZero(raw string) time.Time {
	if strings.TrimSpace(raw) == "" {
		return time.Time{}
	}
	parsed, err := time.Parse(time.RFC3339, strings.TrimSpace(raw))
	if err != nil {
		return time.Time{}
	}
	return parsed
}

func complianceRecommendations(status api.ComplianceStatus) []string {
	out := []string{}
	if status.RetentionDays == 0 {
		out = append(out, "set a non-zero audit retention window")
	}
	if status.AuditEntries == 0 {
		out = append(out, "verify audit ingestion before production release")
	}
	if status.SIEM.Enabled && status.SIEM.LastStatus == "" {
		out = append(out, "run a SIEM test event before handoff")
	}
	if status.Approvals.Enabled && len(status.Approvals.Pending) > 0 {
		out = append(out, "review pending change approvals")
	}
	return out
}

func complianceReadiness(status api.ComplianceStatus) (int, string) {
	score := 100
	if status.RetentionDays == 0 {
		score -= 20
	}
	if status.AuditEntries == 0 {
		score -= 20
	}
	if status.SIEM.Enabled && status.SIEM.LastStatus == "" {
		score -= 15
	}
	if status.SIEM.Enabled && status.SIEM.LastError != "" {
		score -= 20
	}
	if status.Approvals.Enabled && len(status.Approvals.Pending) > 0 {
		score -= 10
	}
	if score < 0 {
		score = 0
	}
	switch {
	case score >= 90:
		return score, "A"
	case score >= 75:
		return score, "B"
	case score >= 60:
		return score, "C"
	default:
		return score, "D"
	}
}

func approvalRequired(cfg *config.Config, action string) bool {
	if cfg == nil || !cfg.Compliance.RequireApprovals {
		return false
	}
	action = strings.TrimSpace(action)
	for _, required := range cfg.Compliance.ApprovalActions {
		if strings.EqualFold(strings.TrimSpace(required), action) {
			return true
		}
	}
	return false
}

func approvalTTL(cfg *config.Config) time.Duration {
	if cfg == nil {
		return 24 * time.Hour
	}
	ttl, err := time.ParseDuration(firstNonEmpty(strings.TrimSpace(cfg.Compliance.ApprovalTTL), "24h"))
	if err != nil || ttl <= 0 {
		return 24 * time.Hour
	}
	return ttl
}

func startAuditRetentionScheduler(cfg *config.Config, auditStore *audit.Store, state *complianceState) func() {
	if cfg == nil || auditStore == nil || cfg.Compliance.RetentionDays <= 0 {
		return func() {}
	}
	stop := make(chan struct{})
	go func() {
		_, _ = applyAuditRetention(auditStore, cfg, state)
		ticker := time.NewTicker(24 * time.Hour)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				if _, err := applyAuditRetention(auditStore, cfg, state); err != nil {
					log.Printf("[compliance] audit retention failed: %v", err)
				}
			case <-stop:
				return
			}
		}
	}()
	return func() { close(stop) }
}

func startComplianceReportScheduler(cfg *config.Config, reportDir func() string, buildStatus func() api.ComplianceStatus, state *complianceState) func() {
	if cfg == nil || reportDir == nil || buildStatus == nil {
		return func() {}
	}
	intervalText := strings.TrimSpace(cfg.Compliance.ReportInterval)
	if intervalText == "" {
		return func() {}
	}
	interval, err := time.ParseDuration(intervalText)
	if err != nil || interval <= 0 {
		return func() {}
	}
	stop := make(chan struct{})
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				status := buildStatus()
				artifacts, err := writeComplianceReportBundle(reportDir(), status)
				if err != nil {
					log.Printf("[compliance] scheduled report failed: %v", err)
					continue
				}
				if state != nil {
					status.LastReportPath = firstNonEmpty(artifacts["html"], artifacts["json"])
					status.LastActionStatus = "completed"
					status.LastActionMessage = "scheduled compliance report bundle generated"
					state.update(status)
				}
			case <-stop:
				return
			}
		}
	}()
	return func() { close(stop) }
}

func applyAuditRetention(auditStore *audit.Store, cfg *config.Config, state *complianceState) (audit.RetentionResult, error) {
	if auditStore == nil || cfg == nil {
		return audit.RetentionResult{}, nil
	}
	archiveDir := strings.TrimSpace(cfg.Compliance.ReportDir)
	if archiveDir == "" {
		archiveDir = filepath.Join(cfg.Output.Dir, "compliance")
	}
	archiveDir = filepath.Join(archiveDir, "audit-archive")
	result, err := auditStore.ApplyRetention(cfg.Compliance.RetentionDays, archiveDir, time.Now().UTC())
	if err != nil {
		return result, err
	}
	if state != nil {
		status := state.snapshot()
		status.LastRetentionAt = time.Now().UTC().Format(time.RFC3339)
		status.LastArchivePath = result.ArchivePath
		status.LastArchivedCount = result.Archived
		status.LastActionStatus = "completed"
		status.LastActionMessage = fmt.Sprintf("audit retention applied; archived %d entrie(s)", result.Archived)
		state.update(status)
	}
	return result, nil
}

func startSIEMForwarder(cfg *config.Config, outboxPath string, state *complianceState) func() {
	if cfg == nil {
		return func() {}
	}
	stop := make(chan struct{})
	interval, err := time.ParseDuration(firstNonEmpty(strings.TrimSpace(cfg.SIEM.FlushInterval), "30s"))
	if err != nil || interval <= 0 {
		interval = 30 * time.Second
	}
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				status, err := forwardSIEMOutbox(cfg, outboxPath)
				if err != nil {
					log.Printf("[siem] forward failed: %v", err)
				}
				if state != nil && status.LastStatus != "" {
					summary := state.snapshot()
					summary.SIEM = status
					state.update(summary)
				}
			case <-stop:
				return
			}
		}
	}()
	return func() { close(stop) }
}

func forwardSIEMOutbox(cfg *config.Config, outboxPath string) (api.SIEMStatus, error) {
	status := api.SIEMStatus{
		Enabled:     cfg.SIEM.Enabled,
		Provider:    firstNonEmpty(strings.TrimSpace(cfg.SIEM.Provider), "generic"),
		Endpoint:    strings.TrimSpace(cfg.SIEM.Endpoint),
		Format:      firstNonEmpty(strings.TrimSpace(cfg.SIEM.Format), "json"),
		MinSeverity: firstNonEmpty(strings.TrimSpace(cfg.SIEM.MinSeverity), "INFO"),
		OutboxPath:  outboxPath,
	}
	if !cfg.SIEM.Enabled {
		status.LastStatus = "disabled"
		return status, nil
	}
	if status.Endpoint == "" {
		status.LastStatus = "failed"
		status.LastError = "siem.endpoint is required"
		return status, fmt.Errorf("%s", status.LastError)
	}
	data, err := os.ReadFile(outboxPath)
	if err != nil {
		if os.IsNotExist(err) {
			status.LastStatus = "idle"
			return status, nil
		}
		status.LastStatus = "failed"
		status.LastError = err.Error()
		return status, err
	}
	lines := nonEmptyLines(string(data))
	if len(lines) == 0 {
		status.LastStatus = "idle"
		return status, nil
	}
	if err := deliverSIEMLines(cfg, lines); err != nil {
		status.LastStatus = "failed"
		status.LastError = err.Error()
		return status, err
	}
	if err := os.WriteFile(outboxPath, nil, 0600); err != nil {
		status.LastStatus = "failed"
		status.LastError = err.Error()
		return status, err
	}
	status.ForwardedEvents = len(lines)
	status.LastForwardedAt = time.Now().UTC().Format(time.RFC3339)
	status.LastStatus = "forwarded"
	return status, nil
}

func deliverSIEMLines(cfg *config.Config, lines []string) error {
	endpoint := strings.TrimSpace(cfg.SIEM.Endpoint)
	parsed, err := url.Parse(endpoint)
	if err != nil {
		return err
	}
	provider := strings.ToLower(firstNonEmpty(strings.TrimSpace(cfg.SIEM.Provider), "generic"))
	if provider == "splunk" || parsed.Scheme == "splunk" {
		return deliverSplunkHEC(endpoint, cfg.SIEM.Token, cfg.SIEM.Index, cfg.SIEM.SourceType, lines)
	}
	if provider == "elastic" || parsed.Scheme == "elastic" {
		return deliverElasticBulk(endpoint, cfg.SIEM.Token, cfg.SIEM.Index, lines)
	}
	switch strings.ToLower(parsed.Scheme) {
	case "file":
		path := parsed.Path
		if path == "" {
			path = strings.TrimPrefix(endpoint, "file://")
		}
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			return err
		}
		f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
		if err != nil {
			return err
		}
		defer func() { _ = f.Close() }()
		for _, line := range lines {
			if _, err := f.WriteString(line + "\n"); err != nil {
				return err
			}
		}
		return nil
	case "http", "https":
		client := &http.Client{Timeout: 10 * time.Second}
		for _, line := range lines {
			req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, endpoint, strings.NewReader(line))
			if err != nil {
				return err
			}
			req.Header.Set("Content-Type", "application/json")
			resp, err := client.Do(req)
			if err != nil {
				return err
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode < 200 || resp.StatusCode >= 300 {
				return fmt.Errorf("siem endpoint returned %d", resp.StatusCode)
			}
		}
		return nil
	case "tcp", "udp":
		dialer := net.Dialer{Timeout: 10 * time.Second}
		conn, err := dialer.DialContext(context.Background(), parsed.Scheme, parsed.Host)
		if err != nil {
			return err
		}
		defer func() { _ = conn.Close() }()
		for _, line := range lines {
			if _, err := conn.Write([]byte(line + "\n")); err != nil {
				return err
			}
		}
		return nil
	default:
		return fmt.Errorf("unsupported SIEM endpoint scheme %q", parsed.Scheme)
	}
}

func deliverSplunkHEC(endpoint, token, index, sourceType string, lines []string) error {
	endpoint = strings.TrimPrefix(strings.TrimSpace(endpoint), "splunk://")
	if strings.TrimSpace(endpoint) == "" {
		return fmt.Errorf("splunk HEC endpoint is required")
	}
	client := &http.Client{Timeout: 10 * time.Second}
	for _, line := range lines {
		payload := map[string]interface{}{
			"event": line,
		}
		if strings.TrimSpace(index) != "" {
			payload["index"] = strings.TrimSpace(index)
		}
		if strings.TrimSpace(sourceType) != "" {
			payload["sourcetype"] = strings.TrimSpace(sourceType)
		}
		body, err := json.Marshal(payload)
		if err != nil {
			return err
		}
		req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, endpoint, strings.NewReader(string(body)))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		if strings.TrimSpace(token) != "" {
			req.Header.Set("Authorization", "Splunk "+strings.TrimSpace(token))
		}
		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return fmt.Errorf("splunk HEC returned %d", resp.StatusCode)
		}
	}
	return nil
}

func deliverElasticBulk(endpoint, token, index string, lines []string) error {
	endpoint = strings.TrimPrefix(strings.TrimSpace(endpoint), "elastic://")
	if strings.TrimSpace(endpoint) == "" {
		return fmt.Errorf("elastic endpoint is required")
	}
	if !strings.HasSuffix(endpoint, "/") {
		endpoint += "/"
	}
	targetIndex := firstNonEmpty(strings.TrimSpace(index), "providapt-events")
	var builder strings.Builder
	for _, line := range lines {
		meta, _ := json.Marshal(map[string]interface{}{"index": map[string]interface{}{"_index": targetIndex}})
		builder.Write(meta)
		builder.WriteByte('\n')
		if strings.HasPrefix(strings.TrimSpace(line), "{") {
			builder.WriteString(line)
		} else {
			wrapped, _ := json.Marshal(map[string]interface{}{"message": line})
			builder.Write(wrapped)
		}
		builder.WriteByte('\n')
	}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, endpoint+"_bulk", strings.NewReader(builder.String()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-ndjson")
	if strings.TrimSpace(token) != "" {
		req.Header.Set("Authorization", "ApiKey "+strings.TrimSpace(token))
	}
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, resp.Body)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("elastic bulk returned %d", resp.StatusCode)
	}
	return nil
}

func nonEmptyLines(text string) []string {
	raw := strings.Split(text, "\n")
	out := make([]string, 0, len(raw))
	for _, line := range raw {
		if trimmed := strings.TrimSpace(line); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func exportAuditEvidence(dir string, entries []audit.Entry, format string) (string, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", err
	}
	format = strings.ToLower(strings.TrimSpace(format))
	if format == "" {
		format = "csv"
	}
	stamp := time.Now().UTC().Format("20060102T150405Z")
	switch format {
	case "json", "ndjson":
		path := filepath.Join(dir, "audit-evidence-"+stamp+".ndjson")
		f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
		if err != nil {
			return "", err
		}
		defer func() { _ = f.Close() }()
		enc := json.NewEncoder(f)
		for _, entry := range entries {
			if err := enc.Encode(entry); err != nil {
				return "", err
			}
		}
		return path, nil
	case "csv":
		path := filepath.Join(dir, "audit-evidence-"+stamp+".csv")
		f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
		if err != nil {
			return "", err
		}
		defer func() { _ = f.Close() }()
		writer := csv.NewWriter(f)
		if err := writer.Write([]string{"id", "timestamp", "category", "severity", "source", "message", "details"}); err != nil {
			return "", err
		}
		for _, entry := range entries {
			details := ""
			if len(entry.Details) > 0 {
				data, err := json.Marshal(entry.Details)
				if err != nil {
					return "", err
				}
				details = string(data)
			}
			if err := writer.Write([]string{
				entry.ID,
				entry.Timestamp.UTC().Format(time.RFC3339),
				string(entry.Category),
				entry.Severity,
				entry.Source,
				entry.Message,
				details,
			}); err != nil {
				return "", err
			}
		}
		writer.Flush()
		return path, writer.Error()
	default:
		return "", fmt.Errorf("unsupported audit export format: %s", format)
	}
}

func writeComplianceReport(dir string, status api.ComplianceStatus) (string, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", err
	}
	status.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	path := filepath.Join(dir, "compliance-report-"+time.Now().UTC().Format("20060102T150405Z")+".json")
	data, err := json.MarshalIndent(status, "", "  ")
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(path, append(data, '\n'), 0600); err != nil {
		return "", err
	}
	return path, nil
}

func writeComplianceReportBundle(dir string, status api.ComplianceStatus) (map[string]string, error) {
	jsonPath, err := writeComplianceReport(dir, status)
	if err != nil {
		return nil, err
	}
	htmlPath, err := writeComplianceHTMLReport(dir, status)
	if err != nil {
		return nil, err
	}
	return map[string]string{
		"json": jsonPath,
		"html": htmlPath,
	}, nil
}

func writeComplianceHTMLReport(dir string, status api.ComplianceStatus) (string, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", err
	}
	status.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	path := filepath.Join(dir, "compliance-report-"+time.Now().UTC().Format("20060102T150405Z")+".html")
	escape := func(value string) string {
		replacer := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&#39;")
		return replacer.Replace(value)
	}
	rows := []string{
		fmt.Sprintf("<tr><th>Updated</th><td>%s</td></tr>", escape(status.UpdatedAt)),
		fmt.Sprintf("<tr><th>Tenant</th><td>%s</td></tr>", escape(firstNonEmpty(status.Tenant, "all"))),
		fmt.Sprintf("<tr><th>Readiness</th><td>%d / 100 - Grade %s</td></tr>", status.ReadinessScore, escape(status.ReadinessGrade)),
		fmt.Sprintf("<tr><th>Audit entries</th><td>%d</td></tr>", status.AuditEntries),
		fmt.Sprintf("<tr><th>Retention</th><td>%d days</td></tr>", status.RetentionDays),
		fmt.Sprintf("<tr><th>Last archive</th><td>%s (%d archived)</td></tr>", escape(status.LastArchivePath), status.LastArchivedCount),
		fmt.Sprintf("<tr><th>Last export</th><td>%s</td></tr>", escape(status.LastExportPath)),
		fmt.Sprintf("<tr><th>SIEM</th><td>%s - %s -&gt; %s</td></tr>", escape(firstNonEmpty(status.SIEM.Provider, "generic")), escape(status.SIEM.LastStatus), escape(status.SIEM.Endpoint)),
		fmt.Sprintf("<tr><th>Approvals</th><td>%d pending / %d total</td></tr>", len(status.Approvals.Pending), len(status.Approvals.History)),
	}
	recommendations := "None"
	if len(status.RecommendedActions) > 0 {
		parts := make([]string, 0, len(status.RecommendedActions))
		for _, item := range status.RecommendedActions {
			parts = append(parts, "<li>"+escape(item)+"</li>")
		}
		recommendations = "<ul>" + strings.Join(parts, "") + "</ul>"
	}
	body := "<!doctype html><html><head><meta charset=\"utf-8\"><title>ProvidAPT Compliance Report</title>" +
		"<style>body{font-family:Arial,sans-serif;margin:32px;color:#1f2937}h1{color:#0f62fe}table{border-collapse:collapse;width:100%;max-width:960px}th,td{border:1px solid #d0d7de;padding:8px;text-align:left}th{width:220px;background:#f6f8fa}.muted{color:#57606a}</style>" +
		"</head><body><h1>ProvidAPT Compliance Report</h1><p class=\"muted\">Generated for audit review and open-source release evidence.</p><table>" +
		strings.Join(rows, "") + "</table><h2>Recommended Actions</h2>" + recommendations + "</body></html>\n"
	if err := os.WriteFile(path, []byte(body), 0600); err != nil {
		return "", err
	}
	return path, nil
}

func writeSIEMTestEvent(cfg *config.Config, outboxPath, actor, note string) (api.SIEMStatus, error) {
	status := api.SIEMStatus{
		Enabled:     cfg.SIEM.Enabled,
		Provider:    firstNonEmpty(strings.TrimSpace(cfg.SIEM.Provider), "generic"),
		Endpoint:    strings.TrimSpace(cfg.SIEM.Endpoint),
		Format:      firstNonEmpty(strings.TrimSpace(cfg.SIEM.Format), "json"),
		MinSeverity: firstNonEmpty(strings.TrimSpace(cfg.SIEM.MinSeverity), "INFO"),
		OutboxPath:  outboxPath,
	}
	event := map[string]interface{}{
		"timestamp": time.Now().UTC().Format(time.RFC3339),
		"source":    "providapt",
		"kind":      "siem_test",
		"severity":  "INFO",
		"version":   version.String(),
		"actor":     strings.TrimSpace(actor),
		"note":      strings.TrimSpace(note),
	}
	if err := os.MkdirAll(filepath.Dir(outboxPath), 0700); err != nil {
		status.LastStatus = "failed"
		status.LastError = err.Error()
		return status, err
	}
	f, err := os.OpenFile(outboxPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		status.LastStatus = "failed"
		status.LastError = err.Error()
		return status, err
	}
	defer func() { _ = f.Close() }()
	var line []byte
	exportEvt := &grpcexport.ExportEvent{
		Timestamp: time.Now().UTC().UnixNano(),
		EventType: 10,
		Comm:      sanitizeCEF(actor),
		Pathname:  sanitizeCEF(note),
		Score:     10,
	}
	switch strings.ToLower(status.Format) {
	case "cef":
		line = []byte(grpcexport.FormatCEF(exportEvt) + "\n")
	case "asim":
		line = []byte(grpcexport.FormatASIMJSON(exportEvt) + "\n")
	default:
		line, err = json.Marshal(event)
		if err != nil {
			status.LastStatus = "failed"
			status.LastError = err.Error()
			return status, err
		}
		line = append(line, '\n')
	}
	if _, err := f.Write(line); err != nil {
		status.LastStatus = "failed"
		status.LastError = err.Error()
		return status, err
	}
	status.ForwardedEvents = 1
	status.LastForwardedAt = time.Now().UTC().Format(time.RFC3339)
	if !cfg.SIEM.Enabled {
		status.LastStatus = "queued_disabled"
		status.LastError = "siem.enabled is false; test event written to outbox only"
		return status, nil
	}
	status.LastStatus = "queued"
	return status, nil
}

func sanitizeCEF(value string) string {
	value = strings.ReplaceAll(value, "\\", "\\\\")
	value = strings.ReplaceAll(value, "=", "\\=")
	value = strings.ReplaceAll(value, "\n", " ")
	value = strings.ReplaceAll(value, "\r", " ")
	return value
}

func logControlAudit(store *audit.Store, source, action, actor, role, target, note, status, message string) {
	if store == nil {
		return
	}
	severity := "INFO"
	if strings.EqualFold(status, "failed") {
		severity = "WARNING"
	}
	_ = store.Log(audit.Entry{
		Category: audit.CatAdmin,
		Severity: severity,
		Message:  message,
		Source:   source,
		Details: map[string]interface{}{
			"action": action,
			"actor":  actor,
			"role":   role,
			"target": target,
			"note":   note,
			"status": status,
		},
	})
}
