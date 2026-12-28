// Copyright (c) 2026 Chaoqun-Guo
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Chaoqun-Guo/ProvidAPT/internal/engine/analyzer"
	mgmt "github.com/Chaoqun-Guo/ProvidAPT/internal/policy/mgmt"
	"github.com/Chaoqun-Guo/ProvidAPT/internal/policy/sigma"
	"github.com/Chaoqun-Guo/ProvidAPT/pkg/api"
	mgmtpb "github.com/Chaoqun-Guo/ProvidAPT/pkg/api/proto/mgmt"
	"github.com/Chaoqun-Guo/ProvidAPT/pkg/audit"
	"github.com/Chaoqun-Guo/ProvidAPT/pkg/backup"
	"github.com/Chaoqun-Guo/ProvidAPT/pkg/certauth"
	"github.com/Chaoqun-Guo/ProvidAPT/pkg/config"
	"github.com/Chaoqun-Guo/ProvidAPT/pkg/logx"
	"gopkg.in/yaml.v3"
)

func startBackupScheduler(cfg *config.Config, run func(api.BackupActionRequest) (api.BackupActionResult, error)) func() {
	if cfg == nil || run == nil || !cfg.Backup.Enabled {
		return func() {}
	}
	interval, err := time.ParseDuration(strings.TrimSpace(cfg.Backup.Interval))
	if err != nil || interval <= 0 {
		logx.System().Warn("automatic backup disabled: invalid interval", "interval", cfg.Backup.Interval, "error", err)
		return func() {}
	}
	stopCh := make(chan struct{})
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		logx.System().Info("automatic backup scheduler started",
			"interval", interval.String(),
			"retain_archives", cfg.Backup.RetainArchives,
			"min_free_bytes", cfg.Backup.MinFreeBytes,
		)
		for {
			select {
			case <-ticker.C:
				if err := ensureBackupDiskFree(cfg.Output.Dir, cfg.Backup.MinFreeBytes); err != nil {
					logx.System().Warn("automatic backup skipped", "error", err)
					continue
				}
				result, err := run(api.BackupActionRequest{
					Action: "create",
					Actor:  "system:auto-backup",
					Role:   api.RoleAdmin,
					Note:   "scheduled backup",
				})
				if err != nil {
					logx.System().Warn("automatic backup failed", "error", err)
					continue
				}
				if cfg.Backup.RetainArchives >= 0 {
					if cleanupErr := backup.CleanupArchives(filepath.Dir(result.BackupPath), cfg.Backup.RetainArchives); cleanupErr != nil {
						logx.System().Warn("automatic backup cleanup failed", "error", cleanupErr)
					}
				}
				logx.System().Info("automatic backup completed", "path", result.BackupPath, "size_bytes", result.SizeBytes)
			case <-stopCh:
				logx.System().Info("automatic backup scheduler stopped")
				return
			}
		}
	}()
	return func() {
		close(stopCh)
	}
}

func startTLSRotationScheduler(cfg *config.Config, checkInterval, renewBefore time.Duration, securityAudit *controlActionAuditStore, auditStore *audit.Store, securitySummaryState *securityState) func() {
	if cfg == nil || !cfg.TLS.Enable || !cfg.TLS.RotationAuto {
		return func() {}
	}
	if strings.TrimSpace(cfg.TLS.CertFile) == "" || strings.TrimSpace(cfg.TLS.KeyFile) == "" || strings.TrimSpace(cfg.TLS.CAFile) == "" {
		logx.System().Warn("automatic TLS rotation disabled: tls cert_file, key_file, and ca_file are required")
		return func() {}
	}
	if checkInterval <= 0 {
		checkInterval = 24 * time.Hour
	}
	if renewBefore <= 0 {
		renewBefore = 30 * 24 * time.Hour
	}
	stopCh := make(chan struct{})
	rotateIfNeeded := func() {
		needed, err := certauth.NeedsRotation(cfg.TLS.CertFile, renewBefore)
		if err != nil {
			message := err.Error()
			securityAudit.record("security_auto_tls_rotation", "system:tls-rotation", api.RoleAdmin, cfg.TLS.CertFile, "scheduled certificate check", "check_failed", message)
			logControlAudit(auditStore, "security", "security_auto_tls_rotation", "system:tls-rotation", api.RoleAdmin, cfg.TLS.CertFile, "scheduled certificate check", "check_failed", message)
			logx.System().Warn("automatic TLS rotation check failed", "error", err)
			return
		}
		if !needed {
			return
		}
		certCfg := &certauth.Config{
			CADir:     filepath.Dir(cfg.TLS.CAFile),
			ServerDir: filepath.Dir(cfg.TLS.CertFile),
		}
		performedAt := time.Now().UTC().Format(time.RFC3339)
		if err := certauth.RotateServerCert(certCfg, cfg.TLS.CertFile, cfg.TLS.KeyFile); err != nil {
			message := err.Error()
			securityAudit.record("security_auto_tls_rotation", "system:tls-rotation", api.RoleAdmin, cfg.TLS.CertFile, "scheduled certificate rotation", "failed", message)
			logControlAudit(auditStore, "security", "security_auto_tls_rotation", "system:tls-rotation", api.RoleAdmin, cfg.TLS.CertFile, "scheduled certificate rotation", "failed", message)
			logx.System().Warn("automatic TLS rotation failed", "error", err)
			return
		}
		message := "server certificate rotated automatically; reload or restart services to use it"
		status := api.SecurityStatus{
			UpdatedAt:      performedAt,
			CertFile:       cfg.TLS.CertFile,
			KeyFile:        cfg.TLS.KeyFile,
			CAFile:         cfg.TLS.CAFile,
			RotationNeeded: false,
			LastStatus:     "rotated",
			LastMessage:    message,
			LastRotatedAt:  performedAt,
			History:        securityAudit.snapshot(),
		}
		securityAudit.record("security_auto_tls_rotation", "system:tls-rotation", api.RoleAdmin, cfg.TLS.CertFile, "scheduled certificate rotation", "rotated", message)
		status.History = securityAudit.snapshot()
		securitySummaryState.update(status)
		logControlAudit(auditStore, "security", "security_auto_tls_rotation", "system:tls-rotation", api.RoleAdmin, cfg.TLS.CertFile, "scheduled certificate rotation", "rotated", message)
		logx.System().Info("automatic TLS rotation completed", "cert_file", cfg.TLS.CertFile, "restart_after_rotation", cfg.TLS.RotationRestartAfter)
	}
	go func() {
		ticker := time.NewTicker(checkInterval)
		defer ticker.Stop()
		logx.System().Info("automatic TLS rotation scheduler started", "interval", checkInterval.String(), "renew_before", renewBefore.String())
		rotateIfNeeded()
		for {
			select {
			case <-ticker.C:
				rotateIfNeeded()
			case <-stopCh:
				logx.System().Info("automatic TLS rotation scheduler stopped")
				return
			}
		}
	}()
	return func() {
		close(stopCh)
	}
}

func ensureBackupDiskFree(path string, minFreeBytes int64) error {
	if minFreeBytes <= 0 {
		return nil
	}
	var stat syscall.Statfs_t
	if err := syscall.Statfs(path, &stat); err != nil {
		return fmt.Errorf("statfs %s: %w", path, err)
	}
	freeBytes := int64(stat.Bavail) * stat.Bsize
	if freeBytes < minFreeBytes {
		return fmt.Errorf("free disk %d below configured minimum %d", freeBytes, minFreeBytes)
	}
	return nil
}

func writeRestoreCutoverPlan(outputDir, restorePath string) (string, error) {
	if !pathWithin(outputDir, restorePath) {
		return "", fmt.Errorf("restore path must stay within output dir")
	}
	planDir := filepath.Join(outputDir, "restore-staging")
	if err := os.MkdirAll(planDir, 0700); err != nil {
		return "", fmt.Errorf("create restore plan dir: %w", err)
	}
	storePath := filepath.Join(outputDir, "store")
	backupPath := storePath + ".pre-restore-" + time.Now().UTC().Format("20060102T150405Z")
	planPath := filepath.Join(planDir, "activate-restore-"+time.Now().UTC().Format("20060102T150405Z")+".sh")
	script := fmt.Sprintf(`#!/usr/bin/env bash
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
  echo "ERROR: run as root" >&2
  exit 1
fi

systemctl stop providapt.service
test -d %q
if [ -e %q ]; then
  mv %q %q
fi
mv %q %q
systemctl start providapt.service
systemctl status providapt.service --no-pager
echo "ProvidAPT restore cutover complete. Previous store: %s"
`, restorePath, storePath, storePath, backupPath, restorePath, storePath, backupPath)
	if err := os.WriteFile(planPath, []byte(script), 0700); err != nil {
		return "", fmt.Errorf("write restore cutover plan: %w", err)
	}
	return planPath, nil
}

func loadAppliedPolicyVersion(path string) (int, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, nil
		}
		return 0, err
	}
	var state appliedPolicyState
	if err := json.Unmarshal(data, &state); err != nil {
		return 0, err
	}
	return state.Version, nil
}

func saveAppliedPolicyVersion(path string, version int, ack, bundleSHA256, bundlePath string) error {
	if version <= 0 {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0750); err != nil {
		return err
	}
	state := appliedPolicyState{
		Version:       version,
		BundleSHA256:  strings.TrimSpace(bundleSHA256),
		BundlePath:    strings.TrimSpace(bundlePath),
		LastAck:       strings.TrimSpace(ack),
		LastApplied:   time.Now().UTC().Format(time.RFC3339),
		SchemaVersion: 1,
	}
	data, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

type appliedPolicyBundleResult struct {
	Path   string
	SHA256 string
}

func resolvePolicyEndpoint(policyEndpoint, telemetryEndpoint string) string {
	if endpoint := strings.TrimSpace(policyEndpoint); endpoint != "" {
		return strings.TrimRight(endpoint, "/")
	}
	endpoint := strings.TrimSpace(telemetryEndpoint)
	if endpoint == "" {
		return ""
	}
	if !strings.Contains(endpoint, "://") {
		endpoint = "http://" + endpoint
	}
	parsed, err := url.Parse(endpoint)
	if err != nil || parsed.Hostname() == "" {
		return ""
	}
	host := parsed.Hostname()
	return "http://" + net.JoinHostPort(host, "8080")
}

func fetchAndApplyPolicyBundle(ctx context.Context, cfg agentPolicyClientConfig, version int, apt *analyzer.Analyzer, ctrl interface {
	ExcludePID(uint32) error
	ExcludeComms([]string) (int, error)
	AddHotPath(string) error
}) (appliedPolicyBundleResult, error) {
	if version <= 0 {
		return appliedPolicyBundleResult{}, fmt.Errorf("invalid policy version %d", version)
	}
	if strings.TrimSpace(cfg.Endpoint) == "" {
		return appliedPolicyBundleResult{}, fmt.Errorf("policy endpoint is not configured")
	}
	endpoint := strings.TrimRight(cfg.Endpoint, "/") + "/api/v1/control/policies/bundle?version=" + url.QueryEscape(strconv.Itoa(version))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return appliedPolicyBundleResult{}, err
	}
	const maxPolicyBundleBytes = 8 * 1024 * 1024
	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return appliedPolicyBundleResult{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return appliedPolicyBundleResult{}, fmt.Errorf("download policy bundle: status=%d body=%s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxPolicyBundleBytes+1))
	if err != nil {
		return appliedPolicyBundleResult{}, err
	}
	if len(data) > maxPolicyBundleBytes {
		return appliedPolicyBundleResult{}, fmt.Errorf("policy bundle exceeds maximum size of %d bytes", maxPolicyBundleBytes)
	}
	sum := sha256.Sum256(data)
	actualSHA := hex.EncodeToString(sum[:])
	expectedSHA := strings.TrimSpace(resp.Header.Get("X-Policy-Bundle-SHA256"))
	if expectedSHA != "" && !strings.EqualFold(expectedSHA, actualSHA) {
		return appliedPolicyBundleResult{}, fmt.Errorf("policy bundle checksum mismatch: expected %s got %s", expectedSHA, actualSHA)
	}
	var bundle agentPolicyBundle
	if err := json.Unmarshal(data, &bundle); err != nil {
		return appliedPolicyBundleResult{}, fmt.Errorf("decode policy bundle: %w", err)
	}
	if bundle.Version != version {
		return appliedPolicyBundleResult{}, fmt.Errorf("policy bundle version mismatch: expected %d got %d", version, bundle.Version)
	}
	if err := applyPolicyBundle(bundle, apt, ctrl); err != nil {
		return appliedPolicyBundleResult{}, err
	}
	if strings.TrimSpace(cfg.BundleDir) == "" {
		return appliedPolicyBundleResult{SHA256: actualSHA}, nil
	}
	if err := os.MkdirAll(cfg.BundleDir, 0750); err != nil {
		return appliedPolicyBundleResult{}, err
	}
	path := filepath.Join(cfg.BundleDir, fmt.Sprintf("policy-v%d.json", version))
	tmp, err := os.CreateTemp(cfg.BundleDir, fmt.Sprintf("policy-v%d-*.json.tmp", version))
	if err != nil {
		return appliedPolicyBundleResult{}, err
	}
	tmpPath := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return appliedPolicyBundleResult{}, err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return appliedPolicyBundleResult{}, err
	}
	if err := os.Chmod(tmpPath, 0600); err != nil {
		_ = os.Remove(tmpPath)
		return appliedPolicyBundleResult{}, err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		return appliedPolicyBundleResult{}, err
	}
	return appliedPolicyBundleResult{Path: path, SHA256: actualSHA}, nil
}

func applyPolicyBundle(bundle agentPolicyBundle, apt *analyzer.Analyzer, ctrl interface {
	ExcludePID(uint32) error
	ExcludeComms([]string) (int, error)
	AddHotPath(string) error
}) error {
	if apt != nil {
		desired := map[string]struct{}{}
		for ruleID, ruleYAML := range bundle.SigmaRules {
			ruleID = strings.TrimSpace(ruleID)
			if ruleID == "" {
				continue
			}
			parsed, err := sigma.ParseRule([]byte(ruleYAML))
			if err != nil {
				return fmt.Errorf("parse sigma rule %s: %w", ruleID, err)
			}
			apt.AddSigmaRule(ruleID, parsed)
			desired[ruleID] = struct{}{}
		}
		for _, existing := range apt.SigmaRuleIDs() {
			if _, ok := desired[existing]; !ok {
				apt.RemoveSigmaRule(existing)
			}
		}
	}
	if ctrl != nil {
		comms := []string{}
		for _, key := range bundle.WhitelistKeys {
			kind, value, ok := strings.Cut(key, ":")
			if !ok || strings.TrimSpace(value) == "" {
				continue
			}
			switch strings.TrimSpace(kind) {
			case "pid":
				pid, err := strconv.ParseUint(strings.TrimSpace(value), 10, 32)
				if err == nil {
					_ = ctrl.ExcludePID(uint32(pid))
				}
			case "comm":
				comms = append(comms, strings.TrimSpace(value))
			case "path":
				_ = ctrl.AddHotPath(strings.TrimSpace(value))
			}
		}
		if len(comms) > 0 {
			if _, err := ctrl.ExcludeComms(comms); err != nil {
				return fmt.Errorf("apply whitelist comms: %w", err)
			}
		}
	}
	for _, source := range bundle.TaintSources {
		_, label, hasLabel := strings.Cut(source, "|")
		if hasLabel && strings.TrimSpace(label) != "" {
			analyzer.AddUntrustedComm(strings.TrimSpace(label))
		}
	}
	return nil
}

func toAPIPolicySummary(revision mgmt.PolicyRevision) api.PolicySummary {
	summary := api.PolicySummary{
		Version:          revision.Version,
		State:            revision.State,
		Notes:            revision.Notes,
		ActiveRules:      revision.ActiveRules,
		SigmaRuleIDs:     append([]string(nil), revision.SigmaRuleIDs...),
		WhitelistCount:   revision.WhitelistCount,
		TaintSourceCount: revision.TaintSourceCount,
		DeploymentStatus: revision.DeploymentStatus,
		TargetGroup:      revision.TargetGroup,
		TargetTag:        revision.TargetTag,
		TargetAgents:     revision.TargetAgents,
		AckedAgents:      revision.AckedAgents,
		PendingAgents:    revision.PendingAgents,
		BundlePath:       revision.BundlePath,
		BundleSHA256:     revision.BundleSHA256,
	}
	if !revision.UpdatedAt.IsZero() {
		summary.UpdatedAt = revision.UpdatedAt.UTC().Format(time.RFC3339)
	}
	if !revision.PublishedAt.IsZero() {
		summary.PublishedAt = revision.PublishedAt.UTC().Format(time.RFC3339)
	}
	return summary
}

func policyUpdateFromAction(req api.PolicyActionRequest) (*mgmtpb.PolicyUpdate, string, error) {
	action := strings.ToLower(strings.TrimSpace(req.Action))
	switch action {
	case "add_sigma", "update_sigma", "remove_sigma":
		ruleID := strings.TrimSpace(req.RuleID)
		if ruleID == "" {
			return nil, "", fmt.Errorf("rule_id is required")
		}
		ruleAction := strings.TrimSuffix(action, "_sigma")
		if ruleAction == "add" || ruleAction == "update" {
			if strings.TrimSpace(req.RuleYAML) == "" {
				return nil, ruleID, fmt.Errorf("rule_yaml is required")
			}
		}
		return &mgmtpb.PolicyUpdate{
			Update: &mgmtpb.PolicyUpdate_Sigma{
				Sigma: &mgmtpb.SigmaRule{
					Action:   ruleAction,
					RuleId:   ruleID,
					RuleYaml: req.RuleYAML,
				},
			},
		}, ruleID, nil
	case "add_whitelist", "remove_whitelist", "clear_whitelist":
		whitelistAction := strings.TrimSuffix(action, "_whitelist")
		target := strings.TrimSpace(req.WhitelistTarget)
		value := strings.TrimSpace(req.WhitelistValue)
		if whitelistAction == "clear" {
			target = "path"
			value = "*"
		} else {
			if target == "" {
				return nil, "", fmt.Errorf("whitelist_target is required")
			}
			if value == "" {
				return nil, target, fmt.Errorf("whitelist_value is required")
			}
		}
		return &mgmtpb.PolicyUpdate{
			Update: &mgmtpb.PolicyUpdate_Whitelist{
				Whitelist: &mgmtpb.WhitelistUpdate{
					Action: whitelistAction,
					Target: target,
					Value:  value,
				},
			},
		}, target + ":" + value, nil
	case "add_taint", "remove_taint":
		prefix := strings.TrimSpace(req.TaintPrefix)
		if prefix == "" {
			return nil, "", fmt.Errorf("taint_prefix is required")
		}
		return &mgmtpb.PolicyUpdate{
			Update: &mgmtpb.PolicyUpdate_TaintSource{
				TaintSource: &mgmtpb.TaintSource{
					Action:   strings.TrimSuffix(action, "_taint"),
					IpPrefix: prefix,
					Label:    strings.TrimSpace(req.TaintLabel),
				},
			},
		}, prefix, nil
	default:
		return nil, "", fmt.Errorf("unsupported policy edit action %q", req.Action)
	}
}

func validateSigmaRuleYAML(ruleYAML string) error {
	trimmed := strings.TrimSpace(ruleYAML)
	if trimmed == "" {
		return fmt.Errorf("rule_yaml is required")
	}
	var doc map[string]interface{}
	if err := yaml.Unmarshal([]byte(trimmed), &doc); err != nil {
		return fmt.Errorf("parse sigma yaml: %w", err)
	}
	for _, key := range []string{"title", "detection"} {
		if _, ok := doc[key]; !ok {
			return fmt.Errorf("sigma rule missing %s", key)
		}
	}
	if detection, ok := doc["detection"].(map[string]interface{}); ok {
		if _, ok := detection["condition"]; !ok {
			return fmt.Errorf("sigma rule detection missing condition")
		}
	}
	return nil
}
