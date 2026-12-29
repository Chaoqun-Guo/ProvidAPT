// Copyright (c) 2026 Chaoqun-Guo
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Chaoqun-Guo/ProvidAPT/internal/engine/analyzer"
	"github.com/Chaoqun-Guo/ProvidAPT/internal/engine/loader"
	"github.com/Chaoqun-Guo/ProvidAPT/internal/engine/pipeline"
	"github.com/Chaoqun-Guo/ProvidAPT/internal/engine/provenance"
	mgmt "github.com/Chaoqun-Guo/ProvidAPT/internal/policy/mgmt"
	"github.com/Chaoqun-Guo/ProvidAPT/internal/version"
	"github.com/Chaoqun-Guo/ProvidAPT/pkg/alertflow"
	"github.com/Chaoqun-Guo/ProvidAPT/pkg/api"
	"github.com/Chaoqun-Guo/ProvidAPT/pkg/audit"
	"github.com/Chaoqun-Guo/ProvidAPT/pkg/backup"
	"github.com/Chaoqun-Guo/ProvidAPT/pkg/certauth"
	"github.com/Chaoqun-Guo/ProvidAPT/pkg/config"
	"github.com/Chaoqun-Guo/ProvidAPT/pkg/controlplaneha"
	"github.com/Chaoqun-Guo/ProvidAPT/pkg/logx"
	"github.com/Chaoqun-Guo/ProvidAPT/pkg/metrics"
	"github.com/Chaoqun-Guo/ProvidAPT/pkg/notify"
	"github.com/Chaoqun-Guo/ProvidAPT/pkg/supportbundle"
	"github.com/Chaoqun-Guo/ProvidAPT/pkg/telemetry"
	"github.com/Chaoqun-Guo/ProvidAPT/pkg/ticketing"
)

type controlPlaneDeps struct {
	cfg             *config.Config
	auditStore      *audit.Store
	bpfLoader       *loader.Loader
	graph           *provenance.Graph
	pipe            *pipeline.Pipeline
	ingestStages    *ingestStages
	apt             *analyzer.Analyzer
	notifyMgr       *notify.Manager
	ticketClient    ticketing.Client
	alertWorkflow   *alertflow.Manager
	apiServer       *api.Server
	mgmtServerRef   **mgmt.Server
	eventsIngested  *uint64
	eventsDropped   *uint64
	pipelineHealthy *bool
	storeHealthy    *bool
	sanityPassed    bool
	startTime       time.Time
}

func registerControlPlane(deps controlPlaneDeps) (func(), string) {
	cfg := deps.cfg
	auditStore := deps.auditStore
	bpfLoader := deps.bpfLoader
	graph := deps.graph
	pipe := deps.pipe
	apt := deps.apt
	notifyMgr := deps.notifyMgr
	ticketClient := deps.ticketClient
	alertWorkflow := deps.alertWorkflow
	apiServer := deps.apiServer
	startTime := deps.startTime
	sanityPassed := deps.sanityPassed

	var cleanups []func()
	addCleanup := func(fn func()) {
		cleanups = append(cleanups, fn)
	}
	cleanup := func() {
		for i := len(cleanups) - 1; i >= 0; i-- {
			cleanups[i]()
		}
	}

	// ── API server with /health and /metrics ────────────
	apiServer.SetAlertLogPath(filepath.Join(cfg.Output.Dir, "alerts.ndjson"))
	deliveryAudit := newDeliveryActionAuditStore(deliveryAuditHistoryLimit)
	policyAudit := newControlActionAuditStore(controlActionHistoryLimit)
	workflowAudit := newControlActionAuditStore(controlActionHistoryLimit)
	fleetAudit := newControlActionAuditStore(controlActionHistoryLimit)
	supportAudit := newControlActionAuditStore(controlActionHistoryLimit)
	backupAudit := newControlActionAuditStore(controlActionHistoryLimit)
	securityAudit := newControlActionAuditStore(controlActionHistoryLimit)
	upgradeAudit := newControlActionAuditStore(controlActionHistoryLimit)
	approvalBook := newPersistentApprovalStore(filepath.Join(cfg.Output.Dir, "compliance", "approvals.json"), controlActionHistoryLimit)
	supportState := &supportBundleState{}
	backupSummaryState := &backupState{}
	securitySummaryState := &securityState{}
	upgradeSummaryState := &upgradeState{}
	complianceSummaryState := &complianceState{}
	apiServer.SetRolePermissions(cfg.API.AuthPermissions)
	apiServer.SetTrustedHeaderAuth(cfg.SSO.TrustedHeaderAuth, cfg.SSO.UserHeader, cfg.SSO.RoleHeader)
	apiServer.SetTrustedTenantHeader(cfg.SSO.TenantHeader)
	apiServer.SetCORSOrigins(cfg.API.CORSOrigins)
	if cfg.API.RateLimitPerSec > 0 {
		apiServer.SetRateLimit(cfg.API.RateLimitPerSec, cfg.API.RateLimitBurst)
	}
	metrics.MustRegister()

	var appliedPolicyVersion atomic.Int64
	appliedPolicyStatePath := filepath.Join(cfg.Output.Dir, "applied-policy-state.json")
	if version, err := loadAppliedPolicyVersion(appliedPolicyStatePath); err == nil && version > 0 {
		appliedPolicyVersion.Store(int64(version))
	} else if err != nil {
		logx.System().Warn("load applied policy state failed", "error", err)
	}

	hostname, err := os.Hostname()
	if err != nil || hostname == "" {
		hostname = "unknown"
	}
	agentID := stableAgentID(hostname)
	systemEnv := collectSystemEnvironment(hostname)

	telemetryInterval, err := time.ParseDuration(cfg.Telemetry.Interval)
	if err != nil || telemetryInterval <= 0 {
		telemetryInterval = 30 * time.Second
	}
	policyClientCfg := agentPolicyClientConfig{
		Endpoint:  resolvePolicyEndpoint(cfg.Policy.Endpoint, cfg.Telemetry.Endpoint),
		BundleDir: cfg.Policy.BundleDir,
		EnableTLS: cfg.Policy.EnableTLS,
		CAFile:    cfg.Policy.CAFile,
	}
	if policyClientCfg.BundleDir == "" {
		policyClientCfg.BundleDir = filepath.Join(cfg.Output.Dir, "applied-policy-bundles")
	}

	buildTelemetrySummary := func() telemetry.Summary {
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		graphStats := graph.Stats()

		status := "DEGRADED"
		if *deps.pipelineHealthy && *deps.storeHealthy {
			status = "HEALTHY"
		}

		summary := telemetry.Summary{
			AgentID:              agentID,
			Hostname:             systemEnv.Hostname,
			OS:                   systemEnv.OS,
			OSVersion:            systemEnv.OSVersion,
			Kernel:               systemEnv.Kernel,
			Architecture:         systemEnv.Architecture,
			CPUCount:             systemEnv.CPUCount,
			Version:              version.String(),
			Status:               status,
			UptimeSeconds:        int64(time.Since(startTime).Seconds()),
			EventsIngested:       *deps.eventsIngested,
			EventsDropped:        *deps.eventsDropped,
			GraphNodes:           graphStats.Nodes,
			GraphEdges:           graphStats.Edges,
			MemoryBytes:          m.Alloc,
			PipelineHealthy:      *deps.pipelineHealthy,
			StoreHealthy:         *deps.storeHealthy,
			AttachmentMode:       bpfLoader.ModeName(),
			AppliedPolicyVersion: int(appliedPolicyVersion.Load()),
			TimestampUnixSec:     time.Now().Unix(),
		}
		alerts := apt.Alerts()
		summary.AlertCount = len(alerts)
		for _, alert := range alerts {
			if alert.Pattern == analyzer.PatMLGraphAnomaly {
				summary.MLAlertCount++
			}
		}
		if len(alerts) > 0 {
			last := alerts[len(alerts)-1]
			summary.LastAlertID = last.AlertNodeID
			summary.LastAlertPattern = string(last.Pattern)
			summary.LastAlertSeverity = last.Severity.String()
			summary.LastAlertHeadline = last.Headline
			summary.LastAlertReason = last.Reason
		}
		return summary
	}

	haHeartbeat := parsePositiveDurationOrDefault(cfg.ControlPlane.Heartbeat, controlplaneha.DefaultHeartbeatInterval)
	haElectionTimeout := parsePositiveDurationOrDefault(cfg.ControlPlane.ElectionTimeout, controlplaneha.DefaultElectionTimeout)
	haStateBackend := strings.TrimSpace(cfg.ControlPlane.StateBackend)
	if haStateBackend == "" {
		haStateBackend = filepath.Join(cfg.Output.Dir, "control-plane-ha.json")
	}
	runtimeDiagnostics := func(reporterStatus telemetry.ReporterStatus) api.RuntimeDiagnostics {
		diag := api.RuntimeDiagnostics{
			Version:                  version.String(),
			APIRest:                  cfg.API.REST,
			APIGRPC:                  cfg.API.GRPC,
			OpenSourceControlPlane:   true,
			TLSEnabled:               cfg.TLS.Enable,
			MTLSEnabled:              cfg.TLS.Enable,
			KernelAttachmentMode:     bpfLoader.ModeName(),
			PolicyEnabled:            cfg.Policy.Enabled,
			PolicyEndpoint:           policyClientCfg.Endpoint,
			PolicyBundleDir:          policyClientCfg.BundleDir,
			AppliedPolicyVersion:     int(appliedPolicyVersion.Load()),
			TelemetryEndpoint:        cfg.Telemetry.Endpoint,
			TelemetryEnabled:         reporterStatus.Enabled,
			TelemetryHealthy:         !reporterStatus.Enabled || reporterStatus.ConsecutiveFailures == 0,
			TelemetryLastError:       reporterStatus.LastError,
			TelemetryLastAck:         reporterStatus.LastAckMessage,
			TelemetryFailures:        reporterStatus.ConsecutiveFailures,
			TelemetryDesiredPolicy:   reporterStatus.DesiredPolicyVersion,
			OnlineMLEnabled:          cfg.Analyzer.OnlineMLEnabled,
			MLModelDir:               cfg.Analyzer.MLModelDir,
			MLThreshold:              cfg.Analyzer.MLThreshold,
			ControlPlaneMode:         cfg.ControlPlane.Mode,
			ControlPlaneRole:         cfg.ControlPlane.Role,
			ControlPlaneStateBackend: redactStateBackend(haStateBackend),
			StorageEncrypted:         cfg.Storage.Encrypt,
			StorageKeyConfigured:     strings.TrimSpace(cfg.Storage.KeyFile) != "",
			OutputDir:                cfg.Output.Dir,
			SupportBundleEnabled:     true,
			IngestStages:             deps.ingestStages.stats(),
		}
		if !reporterStatus.LastAttempt.IsZero() {
			diag.TelemetryLastAttempt = reporterStatus.LastAttempt.UTC().Format(time.RFC3339)
		}
		if !reporterStatus.LastSuccess.IsZero() {
			diag.TelemetryLastSuccess = reporterStatus.LastSuccess.UTC().Format(time.RFC3339)
		}
		return diag
	}
	apiServer.SetRuntimeDiagnostics(runtimeDiagnostics(telemetry.ReporterStatus{
		Enabled: strings.TrimSpace(cfg.Telemetry.Endpoint) != "",
	}))
	haCoordinator := controlplaneha.New(controlplaneha.Config{
		Mode:              cfg.ControlPlane.Mode,
		NodeID:            firstNonEmpty(strings.TrimSpace(cfg.ControlPlane.NodeID), agentID),
		ConfiguredRole:    cfg.ControlPlane.Role,
		ConfiguredLeader:  cfg.ControlPlane.LeaderID,
		Peers:             cfg.ControlPlane.Peers,
		StateBackend:      haStateBackend,
		Address:           cfg.API.REST,
		Version:           version.String(),
		HeartbeatInterval: haHeartbeat,
		ElectionTimeout:   haElectionTimeout,
		Healthy: func() bool {
			return *deps.pipelineHealthy && *deps.storeHealthy
		},
	})
	haCtx, stopHA := context.WithCancel(context.Background())
	addCleanup(func() { stopHA() })
	go haCoordinator.Start(haCtx)
	apiServer.SetHAStatusFunc(func() api.HAStatus {
		haStatus := haCoordinator.Status()
		status := api.HAStatus{
			UpdatedAt:     haStatus.UpdatedAt.UTC().Format(time.RFC3339),
			Mode:          haStatus.Mode,
			NodeID:        haStatus.NodeID,
			Role:          haStatus.Role,
			LeaderID:      haStatus.LeaderID,
			Healthy:       haStatus.Healthy,
			PeerCount:     haStatus.PeerCount,
			Peers:         haStatus.Peers,
			StateBackend:  redactStateBackend(haStatus.StateBackend),
			FailoverReady: haStatus.FailoverReady,
			Message:       haStatus.Message,
		}
		if !haStatus.LastCheckpoint.IsZero() {
			status.LastCheckpoint = haStatus.LastCheckpoint.UTC().Format(time.RFC3339)
		}
		if *deps.mgmtServerRef != nil {
			status.Message = fmt.Sprintf("%s; grpc=%s rest=%s agents=%d", status.Message, cfg.API.GRPC, cfg.API.REST, len((*deps.mgmtServerRef).TelemetryOverview()))
		}
		return status
	})

	telemetryReporter := telemetry.NewReporter(telemetry.ReporterConfig{
		Endpoint:   cfg.Telemetry.Endpoint,
		Interval:   telemetryInterval,
		EnableTLS:  cfg.Telemetry.EnableTLS,
		CertFile:   cfg.Telemetry.CertFile,
		KeyFile:    cfg.Telemetry.KeyFile,
		CAFile:     cfg.Telemetry.CAFile,
		ServerName: cfg.Telemetry.ServerName,
		OnAck: func(status telemetry.ReporterStatus) {
			if status.DesiredPolicyVersion > 0 {
				if !cfg.Policy.Enabled {
					return
				}
				version := int64(status.DesiredPolicyVersion)
				if appliedPolicyVersion.Load() == version {
					return
				}
				applied, err := fetchAndApplyPolicyBundle(context.Background(), policyClientCfg, status.DesiredPolicyVersion, apt, bpfLoader.Ctrl)
				if err != nil {
					logx.System().Warn("apply remote policy bundle failed", "version", status.DesiredPolicyVersion, "error", err)
					return
				}
				appliedPolicyVersion.Store(version)
				if err := saveAppliedPolicyVersion(appliedPolicyStatePath, status.DesiredPolicyVersion, status.LastAckMessage, applied.SHA256, applied.Path); err != nil {
					logx.System().Warn("save applied policy state failed", "error", err)
				}
				logx.System().Info("remote policy bundle applied", "version", status.DesiredPolicyVersion, "sha256", applied.SHA256)
			}
		},
	}, buildTelemetrySummary)
	if err := telemetryReporter.Start(context.Background()); err != nil {
		logx.System().Warn("telemetry reporter start failed", "error", err)
	}
	addCleanup(func() { telemetryReporter.Stop() })

	apiServer.SetHealthFunc(func() api.HealthStatus {
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		reporterStatus := telemetryReporter.Status()
		apiServer.SetRuntimeDiagnostics(runtimeDiagnostics(reporterStatus))
		controlStats := map[string]interface{}{}
		if bpfLoader != nil && bpfLoader.Ctrl != nil {
			controlStats = bpfLoader.Ctrl.Stats()
		}
		pidWhitelistEntries, _ := controlStats["pid_whitelist_entries"].(int)
		taintedProcesses, _ := controlStats["tainted_processes"].(int)
		activeSampleCounters, _ := controlStats["active_sample_counters"].(int)
		hs := api.HealthStatus{
			Status:               healthStatus(*deps.pipelineHealthy, *deps.storeHealthy),
			UptimeSeconds:        int64(time.Since(startTime).Seconds()),
			EbpfCollector:        bpfLoader.RB != nil,
			AttachmentMode:       bpfLoader.ModeName(),
			PipelineHealthy:      *deps.pipelineHealthy,
			StoreHealthy:         *deps.storeHealthy,
			EventsIngested:       *deps.eventsIngested,
			EventsDropped:        *deps.eventsDropped,
			MemoryBytes:          m.Alloc,
			Version:              version.String(),
			PIDWhitelistEntries:  pidWhitelistEntries,
			TaintedProcesses:     taintedProcesses,
			ActiveSampleCounters: activeSampleCounters,
			TelemetryEnabled:     reporterStatus.Enabled,
			TelemetryHealthy:     !reporterStatus.Enabled || reporterStatus.ConsecutiveFailures == 0,
			TelemetryLastError:   reporterStatus.LastError,
			TelemetryLastAck:     reporterStatus.LastAckMessage,
			DesiredPolicyVersion: reporterStatus.DesiredPolicyVersion,
		}
		if !reporterStatus.LastSuccess.IsZero() {
			hs.TelemetryLastSuccess = reporterStatus.LastSuccess.UTC().Format(time.RFC3339)
		}
		if sanityPassed {
			hs.SanityCheck = "pass"
		} else {
			hs.SanityCheck = "fail"
		}
		return hs
	})
	apiServer.SetClusterOverviewFunc(func() api.ClusterOverview {
		local := buildTelemetrySummary()
		agentsByID := map[string]api.ClusterAgent{
			local.AgentID: {
				AgentID:              local.AgentID,
				Hostname:             local.Hostname,
				OS:                   local.OS,
				OSVersion:            local.OSVersion,
				Kernel:               local.Kernel,
				Architecture:         local.Architecture,
				CPUCount:             local.CPUCount,
				Status:               local.Status,
				Version:              local.Version,
				LastReportAt:         time.Now().UTC().Format(time.RFC3339),
				EventsIngested:       local.EventsIngested,
				EventsDropped:        local.EventsDropped,
				GraphNodes:           local.GraphNodes,
				GraphEdges:           local.GraphEdges,
				MemoryBytes:          local.MemoryBytes,
				UptimeSeconds:        local.UptimeSeconds,
				PipelineHealthy:      local.PipelineHealthy,
				StoreHealthy:         local.StoreHealthy,
				AttachmentMode:       local.AttachmentMode,
				AppliedPolicyVersion: local.AppliedPolicyVersion,
				AlertCount:           local.AlertCount,
				MLAlertCount:         local.MLAlertCount,
				LastAlertID:          local.LastAlertID,
				LastAlertPattern:     local.LastAlertPattern,
				LastAlertSeverity:    local.LastAlertSeverity,
				LastAlertHeadline:    local.LastAlertHeadline,
				LastAlertReason:      local.LastAlertReason,
				EnrollmentStatus:     "approved",
			},
		}
		if *deps.mgmtServerRef != nil {
			for _, agent := range (*deps.mgmtServerRef).TelemetryOverview() {
				enrollmentStatus := agent.EnrollmentStatus
				if strings.EqualFold(strings.TrimSpace(agent.AgentID), strings.TrimSpace(local.AgentID)) &&
					(strings.TrimSpace(enrollmentStatus) == "" || strings.EqualFold(strings.TrimSpace(enrollmentStatus), "pending")) {
					enrollmentStatus = "approved"
				}
				agentsByID[agent.AgentID] = api.ClusterAgent{
					AgentID:              agent.AgentID,
					Hostname:             agent.Hostname,
					OS:                   agent.OS,
					OSVersion:            agent.OSVersion,
					Kernel:               agent.Kernel,
					Architecture:         agent.Architecture,
					CPUCount:             agent.CPUCount,
					Group:                agent.Group,
					Tags:                 agent.Tags,
					Status:               agent.Status,
					StatusReason:         agent.StatusReason,
					Version:              agent.Version,
					LastReportAt:         agent.LastReportAt.UTC().Format(time.RFC3339),
					LastReportAge:        agent.LastReportAge,
					EventsIngested:       agent.EventsIngested,
					EventsDropped:        agent.EventsDropped,
					GraphNodes:           agent.GraphNodes,
					GraphEdges:           agent.GraphEdges,
					MemoryBytes:          agent.MemoryBytes,
					UptimeSeconds:        agent.UptimeSeconds,
					PipelineHealthy:      agent.PipelineHealthy,
					StoreHealthy:         agent.StoreHealthy,
					AttachmentMode:       agent.AttachmentMode,
					AppliedPolicyVersion: agent.AppliedPolicyVersion,
					AlertCount:           agent.AlertCount,
					MLAlertCount:         agent.MLAlertCount,
					LastAlertID:          agent.LastAlertID,
					LastAlertPattern:     agent.LastAlertPattern,
					LastAlertSeverity:    agent.LastAlertSeverity,
					LastAlertHeadline:    agent.LastAlertHeadline,
					LastAlertReason:      agent.LastAlertReason,
					EnrollmentStatus:     enrollmentStatus,
					EnrollmentNote:       agent.EnrollmentNote,
					EnrollmentUpdatedAt:  formatTimePtr(agent.EnrollmentUpdatedAt),
					CertFingerprint:      agent.CertFingerprint,
				}
			}
		}

		overview := api.ClusterOverview{
			UpdatedAt: time.Now().UTC().Format(time.RFC3339),
			Agents:    make([]api.ClusterAgent, 0, len(agentsByID)),
		}
		for _, agent := range agentsByID {
			overview.Agents = append(overview.Agents, agent)
			if agent.Status == "HEALTHY" || agent.Status == "healthy" {
				overview.HealthyAgents++
			} else {
				overview.DegradedAgents++
			}
		}
		overview.TotalAgents = len(overview.Agents)
		return overview
	})
	apiServer.SetFleetListFunc(func(group, tag string) api.FleetList {
		fleet := api.FleetList{
			UpdatedAt: time.Now().UTC().Format(time.RFC3339),
			Group:     group,
			Tag:       tag,
			Agents:    []api.ClusterAgent{},
			History:   fleetAudit.snapshot(),
		}
		local := buildTelemetrySummary()
		localAgent := api.ClusterAgent{
			AgentID:              local.AgentID,
			Hostname:             local.Hostname,
			OS:                   local.OS,
			OSVersion:            local.OSVersion,
			Kernel:               local.Kernel,
			Architecture:         local.Architecture,
			CPUCount:             local.CPUCount,
			Status:               local.Status,
			Version:              local.Version,
			LastReportAt:         time.Now().UTC().Format(time.RFC3339),
			EventsIngested:       local.EventsIngested,
			EventsDropped:        local.EventsDropped,
			GraphNodes:           local.GraphNodes,
			GraphEdges:           local.GraphEdges,
			MemoryBytes:          local.MemoryBytes,
			UptimeSeconds:        local.UptimeSeconds,
			PipelineHealthy:      local.PipelineHealthy,
			StoreHealthy:         local.StoreHealthy,
			AttachmentMode:       local.AttachmentMode,
			AppliedPolicyVersion: local.AppliedPolicyVersion,
			AlertCount:           local.AlertCount,
			MLAlertCount:         local.MLAlertCount,
			LastAlertID:          local.LastAlertID,
			LastAlertPattern:     local.LastAlertPattern,
			LastAlertSeverity:    local.LastAlertSeverity,
			LastAlertHeadline:    local.LastAlertHeadline,
			LastAlertReason:      local.LastAlertReason,
			EnrollmentStatus:     "approved",
		}
		includeLocal := group == "" && tag == ""
		if includeLocal {
			fleet.Agents = append(fleet.Agents, localAgent)
		}
		if *deps.mgmtServerRef != nil {
			for _, agent := range (*deps.mgmtServerRef).FleetSnapshot(mgmt.FleetFilter{Group: group, Tag: tag}) {
				if includeLocal && strings.EqualFold(strings.TrimSpace(agent.AgentID), strings.TrimSpace(localAgent.AgentID)) {
					continue
				}
				fleet.Agents = append(fleet.Agents, api.ClusterAgent{
					AgentID:              agent.AgentID,
					Hostname:             agent.Hostname,
					OS:                   agent.OS,
					OSVersion:            agent.OSVersion,
					Kernel:               agent.Kernel,
					Architecture:         agent.Architecture,
					CPUCount:             agent.CPUCount,
					Group:                agent.Group,
					Tags:                 agent.Tags,
					Status:               agent.Status,
					StatusReason:         agent.StatusReason,
					Version:              agent.Version,
					LastReportAt:         agent.LastReportAt.UTC().Format(time.RFC3339),
					LastReportAge:        agent.LastReportAge,
					EventsIngested:       agent.EventsIngested,
					EventsDropped:        agent.EventsDropped,
					GraphNodes:           agent.GraphNodes,
					GraphEdges:           agent.GraphEdges,
					MemoryBytes:          agent.MemoryBytes,
					UptimeSeconds:        agent.UptimeSeconds,
					PipelineHealthy:      agent.PipelineHealthy,
					StoreHealthy:         agent.StoreHealthy,
					AttachmentMode:       agent.AttachmentMode,
					AppliedPolicyVersion: agent.AppliedPolicyVersion,
					AlertCount:           agent.AlertCount,
					MLAlertCount:         agent.MLAlertCount,
					LastAlertID:          agent.LastAlertID,
					LastAlertPattern:     agent.LastAlertPattern,
					LastAlertSeverity:    agent.LastAlertSeverity,
					LastAlertHeadline:    agent.LastAlertHeadline,
					LastAlertReason:      agent.LastAlertReason,
					EnrollmentStatus:     agent.EnrollmentStatus,
					EnrollmentNote:       agent.EnrollmentNote,
					EnrollmentUpdatedAt:  formatTimePtr(agent.EnrollmentUpdatedAt),
					CertFingerprint:      agent.CertFingerprint,
				})
			}
		}
		return fleet
	})
	apiServer.SetFleetUpdateFunc(func(update api.FleetUpdate) error {
		if *deps.mgmtServerRef == nil {
			err := fmt.Errorf("mgmt server not available")
			fleetAudit.record("fleet_update", update.Actor, update.Role, update.AgentID, update.Note, "failed", err.Error())
			logControlAudit(auditStore, "fleet", "fleet_update", update.Actor, update.Role, update.AgentID, update.Note, "failed", err.Error())
			return err
		}
		action := strings.ToLower(strings.TrimSpace(update.Action))
		if action == "" {
			action = "metadata"
		}
		if action == "approve" || action == "approved" || action == "quarantine" || action == "quarantined" || action == "revoke" || action == "revoked" {
			status := update.Status
			if status == "" {
				status = action
			}
			if err := (*deps.mgmtServerRef).SetAgentEnrollment(update.AgentID, status, update.Note); err != nil {
				fleetAudit.record("fleet_"+action, update.Actor, update.Role, update.AgentID, update.Note, "failed", err.Error())
				logControlAudit(auditStore, "fleet", "fleet_"+action, update.Actor, update.Role, update.AgentID, update.Note, "failed", err.Error())
				return err
			}
			message := fmt.Sprintf("agent enrollment status updated: %s", status)
			fleetAudit.record("fleet_"+action, update.Actor, update.Role, update.AgentID, update.Note, "updated", message)
			logControlAudit(auditStore, "fleet", "fleet_"+action, update.Actor, update.Role, update.AgentID, update.Note, "updated", message)
			return nil
		}
		(*deps.mgmtServerRef).UpsertAgentMetadata(update.AgentID, update.Group, update.Tags)
		message := fmt.Sprintf("fleet metadata updated: group=%s tags=%s", strings.TrimSpace(update.Group), strings.Join(update.Tags, ","))
		fleetAudit.record(
			"fleet_update",
			update.Actor,
			update.Role,
			update.AgentID,
			update.Note,
			"updated",
			message,
		)
		logControlAudit(auditStore, "fleet", "fleet_update", update.Actor, update.Role, update.AgentID, update.Note, "updated", message)
		return nil
	})
	apiServer.SetSupportBundleFunc(func() api.SupportBundleSummary {
		summary := supportState.snapshot()
		summary.History = supportAudit.snapshot()
		return summary
	})
	apiServer.SetSupportBundleDownloadFunc(func(actor, role string) (api.SupportBundleDownload, error) {
		summary := supportState.snapshot()
		if strings.TrimSpace(summary.LastArchivePath) == "" {
			return api.SupportBundleDownload{}, fmt.Errorf("support bundle archive not available")
		}
		supportAudit.record("support_bundle_download", actor, role, summary.LastArchivePath, "", "downloaded", "support bundle archive downloaded")
		if auditStore != nil {
			_ = auditStore.Log(audit.Entry{
				Category: audit.CatAdmin,
				Severity: "INFO",
				Message:  "Support bundle archive downloaded",
				Source:   "supportbundle",
				Details: map[string]interface{}{
					"archive_path": summary.LastArchivePath,
					"actor":        actor,
					"role":         role,
				},
			})
		}
		return api.SupportBundleDownload{
			Path:     summary.LastArchivePath,
			FileName: filepath.Base(summary.LastArchivePath),
		}, nil
	})
	apiServer.SetSupportBundleActionFunc(func(req api.SupportBundleActionRequest) (api.SupportBundleActionResult, error) {
		reason := strings.TrimSpace(req.Reason)
		if reason == "" {
			reason = "manual support bundle export"
		}
		if note := strings.TrimSpace(req.Note); note != "" {
			reason = reason + " | note: " + note
		}
		bundleRoot := filepath.Join(cfg.Output.Dir, "support-bundle")
		bundlePath, err := supportbundle.CaptureTo(bundleRoot, reason)
		performedAt := time.Now().UTC().Format(time.RFC3339)
		if err != nil {
			supportAudit.record("support_bundle_export", req.Actor, req.Role, "", req.Note, "failed", err.Error())
			supportState.update("", reason, req.Actor, req.Role, "failed", performedAt, supportAudit.snapshot())
			if auditStore != nil {
				_ = auditStore.Log(audit.Entry{
					Category: audit.CatAdmin,
					Severity: "WARNING",
					Message:  "Support bundle export failed",
					Source:   "supportbundle",
					Details: map[string]interface{}{
						"actor":  req.Actor,
						"role":   req.Role,
						"note":   req.Note,
						"reason": reason,
						"error":  err.Error(),
					},
				})
			}
			return api.SupportBundleActionResult{
				Status:      "failed",
				Message:     err.Error(),
				Reason:      reason,
				PerformedAt: performedAt,
			}, err
		}
		archivePath, archiveErr := supportbundle.CreateArchive(bundlePath, supportbundle.ArchiveOptions{RedactSensitive: cfg.SupportBundle.RedactArchives})
		status := "archived"
		message := "support bundle exported and archived"
		if archiveErr != nil {
			status = "created_partial"
			message = "support bundle exported, archive creation failed: " + archiveErr.Error()
		}
		supportAudit.record("support_bundle_export", req.Actor, req.Role, bundlePath, req.Note, status, message)
		supportState.update(bundlePath, reason, req.Actor, req.Role, status, performedAt, supportAudit.snapshot())
		if auditStore != nil {
			severity := "INFO"
			if archiveErr != nil {
				severity = "WARNING"
			}
			_ = auditStore.Log(audit.Entry{
				Category: audit.CatAdmin,
				Severity: severity,
				Message:  "Support bundle exported",
				Source:   "supportbundle",
				Details: map[string]interface{}{
					"bundle_path":   bundlePath,
					"archive_path":  archivePath,
					"actor":         req.Actor,
					"role":          req.Role,
					"note":          req.Note,
					"reason":        reason,
					"redacted":      cfg.SupportBundle.RedactArchives,
					"archive_state": status,
				},
			})
		}
		if archiveErr == nil {
			supportState.updateArchive(archivePath, performedAt, true)
			if cleanupErr := supportbundle.CleanupArchives(bundleRoot, cfg.SupportBundle.RetainArchives); cleanupErr != nil {
				supportAudit.record("support_bundle_cleanup", req.Actor, req.Role, bundleRoot, req.Note, "failed", cleanupErr.Error())
				if auditStore != nil {
					_ = auditStore.Log(audit.Entry{
						Category: audit.CatAdmin,
						Severity: "WARNING",
						Message:  "Support bundle cleanup failed",
						Source:   "supportbundle",
						Details: map[string]interface{}{
							"root":   bundleRoot,
							"actor":  req.Actor,
							"role":   req.Role,
							"error":  cleanupErr.Error(),
							"retain": cfg.SupportBundle.RetainArchives,
						},
					})
				}
			}
		} else {
			supportState.updateArchive("", "", false)
		}
		downloadURL := ""
		if archiveErr == nil {
			downloadURL = "/api/v1/control/support/download"
		}
		return api.SupportBundleActionResult{
			Status:      status,
			Message:     message,
			BundlePath:  bundlePath,
			ArchivePath: archivePath,
			DownloadURL: downloadURL,
			Redacted:    archiveErr == nil,
			Reason:      reason,
			PerformedAt: performedAt,
		}, nil
	})
	apiServer.SetBackupFunc(func() api.BackupSummary {
		summary := backupSummaryState.snapshot()
		summary.History = backupAudit.snapshot()
		return summary
	})
	apiServer.SetBackupDownloadFunc(func(actor, role string) (api.BackupDownload, error) {
		summary := backupSummaryState.snapshot()
		if strings.TrimSpace(summary.LastBackupPath) == "" {
			return api.BackupDownload{}, fmt.Errorf("backup archive not available")
		}
		backupAudit.record("backup_download", actor, role, summary.LastBackupPath, "", "downloaded", "backup archive downloaded")
		logControlAudit(auditStore, "backup", "backup_download", actor, role, summary.LastBackupPath, "", "downloaded", "backup archive downloaded")
		return api.BackupDownload{
			Path:     summary.LastBackupPath,
			FileName: filepath.Base(summary.LastBackupPath),
		}, nil
	})
	runBackupAction := func(req api.BackupActionRequest) (api.BackupActionResult, error) {
		action := strings.ToLower(strings.TrimSpace(req.Action))
		if action == "" {
			action = "create"
		}
		performedAt := time.Now().UTC().Format(time.RFC3339)
		backupRoot := filepath.Join(cfg.Output.Dir, "backups")
		restoreRoot := filepath.Join(cfg.Output.Dir, "restore-staging")

		switch action {
		case "create", "backup":
			if err := os.MkdirAll(backupRoot, 0700); err != nil {
				backupAudit.record("backup_create", req.Actor, req.Role, backupRoot, req.Note, "failed", err.Error())
				logControlAudit(auditStore, "backup", "backup_create", req.Actor, req.Role, backupRoot, req.Note, "failed", err.Error())
				return api.BackupActionResult{Status: "failed", Action: action, Message: err.Error(), PerformedAt: performedAt}, err
			}
			backupPath := strings.TrimSpace(req.BackupPath)
			if backupPath == "" {
				backupPath = filepath.Join(backupRoot, "providapt-backup-"+time.Now().UTC().Format("20060102T150405Z")+".tar.gz")
			}
			if !pathWithin(cfg.Output.Dir, backupPath) {
				err := fmt.Errorf("backup_path must stay within output dir")
				backupAudit.record("backup_create", req.Actor, req.Role, backupPath, req.Note, "failed", err.Error())
				logControlAudit(auditStore, "backup", "backup_create", req.Actor, req.Role, backupPath, req.Note, "failed", err.Error())
				return api.BackupActionResult{Status: "failed", Action: action, BackupPath: backupPath, Message: err.Error(), PerformedAt: performedAt}, err
			}
			meta, err := pipe.CreateCheckpointBackup(backupPath)
			if err != nil {
				backupAudit.record("backup_create", req.Actor, req.Role, backupPath, req.Note, "failed", err.Error())
				backupSummaryState.update(api.BackupSummary{
					LastBackupPath: backupPath,
					LastAction:     action,
					LastActor:      req.Actor,
					LastRole:       req.Role,
					LastStatus:     "failed",
					LastMessage:    err.Error(),
					LastBackupAt:   performedAt,
					History:        backupAudit.snapshot(),
				})
				logControlAudit(auditStore, "backup", "backup_create", req.Actor, req.Role, backupPath, req.Note, "failed", err.Error())
				return api.BackupActionResult{Status: "failed", Action: action, BackupPath: backupPath, Message: err.Error(), PerformedAt: performedAt}, err
			}
			message := "checkpoint backup created"
			backupAudit.record("backup_create", req.Actor, req.Role, meta.Path, req.Note, "created", message)
			backupSummaryState.update(api.BackupSummary{
				LastBackupPath: meta.Path,
				LastAction:     action,
				LastActor:      req.Actor,
				LastRole:       req.Role,
				LastStatus:     "created",
				LastMessage:    message,
				LastBackupAt:   performedAt,
				SizeBytes:      meta.SizeBytes,
				DownloadURL:    "/api/v1/control/backup/download",
				History:        backupAudit.snapshot(),
			})
			logControlAudit(auditStore, "backup", "backup_create", req.Actor, req.Role, meta.Path, req.Note, "created", message)
			return api.BackupActionResult{
				Status:      "created",
				Message:     message,
				Action:      action,
				BackupPath:  meta.Path,
				DownloadURL: "/api/v1/control/backup/download",
				SizeBytes:   meta.SizeBytes,
				PerformedAt: performedAt,
			}, nil
		case "restore", "restore_staging", "validate_restore":
			backupPath := strings.TrimSpace(req.BackupPath)
			if backupPath == "" {
				backupPath = backupSummaryState.snapshot().LastBackupPath
			}
			if backupPath == "" {
				err := fmt.Errorf("backup_path is required for restore staging")
				backupAudit.record("backup_restore_staging", req.Actor, req.Role, "", req.Note, "failed", err.Error())
				logControlAudit(auditStore, "backup", "backup_restore_staging", req.Actor, req.Role, "", req.Note, "failed", err.Error())
				return api.BackupActionResult{Status: "failed", Action: action, Message: err.Error(), PerformedAt: performedAt}, err
			}
			targetDir := strings.TrimSpace(req.TargetDir)
			if targetDir == "" {
				targetDir = filepath.Join(restoreRoot, "restore-"+time.Now().UTC().Format("20060102T150405Z"))
			}
			if !pathWithin(cfg.Output.Dir, targetDir) {
				err := fmt.Errorf("target_dir must stay within output dir")
				backupAudit.record("backup_restore_staging", req.Actor, req.Role, backupPath, req.Note, "failed", err.Error())
				logControlAudit(auditStore, "backup", "backup_restore_staging", req.Actor, req.Role, backupPath, req.Note, "failed", err.Error())
				return api.BackupActionResult{Status: "failed", Action: action, BackupPath: backupPath, RestorePath: targetDir, Message: err.Error(), PerformedAt: performedAt}, err
			}
			if err := backup.RestoreCheckpoint(backupPath, targetDir); err != nil {
				backupAudit.record("backup_restore_staging", req.Actor, req.Role, backupPath, req.Note, "failed", err.Error())
				logControlAudit(auditStore, "backup", "backup_restore_staging", req.Actor, req.Role, backupPath, req.Note, "failed", err.Error())
				return api.BackupActionResult{Status: "failed", Action: action, BackupPath: backupPath, RestorePath: targetDir, Message: err.Error(), PerformedAt: performedAt}, err
			}
			message := "backup restored to staging directory"
			current := backupSummaryState.snapshot()
			current.LastRestorePath = targetDir
			current.LastAction = action
			current.LastActor = req.Actor
			current.LastRole = req.Role
			current.LastStatus = "restored_staging"
			current.LastMessage = message
			current.LastRestoreAt = performedAt
			backupAudit.record("backup_restore_staging", req.Actor, req.Role, backupPath, req.Note, "restored_staging", message)
			current.History = backupAudit.snapshot()
			backupSummaryState.update(current)
			logControlAudit(auditStore, "backup", "backup_restore_staging", req.Actor, req.Role, backupPath, req.Note, "restored_staging", message)
			return api.BackupActionResult{
				Status:      "restored_staging",
				Message:     message,
				Action:      action,
				BackupPath:  backupPath,
				RestorePath: targetDir,
				PerformedAt: performedAt,
			}, nil
		case "prepare_cutover", "restore_cutover_plan":
			current := backupSummaryState.snapshot()
			if approvalRequired(cfg, "backup.prepare_cutover") && !approvalBook.consumeApproved("backup.prepare_cutover", req.Actor) {
				err := fmt.Errorf("backup.prepare_cutover requires approval")
				backupAudit.record("backup_prepare_cutover", req.Actor, req.Role, "", req.Note, "failed", err.Error())
				logControlAudit(auditStore, "backup", "backup_prepare_cutover", req.Actor, req.Role, "", req.Note, "failed", err.Error())
				return api.BackupActionResult{Status: "failed", Action: action, Message: err.Error(), PerformedAt: performedAt}, err
			}
			if strings.TrimSpace(current.LastRestorePath) == "" {
				err := fmt.Errorf("restore staging path is required before preparing cutover")
				backupAudit.record("backup_prepare_cutover", req.Actor, req.Role, "", req.Note, "failed", err.Error())
				logControlAudit(auditStore, "backup", "backup_prepare_cutover", req.Actor, req.Role, "", req.Note, "failed", err.Error())
				return api.BackupActionResult{Status: "failed", Action: action, Message: err.Error(), PerformedAt: performedAt}, err
			}
			planPath, err := writeRestoreCutoverPlan(cfg.Output.Dir, current.LastRestorePath)
			if err != nil {
				backupAudit.record("backup_prepare_cutover", req.Actor, req.Role, current.LastRestorePath, req.Note, "failed", err.Error())
				logControlAudit(auditStore, "backup", "backup_prepare_cutover", req.Actor, req.Role, current.LastRestorePath, req.Note, "failed", err.Error())
				return api.BackupActionResult{Status: "failed", Action: action, RestorePath: current.LastRestorePath, Message: err.Error(), PerformedAt: performedAt}, err
			}
			message := "restore cutover plan generated; stop ProvidAPT before executing"
			current.LastAction = action
			current.LastActor = req.Actor
			current.LastRole = req.Role
			current.LastStatus = "cutover_ready"
			current.LastMessage = message + ": " + planPath
			backupAudit.record("backup_prepare_cutover", req.Actor, req.Role, planPath, req.Note, "cutover_ready", message)
			current.History = backupAudit.snapshot()
			backupSummaryState.update(current)
			logControlAudit(auditStore, "backup", "backup_prepare_cutover", req.Actor, req.Role, planPath, req.Note, "cutover_ready", message)
			return api.BackupActionResult{
				Status:      "cutover_ready",
				Message:     current.LastMessage,
				Action:      action,
				BackupPath:  current.LastBackupPath,
				RestorePath: current.LastRestorePath,
				PerformedAt: performedAt,
			}, nil
		default:
			return api.BackupActionResult{Status: "failed", Action: action, Message: "unsupported backup action", PerformedAt: performedAt}, fmt.Errorf("unsupported backup action %q", action)
		}
	}
	apiServer.SetBackupActionFunc(runBackupAction)
	backupSchedulerStop := startBackupScheduler(cfg, runBackupAction)
	addCleanup(func() { backupSchedulerStop() })
	tlsRenewBefore := parsePositiveDurationOrDefault(cfg.TLS.RotationRenewBefore, 30*24*time.Hour)
	tlsRotationCheck := parsePositiveDurationOrDefault(cfg.TLS.RotationCheck, 24*time.Hour)
	apiServer.SetSecurityStatusFunc(func() api.SecurityStatus {
		summary := securitySummaryState.snapshot()
		summary.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
		summary.CertFile = cfg.TLS.CertFile
		summary.KeyFile = cfg.TLS.KeyFile
		summary.CAFile = cfg.TLS.CAFile
		if strings.TrimSpace(cfg.TLS.CertFile) != "" {
			needed, err := certauth.NeedsRotation(cfg.TLS.CertFile, tlsRenewBefore)
			summary.RotationNeeded = needed
			if err != nil && summary.LastMessage == "" {
				summary.LastStatus = "check_failed"
				summary.LastMessage = err.Error()
			}
		}
		summary.History = securityAudit.snapshot()
		return summary
	})
	apiServer.SetSecurityActionFunc(func(req api.SecurityActionRequest) (api.SecurityActionResult, error) {
		action := strings.ToLower(strings.TrimSpace(req.Action))
		if action == "" {
			action = "check_rotation"
		}
		performedAt := time.Now().UTC().Format(time.RFC3339)
		switch action {
		case "check_rotation":
			status := securitySummaryState.snapshot()
			status.UpdatedAt = performedAt
			status.CertFile = cfg.TLS.CertFile
			status.KeyFile = cfg.TLS.KeyFile
			status.CAFile = cfg.TLS.CAFile
			needed, err := certauth.NeedsRotation(cfg.TLS.CertFile, tlsRenewBefore)
			status.RotationNeeded = needed
			status.LastStatus = "checked"
			status.LastMessage = "certificate rotation checked"
			if err != nil {
				status.LastStatus = "check_failed"
				status.LastMessage = err.Error()
			}
			securityAudit.record("security_check_rotation", req.Actor, req.Role, cfg.TLS.CertFile, req.Note, status.LastStatus, status.LastMessage)
			status.History = securityAudit.snapshot()
			securitySummaryState.update(status)
			logControlAudit(auditStore, "security", "security_check_rotation", req.Actor, req.Role, cfg.TLS.CertFile, req.Note, status.LastStatus, status.LastMessage)
			if err != nil {
				return api.SecurityActionResult{Status: status.LastStatus, Message: status.LastMessage, Action: action, CertFile: cfg.TLS.CertFile, PerformedAt: performedAt}, err
			}
			return api.SecurityActionResult{Status: status.LastStatus, Message: status.LastMessage, Action: action, CertFile: cfg.TLS.CertFile, PerformedAt: performedAt}, nil
		case "rotate_server_cert":
			if strings.TrimSpace(cfg.TLS.CertFile) == "" || strings.TrimSpace(cfg.TLS.KeyFile) == "" || strings.TrimSpace(cfg.TLS.CAFile) == "" {
				err := fmt.Errorf("tls cert_file, key_file, and ca_file are required")
				securityAudit.record("security_rotate_server_cert", req.Actor, req.Role, cfg.TLS.CertFile, req.Note, "failed", err.Error())
				logControlAudit(auditStore, "security", "security_rotate_server_cert", req.Actor, req.Role, cfg.TLS.CertFile, req.Note, "failed", err.Error())
				return api.SecurityActionResult{Status: "failed", Message: err.Error(), Action: action, PerformedAt: performedAt}, err
			}
			certCfg := &certauth.Config{
				CADir:     filepath.Dir(cfg.TLS.CAFile),
				ServerDir: filepath.Dir(cfg.TLS.CertFile),
			}
			if err := certauth.RotateServerCert(certCfg, cfg.TLS.CertFile, cfg.TLS.KeyFile); err != nil {
				securityAudit.record("security_rotate_server_cert", req.Actor, req.Role, cfg.TLS.CertFile, req.Note, "failed", err.Error())
				logControlAudit(auditStore, "security", "security_rotate_server_cert", req.Actor, req.Role, cfg.TLS.CertFile, req.Note, "failed", err.Error())
				return api.SecurityActionResult{Status: "failed", Message: err.Error(), Action: action, CertFile: cfg.TLS.CertFile, PerformedAt: performedAt}, err
			}
			message := "server certificate rotated; reload or restart services to use it"
			status := api.SecurityStatus{
				UpdatedAt:      performedAt,
				CertFile:       cfg.TLS.CertFile,
				KeyFile:        cfg.TLS.KeyFile,
				CAFile:         cfg.TLS.CAFile,
				RotationNeeded: false,
				LastStatus:     "rotated",
				LastMessage:    message,
				LastRotatedAt:  performedAt,
			}
			securityAudit.record("security_rotate_server_cert", req.Actor, req.Role, cfg.TLS.CertFile, req.Note, "rotated", message)
			status.History = securityAudit.snapshot()
			securitySummaryState.update(status)
			logControlAudit(auditStore, "security", "security_rotate_server_cert", req.Actor, req.Role, cfg.TLS.CertFile, req.Note, "rotated", message)
			return api.SecurityActionResult{Status: "rotated", Message: message, Action: action, CertFile: cfg.TLS.CertFile, PerformedAt: performedAt}, nil
		default:
			err := fmt.Errorf("unsupported security action %q", action)
			securityAudit.record("security_action", req.Actor, req.Role, "", req.Note, "failed", err.Error())
			logControlAudit(auditStore, "security", "security_action", req.Actor, req.Role, "", req.Note, "failed", err.Error())
			return api.SecurityActionResult{Status: "failed", Message: err.Error(), Action: action, PerformedAt: performedAt}, err
		}
	})
	tlsRotationStop := startTLSRotationScheduler(cfg, tlsRotationCheck, tlsRenewBefore, securityAudit, auditStore, securitySummaryState)
	addCleanup(func() { tlsRotationStop() })
	apiServer.SetAuditQueryFunc(func(category, source string, limit int) api.AuditFeed {
		feed := api.AuditFeed{
			UpdatedAt: time.Now().UTC().Format(time.RFC3339),
			Category:  strings.TrimSpace(category),
			Source:    strings.TrimSpace(source),
			Entries:   []api.AuditEntry{},
		}
		if auditStore == nil {
			return feed
		}
		var cat audit.Category
		switch strings.ToLower(strings.TrimSpace(category)) {
		case string(audit.CatAdmin):
			cat = audit.CatAdmin
		case string(audit.CatSecurity):
			cat = audit.CatSecurity
		case string(audit.CatIntegrity):
			cat = audit.CatIntegrity
		case string(audit.CatSystem):
			cat = audit.CatSystem
		}
		entries, err := auditStore.Query(cat, time.Time{}, limit)
		if err != nil {
			return feed
		}
		for _, entry := range entries {
			if source != "" && !strings.EqualFold(strings.TrimSpace(entry.Source), strings.TrimSpace(source)) {
				continue
			}
			feed.Entries = append(feed.Entries, api.AuditEntry{
				ID:        entry.ID,
				Timestamp: entry.Timestamp.UTC().Format(time.RFC3339),
				Category:  string(entry.Category),
				Severity:  entry.Severity,
				Message:   entry.Message,
				Source:    entry.Source,
				Details:   entry.Details,
			})
		}
		return feed
	})
	complianceEntries := func(limit int) []audit.Entry {
		if auditStore == nil {
			return nil
		}
		if limit <= 0 {
			limit = cfg.Compliance.MaxAuditEntries
		}
		if limit <= 0 {
			limit = 10000
		}
		entries, err := auditStore.Query("", time.Time{}, limit)
		if err != nil {
			return nil
		}
		return entries
	}
	complianceReportDir := func() string {
		if dir := strings.TrimSpace(cfg.Compliance.ReportDir); dir != "" {
			return dir
		}
		return filepath.Join(cfg.Output.Dir, "compliance")
	}
	siemOutboxPath := func() string {
		if dir := strings.TrimSpace(cfg.SIEM.OutboxDir); dir != "" {
			return filepath.Join(dir, "siem-events.ndjson")
		}
		return filepath.Join(cfg.Output.Dir, "siem-outbox", "siem-events.ndjson")
	}
	buildComplianceStatus := func() api.ComplianceStatus {
		entries := complianceEntries(cfg.Compliance.MaxAuditEntries)
		now := time.Now().UTC()
		status := complianceSummaryState.snapshot()
		status.UpdatedAt = now.Format(time.RFC3339)
		status.RetentionDays = cfg.Compliance.RetentionDays
		status.MaxAuditEntries = cfg.Compliance.MaxAuditEntries
		status.AuditEntries = len(entries)
		if cfg.Compliance.RetentionDays > 0 {
			status.OldestAllowedAt = now.Add(-time.Duration(cfg.Compliance.RetentionDays) * 24 * time.Hour).Format(time.RFC3339)
		}
		for i, entry := range entries {
			if i == 0 || entry.Timestamp.Before(parseTimeOrZero(status.AuditOldestAt)) {
				status.AuditOldestAt = entry.Timestamp.UTC().Format(time.RFC3339)
			}
			if i == 0 || entry.Timestamp.After(parseTimeOrZero(status.AuditNewestAt)) {
				status.AuditNewestAt = entry.Timestamp.UTC().Format(time.RFC3339)
			}
		}
		status.SIEM.Enabled = cfg.SIEM.Enabled
		status.SIEM.Provider = firstNonEmpty(strings.TrimSpace(cfg.SIEM.Provider), "generic")
		status.SIEM.Endpoint = strings.TrimSpace(cfg.SIEM.Endpoint)
		status.SIEM.Format = firstNonEmpty(strings.TrimSpace(cfg.SIEM.Format), "json")
		status.SIEM.MinSeverity = firstNonEmpty(strings.TrimSpace(cfg.SIEM.MinSeverity), "INFO")
		status.SIEM.OutboxPath = siemOutboxPath()
		status.Approvals = approvalBook.status(cfg.Compliance.RequireApprovals, cfg.Compliance.ApprovalActions, cfg.Compliance.ApprovalTTL)
		status.RecommendedActions = complianceRecommendations(status)
		status.ReadinessScore, status.ReadinessGrade = complianceReadiness(status)
		complianceSummaryState.update(status)
		return status
	}
	apiServer.SetComplianceStatusFunc(buildComplianceStatus)
	apiServer.SetComplianceActionFunc(func(req api.ComplianceActionRequest) (api.ComplianceActionResult, error) {
		action := strings.ToLower(strings.TrimSpace(req.Action))
		if action == "" {
			action = "status"
		}
		performedAt := time.Now().UTC().Format(time.RFC3339)
		status := buildComplianceStatus()
		result := api.ComplianceActionResult{Status: "completed", PerformedAt: performedAt}
		switch action {
		case "status":
			result.Message = "compliance status refreshed"
		case "export_audit":
			entries := complianceEntries(cfg.Compliance.MaxAuditEntries)
			path, err := exportAuditEvidence(complianceReportDir(), entries, firstNonEmpty(strings.TrimSpace(req.Format), "csv"))
			if err != nil {
				logControlAudit(auditStore, "compliance", action, req.Actor, req.Role, "", req.Note, "failed", err.Error())
				return api.ComplianceActionResult{Status: "failed", Message: err.Error(), PerformedAt: performedAt}, err
			}
			status.LastExportPath = path
			result.Path = path
			result.Message = "audit evidence exported"
		case "generate_report":
			reportFormat := strings.ToLower(strings.TrimSpace(req.Format))
			var reportPath string
			var artifacts map[string]string
			var err error
			switch reportFormat {
			case "bundle":
				artifacts, err = writeComplianceReportBundle(complianceReportDir(), status)
				reportPath = firstNonEmpty(artifacts["html"], artifacts["json"])
			case "html":
				reportPath, err = writeComplianceHTMLReport(complianceReportDir(), status)
			default:
				reportPath, err = writeComplianceReport(complianceReportDir(), status)
			}
			if err != nil {
				logControlAudit(auditStore, "compliance", action, req.Actor, req.Role, "", req.Note, "failed", err.Error())
				return api.ComplianceActionResult{Status: "failed", Message: err.Error(), PerformedAt: performedAt}, err
			}
			status.LastReportPath = reportPath
			result.Path = reportPath
			result.Artifacts = artifacts
			if reportFormat == "bundle" {
				result.Message = "compliance report bundle generated"
			} else {
				result.Message = "compliance report generated"
			}
		case "test_siem":
			siemStatus, err := writeSIEMTestEvent(cfg, siemOutboxPath(), req.Actor, req.Note)
			status.SIEM = siemStatus
			result.SIEM = &siemStatus
			if err != nil {
				logControlAudit(auditStore, "compliance", action, req.Actor, req.Role, "", req.Note, "failed", err.Error())
				return api.ComplianceActionResult{Status: "failed", Message: err.Error(), SIEM: &siemStatus, PerformedAt: performedAt}, err
			}
			result.Message = "SIEM test event queued"
		case "apply_retention":
			retention, err := applyAuditRetention(auditStore, cfg, complianceSummaryState)
			if err != nil {
				logControlAudit(auditStore, "compliance", action, req.Actor, req.Role, "", req.Note, "failed", err.Error())
				return api.ComplianceActionResult{Status: "failed", Message: err.Error(), PerformedAt: performedAt}, err
			}
			status = complianceSummaryState.snapshot()
			result.Path = retention.ArchivePath
			result.Message = fmt.Sprintf("audit retention applied; archived %d entrie(s)", retention.Archived)
		case "request_approval":
			approval := approvalBook.request(req.Target, "", req.Actor, req.Note, approvalTTL(cfg))
			status.Approvals = approvalBook.status(cfg.Compliance.RequireApprovals, cfg.Compliance.ApprovalActions, cfg.Compliance.ApprovalTTL)
			result.Approval = &approval
			result.Message = "approval requested"
		case "approve":
			approval, ok := approvalBook.resolve(req.ApprovalID, "approved", req.Actor, req.Note)
			if !ok {
				err := fmt.Errorf("approval_id not found")
				return api.ComplianceActionResult{Status: "failed", Message: err.Error(), PerformedAt: performedAt}, err
			}
			status.Approvals = approvalBook.status(cfg.Compliance.RequireApprovals, cfg.Compliance.ApprovalActions, cfg.Compliance.ApprovalTTL)
			result.Approval = &approval
			result.Message = "approval granted"
		case "reject":
			approval, ok := approvalBook.resolve(req.ApprovalID, "rejected", req.Actor, req.Note)
			if !ok {
				err := fmt.Errorf("approval_id not found")
				return api.ComplianceActionResult{Status: "failed", Message: err.Error(), PerformedAt: performedAt}, err
			}
			status.Approvals = approvalBook.status(cfg.Compliance.RequireApprovals, cfg.Compliance.ApprovalActions, cfg.Compliance.ApprovalTTL)
			result.Approval = &approval
			result.Message = "approval rejected"
		default:
			err := fmt.Errorf("unsupported compliance action: %s", req.Action)
			logControlAudit(auditStore, "compliance", action, req.Actor, req.Role, "", req.Note, "failed", err.Error())
			return api.ComplianceActionResult{Status: "failed", Message: err.Error(), PerformedAt: performedAt}, err
		}
		status.LastActionStatus = result.Status
		status.LastActionMessage = result.Message
		complianceSummaryState.update(status)
		logControlAudit(auditStore, "compliance", action, req.Actor, req.Role, result.Path, req.Note, result.Status, result.Message)
		return result, nil
	})
	siemForwarderStop := startSIEMForwarder(cfg, siemOutboxPath(), complianceSummaryState)
	addCleanup(func() { siemForwarderStop() })
	auditRetentionStop := startAuditRetentionScheduler(cfg, auditStore, complianceSummaryState)
	addCleanup(func() { auditRetentionStop() })
	complianceReportStop := startComplianceReportScheduler(cfg, complianceReportDir, buildComplianceStatus, complianceSummaryState)
	addCleanup(func() { complianceReportStop() })
	apiServer.SetUpgradeReadinessFunc(func() api.UpgradeReadiness {
		cached := upgradeSummaryState.snapshot()
		summary := inspectUpgradePackage(
			firstNonEmpty(strings.TrimSpace(cached.PackagePath), strings.TrimSpace(cfg.Upgrade.PackagePath)),
			firstNonEmpty(strings.TrimSpace(cached.ExpectedSHA256), strings.TrimSpace(cfg.Upgrade.ExpectedSHA256)),
			firstNonEmpty(strings.TrimSpace(cached.SignaturePath), strings.TrimSpace(cfg.Upgrade.SignaturePath)),
			strings.TrimSpace(cfg.Upgrade.SigningKey),
			strings.TrimSpace(cfg.Upgrade.PublicKeyPath),
			firstNonEmpty(strings.TrimSpace(cached.RollbackPlan), strings.TrimSpace(cfg.Upgrade.RollbackPlan)),
		)
		summary.ManifestURL = firstNonEmpty(strings.TrimSpace(cached.ManifestURL), strings.TrimSpace(cfg.Upgrade.ManifestURL))
		summary.DownloadURL = firstNonEmpty(strings.TrimSpace(cached.DownloadURL), strings.TrimSpace(cfg.Upgrade.DownloadURL))
		summary.ApplyCommand = firstNonEmpty(strings.TrimSpace(cached.ApplyCommand), strings.TrimSpace(cfg.Upgrade.ApplyCommand))
		summary.RollbackCommand = firstNonEmpty(strings.TrimSpace(cached.RollbackCommand), strings.TrimSpace(cfg.Upgrade.RollbackCommand))
		summary.CanaryPercent = cfg.Upgrade.CanaryPercent
		summary.LastAction = cached.LastAction
		summary.LastActor = cached.LastActor
		summary.LastActionAt = cached.LastActionAt
		summary.LastNote = cached.LastNote
		summary.LastVerifiedAt = cached.LastVerifiedAt
		summary.AppliedAt = cached.AppliedAt
		summary.RolledBackAt = cached.RolledBackAt
		summary.History = upgradeAudit.snapshot()
		upgradeSummaryState.update(summary)
		return summary
	})
	apiServer.SetUpgradeActionFunc(func(req api.UpgradeActionRequest) (api.UpgradeActionResult, error) {
		action := strings.ToLower(strings.TrimSpace(req.Action))
		if action == "" {
			action = "check"
		}
		if action != "check" && action != "record" && action != "discover" && action != "preflight" && action != "download" && action != "apply" && action != "rollback" {
			err := fmt.Errorf("unsupported upgrade action: %s", req.Action)
			upgradeAudit.record("upgrade_action", req.Actor, req.Role, version.String(), req.Note, "failed", err.Error())
			return api.UpgradeActionResult{
				Status:      "failed",
				Message:     err.Error(),
				PerformedAt: time.Now().UTC().Format(time.RFC3339),
			}, err
		}
		if action == "preflight" && approvalRequired(cfg, "upgrade.preflight") && !approvalBook.consumeApproved("upgrade.preflight", req.Actor) {
			err := fmt.Errorf("upgrade.preflight requires approval")
			upgradeAudit.record("upgrade_"+action, req.Actor, req.Role, version.String(), req.Note, "failed", err.Error())
			return api.UpgradeActionResult{Status: "failed", Message: err.Error(), PerformedAt: time.Now().UTC().Format(time.RFC3339)}, err
		}
		if action == "apply" && approvalRequired(cfg, "upgrade.apply") && !approvalBook.consumeApproved("upgrade.apply", req.Actor) {
			err := fmt.Errorf("upgrade.apply requires approval")
			upgradeAudit.record("upgrade_"+action, req.Actor, req.Role, version.String(), req.Note, "failed", err.Error())
			return api.UpgradeActionResult{Status: "failed", Message: err.Error(), PerformedAt: time.Now().UTC().Format(time.RFC3339)}, err
		}
		if action == "rollback" && approvalRequired(cfg, "upgrade.rollback") && !approvalBook.consumeApproved("upgrade.rollback", req.Actor) {
			err := fmt.Errorf("upgrade.rollback requires approval")
			upgradeAudit.record("upgrade_"+action, req.Actor, req.Role, version.String(), req.Note, "failed", err.Error())
			return api.UpgradeActionResult{Status: "failed", Message: err.Error(), PerformedAt: time.Now().UTC().Format(time.RFC3339)}, err
		}
		cached := upgradeSummaryState.snapshot()
		manifestURL := firstNonEmpty(strings.TrimSpace(req.ManifestURL), strings.TrimSpace(cached.ManifestURL), strings.TrimSpace(cfg.Upgrade.ManifestURL))
		downloadURL := firstNonEmpty(strings.TrimSpace(req.DownloadURL), strings.TrimSpace(cached.DownloadURL), strings.TrimSpace(cfg.Upgrade.DownloadURL))
		packagePath := firstNonEmpty(strings.TrimSpace(cfg.Upgrade.PackagePath), strings.TrimSpace(cached.PackagePath), strings.TrimSpace(req.PackagePath))
		expectedSHA256 := firstNonEmpty(strings.TrimSpace(req.ExpectedSHA256), strings.TrimSpace(cached.ExpectedSHA256), strings.TrimSpace(cfg.Upgrade.ExpectedSHA256))
		signaturePath := firstNonEmpty(strings.TrimSpace(cfg.Upgrade.SignaturePath), strings.TrimSpace(cached.SignaturePath), strings.TrimSpace(req.SignaturePath))
		rollbackPlan := firstNonEmpty(strings.TrimSpace(req.RollbackPlan), strings.TrimSpace(cached.RollbackPlan), strings.TrimSpace(cfg.Upgrade.RollbackPlan))
		performedAt := time.Now().UTC().Format(time.RFC3339)
		message := "upgrade readiness check recorded"
		status := "recorded"
		if action == "discover" || (downloadURL == "" && manifestURL != "") {
			manifest, err := fetchUpgradeManifest(manifestURL)
			if err != nil {
				upgradeAudit.record("upgrade_"+action, req.Actor, req.Role, version.String(), req.Note, "failed", err.Error())
				return api.UpgradeActionResult{
					Status:      "failed",
					Message:     err.Error(),
					ManifestURL: manifestURL,
					PerformedAt: performedAt,
				}, err
			}
			downloadURL = firstNonEmpty(downloadURL, strings.TrimSpace(manifest.DownloadURL))
			expectedSHA256 = firstNonEmpty(expectedSHA256, strings.TrimSpace(manifest.ExpectedSHA256))
			if signaturePath == "" && strings.TrimSpace(manifest.SignatureURL) != "" && packagePath != "" {
				signaturePath = packagePath + ".sig"
			}
			if strings.TrimSpace(manifest.Version) != "" {
				message = "upgrade manifest discovered: " + strings.TrimSpace(manifest.Version)
			} else {
				message = "upgrade manifest discovered"
			}
			status = "discovered"
		}
		if action == "download" || action == "preflight" || action == "apply" {
			if downloadURL != "" && packagePath != "" {
				if err := downloadToPath(downloadURL, packagePath); err != nil {
					return api.UpgradeActionResult{
						Status:      "failed",
						Message:     err.Error(),
						DownloadURL: downloadURL,
						PerformedAt: performedAt,
					}, err
				}
				if signaturePath == "" && packagePath != "" {
					signaturePath = packagePath + ".sig"
				}
				if (strings.TrimSpace(cfg.Upgrade.PublicKeyPath) != "" || strings.TrimSpace(cfg.Upgrade.SigningKey) != "") && signaturePath != "" {
					if err := downloadToPath(downloadURL+".sig", signaturePath); err != nil {
						return api.UpgradeActionResult{
							Status:      "failed",
							Message:     fmt.Sprintf("download upgrade signature: %v", err),
							DownloadURL: downloadURL + ".sig",
							PerformedAt: performedAt,
						}, err
					}
				}
			}
		}
		summary := inspectUpgradePackage(packagePath, expectedSHA256, signaturePath, strings.TrimSpace(cfg.Upgrade.SigningKey), strings.TrimSpace(cfg.Upgrade.PublicKeyPath), rollbackPlan)
		summary.AppliedAt = cached.AppliedAt
		summary.RolledBackAt = cached.RolledBackAt
		switch action {
		case "record":
			message = "upgrade plan note recorded"
		case "discover":
			message = firstNonEmpty(message, "upgrade manifest discovered")
			status = "discovered"
		case "download":
			message = "upgrade artifact downloaded"
			status = "downloaded"
		case "preflight":
			summary.LastVerifiedAt = performedAt
			if summary.PreflightReady {
				message = "upgrade preflight passed"
				status = "ready"
			} else {
				status = "failed"
				if summary.LastError != "" {
					message = summary.LastError
				} else if !summary.RollbackReady {
					message = "rollback plan not configured"
				} else {
					message = "upgrade preflight failed"
				}
			}
		case "apply":
			summary.LastVerifiedAt = performedAt
			if !summary.PreflightReady {
				status = "failed"
				if summary.LastError != "" {
					message = summary.LastError
				} else if !summary.RollbackReady {
					message = "rollback plan not configured"
				} else {
					message = "upgrade preflight failed"
				}
			} else if strings.TrimSpace(cfg.Upgrade.ApplyCommand) == "" {
				status = "failed"
				message = "upgrade.apply_command not configured"
			} else if output, err := runUpgradeCommand(cfg.Upgrade.ApplyCommand, packagePath, rollbackPlan); err != nil {
				status = "failed"
				message = strings.TrimSpace(output)
				if message == "" {
					message = err.Error()
				}
			} else {
				status = "applied"
				summary.AppliedAt = performedAt
				message = firstNonEmpty(strings.TrimSpace(output), "upgrade applied")
			}
		case "rollback":
			if strings.TrimSpace(cfg.Upgrade.RollbackCommand) == "" {
				status = "failed"
				message = "upgrade.rollback_command not configured"
			} else if output, err := runUpgradeCommand(cfg.Upgrade.RollbackCommand, packagePath, rollbackPlan); err != nil {
				status = "failed"
				message = strings.TrimSpace(output)
				if message == "" {
					message = err.Error()
				}
			} else {
				status = "rolled_back"
				summary.RolledBackAt = performedAt
				message = firstNonEmpty(strings.TrimSpace(output), "upgrade rolled back")
			}
		default:
			summary.LastVerifiedAt = performedAt
			requireSignature := strings.TrimSpace(cfg.Upgrade.PublicKeyPath) != "" || strings.TrimSpace(cfg.Upgrade.SigningKey) != ""
			if !summary.PackagePresent || !summary.PackageVerified || (requireSignature && !summary.SignatureVerified) || (summary.SignaturePresent && !summary.SignatureVerified) || summary.LastError != "" {
				status = "failed"
				if summary.LastError != "" {
					message = summary.LastError
				} else if requireSignature && !summary.SignaturePresent {
					message = "upgrade signature required but missing"
				}
			} else {
				if summary.SignaturePresent {
					message = "upgrade package and signature verified"
				} else {
					message = "upgrade package verified"
				}
			}
		}
		upgradeAudit.record("upgrade_"+action, req.Actor, req.Role, version.String(), req.Note, status, message)
		if auditStore != nil {
			severity := "INFO"
			if status == "failed" {
				severity = "WARNING"
			}
			_ = auditStore.Log(audit.Entry{
				Category: audit.CatAdmin,
				Severity: severity,
				Message:  message,
				Source:   "upgrade",
				Details: map[string]interface{}{
					"action":          action,
					"actor":           req.Actor,
					"role":            req.Role,
					"note":            req.Note,
					"current_version": version.String(),
					"manifest_url":    manifestURL,
					"package_path":    packagePath,
					"expected_sha256": expectedSHA256,
					"package_sha256":  summary.PackageSHA256,
					"signature_path":  signaturePath,
					"signature_ok":    summary.SignatureVerified,
					"rollback_plan":   rollbackPlan,
					"canary_percent":  cfg.Upgrade.CanaryPercent,
				},
			})
		}
		summary.UpdatedAt = performedAt
		summary.CurrentVersion = version.String()
		summary.GuidePath = "docs/developer/testing.md"
		summary.PackagePath = packagePath
		summary.ManifestURL = manifestURL
		summary.DownloadURL = downloadURL
		summary.ExpectedSHA256 = expectedSHA256
		summary.SignaturePath = signaturePath
		summary.RollbackPlan = rollbackPlan
		summary.ApplyCommand = strings.TrimSpace(cfg.Upgrade.ApplyCommand)
		summary.RollbackCommand = strings.TrimSpace(cfg.Upgrade.RollbackCommand)
		summary.CanaryPercent = cfg.Upgrade.CanaryPercent
		summary.LastAction = action
		summary.LastActor = req.Actor
		summary.LastActionAt = performedAt
		summary.LastNote = req.Note
		summary.History = upgradeAudit.snapshot()
		upgradeSummaryState.update(summary)
		return api.UpgradeActionResult{
			Status:            status,
			Message:           message,
			ManifestURL:       summary.ManifestURL,
			PackagePath:       summary.PackagePath,
			DownloadURL:       summary.DownloadURL,
			PackageSHA256:     summary.PackageSHA256,
			PackageVerified:   summary.PackageVerified,
			SignaturePath:     summary.SignaturePath,
			SignatureVerified: summary.SignatureVerified,
			PreflightReady:    summary.PreflightReady,
			PerformedAt:       performedAt,
		}, nil
	})
	apiServer.SetPolicyCenterFunc(func() api.PolicyCenter {
		if *deps.mgmtServerRef == nil {
			rules := 0
			ruleIDs := []string{}
			if apt != nil {
				ruleIDs = apt.SigmaRuleIDs()
				rules = len(ruleIDs)
			}
			now := time.Now().UTC().Format(time.RFC3339)
			base := api.PolicySummary{
				Version:          1,
				State:            "published",
				UpdatedAt:        now,
				PublishedAt:      now,
				ActiveRules:      rules,
				SigmaRuleIDs:     ruleIDs,
				DeploymentStatus: "local_applied",
			}
			draft := base
			draft.State = "draft"
			return api.PolicyCenter{
				UpdatedAt: now,
				Current:   base,
				Draft:     draft,
				History:   []api.PolicySummary{base},
				Actions:   policyAudit.snapshot(),
			}
		}
		snapshot := (*deps.mgmtServerRef).PolicyCenter()
		center := api.PolicyCenter{
			UpdatedAt: snapshot.UpdatedAt.UTC().Format(time.RFC3339),
			Current:   toAPIPolicySummary(snapshot.Current),
			Draft:     toAPIPolicySummary(snapshot.Draft),
			History:   make([]api.PolicySummary, 0, len(snapshot.History)),
			Actions:   policyAudit.snapshot(),
		}
		for _, item := range snapshot.History {
			center.History = append(center.History, toAPIPolicySummary(item))
		}
		return center
	})
	apiServer.SetPolicyActionFunc(func(req api.PolicyActionRequest) (api.PolicySummary, error) {
		if *deps.mgmtServerRef == nil {
			err := fmt.Errorf("mgmt server not available")
			policyAudit.record(req.Action, req.Actor, req.Role, "", req.Notes, "failed", err.Error())
			logControlAudit(auditStore, "policy", req.Action, req.Actor, req.Role, "", req.Notes, "failed", err.Error())
			return api.PolicySummary{}, err
		}
		switch strings.ToLower(strings.TrimSpace(req.Action)) {
		case "validate_sigma", "dry_run_sigma":
			ruleID := strings.TrimSpace(req.RuleID)
			if ruleID == "" {
				ruleID = "inline"
			}
			if err := validateSigmaRuleYAML(req.RuleYAML); err != nil {
				policyAudit.record(req.Action, req.Actor, req.Role, ruleID, req.Notes, "failed", err.Error())
				logControlAudit(auditStore, "policy", req.Action, req.Actor, req.Role, ruleID, req.Notes, "failed", err.Error())
				return api.PolicySummary{}, err
			}
			summary := toAPIPolicySummary((*deps.mgmtServerRef).PolicyCenter().Draft)
			summary.State = "validated"
			summary.Notes = "sigma rule dry-run passed; draft unchanged"
			policyAudit.record(req.Action, req.Actor, req.Role, ruleID, req.Notes, "validated", summary.Notes)
			logControlAudit(auditStore, "policy", req.Action, req.Actor, req.Role, ruleID, req.Notes, "validated", summary.Notes)
			return summary, nil
		case "publish":
			if approvalRequired(cfg, "policy.publish") && !approvalBook.consumeApproved("policy.publish", req.Actor) {
				err := fmt.Errorf("policy.publish requires approval")
				policyAudit.record(req.Action, req.Actor, req.Role, "", req.Notes, "failed", err.Error())
				logControlAudit(auditStore, "policy", req.Action, req.Actor, req.Role, "", req.Notes, "failed", err.Error())
				return api.PolicySummary{}, err
			}
			summary := toAPIPolicySummary((*deps.mgmtServerRef).PublishPolicyFor(req.Notes, mgmt.FleetFilter{Group: req.TargetGroup, Tag: req.TargetTag}))
			target := fmt.Sprintf("v%d", summary.Version)
			message := fmt.Sprintf("policy published with deployment status %s", summary.DeploymentStatus)
			policyAudit.record(req.Action, req.Actor, req.Role, target, req.Notes, "published", message)
			logControlAudit(auditStore, "policy", req.Action, req.Actor, req.Role, target, req.Notes, "published", message)
			return summary, nil
		case "rollback":
			if approvalRequired(cfg, "policy.rollback") && !approvalBook.consumeApproved("policy.rollback", req.Actor) {
				err := fmt.Errorf("policy.rollback requires approval")
				policyAudit.record(req.Action, req.Actor, req.Role, fmt.Sprintf("v%d", req.TargetVersion), req.Notes, "failed", err.Error())
				logControlAudit(auditStore, "policy", req.Action, req.Actor, req.Role, fmt.Sprintf("v%d", req.TargetVersion), req.Notes, "failed", err.Error())
				return api.PolicySummary{}, err
			}
			revision, err := (*deps.mgmtServerRef).RollbackPolicyFor(req.TargetVersion, req.Notes, mgmt.FleetFilter{Group: req.TargetGroup, Tag: req.TargetTag})
			if err != nil {
				policyAudit.record(req.Action, req.Actor, req.Role, fmt.Sprintf("v%d", req.TargetVersion), req.Notes, "failed", err.Error())
				logControlAudit(auditStore, "policy", req.Action, req.Actor, req.Role, fmt.Sprintf("v%d", req.TargetVersion), req.Notes, "failed", err.Error())
				return api.PolicySummary{}, err
			}
			summary := toAPIPolicySummary(revision)
			target := fmt.Sprintf("v%d", summary.Version)
			message := fmt.Sprintf("policy rolled back from v%d with deployment status %s", req.TargetVersion, summary.DeploymentStatus)
			policyAudit.record(req.Action, req.Actor, req.Role, target, req.Notes, "rolled_back", message)
			logControlAudit(auditStore, "policy", req.Action, req.Actor, req.Role, target, req.Notes, "rolled_back", message)
			return summary, nil
		case "add_sigma", "update_sigma", "remove_sigma", "add_whitelist", "remove_whitelist", "clear_whitelist", "add_taint", "remove_taint":
			update, target, err := policyUpdateFromAction(req)
			if err != nil {
				policyAudit.record(req.Action, req.Actor, req.Role, target, req.Notes, "failed", err.Error())
				logControlAudit(auditStore, "policy", req.Action, req.Actor, req.Role, target, req.Notes, "failed", err.Error())
				return api.PolicySummary{}, err
			}
			ack, err := (*deps.mgmtServerRef).UpdatePolicy(context.Background(), update)
			if err != nil {
				policyAudit.record(req.Action, req.Actor, req.Role, target, req.Notes, "failed", err.Error())
				logControlAudit(auditStore, "policy", req.Action, req.Actor, req.Role, target, req.Notes, "failed", err.Error())
				return api.PolicySummary{}, err
			}
			if !ack.Success {
				err := fmt.Errorf("%s", strings.TrimSpace(ack.Message))
				if err.Error() == "" {
					err = fmt.Errorf("policy update rejected")
				}
				policyAudit.record(req.Action, req.Actor, req.Role, target, req.Notes, "failed", err.Error())
				logControlAudit(auditStore, "policy", req.Action, req.Actor, req.Role, target, req.Notes, "failed", err.Error())
				return api.PolicySummary{}, err
			}
			summary := toAPIPolicySummary((*deps.mgmtServerRef).PolicyCenter().Draft)
			status := "draft_updated"
			message := strings.TrimSpace(ack.Message)
			if message == "" {
				message = "policy draft updated"
			}
			policyAudit.record(req.Action, req.Actor, req.Role, target, req.Notes, status, message)
			logControlAudit(auditStore, "policy", req.Action, req.Actor, req.Role, target, req.Notes, status, message)
			return summary, nil
		default:
			err := fmt.Errorf("unknown policy action %q", req.Action)
			policyAudit.record(req.Action, req.Actor, req.Role, "", req.Notes, "failed", err.Error())
			logControlAudit(auditStore, "policy", req.Action, req.Actor, req.Role, "", req.Notes, "failed", err.Error())
			return api.PolicySummary{}, err
		}
	})
	apiServer.SetPolicyBundleDownloadFunc(func(requestedVersion int, actor, role string) (api.PolicyBundleDownload, error) {
		if *deps.mgmtServerRef == nil {
			err := fmt.Errorf("mgmt server not available")
			policyAudit.record("policy_bundle_download", actor, role, "", "", "failed", err.Error())
			logControlAudit(auditStore, "policy", "policy_bundle_download", actor, role, "", "", "failed", err.Error())
			return api.PolicyBundleDownload{}, err
		}
		snapshot := (*deps.mgmtServerRef).PolicyCenter()
		selected := snapshot.Current
		if requestedVersion > 0 {
			found := false
			if snapshot.Current.Version == requestedVersion {
				selected = snapshot.Current
				found = true
			} else {
				for _, item := range snapshot.History {
					if item.Version == requestedVersion {
						selected = item
						found = true
						break
					}
				}
			}
			if !found {
				err := fmt.Errorf("policy version %d not found", requestedVersion)
				policyAudit.record("policy_bundle_download", actor, role, fmt.Sprintf("v%d", requestedVersion), "", "failed", err.Error())
				logControlAudit(auditStore, "policy", "policy_bundle_download", actor, role, fmt.Sprintf("v%d", requestedVersion), "", "failed", err.Error())
				return api.PolicyBundleDownload{}, err
			}
		}
		if strings.TrimSpace(selected.BundlePath) == "" {
			err := fmt.Errorf("policy version %d has no bundle artifact", selected.Version)
			policyAudit.record("policy_bundle_download", actor, role, fmt.Sprintf("v%d", selected.Version), "", "failed", err.Error())
			logControlAudit(auditStore, "policy", "policy_bundle_download", actor, role, fmt.Sprintf("v%d", selected.Version), "", "failed", err.Error())
			return api.PolicyBundleDownload{}, err
		}
		if _, err := os.Stat(selected.BundlePath); err != nil {
			wrapped := fmt.Errorf("policy bundle unavailable: %w", err)
			policyAudit.record("policy_bundle_download", actor, role, fmt.Sprintf("v%d", selected.Version), "", "failed", wrapped.Error())
			logControlAudit(auditStore, "policy", "policy_bundle_download", actor, role, fmt.Sprintf("v%d", selected.Version), "", "failed", wrapped.Error())
			return api.PolicyBundleDownload{}, wrapped
		}
		target := fmt.Sprintf("v%d", selected.Version)
		message := "policy bundle downloaded"
		policyAudit.record("policy_bundle_download", actor, role, target, selected.BundleSHA256, "downloaded", message)
		logControlAudit(auditStore, "policy", "policy_bundle_download", actor, role, target, selected.BundleSHA256, "downloaded", message)
		return api.PolicyBundleDownload{
			Path:     selected.BundlePath,
			FileName: fmt.Sprintf("providapt-policy-v%d.json", selected.Version),
			SHA256:   selected.BundleSHA256,
			Version:  selected.Version,
		}, nil
	})
	apiServer.SetAlertWorkflowFunc(func(status, assignee string) api.AlertWorkflow {
		snapshot := alertWorkflow.Snapshot(status, assignee)
		items := make([]api.AlertWorkflowItem, 0, len(snapshot.Alerts))
		for _, item := range snapshot.Alerts {
			items = append(items, toAPIAlertWorkflowItem(item))
		}
		remoteOpen := 0
		if *deps.mgmtServerRef != nil && strings.TrimSpace(assignee) == "" && (strings.TrimSpace(status) == "" || strings.EqualFold(strings.TrimSpace(status), "open")) {
			for _, agent := range (*deps.mgmtServerRef).TelemetryOverview() {
				if agent.AgentID == agentID || strings.TrimSpace(agent.LastAlertPattern) == "" {
					continue
				}
				count := agent.AlertCount
				if count < 1 {
					count = 1
				}
				remoteOpen++
				items = append(items, api.AlertWorkflowItem{
					ID:       "agent:" + agent.AgentID + ":" + firstNonEmpty(agent.LastAlertID, agent.LastAlertPattern),
					Severity: firstNonEmpty(agent.LastAlertSeverity, "MEDIUM"),
					Pattern:  agent.LastAlertPattern,
					Headline: firstNonEmpty(agent.LastAlertHeadline, "remote agent alert"),
					Reason:   agent.LastAlertReason,
					Source:   "agent:" + agent.AgentID,
					Status:   "open",
					Count:    count,
					LastSeen: formatTimePtr(agent.LastReportAt),
					Details: map[string]string{
						"agent_id":       agent.AgentID,
						"hostname":       agent.Hostname,
						"ml_alert_count": strconv.Itoa(agent.MLAlertCount),
					},
				})
			}
		}
		return api.AlertWorkflow{
			UpdatedAt: snapshot.UpdatedAt,
			Summary: api.AlertWorkflowSummary{
				Total:      snapshot.Summary.Total + remoteOpen,
				Open:       snapshot.Summary.Open + remoteOpen,
				Assigned:   snapshot.Summary.Assigned,
				Suppressed: snapshot.Summary.Suppressed,
				Closed:     snapshot.Summary.Closed,
			},
			Alerts:  items,
			History: workflowAudit.snapshot(),
		}
	})
	apiServer.SetAlertWorkflowActionFunc(func(req api.AlertWorkflowActionRequest) (api.AlertWorkflowItem, error) {
		updated, err := alertWorkflow.Update(alertflow.UpdateRequest{
			Action:         req.Action,
			AlertID:        req.AlertID,
			Assignee:       req.Assignee,
			Duration:       req.Duration,
			Note:           req.Note,
			Classification: req.Classification,
		})
		if err != nil {
			workflowAudit.record(req.Action, req.Actor, req.Role, req.AlertID, req.Note, "failed", err.Error())
			return api.AlertWorkflowItem{}, err
		}
		workflowAudit.record(req.Action, req.Actor, req.Role, updated.ID, req.Note, string(updated.Status), alertWorkflowAuditMessage(updated, req.Action))
		return toAPIAlertWorkflowItem(updated), nil
	})
	apiServer.SetNotifyDeliveryFunc(func() api.NotifyDeliveryCenter {
		snapshot := notifyMgrSnapshot(notifyMgr)
		recent := make([]api.NotifyDeliveryRecord, 0, len(snapshot.Recent))
		for _, item := range snapshot.Recent {
			recent = append(recent, toAPINotifyDeliveryRecord(item))
		}
		deadLetters := make([]api.NotifyDeliveryRecord, 0, len(snapshot.DeadLetters))
		for _, item := range snapshot.DeadLetters {
			deadLetters = append(deadLetters, toAPINotifyDeliveryRecord(item))
		}
		return api.NotifyDeliveryCenter{
			UpdatedAt: snapshot.UpdatedAt,
			Summary: api.NotifyDeliverySummary{
				Delivered:  snapshot.Summary.Delivered,
				Retrying:   snapshot.Summary.Retrying,
				DeadLetter: snapshot.Summary.DeadLetter,
			},
			Recent:      recent,
			DeadLetters: deadLetters,
			History:     deliveryAudit.snapshot(),
		}
	})
	apiServer.SetNotifyDeliveryActionFunc(func(req api.NotifyDeliveryActionRequest) (api.NotifyDeliveryActionResult, error) {
		action := strings.ToLower(strings.TrimSpace(req.Action))
		var out api.NotifyDeliveryActionResult
		var err error
		switch action {
		case "replay":
			if notifyMgr == nil {
				err = fmt.Errorf("notify manager not available")
				break
			}
			deadLetterBeforeReplay, _ := notifyMgr.DeadLetterRecord(strings.TrimSpace(req.DeliveryID))
			result, err := notifyMgr.ReplayDeadLetter(strings.TrimSpace(req.DeliveryID))
			record := toAPINotifyDeliveryRecord(result.Record)
			out = api.NotifyDeliveryActionResult{
				Status:      "replayed",
				Message:     "dead letter replayed successfully",
				Record:      &record,
				PerformedAt: result.UpdatedAt,
			}
			if err != nil {
				out.Status = "replay_failed"
				out.Message = err.Error()
			} else if ticketClient != nil {
				if deadLetterBeforeReplay.Ticket != nil {
					commentErr := syncTicketComment(ticketClient, ticketing.Issue{
						Provider: deadLetterBeforeReplay.Ticket.Provider,
						Key:      deadLetterBeforeReplay.Ticket.Key,
						URL:      deadLetterBeforeReplay.Ticket.URL,
					}, replayCommentFromResult(req, result.Record))
					if commentErr != nil {
						out.Message += "; ticket comment sync failed: " + commentErr.Error()
					}
				}
			}
		case "replay_all":
			if notifyMgr == nil {
				err = fmt.Errorf("notify manager not available")
				break
			}
			batch := notifyMgr.ReplayAllDeadLetters()
			records := make([]api.NotifyDeliveryRecord, 0, len(batch.Records))
			for _, item := range batch.Records {
				records = append(records, toAPINotifyDeliveryRecord(item))
			}
			status := "replayed_batch"
			message := fmt.Sprintf("replayed %d dead letter(s)", batch.Succeeded)
			if batch.Failed > 0 {
				status = "replay_batch_partial"
				message = fmt.Sprintf("replayed %d dead letter(s), %d failed", batch.Succeeded, batch.Failed)
			}
			out = api.NotifyDeliveryActionResult{
				Status:      status,
				Message:     message,
				Records:     records,
				Processed:   batch.Processed,
				Succeeded:   batch.Succeeded,
				Failed:      batch.Failed,
				PerformedAt: batch.UpdatedAt,
			}
		case "create_ticket":
			if notifyMgr == nil {
				err = fmt.Errorf("notify manager not available")
				break
			}
			if ticketClient == nil {
				err = fmt.Errorf("ticketing client not configured")
				break
			}
			record, ok := notifyMgr.DeadLetterRecord(strings.TrimSpace(req.DeliveryID))
			if !ok {
				err = fmt.Errorf("dead letter %q not found", req.DeliveryID)
				break
			}
			out, err = createTicketForDelivery(req, notifyMgr, ticketClient, record)
		case "create_ticket_all":
			if notifyMgr == nil {
				err = fmt.Errorf("notify manager not available")
				break
			}
			if ticketClient == nil {
				err = fmt.Errorf("ticketing client not configured")
				break
			}
			records := notifyMgr.DeadLetterRecords()
			out = api.NotifyDeliveryActionResult{
				Status:      "ticket_batch_created",
				Processed:   len(records),
				Records:     make([]api.NotifyDeliveryRecord, 0, len(records)),
				PerformedAt: time.Now().UTC().Format(time.RFC3339),
			}
			for _, record := range records {
				result, err := createTicketForDelivery(req, notifyMgr, ticketClient, record)
				if result.Record != nil {
					out.Records = append(out.Records, *result.Record)
				}
				if err != nil {
					out.Failed++
					continue
				}
				switch result.Status {
				case "ticket_exists":
					out.Skipped++
				default:
					out.Succeeded++
				}
			}
			if out.Failed > 0 {
				out.Status = "ticket_batch_partial"
			}
			out.Message = fmt.Sprintf(
				"processed %d dead letter(s): %d ticket(s) created, %d skipped, %d failed",
				out.Processed,
				out.Succeeded,
				out.Skipped,
				out.Failed,
			)
			out.PerformedAt = time.Now().UTC().Format(time.RFC3339)
		default:
			err = fmt.Errorf("unknown delivery action %q", req.Action)
		}
		deliveryAudit.record(req, out, err)
		return out, err
	})

	return cleanup, haStateBackend
}
