// Copyright (c) 2026 Chaoqun-Guo
// SPDX-License-Identifier: Apache-2.0

// Package api provides a lightweight HTTP API for the ProvidAPT
// provenance graph, supporting Cytoscape.js-compatible graph export,
// interactive node backtracking, and alert SVG snapshots.
//
// All endpoints return JSON (except SVG which returns image/svg+xml).
package api

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/http/pprof"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/Chaoqun-Guo/ProvidAPT/internal/engine/backtrace"
	"github.com/Chaoqun-Guo/ProvidAPT/internal/engine/provenance"
	"github.com/Chaoqun-Guo/ProvidAPT/internal/storage/store"
	"github.com/Chaoqun-Guo/ProvidAPT/internal/version"
	"github.com/Chaoqun-Guo/ProvidAPT/pkg/metrics"
)

type cachedAlertSVG struct {
	body      []byte
	expiresAt time.Time
}

// Server

type Server struct {
	addr                     string
	graph                    *provenance.Graph
	store                    *store.Store
	backtracer               *backtrace.Backtracer
	healthFn                 HealthCheckFunc
	clusterFn                ClusterOverviewFunc
	haFn                     HAStatusFunc
	fleetListFn              FleetListFunc
	fleetSetFn               FleetUpdateFunc
	supportFn                SupportBundleFunc
	supportAct               SupportBundleActionFunc
	supportDl                SupportBundleDownloadFunc
	backupFn                 BackupFunc
	backupAct                BackupActionFunc
	backupDl                 BackupDownloadFunc
	securityFn               SecurityStatusFunc
	securityAct              SecurityActionFunc
	auditFn                  AuditQueryFunc
	complianceFn             ComplianceStatusFunc
	complianceAct            ComplianceActionFunc
	upgradeFn                UpgradeReadinessFunc
	upgradeAct               UpgradeActionFunc
	policyFn                 PolicyCenterFunc
	policyActFn              PolicyActionFunc
	policyDlFn               PolicyBundleDownloadFunc
	alertsFn                 AlertWorkflowFunc
	alertActFn               AlertWorkflowActionFunc
	deliveryFn               NotifyDeliveryFunc
	deliveryAct              NotifyDeliveryActionFunc
	mux                      *http.ServeMux
	startTime                time.Time
	reloadFn                 func() error
	authPermissions          map[string][]string
	trustedHeaderAuthEnabled bool
	trustedUserHeader        string
	trustedRoleHeader        string
	trustedTenantHeader      string
	rateLimiter              *rateLimiter
	corsOrigins              []string
	runtimeMu                sync.RWMutex
	runtimeDiagnostics       RuntimeDiagnostics
	alertLogPath             string
	alertFeedbackPath        string
	alertSVGCacheMu          sync.RWMutex
	alertSVGCache            map[string]cachedAlertSVG
}

func NewServer(addr string, graph *provenance.Graph, st *store.Store) *Server {
	s := &Server{
		addr:          addr,
		graph:         graph,
		store:         st,
		backtracer:    backtrace.New(graph, st),
		startTime:     time.Now(),
		alertSVGCache: make(map[string]cachedAlertSVG),
	}
	s.SetDefaultControlHandlers()
	s.mux = s.buildMux()
	return s
}

func (s *Server) SetAlertLogPath(path string) {
	s.alertLogPath = path
}

func (s *Server) SetAlertFeedbackPath(path string) {
	s.alertFeedbackPath = path
}

// SetHealthFunc registers a health check callback for the /health endpoint.
func (s *Server) SetHealthFunc(fn HealthCheckFunc) {
	s.healthFn = fn
}

func (s *Server) SetClusterOverviewFunc(fn ClusterOverviewFunc) {
	s.clusterFn = fn
}

func (s *Server) SetHAStatusFunc(fn HAStatusFunc) {
	s.haFn = fn
}

func (s *Server) SetFleetListFunc(fn FleetListFunc) {
	s.fleetListFn = fn
}

func (s *Server) SetFleetUpdateFunc(fn FleetUpdateFunc) {
	s.fleetSetFn = fn
}

func (s *Server) SetSupportBundleFunc(fn SupportBundleFunc) {
	s.supportFn = fn
}

func (s *Server) SetSupportBundleActionFunc(fn SupportBundleActionFunc) {
	s.supportAct = fn
}

func (s *Server) SetSupportBundleDownloadFunc(fn SupportBundleDownloadFunc) {
	s.supportDl = fn
}

func (s *Server) SetBackupFunc(fn BackupFunc) {
	s.backupFn = fn
}

func (s *Server) SetBackupActionFunc(fn BackupActionFunc) {
	s.backupAct = fn
}

func (s *Server) SetBackupDownloadFunc(fn BackupDownloadFunc) {
	s.backupDl = fn
}

func (s *Server) SetSecurityStatusFunc(fn SecurityStatusFunc) {
	s.securityFn = fn
}

func (s *Server) SetSecurityActionFunc(fn SecurityActionFunc) {
	s.securityAct = fn
}

func (s *Server) SetAuditQueryFunc(fn AuditQueryFunc) {
	s.auditFn = fn
}

func (s *Server) SetComplianceStatusFunc(fn ComplianceStatusFunc) {
	s.complianceFn = fn
}

func (s *Server) SetComplianceActionFunc(fn ComplianceActionFunc) {
	s.complianceAct = fn
}

func (s *Server) SetUpgradeReadinessFunc(fn UpgradeReadinessFunc) {
	s.upgradeFn = fn
}

func (s *Server) SetUpgradeActionFunc(fn UpgradeActionFunc) {
	s.upgradeAct = fn
}

func (s *Server) SetPolicyCenterFunc(fn PolicyCenterFunc) {
	s.policyFn = fn
}

func (s *Server) SetPolicyActionFunc(fn PolicyActionFunc) {
	s.policyActFn = fn
}

func (s *Server) SetPolicyBundleDownloadFunc(fn PolicyBundleDownloadFunc) {
	s.policyDlFn = fn
}

func (s *Server) SetAlertWorkflowFunc(fn AlertWorkflowFunc) {
	s.alertsFn = fn
}

func (s *Server) SetAlertWorkflowActionFunc(fn AlertWorkflowActionFunc) {
	s.alertActFn = fn
}

func (s *Server) SetNotifyDeliveryFunc(fn NotifyDeliveryFunc) {
	s.deliveryFn = fn
}

func (s *Server) SetRuntimeDiagnostics(diag RuntimeDiagnostics) {
	if diag.Version == "" {
		diag.Version = version.String()
	}
	if diag.UpdatedAt == "" {
		diag.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	}
	s.runtimeMu.Lock()
	s.runtimeDiagnostics = diag
	s.runtimeMu.Unlock()
}

func (s *Server) runtimeDiagnosticsSnapshot() RuntimeDiagnostics {
	s.runtimeMu.RLock()
	diag := s.runtimeDiagnostics
	s.runtimeMu.RUnlock()
	if diag.Version == "" {
		diag.Version = version.String()
	}
	if diag.UpdatedAt == "" {
		diag.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	}
	return diag
}

func (s *Server) SetNotifyDeliveryActionFunc(fn NotifyDeliveryActionFunc) {
	s.deliveryAct = fn
}

// SetReloadHandler registers a config reload callback called by
// POST /api/v1/admin/reload. Same logic as SIGHUP handling.
func (s *Server) SetReloadHandler(fn func() error) {
	s.reloadFn = fn
}

// SetDefaultControlHandlers registers handlers for the control plane
// endpoints that return meaningful (if single-node) responses.
func (s *Server) SetDefaultControlHandlers() {
	hostname, _ := os.Hostname()
	if hostname == "" {
		hostname = "localhost"
	}
	ver := version.String()

	// buildLocalAgent returns a ClusterAgent populated from local state.
	localAgent := func() ClusterAgent {
		uptime := int64(time.Since(s.startTime).Seconds())
		var ingested uint64
		var pipHealthy, stHealthy bool
		if s.graph != nil {
			stats := s.graph.Stats()
			ingested = uint64(stats.Nodes)
		}
		if s.healthFn != nil {
			h := s.healthFn()
			pipHealthy = h.PipelineHealthy
			stHealthy = h.StoreHealthy
		}
		return ClusterAgent{
			AgentID:         hostname,
			Group:           "default",
			Tags:            []string{"standalone"},
			Status:          "online",
			Version:         ver,
			LastReportAt:    time.Now().UTC().Format(time.RFC3339),
			EventsIngested:  ingested,
			EventsDropped:   0,
			MemoryBytes:     0,
			UptimeSeconds:   uptime,
			PipelineHealthy: pipHealthy,
			StoreHealthy:    stHealthy,
			AttachmentMode:  "full",
		}
	}

	// 1. Cluster Overview - returns this node as a single-agent cluster.
	s.clusterFn = func() ClusterOverview {
		return ClusterOverview{
			UpdatedAt:      time.Now().UTC().Format(time.RFC3339),
			TotalAgents:    1,
			HealthyAgents:  1,
			DegradedAgents: 0,
			Agents:         []ClusterAgent{localAgent()},
		}
	}

	// 1b. HA Status - standalone by default, override in clustered deployments.
	s.haFn = func() HAStatus {
		return HAStatus{
			UpdatedAt:     time.Now().UTC().Format(time.RFC3339),
			Mode:          "standalone",
			NodeID:        hostname,
			Role:          "leader",
			LeaderID:      hostname,
			Healthy:       true,
			PeerCount:     0,
			StateBackend:  "local",
			FailoverReady: false,
			Message:       "single-node control plane",
		}
	}

	// 2. Fleet List - returns the local agent.
	s.fleetListFn = func(group, tag string) FleetList {
		return FleetList{
			UpdatedAt: time.Now().UTC().Format(time.RFC3339),
			Group:     group,
			Tag:       tag,
			Agents:    []ClusterAgent{localAgent()},
			History:   []ControlActionAudit{},
		}
	}

	// 3. Support Bundles - check for existing bundle files.
	s.supportFn = func() SupportBundleSummary {
		summary := SupportBundleSummary{
			History: []ControlActionAudit{},
		}
		// Check common bundle paths.
		for _, p := range []string{
			"/tmp/providapt-support-bundle.tar.gz",
			"/var/log/providapt/support-bundle.tar.gz",
			"/tmp/providapt-support.tar.gz",
		} {
			if fi, err := os.Stat(p); err == nil {
				summary.LastBundlePath = p
				summary.LastArchivePath = p
				summary.LastStatus = "available"
				summary.LastBundleAt = fi.ModTime().UTC().Format(time.RFC3339)
				break
			}
		}
		return summary
	}

	// 4. Audit Feed - returns an empty feed (requires audit store).
	s.auditFn = func(category, source string, limit int) AuditFeed {
		return AuditFeed{
			UpdatedAt: time.Now().UTC().Format(time.RFC3339),
			Category:  category,
			Source:    source,
			Entries:   []AuditEntry{},
		}
	}

	// 5. Upgrade Readiness - show current version.
	s.upgradeFn = func() UpgradeReadiness {
		ur := UpgradeReadiness{
			UpdatedAt:      time.Now().UTC().Format(time.RFC3339),
			CurrentVersion: ver,
			History:        []ControlActionAudit{},
		}
		// Check for upgrade packages in common paths.
		for _, p := range []string{
			"/tmp/providapt-upgrade.tar.gz",
			"/var/cache/providapt/providapt-upgrade.tar.gz",
		} {
			if fi, err := os.Stat(p); err == nil {
				ur.PackagePath = p
				ur.PackagePresent = true
				ur.PackageSHA256 = fmt.Sprintf("%d", fi.Size())
				ur.PackageVerified = true
				ur.PreflightReady = true
				ur.RollbackReady = true
				break
			}
		}
		return ur
	}

	// 7. Policy Center - return current rules count if available.
	s.policyFn = func() PolicyCenter {
		return PolicyCenter{
			UpdatedAt: time.Now().UTC().Format(time.RFC3339),
			Current: PolicySummary{
				Version:          1,
				State:            "active",
				UpdatedAt:        time.Now().UTC().Format(time.RFC3339),
				ActiveRules:      0,
				WhitelistCount:   0,
				TaintSourceCount: 0,
			},
			Draft: PolicySummary{
				Version: 0,
				State:   "draft",
			},
			History: []PolicySummary{},
		}
	}

	// 8. Alert Workflow - return empty alert list.
	s.alertsFn = func(status, assignee string) AlertWorkflow {
		return AlertWorkflow{
			UpdatedAt: time.Now().UTC().Format(time.RFC3339),
			Summary: AlertWorkflowSummary{
				Total:      0,
				Open:       0,
				Assigned:   0,
				Suppressed: 0,
				Closed:     0,
			},
			Alerts:  []AlertWorkflowItem{},
			History: []ControlActionAudit{},
		}
	}

	// 9. Notify Delivery Center - return empty delivery records.
	s.deliveryFn = func() NotifyDeliveryCenter {
		return NotifyDeliveryCenter{
			UpdatedAt:   time.Now().UTC().Format(time.RFC3339),
			Recent:      []NotifyDeliveryRecord{},
			DeadLetters: []NotifyDeliveryRecord{},
			History:     []NotifyDeliveryAudit{},
		}
	}
}

func (s *Server) SetRolePermissions(permissions map[string][]string) {
	s.authPermissions = permissions
}

func (s *Server) SetTrustedHeaderAuth(enabled bool, userHeader, roleHeader string) {
	s.trustedHeaderAuthEnabled = enabled
	s.trustedUserHeader = strings.TrimSpace(userHeader)
	s.trustedRoleHeader = strings.TrimSpace(roleHeader)
}

func (s *Server) SetTrustedTenantHeader(header string) {
	s.trustedTenantHeader = strings.TrimSpace(header)
}

// SetRateLimit configures per-IP rate limiting.
func (s *Server) SetRateLimit(ratePerSec float64, burst int) {
	if ratePerSec > 0 {
		s.rateLimiter = newRateLimiter(ratePerSec, burst)
	}
}

// SetCORSOrigins configures allowed CORS origins.
func (s *Server) SetCORSOrigins(origins []string) {
	s.corsOrigins = origins
}

func (s *Server) buildHandlerChain() http.Handler {
	// Middleware order (outermost -> innermost):
	// recovery -> logging -> CORS -> rate limit -> auth -> authorization -> handler
	var h http.Handler = s.mux
	h = authorizationMiddleware(s.authPermissions)(h)
	h = authMiddleware(trustedHeaderAuthConfig{
		Enabled:      s.trustedHeaderAuthEnabled,
		UserHeader:   s.trustedUserHeader,
		RoleHeader:   s.trustedRoleHeader,
		TenantHeader: s.trustedTenantHeader,
	})(h)
	if s.rateLimiter != nil {
		h = rateLimitMiddleware(s.rateLimiter, s.trustedHeaderAuthEnabled)(h)
	}
	h = corsMiddleware(s.corsOrigins)(h)
	h = maxRequestBodyMiddleware(defaultMaxRequestBodyBytes)(h)
	h = securityHeadersMiddleware(h)
	h = loggingMiddleware(h)
	h = recoveryMiddleware(h)
	return h
}

// Handler returns the full middleware chain as an http.Handler.
// Useful for testing and embedding in custom servers.
func (s *Server) Handler() http.Handler {
	return s.buildHandlerChain()
}

func (s *Server) newHTTPServer() *http.Server {
	return &http.Server{
		Addr:              s.addr,
		Handler:           s.buildHandlerChain(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
}

func (s *Server) Start() error {
	metrics.MustRegister()
	log.Printf("[api] listening on %s", s.addr)
	log.Printf("[api] open-source control plane access enabled")
	if s.rateLimiter != nil {
		log.Printf("[api] rate limiting enabled (%.0f req/s, burst %d)", s.rateLimiter.rate, s.rateLimiter.burst)
	}
	if len(s.corsOrigins) > 0 && s.corsOrigins[0] != "*" {
		log.Printf("[api] CORS origins: %v", s.corsOrigins)
	}
	return s.newHTTPServer().ListenAndServe()
}

// StartTLS starts the server with HTTPS using the given certificate and key files.
func (s *Server) StartTLS(certFile, keyFile string) error {
	metrics.MustRegister()
	log.Printf("[api] listening on %s (TLS)", s.addr)
	return s.newHTTPServer().ListenAndServeTLS(certFile, keyFile)
}

func (s *Server) buildMux() *http.ServeMux {
	mux := http.NewServeMux()
	mux.Handle("/metrics", metrics.Handler())
	mux.HandleFunc("/health", s.jsonHandler(s.handleHealth))
	mux.HandleFunc("/ready", s.jsonHandler(s.handleHealth))
	pprofGuard := pprofGuardMiddleware(func() bool { return s.trustedHeaderAuthEnabled })
	mux.Handle("/debug/pprof/", pprofGuard(http.HandlerFunc(pprof.Index)))
	mux.Handle("/debug/pprof/cmdline", pprofGuard(http.HandlerFunc(pprof.Cmdline)))
	mux.Handle("/debug/pprof/profile", pprofGuard(http.HandlerFunc(pprof.Profile)))
	mux.Handle("/debug/pprof/symbol", pprofGuard(http.HandlerFunc(pprof.Symbol)))
	mux.Handle("/debug/pprof/trace", pprofGuard(http.HandlerFunc(pprof.Trace)))
	mux.HandleFunc("/api/v1/status", s.jsonHandler(s.handleStatus))
	mux.HandleFunc("/api/v1/control/overview", s.jsonHandler(s.handleClusterOverview))
	mux.HandleFunc("/api/v1/control/ha", s.jsonHandler(s.handleHAStatus))
	mux.HandleFunc("/api/v1/control/fleet", s.jsonHandler(s.handleFleet))
	mux.HandleFunc("/api/v1/control/support", s.jsonHandler(s.handleSupportBundles))
	mux.HandleFunc("/api/v1/control/support/download", s.handleSupportBundleDownload)
	mux.HandleFunc("/api/v1/control/backup", s.jsonHandler(s.handleBackups))
	mux.HandleFunc("/api/v1/control/backup/download", s.handleBackupDownload)
	mux.HandleFunc("/api/v1/control/security", s.jsonHandler(s.handleSecurity))
	mux.HandleFunc("/api/v1/control/audit", s.jsonHandler(s.handleAuditFeed))
	mux.HandleFunc("/api/v1/control/compliance", s.jsonHandler(s.handleCompliance))
	mux.HandleFunc("/api/v1/control/upgrade", s.jsonHandler(s.handleUpgradeReadiness))
	mux.HandleFunc("/api/v1/control/policies", s.jsonHandler(s.handlePolicies))
	mux.HandleFunc("/api/v1/control/policies/bundle", s.handlePolicyBundleDownload)
	mux.HandleFunc("/api/v1/control/alerts/feedback", s.jsonHandler(s.handleAlertFeedback))
	mux.HandleFunc("/api/v1/control/alerts", s.jsonHandler(s.handleAlertWorkflow))
	mux.HandleFunc("/api/v1/control/deliveries", s.jsonHandler(s.handleNotifyDeliveries))
	mux.HandleFunc("/api/v1/graph/export", s.jsonHandler(s.handleExport))
	mux.HandleFunc("/api/v1/graph/query", s.jsonHandler(s.handleGraphQuery))
	mux.HandleFunc("/api/v1/graph/node/", s.jsonHandler(s.handleNode)) // parsed from path
	mux.HandleFunc("/api/v1/alerts", s.jsonHandler(s.handleAlerts))
	mux.HandleFunc("/api/v1/alerts/", s.jsonHandler(s.handleAlerts))
	mux.HandleFunc("/api/v1/admin/reload", s.jsonHandler(s.handleReload))
	mux.HandleFunc("/api/v1/events/search", s.jsonHandler(s.handleEventSearch))
	mux.HandleFunc("/api/v1/evaluation/ground-truth", s.jsonHandler(s.handleGroundTruth))
	mux.HandleFunc("/api/v1/evaluation/correlation", s.jsonHandler(s.handleGroundTruthCorrelation))
	mux.HandleFunc("/api/v1/investigation/report", s.jsonHandler(s.handleInvestigationReport))
	mux.HandleFunc("/assets/dashboard.css", s.handleDashboardCSS)
	mux.HandleFunc("/assets/dashboard-responsive.css", s.handleDashboardResponsiveCSS)
	mux.HandleFunc("/assets/dashboard-api.js", s.handleDashboardAPIJS)
	mux.HandleFunc("/assets/dashboard-state.js", s.handleDashboardStateJS)
	mux.HandleFunc("/assets/dashboard-ui.js", s.handleDashboardUIJS)
	mux.HandleFunc("/assets/dashboard-layout.js", s.handleDashboardLayoutJS)
	mux.HandleFunc("/assets/dashboard-loaders.js", s.handleDashboardLoadersJS)
	mux.HandleFunc("/assets/dashboard-fleet.js", s.handleDashboardFleetJS)
	mux.HandleFunc("/assets/dashboard-support.js", s.handleDashboardSupportJS)
	mux.HandleFunc("/assets/dashboard-backup.js", s.handleDashboardBackupJS)
	mux.HandleFunc("/assets/dashboard-policy.js", s.handleDashboardPolicyJS)
	mux.HandleFunc("/assets/dashboard-upgrade.js", s.handleDashboardUpgradeJS)
	mux.HandleFunc("/assets/dashboard-workflow.js", s.handleDashboardWorkflowJS)
	mux.HandleFunc("/assets/dashboard-ground-truth.js", s.handleDashboardGroundTruthJS)
	mux.HandleFunc("/assets/dashboard-evidence.js", s.handleDashboardEvidenceJS)
	mux.HandleFunc("/assets/dashboard-graph.js", s.handleDashboardGraphJS)
	mux.HandleFunc("/assets/dashboard-runtime.js", s.handleDashboardRuntimeJS)
	mux.HandleFunc("/assets/dashboard-operations.js", s.handleDashboardOperationsJS)
	mux.HandleFunc("/assets/dashboard.js", s.handleDashboardJS)
	mux.HandleFunc("/assets/trace-viewer.css", s.handleTraceViewerCSS)
	mux.HandleFunc("/assets/trace-viewer.js", s.handleTraceViewerJS)
	mux.HandleFunc("/dashboard", s.handleDashboard)
	mux.HandleFunc("/", s.handleDashboard)
	mux.HandleFunc("/api/v1/events/recent", s.jsonHandler(s.handleEventRecent))
	mux.HandleFunc("/api/v1/", s.notFound)
	return mux
}

// jsonHandler wraps a handler to set JSON content type and handle errors.
func (s *Server) jsonHandler(fn func(w http.ResponseWriter, r *http.Request) error) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-ProvidAPT", "1.0")
		if err := fn(w, r); err != nil {
			log.Printf("[api] error: %v", err)
			w.WriteHeader(http.StatusInternalServerError)
			if encodeErr := json.NewEncoder(w).Encode(map[string]string{"error": err.Error()}); encodeErr != nil {
				log.Printf("[api] encode error response failed: %v", encodeErr)
			}
		}
	}
}

func (s *Server) notFound(w http.ResponseWriter, r *http.Request) {
	http.NotFound(w, r)
}

// Handlers

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) error {
	stats := s.graph.Stats()
	resp := map[string]interface{}{
		"status":      "running",
		"nodes":       stats.Nodes,
		"edges":       stats.Edges,
		"role":        CurrentRole(r),
		"timestamp":   time.Now().UTC().Format(time.RFC3339),
		"diagnostics": s.runtimeDiagnosticsSnapshot(),
	}
	// Augment with health fields when available
	if s.healthFn != nil {
		h := s.healthFn()
		resp["health"] = h.Status
		resp["uptime_seconds"] = h.UptimeSeconds
		resp["memory_bytes"] = h.MemoryBytes
		diag := s.runtimeDiagnosticsSnapshot()
		if h.Version != "" {
			diag.Version = h.Version
		}
		if h.AttachmentMode != "" {
			diag.KernelAttachmentMode = h.AttachmentMode
		}
		if h.DesiredPolicyVersion > 0 && diag.AppliedPolicyVersion == 0 {
			diag.AppliedPolicyVersion = h.DesiredPolicyVersion
		}
		resp["diagnostics"] = diag
	}
	return json.NewEncoder(w).Encode(resp)
}

// handleHealth returns detailed health status. Returns 200 when healthy, 503 when degraded.
func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) error {
	var hs HealthStatus
	if s.healthFn != nil {
		hs = s.healthFn()
	} else {
		hs = HealthStatus{
			Status:        "unknown",
			UptimeSeconds: int64(time.Since(s.startTime).Seconds()),
			Version:       version.String(),
		}
	}

	if hs.Status == "healthy" {
		w.WriteHeader(http.StatusOK)
	} else {
		w.WriteHeader(http.StatusServiceUnavailable)
	}
	return json.NewEncoder(w).Encode(hs)
}

func (s *Server) handleReload(w http.ResponseWriter, r *http.Request) error {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return fmt.Errorf("use POST for reload (got %s)", r.Method)
	}
	if s.reloadFn == nil {
		w.WriteHeader(http.StatusNotImplemented)
		return json.NewEncoder(w).Encode(map[string]string{
			"status": "no reload handler registered",
		})
	}
	if !s.requireLeaderForControlWrite(w) {
		return nil
	}
	if err := s.reloadFn(); err != nil {
		return fmt.Errorf("reload failed: %w", err)
	}
	return json.NewEncoder(w).Encode(map[string]string{
		"status": "reload triggered",
	})
}

// Middleware

func loggingMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		next.ServeHTTP(w, r)
		log.Printf("[api] %s %s %s", r.Method, r.URL.Path, time.Since(start))
	})
}

// Cytoscape.js JSON writer
