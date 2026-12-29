// Copyright (c) 2026 Chaoqun-Guo
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Chaoqun-Guo/ProvidAPT/internal/engine/analyzer"
	"github.com/Chaoqun-Guo/ProvidAPT/internal/engine/collector"
	containermon "github.com/Chaoqun-Guo/ProvidAPT/internal/engine/container"
	"github.com/Chaoqun-Guo/ProvidAPT/internal/engine/loader"
	"github.com/Chaoqun-Guo/ProvidAPT/internal/engine/pipeline"
	"github.com/Chaoqun-Guo/ProvidAPT/internal/engine/provenance"
	mgmt "github.com/Chaoqun-Guo/ProvidAPT/internal/policy/mgmt"
	storage "github.com/Chaoqun-Guo/ProvidAPT/internal/storage/format"
	"github.com/Chaoqun-Guo/ProvidAPT/internal/version"
	"github.com/Chaoqun-Guo/ProvidAPT/pkg/alertflow"
	"github.com/Chaoqun-Guo/ProvidAPT/pkg/api"
	"github.com/Chaoqun-Guo/ProvidAPT/pkg/audit"
	"github.com/Chaoqun-Guo/ProvidAPT/pkg/config"
	"github.com/Chaoqun-Guo/ProvidAPT/pkg/logx"
	"github.com/Chaoqun-Guo/ProvidAPT/pkg/metrics"
	"github.com/Chaoqun-Guo/ProvidAPT/pkg/notify"
	"github.com/Chaoqun-Guo/ProvidAPT/pkg/sanity"
	"github.com/Chaoqun-Guo/ProvidAPT/pkg/secure"
	"github.com/Chaoqun-Guo/ProvidAPT/pkg/supportbundle"
)

const pidFile = "/var/run/providaptd.pid"
const deliveryAuditHistoryLimit = 32
const controlActionHistoryLimit = 24

type systemEnvironment struct {
	Hostname     string
	OS           string
	OSVersion    string
	Kernel       string
	Architecture string
	CPUCount     int
}

type appliedPolicyState struct {
	Version       int    `json:"version"`
	BundleSHA256  string `json:"bundle_sha256,omitempty"`
	BundlePath    string `json:"bundle_path,omitempty"`
	LastAck       string `json:"last_ack,omitempty"`
	LastApplied   string `json:"last_applied,omitempty"`
	SchemaVersion int    `json:"schema_version"`
}

type agentPolicyBundle struct {
	Version       int               `json:"version"`
	State         string            `json:"state"`
	Notes         string            `json:"notes,omitempty"`
	GeneratedAt   time.Time         `json:"generated_at"`
	SigmaRules    map[string]string `json:"sigma_rules,omitempty"`
	WhitelistKeys []string          `json:"whitelist_keys,omitempty"`
	TaintSources  []string          `json:"taint_sources,omitempty"`
}

type agentPolicyClientConfig struct {
	Endpoint  string
	BundleDir string
	EnableTLS bool
	CAFile    string
}

func collectSystemEnvironment(hostname string) systemEnvironment {
	env := systemEnvironment{
		Hostname:     hostname,
		OS:           runtime.GOOS,
		Architecture: runtime.GOARCH,
		CPUCount:     runtime.NumCPU(),
	}
	if release, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
		env.Kernel = strings.TrimSpace(string(release))
	}
	if osRelease, err := os.ReadFile("/etc/os-release"); err == nil {
		values := map[string]string{}
		for _, line := range strings.Split(string(osRelease), "\n") {
			key, value, ok := strings.Cut(line, "=")
			if !ok {
				continue
			}
			values[key] = strings.Trim(value, `"`)
		}
		if prettyName := values["PRETTY_NAME"]; prettyName != "" {
			env.OSVersion = prettyName
		} else if name := values["NAME"]; name != "" {
			env.OSVersion = name
		}
		if id := values["ID"]; id != "" {
			env.OS = id
		}
	}
	return env
}

func stableAgentID(hostname string) string {
	name := strings.TrimSpace(hostname)
	if name == "" {
		name = "unknown"
	}
	for _, path := range []string{"/etc/machine-id", "/var/lib/dbus/machine-id"} {
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		machineID := strings.TrimSpace(string(data))
		if machineID == "" {
			continue
		}
		sum := sha256.Sum256([]byte(machineID))
		return fmt.Sprintf("%s-%s", name, hex.EncodeToString(sum[:])[:8])
	}
	return name
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if trimmed := strings.TrimSpace(value); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

func parsePositiveDurationOrDefault(value string, fallback time.Duration) time.Duration {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return fallback
	}
	parsed, err := time.ParseDuration(trimmed)
	if err != nil || parsed <= 0 {
		return fallback
	}
	return parsed
}

func main() {
	// ── Panic recovery & crash snapshot ──────────────────
	defer supportbundle.HandleCrash()

	// ── CLI flags ────────────────────────────────────────────
	configPath := flag.String("config", "providapt.toml", "Path to configuration file")
	logLevel := flag.String("log-level", "", "Override log level (debug|info|warn|error)")
	showVersion := flag.Bool("version", false, "Show version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Println(version.String())
		os.Exit(0)
	}

	// ── Load config ─────────────────────────────────────────
	cfg, err := config.Load(*configPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "config load failed: %v\n", err)
		os.Exit(1)
	}

	// ── Structured logging ───────────────────────────────────
	logLevelVal := cfg.Log.Level
	if *logLevel != "" {
		logLevelVal = *logLevel // CLI flag overrides config
	}
	logx.Init(logLevelVal, cfg.Log.Format)
	logx.System().Info("starting", "version", version.String(), "config", *configPath)

	// ── Audit log store ──────────────────────────────────
	auditStore, err := audit.New(cfg.Output.Dir)
	if err != nil {
		logx.System().Warn("audit store init", "error", err)
	}
	if auditStore != nil {
		defer func() { _ = auditStore.Close() }()
		if err := auditStore.Log(audit.Entry{
			Category: audit.CatSystem,
			Severity: "INFO",
			Message:  "Daemon starting",
			Source:   "daemon",
			Details: map[string]interface{}{
				"version": version.String(),
				"config":  *configPath,
			},
		}); err != nil {
			logx.System().Warn("audit log startup failed", "error", err)
		}
		defer func() {
			if err := auditStore.Log(audit.Entry{
				Category: audit.CatSystem,
				Severity: "INFO",
				Message:  "Daemon shutting down",
				Source:   "daemon",
			}); err != nil {
				logx.System().Warn("audit log shutdown failed", "error", err)
			}
		}()
	}

	// ── PID file ──────────────────────────────────────────
	writePIDFile()
	defer func() { _ = os.Remove(pidFile) }()

	// ── Self-check ───────────────────────────────────────
	var sanitySkipList []string
	if raw := strings.TrimSpace(os.Getenv("PROVIDAPT_SKIP_SANITY_CHECKS")); raw != "" {
		for _, item := range strings.Split(raw, ",") {
			name := strings.TrimSpace(item)
			if name != "" {
				sanitySkipList = append(sanitySkipList, name)
			}
		}
		if len(sanitySkipList) > 0 {
			logx.System().Warn("skipping sanity checks via environment", "checks", sanitySkipList)
		}
	}
	sanityReport := sanity.RunChecks(cfg, sanitySkipList)
	for _, r := range sanityReport.Results {
		msg := r.Message
		if r.FixSuggestion != "" {
			msg += " | fix: " + r.FixSuggestion
		}
		switch r.Status {
		case sanity.FAIL:
			logx.System().Error("sanity check failed", "check", r.Name, "detail", msg)
		case sanity.WARN:
			logx.System().Warn("sanity check warning", "check", r.Name, "detail", msg)
		default:
			logx.System().Info("sanity check passed", "check", r.Name)
		}
	}
	if sanityReport.HasFailures() {
		logx.System().Error("environment check failed — aborting startup",
			"summary", sanityReport.Summary())
		os.Exit(1)
	}
	if sanityReport.Warnings > 0 {
		logx.System().Warn("sanity checks completed with warnings", "summary", sanityReport.Summary())
	} else {
		logx.System().Info("all sanity checks passed", "summary", sanityReport.Summary())
	}

	// ── eBPF loader ─────────────────────────────────────
	bpfLoader, err := loader.NewWithAudit(cfg, auditStore)
	if err != nil {
		logx.System().Error("loader init failed", "error", err)
		os.Exit(1)
	}
	defer bpfLoader.Close()
	logx.System().Info("socket tracking configured", "attachment_mode", bpfLoader.ModeName(), "hook", "socket_connect")

	// ── Encryption at rest ──────────────────────────────
	var encryptKey []byte
	if cfg.Storage.Encrypt {
		ek, err := secure.LoadOrGenerateKey(cfg.Storage.KeyFile)
		if err != nil {
			logx.System().Error("encryption key init failed", "error", err)
			os.Exit(1)
		}
		encryptKey = ek.Bytes()
		logx.System().Info("storage encryption enabled", "key_file", cfg.Storage.KeyFile)
	}

	// ── Least privilege: pin eBPF maps & drop root ──────
	if secure.IsPrivileged() {
		if err := bpfLoader.PinMaps("/sys/fs/bpf/providapt"); err != nil {
			logx.System().Error("pin eBPF maps failed", "error", err)
			os.Exit(1)
		}
		defer bpfLoader.UnpinMaps()

		// Always exclude the daemon's own PID so /proc enrichment cannot trigger a self-observation loop.
		if err := bpfLoader.Ctrl.ExcludePID(uint32(os.Getpid())); err != nil {
			logx.System().Warn("self pid exclude failed", "pid", os.Getpid(), "error", err)
		}
		// Apply runtime capture controls before dropping privileges.
		if cfg.Capture.AutoExcludeNoisy {
			if err := bpfLoader.Ctrl.DefaultExcludes(); err != nil {
				logx.System().Warn("default excludes failed", "error", err)
			}
		}
		for _, pid := range cfg.Capture.ExcludePIDs {
			if err := bpfLoader.Ctrl.ExcludePID(pid); err != nil {
				logx.System().Warn("capture exclude pid failed", "pid", pid, "error", err)
			}
		}
		if excluded, err := bpfLoader.Ctrl.ExcludeComms(cfg.Capture.ExcludeComms); err != nil {
			logx.System().Warn("capture exclude comms failed", "error", err)
		} else if excluded > 0 {
			logx.System().Info("capture exclude comms applied", "count", excluded)
		}
		if excluded, err := bpfLoader.Ctrl.ExcludeCommsExcept(cfg.Capture.IncludeComms); err != nil {
			logx.System().Warn("capture include comms failed", "error", err)
		} else if excluded > 0 {
			logx.System().Info("capture include comms applied", "allowed", len(cfg.Capture.IncludeComms), "excluded", excluded)
		}
		for _, prefix := range cfg.Capture.HotPaths {
			if err := bpfLoader.Ctrl.AddHotPath(prefix); err != nil {
				logx.System().Warn("capture hot path failed", "path", prefix, "error", err)
			}
		}
		controlStats := bpfLoader.Ctrl.Stats()
		logx.System().Info("capture controls configured",
			"auto_exclude_noisy", cfg.Capture.AutoExcludeNoisy,
			"configured_exclude_pids", len(cfg.Capture.ExcludePIDs),
			"configured_exclude_comms", len(cfg.Capture.ExcludeComms),
			"configured_include_comms", len(cfg.Capture.IncludeComms),
			"configured_hot_paths", len(cfg.Capture.HotPaths),
			"pid_whitelist_entries", controlStats["pid_whitelist_entries"],
			"tainted_processes", controlStats["tainted_processes"],
			"active_sample_counters", controlStats["active_sample_counters"],
		)

		if err := secure.EnsureDataDirOwnership(cfg.Output.Dir); err != nil {
			logx.System().Warn("data dir ownership", "error", err)
		}
		if strings.EqualFold(strings.TrimSpace(os.Getenv("PROVIDAPT_SKIP_PRIVILEGE_DROP")), "1") {
			logx.System().Warn("skipping privilege drop via environment")
		} else {
			if err := secure.DropPrivileges(); err != nil {
				bpfLoader.UnpinMaps()
				logx.System().Error("privilege drop failed", "error", err)
				os.Exit(1)
			}
			logx.System().Info("privileges dropped to providapt user")
		}
	}

	// ── Ring buffer reader ──────────────────────────────
	eventCh, errCh := collector.Start(bpfLoader.RB)

	// ── Provenance graph (in-memory DAG) ────────────────
	graph := provenance.NewGraph()
	containerMonitor := containermon.New()
	containerMonitor.Start()
	defer containerMonitor.Stop()
	logx.System().Info("container enrichment configured", "mode", "async_cgroup_monitor")

	// ── Ingestion pipeline (cache + RocksDB + merge) ────
	pipeCfg := pipeline.DefaultConfig()
	pipeCfg.StorePath = filepath.Join(cfg.Output.Dir, "store")
	pipeCfg.MaxCacheSize = 8192
	pipeCfg.MergeWindow = 5 * time.Second
	pipeCfg.EncryptionKey = encryptKey

	pipe, err := pipeline.New(graph, pipeCfg)
	if err != nil {
		logx.System().Error("pipeline init failed", "error", err)
		os.Exit(1)
	}
	defer func() { _ = pipe.Stop() }()
	pipe.Start()
	logx.System().Info("event store configured", "path", pipeCfg.StorePath, "merge_window", pipeCfg.MergeWindow.String())

	// ── APT analyzer ────────────────────────────────────
	stages := newIngestStages()
	defer stages.stop()
	aptCfg := analyzer.DefaultConfig()
	if cfg.Analyzer.ScanInterval.Duration > 0 {
		aptCfg.ScanInterval = time.Duration(cfg.Analyzer.ScanInterval.Duration)
	}
	if cfg.Analyzer.DeepTaintThreshold > 0 {
		aptCfg.DeepTaintThreshold = cfg.Analyzer.DeepTaintThreshold
	}
	if len(cfg.Analyzer.EnablePatterns) > 0 {
		aptCfg.EnablePatterns = nil
		for _, p := range cfg.Analyzer.EnablePatterns {
			aptCfg.EnablePatterns = append(aptCfg.EnablePatterns, analyzer.PatternID(p))
		}
	}
	aptCfg.Quiet = cfg.Analyzer.Quiet
	aptCfg.OnlineMLEnabled = cfg.Analyzer.OnlineMLEnabled
	aptCfg.MLModelDir = cfg.Analyzer.MLModelDir
	aptCfg.MLDeployGatePath = cfg.Analyzer.MLDeployGatePath
	aptCfg.RequireMLDeployGate = cfg.Analyzer.RequireMLDeployGate
	aptCfg.MLThreshold = cfg.Analyzer.MLThreshold
	aptCfg.MLMinNodes = cfg.Analyzer.MLMinNodes
	aptCfg.MLMinEdges = cfg.Analyzer.MLMinEdges
	apt := analyzer.New(graph, aptCfg)
	apt.Start()
	defer apt.Stop()
	logx.System().Info("taint analysis configured", "scan_interval", aptCfg.ScanInterval.String(), "online_ml", aptCfg.OnlineMLEnabled, "ml_model_dir", aptCfg.MLModelDir, "ml_deploy_gate", aptCfg.MLDeployGatePath, "require_ml_deploy_gate", aptCfg.RequireMLDeployGate)

	// ── Connect sketch integrator (graph anomaly detection) ──
	si := analyzer.NewSketchIntegrator(analyzer.DefaultSketchConfig())
	apt.SetSketchIntegrator(si)
	defer si.Stop()
	// ── Notification manager ────────────────────────────
	notifyMgr := initNotifier(cfg)
	if notifyMgr != nil {
		defer notifyMgr.Close()
	}
	ticketClient := initTicketClient(cfg)
	alertWorkflow := alertflow.NewManager()
	if cfg.Notify.MinInterval != "" {
		if dedupWindow, err := time.ParseDuration(cfg.Notify.MinInterval); err == nil && dedupWindow > 0 {
			alertWorkflow.SetDedupWindow(dedupWindow)
		}
	}

	// ── Raw event log writer ────────────────────────────
	writer, err := storage.NewWriterWithOptions(cfg.Output.Dir, cfg.Output.Format, storage.JSONWriterOptions{
		MaxFileBytes: cfg.Output.MaxFileBytes,
		RetainFiles:  cfg.Output.RetainFiles,
		RetainBytes:  cfg.Output.RetainMaxBytes,
	})
	if err != nil {
		logx.System().Error("storage writer init failed", "error", err)
		os.Exit(1)
	}
	defer writer.Close()

	// ── API server with /health and /metrics ────────────
	apiServer := api.NewServer(cfg.API.REST, graph, nil)
	var (
		eventsIngested  uint64
		eventsDropped   uint64
		pipelineHealthy = true
		storeHealthy    = true
		sanityPassed    = !sanityReport.HasFailures()
		startTime       = time.Now()
		mgmtServer      *mgmt.Server
	)
	cleanupControlPlane, haStateBackend := registerControlPlane(controlPlaneDeps{
		cfg:             cfg,
		auditStore:      auditStore,
		bpfLoader:       bpfLoader,
		graph:           graph,
		pipe:            pipe,
		ingestStages:    stages,
		apt:             apt,
		notifyMgr:       notifyMgr,
		ticketClient:    ticketClient,
		alertWorkflow:   alertWorkflow,
		apiServer:       apiServer,
		mgmtServerRef:   &mgmtServer,
		eventsIngested:  &eventsIngested,
		eventsDropped:   &eventsDropped,
		pipelineHealthy: &pipelineHealthy,
		storeHealthy:    &storeHealthy,
		sanityPassed:    sanityPassed,
		startTime:       startTime,
	})
	defer cleanupControlPlane()

	go func() {
		if cfg.TLS.Enable {
			logx.System().Info("api server starting with TLS", "addr", cfg.API.REST)
			if err := apiServer.StartTLS(cfg.TLS.CertFile, cfg.TLS.KeyFile); err != nil {
				logx.System().Error("api server error", "error", err)
			}
		} else {
			logx.System().Info("api server starting", "addr", cfg.API.REST)
			if err := apiServer.Start(); err != nil {
				logx.System().Error("api server error", "error", err)
			}
		}
	}()

	// ── gRPC management + telemetry server ──────────────
	mgmtStateBackend := filepath.Join(cfg.Output.Dir, "control-plane-state.json")
	if isPostgresDSN(haStateBackend) {
		mgmtStateBackend = haStateBackend
	}
	mgmtCfg := &mgmt.ServerConfig{
		ListenAddr:      cfg.API.GRPC,
		EnableTLS:       cfg.TLS.Enable,
		StateFile:       mgmtStateBackend,
		PolicyBundleDir: filepath.Join(cfg.Output.Dir, "policy-bundles"),
	}
	if cfg.TLS.Enable {
		mgmtCfg.CertFile = cfg.TLS.CertFile
		mgmtCfg.KeyFile = cfg.TLS.KeyFile
		mgmtCfg.CAFile = cfg.TLS.CAFile
		mgmtCfg.RequireClientCert = true
	}
	mgmtServer, err = mgmt.NewServer(mgmtCfg)
	if err != nil {
		logx.System().Error("mgmt server init failed", "error", err)
		os.Exit(1)
	}
	mgmtServer.SetController(bpfLoader.Ctrl)
	mgmtServer.SetAnalyzer(apt)
	mgmtServer.StartAlertForwarder(apt.AlertCh)
	if strings.TrimSpace(cfg.API.GRPC) != "" {
		if err := mgmtServer.Start(); err != nil {
			logx.System().Error("mgmt server start failed", "error", err)
			os.Exit(1)
		}
		defer mgmtServer.Stop()
		logx.System().Info("mgmt gRPC server started", "addr", cfg.API.GRPC, "tls", cfg.TLS.Enable, "mtls", cfg.TLS.Enable)
	} else {
		logx.System().Info("mgmt gRPC listener disabled", "reason", "api.grpc is empty")
	}

	// ── Real-time alert persistence (NDJSON) ──────────────
	alertPath := filepath.Join(cfg.Output.Dir, "alerts.ndjson")
	alertEnc, err := newRotatingJSONEncoder(alertPath, cfg.Output.AlertMaxFileBytes, cfg.Output.AlertRetainFiles, cfg.Output.AlertRetainBytes)
	if err != nil {
		logx.System().Error("alert file open failed", "error", err)
	}
	if alertEnc != nil {
		defer func() { _ = alertEnc.Close() }()
	}

	// ── Signals: shutdown (SIGINT/SIGTERM) + reload (SIGHUP) ──
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT)

	logx.System().Info("daemon started",
		"events", "RingBuf → Pipeline → Graph → Analyzer",
		"storage", "Hot nodes (LRU cache) + Cold nodes & edges (RocksDB)",
		"merge", "5s sliding window dedup",
		"backpressure", "auto at 70% memory",
	)

	eventCount := 0
	includeComms := make(map[string]struct{}, len(cfg.Capture.IncludeComms))
	for _, comm := range cfg.Capture.IncludeComms {
		if normalized := config.NormalizeComm(comm); normalized != "" {
			includeComms[normalized] = struct{}{}
		}
	}
	metricsTicker := time.NewTicker(15 * time.Second)
	defer metricsTicker.Stop()

loop:
	for {
		select {
		case evt, ok := <-eventCh:
			if !ok {
				logx.System().Warn("collector event channel closed")
				eventCh = nil
				continue
			}
			if evt == nil {
				logx.System().Warn("collector emitted nil event")
				continue
			}
			if len(includeComms) > 0 {
				if _, ok := includeComms[config.NormalizeComm(evt.Comm)]; !ok {
					continue
				}
			}
			evt.Enrich()
			stages.process(evt)
			pipe.AddEvent(evt)
			if err := writer.Write(evt); err != nil {
				logx.System().Error("event write error", "error", err)
				storeHealthy = false
			} else {
				storeHealthy = true
			}
			eventCount++
			eventsIngested = uint64(eventCount)

			// Track dropped events via backpressure signal
			select {
			case <-pipe.PauseCh():
				eventsDropped++
			default:
			}
			// Note: metrics.EventsIngested and metrics.PipelineEventsProcessed
			// are already incremented by collector.Start and pipe.AddEvent.

		case err, ok := <-errCh:
			if !ok {
				logx.System().Warn("collector error channel closed")
				errCh = nil
				continue
			}
			if err != nil {
				logx.System().Error("collector error", "error", err)
			}

		case al := <-apt.AlertCh:
			logx.System().Warn("alert triggered", "alert", al.String())
			logx.Audit().Warn("security_alert", "alert", al.String())
			if alertEnc != nil {
				if err := alertEnc.Encode(al); err != nil {
					logx.System().Error("alert write failed", "error", err)
				}
			}
			workflowAlert, deliver := alertWorkflow.Ingest(notify.Alert{
				ID:        al.AlertNodeID,
				Timestamp: al.DetectedAt,
				Severity:  notify.Severity(al.Severity.String()),
				Pattern:   string(al.Pattern),
				Headline:  al.Headline,
				Reason:    al.Reason,
				Source:    "analyzer",
			})
			if notifyMgr != nil && deliver {
				notifyMgr.Send(toNotifyAlert(workflowAlert))
			}

		case <-pipe.PauseCh():
			logx.System().Warn("backpressure: pausing ring buffer read")
			pipelineHealthy = false
			metrics.PipelineBackpressure.Inc()
			select {
			case <-pipe.ResumeCh():
				logx.System().Info("backpressure: resuming ring buffer read")
				pipelineHealthy = true
			case <-sigCh:
				break loop
			case <-time.After(10 * time.Second):
				logx.System().Warn("backpressure: forced resume after timeout")
				pipelineHealthy = true
			}

		case <-metricsTicker.C:
			// Periodic system metric updates
			updateSystemMetrics(startTime, eventsDropped)

			// systemd watchdog heartbeat
			sdNotifyWatchdog()

		case sig := <-sigCh:
			if sig == syscall.SIGQUIT {
				logx.System().Info("SIGQUIT received, dumping goroutine stacks")
				buf := make([]byte, 1<<20)
				n := runtime.Stack(buf, true)
				logx.System().Info("goroutine dump", "stack", string(buf[:n]))
				continue
			}
			if sig == syscall.SIGHUP {
				logx.System().Info("SIGHUP received, reloading config")
				newCfg, err := config.Load(*configPath)
				if err != nil {
					logx.System().Error("config reload failed", "error", err)
					continue
				}
				// Reload analyzer config (atomic pointer swap)
				newAptCfg := &analyzer.Config{
					ScanInterval:        time.Duration(newCfg.Analyzer.ScanInterval.Duration),
					DeepTaintThreshold:  newCfg.Analyzer.DeepTaintThreshold,
					Quiet:               newCfg.Analyzer.Quiet,
					OnlineMLEnabled:     newCfg.Analyzer.OnlineMLEnabled,
					MLModelDir:          newCfg.Analyzer.MLModelDir,
					MLDeployGatePath:    newCfg.Analyzer.MLDeployGatePath,
					RequireMLDeployGate: newCfg.Analyzer.RequireMLDeployGate,
					MLThreshold:         newCfg.Analyzer.MLThreshold,
					MLMinNodes:          newCfg.Analyzer.MLMinNodes,
					MLMinEdges:          newCfg.Analyzer.MLMinEdges,
				}
				for _, p := range newCfg.Analyzer.EnablePatterns {
					newAptCfg.EnablePatterns = append(newAptCfg.EnablePatterns, analyzer.PatternID(p))
				}
				apt.ReloadConfig(newAptCfg)
				includeComms = make(map[string]struct{}, len(newCfg.Capture.IncludeComms))
				for _, comm := range newCfg.Capture.IncludeComms {
					if normalized := config.NormalizeComm(comm); normalized != "" {
						includeComms[normalized] = struct{}{}
					}
				}

				// Reload taint seeds
				if newCfg.TaintSecrets.UntrustedComms != nil || newCfg.TaintSecrets.NetworkTools != nil {
					untrusted := make(map[string]bool)
					for _, c := range newCfg.TaintSecrets.UntrustedComms {
						untrusted[c] = true
					}
					network := make(map[string]bool)
					for _, c := range newCfg.TaintSecrets.NetworkTools {
						network[c] = true
					}
					analyzer.ReloadTaintSeeds(untrusted, network, newCfg.TaintSecrets.SensitivePaths)
				}

				// Update log level if changed
				if newCfg.Log.Level != cfg.Log.Level {
					logx.Init(newCfg.Log.Level, newCfg.Log.Format)
				}

				cfg = newCfg
				logx.System().Info("config reloaded successfully")
				continue
			}
			logx.System().Info("shutdown signal received", "signal", fmt.Sprintf("%v", sig))
			fmt.Printf("\nsignal %v, shutting down...\n", sig)
			break loop
		}
	}

	// ── Final report ────────────────────────────────────
	graphStats := graph.Stats()
	alerts := apt.Alerts()
	pipeStats := pipe.Stats()

	logx.System().Info("shutdown complete",
		"events_processed", eventCount,
		"graph_nodes", graphStats.Nodes,
		"graph_edges", graphStats.Edges,
		"alerts", len(alerts),
	)

	if cache, ok := pipeStats["cache"].(map[string]interface{}); ok {
		logx.System().Info("pipeline stats", "cache_size", cache["size"])
	}

	// ── Serialize provenance graph ──────────────────────
	outDir := cfg.Output.Dir
	if outDir == "" {
		outDir = "."
	}
	if err := os.MkdirAll(outDir, 0755); err != nil {
		logx.System().Error("create output dir failed", "dir", outDir, "error", err)
		return
	}

	jsonPath := filepath.Join(outDir, "provenance.json")
	f, err := os.Create(jsonPath)
	if err == nil {
		defer func() { _ = f.Close() }()
		if err := graph.SerializeJSON(f); err != nil {
			logx.System().Error("JSON serialize error", "error", err)
		} else {
			logx.System().Info("saved graph JSON", "path", jsonPath)
		}
	}

	graphmlPath := filepath.Join(outDir, "provenance.graphml")
	f2, err := os.Create(graphmlPath)
	if err == nil {
		defer func() { _ = f2.Close() }()
		if err := graph.SerializeGraphML(f2); err != nil {
			logx.System().Error("GraphML error", "error", err)
		} else {
			logx.System().Info("saved graph GraphML", "path", graphmlPath)
		}
	}

}

// writePIDFile writes the daemon PID to /var/run/providaptd.pid.
func writePIDFile() {
	if err := os.MkdirAll(filepath.Dir(pidFile), 0755); err != nil {
		logx.System().Error("pidfile dir error", "error", err)
		return
	}
	if err := os.WriteFile(pidFile, []byte(strconv.Itoa(os.Getpid())+"\n"), 0644); err != nil {
		logx.System().Error("pidfile write error", "error", err)
	}
}

// updateSystemMetrics pushes system-level Prometheus metrics.
func updateSystemMetrics(startTime time.Time, eventsDropped uint64) {
	metrics.UptimeSeconds.Set(time.Since(startTime).Seconds())
	metrics.EventsDroppedTotal.Add(float64(eventsDropped))

	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	metrics.MemoryUsageBytes.Set(float64(m.Alloc))

	// Approximate CPU: goroutines as a proxy
	metrics.CPUUsageRatio.Set(float64(runtime.NumGoroutine()) / 1000.0)
}

// healthStatus returns "healthy" when all subsystems are OK, else "unhealthy".
func healthStatus(pipelineHealthy, storeHealthy bool) string {
	if pipelineHealthy && storeHealthy {
		return "healthy"
	}
	return "unhealthy"
}

func formatTimePtr(value time.Time) string {
	if value.IsZero() {
		return ""
	}
	return value.UTC().Format(time.RFC3339)
}

func pathWithin(root, candidate string) bool {
	rootAbs, err := filepath.Abs(root)
	if err != nil {
		return false
	}
	candidateAbs, err := filepath.Abs(candidate)
	if err != nil {
		return false
	}
	if candidateAbs == rootAbs {
		return true
	}
	return strings.HasPrefix(candidateAbs, rootAbs+string(os.PathSeparator))
}

func isPostgresDSN(value string) bool {
	trimmed := strings.ToLower(strings.TrimSpace(value))
	return strings.HasPrefix(trimmed, "postgres://") || strings.HasPrefix(trimmed, "postgresql://")
}

func redactStateBackend(value string) string {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" || !strings.Contains(trimmed, "://") {
		return trimmed
	}
	parsed, err := url.Parse(trimmed)
	if err != nil {
		return "<redacted-backend-url>"
	}
	if parsed.User != nil {
		if username := parsed.User.Username(); username != "" {
			parsed.User = url.UserPassword(username, "<redacted>")
		} else {
			parsed.User = url.User("<redacted>")
		}
	}
	parsed.RawQuery = redactURLQuery(parsed.Query()).Encode()
	return parsed.String()
}

func redactURLQuery(values url.Values) url.Values {
	for key := range values {
		lower := strings.ToLower(key)
		if strings.Contains(lower, "password") || strings.Contains(lower, "token") || strings.Contains(lower, "secret") || strings.Contains(lower, "key") {
			values.Set(key, "<redacted>")
		}
	}
	return values
}

func sdNotifyWatchdog() {
	socket := os.Getenv("NOTIFY_SOCKET")
	if socket == "" {
		return
	}
	// Abstract namespace sockets start with @ — replace with null byte
	if socket[0] == '@' {
		socket = "\x00" + socket[1:]
	}
	addr := &net.UnixAddr{Name: socket, Net: "unixgram"}
	conn, err := net.DialUnix("unixgram", nil, addr)
	if err != nil {
		return
	}
	defer func() { _ = conn.Close() }()
	_, _ = conn.Write([]byte("WATCHDOG=1"))
}
