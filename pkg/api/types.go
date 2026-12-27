// Copyright (c) 2026 Chaoqun-Guo
// SPDX-License-Identifier: Apache-2.0

// Package api provides a lightweight HTTP API for the ProvidAPT
// provenance graph, supporting Cytoscape.js-compatible graph export,
// interactive node backtracking, and alert SVG snapshots.
//
// All endpoints return JSON (except SVG which returns image/svg+xml).
package api

// Health check types

// HealthStatus represents the current health of the daemon.
type HealthStatus struct {
	Status               string `json:"status"`         // "healthy" or "unhealthy"
	UptimeSeconds        int64  `json:"uptime_seconds"` // process uptime
	EbpfCollector        bool   `json:"ebpf_collector"` // eBPF ring buffer active
	AttachmentMode       string `json:"attachment_mode,omitempty"`
	PipelineHealthy      bool   `json:"pipeline_healthy"`       // pipeline processing
	StoreHealthy         bool   `json:"store_healthy"`          // storage backend
	EventsIngested       uint64 `json:"events_ingested"`        // total ingested
	EventsDropped        uint64 `json:"events_dropped"`         // total dropped
	MemoryBytes          uint64 `json:"memory_bytes"`           // RSS in bytes
	Version              string `json:"version"`                // build version
	SanityCheck          string `json:"sanity_check,omitempty"` // "pass", "fail", or "" (not run)
	PIDWhitelistEntries  int    `json:"pid_whitelist_entries,omitempty"`
	TaintedProcesses     int    `json:"tainted_processes,omitempty"`
	ActiveSampleCounters int    `json:"active_sample_counters,omitempty"`
	TelemetryEnabled     bool   `json:"telemetry_enabled,omitempty"`
	TelemetryHealthy     bool   `json:"telemetry_healthy,omitempty"`
	TelemetryLastSuccess string `json:"telemetry_last_success,omitempty"`
	TelemetryLastError   string `json:"telemetry_last_error,omitempty"`
	TelemetryLastAck     string `json:"telemetry_last_ack,omitempty"`
	DesiredPolicyVersion int    `json:"desired_policy_version,omitempty"`
}

// HealthCheckFunc is called by /health to determine daemon health.
type HealthCheckFunc func() HealthStatus

type RuntimeDiagnostics struct {
	Version                  string                 `json:"version,omitempty"`
	APIRest                  string                 `json:"api_rest,omitempty"`
	APIGRPC                  string                 `json:"api_grpc,omitempty"`
	OpenSourceControlPlane   bool                   `json:"open_source_control_plane"`
	TLSEnabled               bool                   `json:"tls_enabled"`
	MTLSEnabled              bool                   `json:"mtls_enabled"`
	KernelAttachmentMode     string                 `json:"kernel_attachment_mode,omitempty"`
	PolicyEnabled            bool                   `json:"policy_enabled"`
	PolicyEndpoint           string                 `json:"policy_endpoint,omitempty"`
	PolicyBundleDir          string                 `json:"policy_bundle_dir,omitempty"`
	AppliedPolicyVersion     int                    `json:"applied_policy_version,omitempty"`
	TelemetryEndpoint        string                 `json:"telemetry_endpoint,omitempty"`
	TelemetryEnabled         bool                   `json:"telemetry_enabled"`
	TelemetryHealthy         bool                   `json:"telemetry_healthy"`
	TelemetryLastAttempt     string                 `json:"telemetry_last_attempt,omitempty"`
	TelemetryLastSuccess     string                 `json:"telemetry_last_success,omitempty"`
	TelemetryLastError       string                 `json:"telemetry_last_error,omitempty"`
	TelemetryLastAck         string                 `json:"telemetry_last_ack,omitempty"`
	TelemetryFailures        int                    `json:"telemetry_consecutive_failures,omitempty"`
	TelemetryDesiredPolicy   int                    `json:"telemetry_desired_policy_version,omitempty"`
	OnlineMLEnabled          bool                   `json:"online_ml_enabled"`
	MLModelDir               string                 `json:"ml_model_dir,omitempty"`
	MLThreshold              float64                `json:"ml_threshold,omitempty"`
	ControlPlaneMode         string                 `json:"control_plane_mode,omitempty"`
	ControlPlaneRole         string                 `json:"control_plane_role,omitempty"`
	ControlPlaneStateBackend string                 `json:"control_plane_state_backend,omitempty"`
	StorageEncrypted         bool                   `json:"storage_encrypted"`
	StorageKeyConfigured     bool                   `json:"storage_key_configured"`
	OutputDir                string                 `json:"output_dir,omitempty"`
	SupportBundleEnabled     bool                   `json:"support_bundle_enabled"`
	IngestStages             map[string]interface{} `json:"ingest_stages,omitempty"`
	UpdatedAt                string                 `json:"updated_at,omitempty"`
}

type ClusterAgent struct {
	AgentID              string   `json:"agent_id"`
	Hostname             string   `json:"hostname,omitempty"`
	OS                   string   `json:"os,omitempty"`
	OSVersion            string   `json:"os_version,omitempty"`
	Kernel               string   `json:"kernel,omitempty"`
	Architecture         string   `json:"architecture,omitempty"`
	CPUCount             int      `json:"cpu_count,omitempty"`
	Group                string   `json:"group,omitempty"`
	Tags                 []string `json:"tags,omitempty"`
	Status               string   `json:"status"`
	StatusReason         string   `json:"status_reason,omitempty"`
	Version              string   `json:"version,omitempty"`
	LastReportAt         string   `json:"last_report_at,omitempty"`
	LastReportAge        int64    `json:"last_report_age_seconds"`
	EventsIngested       uint64   `json:"events_ingested,omitempty"`
	EventsDropped        uint64   `json:"events_dropped,omitempty"`
	GraphNodes           int      `json:"graph_nodes,omitempty"`
	GraphEdges           int      `json:"graph_edges,omitempty"`
	MemoryBytes          uint64   `json:"memory_bytes,omitempty"`
	UptimeSeconds        int64    `json:"uptime_seconds,omitempty"`
	PipelineHealthy      bool     `json:"pipeline_healthy"`
	StoreHealthy         bool     `json:"store_healthy"`
	AttachmentMode       string   `json:"attachment_mode,omitempty"`
	AppliedPolicyVersion int      `json:"applied_policy_version,omitempty"`
	AlertCount           int      `json:"alert_count,omitempty"`
	MLAlertCount         int      `json:"ml_alert_count,omitempty"`
	LastAlertID          string   `json:"last_alert_id,omitempty"`
	LastAlertPattern     string   `json:"last_alert_pattern,omitempty"`
	LastAlertSeverity    string   `json:"last_alert_severity,omitempty"`
	LastAlertHeadline    string   `json:"last_alert_headline,omitempty"`
	LastAlertReason      string   `json:"last_alert_reason,omitempty"`
	EnrollmentStatus     string   `json:"enrollment_status,omitempty"`
	EnrollmentNote       string   `json:"enrollment_note,omitempty"`
	EnrollmentUpdatedAt  string   `json:"enrollment_updated_at,omitempty"`
	CertFingerprint      string   `json:"cert_fingerprint,omitempty"`
}

type ClusterOverview struct {
	UpdatedAt      string         `json:"updated_at"`
	Tenant         string         `json:"tenant,omitempty"`
	TotalAgents    int            `json:"total_agents"`
	HealthyAgents  int            `json:"healthy_agents"`
	DegradedAgents int            `json:"degraded_agents"`
	Agents         []ClusterAgent `json:"agents"`
}

type ClusterOverviewFunc func() ClusterOverview

type HAStatus struct {
	UpdatedAt      string   `json:"updated_at"`
	Mode           string   `json:"mode"`
	NodeID         string   `json:"node_id,omitempty"`
	Role           string   `json:"role,omitempty"`
	LeaderID       string   `json:"leader_id,omitempty"`
	Healthy        bool     `json:"healthy"`
	PeerCount      int      `json:"peer_count"`
	Peers          []string `json:"peers,omitempty"`
	StateBackend   string   `json:"state_backend,omitempty"`
	LastCheckpoint string   `json:"last_checkpoint,omitempty"`
	FailoverReady  bool     `json:"failover_ready"`
	Message        string   `json:"message,omitempty"`
}

type HAStatusFunc func() HAStatus

type FleetList struct {
	UpdatedAt string               `json:"updated_at"`
	Group     string               `json:"group,omitempty"`
	Tag       string               `json:"tag,omitempty"`
	Agents    []ClusterAgent       `json:"agents"`
	History   []ControlActionAudit `json:"history,omitempty"`
}

type FleetListFunc func(group, tag string) FleetList

type FleetUpdate struct {
	AgentID  string   `json:"agent_id"`
	AgentIDs []string `json:"agent_ids,omitempty"`
	Action   string   `json:"action,omitempty"`
	Group    string   `json:"group,omitempty"`
	Tags     []string `json:"tags,omitempty"`
	Status   string   `json:"status,omitempty"`
	Note     string   `json:"note,omitempty"`
	Actor    string   `json:"actor,omitempty"`
	Role     string   `json:"role,omitempty"`
}

type FleetUpdateFunc func(update FleetUpdate) error

type FleetUpdateItemResult struct {
	AgentID string `json:"agent_id"`
	Status  string `json:"status"`
	Message string `json:"message,omitempty"`
}

type FleetUpdateResult struct {
	Status    string                  `json:"status"`
	Processed int                     `json:"processed"`
	Succeeded int                     `json:"succeeded"`
	Failed    int                     `json:"failed"`
	Results   []FleetUpdateItemResult `json:"results"`
}

type SupportBundleSummary struct {
	LastBundlePath  string               `json:"last_bundle_path,omitempty"`
	LastArchivePath string               `json:"last_archive_path,omitempty"`
	LastReason      string               `json:"last_reason,omitempty"`
	LastActor       string               `json:"last_actor,omitempty"`
	LastRole        string               `json:"last_role,omitempty"`
	LastStatus      string               `json:"last_status,omitempty"`
	LastBundleAt    string               `json:"last_bundle_at,omitempty"`
	LastArchiveAt   string               `json:"last_archive_at,omitempty"`
	Redacted        bool                 `json:"redacted,omitempty"`
	DownloadURL     string               `json:"download_url,omitempty"`
	History         []ControlActionAudit `json:"history,omitempty"`
}

type SupportBundleFunc func() SupportBundleSummary

type SupportBundleDownload struct {
	Path     string
	FileName string
}

type SupportBundleDownloadFunc func(actor, role string) (SupportBundleDownload, error)

type SupportBundleActionRequest struct {
	Reason string `json:"reason,omitempty"`
	Note   string `json:"note,omitempty"`
	Actor  string `json:"actor,omitempty"`
	Role   string `json:"role,omitempty"`
}

type SupportBundleActionResult struct {
	Status      string `json:"status"`
	Message     string `json:"message,omitempty"`
	BundlePath  string `json:"bundle_path,omitempty"`
	ArchivePath string `json:"archive_path,omitempty"`
	DownloadURL string `json:"download_url,omitempty"`
	Redacted    bool   `json:"redacted,omitempty"`
	Reason      string `json:"reason,omitempty"`
	PerformedAt string `json:"performed_at"`
}

type SupportBundleActionFunc func(req SupportBundleActionRequest) (SupportBundleActionResult, error)

type BackupSummary struct {
	LastBackupPath  string               `json:"last_backup_path,omitempty"`
	LastRestorePath string               `json:"last_restore_path,omitempty"`
	LastAction      string               `json:"last_action,omitempty"`
	LastActor       string               `json:"last_actor,omitempty"`
	LastRole        string               `json:"last_role,omitempty"`
	LastStatus      string               `json:"last_status,omitempty"`
	LastMessage     string               `json:"last_message,omitempty"`
	LastBackupAt    string               `json:"last_backup_at,omitempty"`
	LastRestoreAt   string               `json:"last_restore_at,omitempty"`
	SizeBytes       int64                `json:"size_bytes,omitempty"`
	DownloadURL     string               `json:"download_url,omitempty"`
	History         []ControlActionAudit `json:"history,omitempty"`
}

type BackupFunc func() BackupSummary

type BackupDownload struct {
	Path     string
	FileName string
}

type BackupDownloadFunc func(actor, role string) (BackupDownload, error)

type BackupActionRequest struct {
	Action     string `json:"action,omitempty"`
	BackupPath string `json:"backup_path,omitempty"`
	TargetDir  string `json:"target_dir,omitempty"`
	Note       string `json:"note,omitempty"`
	Actor      string `json:"actor,omitempty"`
	Role       string `json:"role,omitempty"`
}

type BackupActionResult struct {
	Status      string `json:"status"`
	Message     string `json:"message,omitempty"`
	Action      string `json:"action,omitempty"`
	BackupPath  string `json:"backup_path,omitempty"`
	RestorePath string `json:"restore_path,omitempty"`
	DownloadURL string `json:"download_url,omitempty"`
	SizeBytes   int64  `json:"size_bytes,omitempty"`
	PerformedAt string `json:"performed_at"`
}

type BackupActionFunc func(req BackupActionRequest) (BackupActionResult, error)

type SecurityStatus struct {
	UpdatedAt      string               `json:"updated_at"`
	CertFile       string               `json:"cert_file,omitempty"`
	KeyFile        string               `json:"key_file,omitempty"`
	CAFile         string               `json:"ca_file,omitempty"`
	RotationNeeded bool                 `json:"rotation_needed"`
	LastStatus     string               `json:"last_status,omitempty"`
	LastMessage    string               `json:"last_message,omitempty"`
	LastRotatedAt  string               `json:"last_rotated_at,omitempty"`
	History        []ControlActionAudit `json:"history,omitempty"`
}

type SecurityStatusFunc func() SecurityStatus

type SecurityActionRequest struct {
	Action string `json:"action,omitempty"`
	Note   string `json:"note,omitempty"`
	Actor  string `json:"actor,omitempty"`
	Role   string `json:"role,omitempty"`
}

type SecurityActionResult struct {
	Status      string `json:"status"`
	Message     string `json:"message,omitempty"`
	Action      string `json:"action,omitempty"`
	CertFile    string `json:"cert_file,omitempty"`
	PerformedAt string `json:"performed_at"`
}

type SecurityActionFunc func(req SecurityActionRequest) (SecurityActionResult, error)

type AuditEntry struct {
	ID        string                 `json:"id"`
	Timestamp string                 `json:"timestamp"`
	Category  string                 `json:"category"`
	Severity  string                 `json:"severity"`
	Message   string                 `json:"message"`
	Source    string                 `json:"source"`
	Details   map[string]interface{} `json:"details,omitempty"`
}

type AuditFeed struct {
	UpdatedAt string       `json:"updated_at"`
	Tenant    string       `json:"tenant,omitempty"`
	Category  string       `json:"category,omitempty"`
	Source    string       `json:"source,omitempty"`
	Entries   []AuditEntry `json:"entries"`
}

type AuditQueryFunc func(category, source string, limit int) AuditFeed

type SIEMStatus struct {
	Enabled         bool   `json:"enabled"`
	Provider        string `json:"provider,omitempty"`
	Endpoint        string `json:"endpoint,omitempty"`
	Format          string `json:"format,omitempty"`
	MinSeverity     string `json:"min_severity,omitempty"`
	OutboxPath      string `json:"outbox_path,omitempty"`
	LastForwardedAt string `json:"last_forwarded_at,omitempty"`
	LastStatus      string `json:"last_status,omitempty"`
	LastError       string `json:"last_error,omitempty"`
	ForwardedEvents int    `json:"forwarded_events"`
}

type ChangeApproval struct {
	ID          string `json:"id"`
	Action      string `json:"action"`
	Target      string `json:"target,omitempty"`
	Status      string `json:"status"`
	RequestedBy string `json:"requested_by,omitempty"`
	RequestedAt string `json:"requested_at,omitempty"`
	ExpiresAt   string `json:"expires_at,omitempty"`
	ApprovedBy  string `json:"approved_by,omitempty"`
	ApprovedAt  string `json:"approved_at,omitempty"`
	UsedBy      string `json:"used_by,omitempty"`
	UsedAt      string `json:"used_at,omitempty"`
	Note        string `json:"note,omitempty"`
}

type ApprovalStatus struct {
	Enabled         bool             `json:"enabled"`
	RequiredActions []string         `json:"required_actions,omitempty"`
	TTL             string           `json:"ttl,omitempty"`
	Pending         []ChangeApproval `json:"pending,omitempty"`
	History         []ChangeApproval `json:"history,omitempty"`
}

type ComplianceStatus struct {
	UpdatedAt          string         `json:"updated_at"`
	Tenant             string         `json:"tenant,omitempty"`
	RetentionDays      int            `json:"retention_days"`
	MaxAuditEntries    int            `json:"max_audit_entries"`
	OldestAllowedAt    string         `json:"oldest_allowed_at,omitempty"`
	AuditEntries       int            `json:"audit_entries"`
	AuditOldestAt      string         `json:"audit_oldest_at,omitempty"`
	AuditNewestAt      string         `json:"audit_newest_at,omitempty"`
	LastRetentionAt    string         `json:"last_retention_at,omitempty"`
	LastArchivePath    string         `json:"last_archive_path,omitempty"`
	LastArchivedCount  int            `json:"last_archived_count,omitempty"`
	LastExportPath     string         `json:"last_export_path,omitempty"`
	LastReportPath     string         `json:"last_report_path,omitempty"`
	LastActionStatus   string         `json:"last_action_status,omitempty"`
	LastActionMessage  string         `json:"last_action_message,omitempty"`
	ReadinessScore     int            `json:"readiness_score"`
	ReadinessGrade     string         `json:"readiness_grade,omitempty"`
	SIEM               SIEMStatus     `json:"siem"`
	Approvals          ApprovalStatus `json:"approvals"`
	RecommendedActions []string       `json:"recommended_actions,omitempty"`
}

type ComplianceActionRequest struct {
	Action     string `json:"action"`
	Format     string `json:"format,omitempty"`
	ApprovalID string `json:"approval_id,omitempty"`
	Target     string `json:"target,omitempty"`
	Note       string `json:"note,omitempty"`
	Actor      string `json:"actor,omitempty"`
	Role       string `json:"role,omitempty"`
}

type ComplianceActionResult struct {
	Status      string            `json:"status"`
	Message     string            `json:"message,omitempty"`
	Path        string            `json:"path,omitempty"`
	Artifacts   map[string]string `json:"artifacts,omitempty"`
	Approval    *ChangeApproval   `json:"approval,omitempty"`
	SIEM        *SIEMStatus       `json:"siem,omitempty"`
	PerformedAt string            `json:"performed_at"`
}

type ComplianceStatusFunc func() ComplianceStatus
type ComplianceActionFunc func(req ComplianceActionRequest) (ComplianceActionResult, error)

type UpgradeReadiness struct {
	UpdatedAt         string               `json:"updated_at"`
	CurrentVersion    string               `json:"current_version,omitempty"`
	GuidePath         string               `json:"guide_path,omitempty"`
	ManifestURL       string               `json:"manifest_url,omitempty"`
	PackagePath       string               `json:"package_path,omitempty"`
	DownloadURL       string               `json:"download_url,omitempty"`
	PackagePresent    bool                 `json:"package_present"`
	ExpectedSHA256    string               `json:"expected_sha256,omitempty"`
	PackageSHA256     string               `json:"package_sha256,omitempty"`
	PackageVerified   bool                 `json:"package_verified"`
	SignaturePath     string               `json:"signature_path,omitempty"`
	SignaturePresent  bool                 `json:"signature_present"`
	SignatureVerified bool                 `json:"signature_verified"`
	RollbackPlan      string               `json:"rollback_plan,omitempty"`
	RollbackReady     bool                 `json:"rollback_ready"`
	PreflightReady    bool                 `json:"preflight_ready"`
	LastVerifiedAt    string               `json:"last_verified_at,omitempty"`
	LastError         string               `json:"last_error,omitempty"`
	LastAction        string               `json:"last_action,omitempty"`
	LastActor         string               `json:"last_actor,omitempty"`
	LastActionAt      string               `json:"last_action_at,omitempty"`
	LastNote          string               `json:"last_note,omitempty"`
	ApplyCommand      string               `json:"apply_command,omitempty"`
	RollbackCommand   string               `json:"rollback_command,omitempty"`
	CanaryPercent     int                  `json:"canary_percent,omitempty"`
	AppliedAt         string               `json:"applied_at,omitempty"`
	RolledBackAt      string               `json:"rolled_back_at,omitempty"`
	History           []ControlActionAudit `json:"history,omitempty"`
}

type UpgradeReadinessFunc func() UpgradeReadiness

type UpgradeActionRequest struct {
	Action         string `json:"action"`
	Note           string `json:"note,omitempty"`
	ManifestURL    string `json:"manifest_url,omitempty"`
	PackagePath    string `json:"package_path,omitempty"`
	DownloadURL    string `json:"download_url,omitempty"`
	ExpectedSHA256 string `json:"expected_sha256,omitempty"`
	SignaturePath  string `json:"signature_path,omitempty"`
	RollbackPlan   string `json:"rollback_plan,omitempty"`
	Actor          string `json:"actor,omitempty"`
	Role           string `json:"role,omitempty"`
}

type UpgradeActionResult struct {
	Status            string `json:"status"`
	Message           string `json:"message,omitempty"`
	ManifestURL       string `json:"manifest_url,omitempty"`
	PackagePath       string `json:"package_path,omitempty"`
	DownloadURL       string `json:"download_url,omitempty"`
	PackageSHA256     string `json:"package_sha256,omitempty"`
	PackageVerified   bool   `json:"package_verified"`
	SignaturePath     string `json:"signature_path,omitempty"`
	SignatureVerified bool   `json:"signature_verified"`
	PreflightReady    bool   `json:"preflight_ready"`
	PerformedAt       string `json:"performed_at,omitempty"`
}

type UpgradeActionFunc func(req UpgradeActionRequest) (UpgradeActionResult, error)

type PolicySummary struct {
	Version          int      `json:"version"`
	State            string   `json:"state"`
	Notes            string   `json:"notes,omitempty"`
	UpdatedAt        string   `json:"updated_at,omitempty"`
	PublishedAt      string   `json:"published_at,omitempty"`
	ActiveRules      int      `json:"active_rules"`
	SigmaRuleIDs     []string `json:"sigma_rule_ids,omitempty"`
	WhitelistCount   int      `json:"whitelist_count"`
	TaintSourceCount int      `json:"taint_source_count"`
	DeploymentStatus string   `json:"deployment_status,omitempty"`
	TargetGroup      string   `json:"target_group,omitempty"`
	TargetTag        string   `json:"target_tag,omitempty"`
	TargetAgents     int      `json:"target_agents,omitempty"`
	AckedAgents      int      `json:"acked_agents,omitempty"`
	PendingAgents    int      `json:"pending_agents,omitempty"`
	BundlePath       string   `json:"bundle_path,omitempty"`
	BundleSHA256     string   `json:"bundle_sha256,omitempty"`
}

type PolicyCenter struct {
	UpdatedAt string               `json:"updated_at"`
	Current   PolicySummary        `json:"current"`
	Draft     PolicySummary        `json:"draft"`
	History   []PolicySummary      `json:"history"`
	Diff      []PolicyDiff         `json:"diff,omitempty"`
	Actions   []ControlActionAudit `json:"actions,omitempty"`
}

type PolicyCenterFunc func() PolicyCenter

type PolicyDiff struct {
	Field  string      `json:"field"`
	Before interface{} `json:"before,omitempty"`
	After  interface{} `json:"after,omitempty"`
	Status string      `json:"status"`
}

type PolicyBundleDownload struct {
	Path     string
	FileName string
	SHA256   string
	Version  int
}

type PolicyBundleDownloadFunc func(version int, actor, role string) (PolicyBundleDownload, error)

type PolicyActionRequest struct {
	Action          string `json:"action"`
	Notes           string `json:"notes,omitempty"`
	TargetVersion   int    `json:"target_version,omitempty"`
	TargetGroup     string `json:"target_group,omitempty"`
	TargetTag       string `json:"target_tag,omitempty"`
	RuleID          string `json:"rule_id,omitempty"`
	RuleYAML        string `json:"rule_yaml,omitempty"`
	WhitelistTarget string `json:"whitelist_target,omitempty"`
	WhitelistValue  string `json:"whitelist_value,omitempty"`
	TaintPrefix     string `json:"taint_prefix,omitempty"`
	TaintLabel      string `json:"taint_label,omitempty"`
	Actor           string `json:"actor,omitempty"`
	Role            string `json:"role,omitempty"`
}

type PolicyActionFunc func(req PolicyActionRequest) (PolicySummary, error)

type AlertWorkflowSummary struct {
	Total      int `json:"total"`
	Open       int `json:"open"`
	Assigned   int `json:"assigned"`
	Suppressed int `json:"suppressed"`
	Closed     int `json:"closed"`
}

type AlertWorkflowItem struct {
	ID             string            `json:"id"`
	Severity       string            `json:"severity"`
	Pattern        string            `json:"pattern"`
	Headline       string            `json:"headline"`
	Reason         string            `json:"reason,omitempty"`
	Source         string            `json:"source,omitempty"`
	Status         string            `json:"status"`
	Assignee       string            `json:"assignee,omitempty"`
	Count          int               `json:"count"`
	FirstSeen      string            `json:"first_seen,omitempty"`
	LastSeen       string            `json:"last_seen,omitempty"`
	LastNotifiedAt string            `json:"last_notified_at,omitempty"`
	SilenceUntil   string            `json:"silence_until,omitempty"`
	SLADeadline    string            `json:"sla_deadline,omitempty"`
	SLAStatus      string            `json:"sla_status,omitempty"`
	SLASecondsLeft int64             `json:"sla_seconds_left,omitempty"`
	Note           string            `json:"note,omitempty"`
	Details        map[string]string `json:"details,omitempty"`
}

type AlertFeedbackEntry struct {
	Schema         string `json:"schema,omitempty"`
	ID             string `json:"id"`
	AlertID        string `json:"alert_id"`
	Action         string `json:"action"`
	Classification string `json:"classification,omitempty"`
	Assignee       string `json:"assignee,omitempty"`
	Note           string `json:"note,omitempty"`
	Actor          string `json:"actor,omitempty"`
	Role           string `json:"role,omitempty"`
	CreatedAt      string `json:"created_at"`
}

type AlertFeedbackSummary struct {
	Total         int            `json:"total"`
	ByAction      map[string]int `json:"by_action,omitempty"`
	ByClass       map[string]int `json:"by_classification,omitempty"`
	Reviewed      int            `json:"reviewed"`
	NeedsReview   int            `json:"needs_review"`
	LatestEntryAt string         `json:"latest_entry_at,omitempty"`
}

type AlertFeedbackFeed struct {
	UpdatedAt string                 `json:"updated_at"`
	Summary   AlertFeedbackSummary   `json:"summary"`
	Entries   []AlertFeedbackEntry   `json:"entries"`
	Latest    map[string]interface{} `json:"latest_by_alert,omitempty"`
}

type AlertWorkflow struct {
	UpdatedAt string               `json:"updated_at"`
	Summary   AlertWorkflowSummary `json:"summary"`
	Alerts    []AlertWorkflowItem  `json:"alerts"`
	History   []ControlActionAudit `json:"history,omitempty"`
}

type AlertWorkflowFunc func(status, assignee string) AlertWorkflow

type AlertWorkflowActionRequest struct {
	Action         string   `json:"action"`
	AlertID        string   `json:"alert_id,omitempty"`
	AlertIDs       []string `json:"alert_ids,omitempty"`
	Assignee       string   `json:"assignee,omitempty"`
	Duration       string   `json:"duration,omitempty"`
	Note           string   `json:"note,omitempty"`
	Classification string   `json:"classification,omitempty"`
	Actor          string   `json:"actor,omitempty"`
	Role           string   `json:"role,omitempty"`
}

type AlertWorkflowActionFunc func(req AlertWorkflowActionRequest) (AlertWorkflowItem, error)

type AlertWorkflowActionResult struct {
	Status    string              `json:"status"`
	Processed int                 `json:"processed"`
	Succeeded int                 `json:"succeeded"`
	Failed    int                 `json:"failed"`
	Alerts    []AlertWorkflowItem `json:"alerts,omitempty"`
	Errors    []string            `json:"errors,omitempty"`
}

type GroundTruthRecord struct {
	Schema           string                 `json:"schema,omitempty"`
	RunID            string                 `json:"run_id,omitempty"`
	Timestamp        string                 `json:"timestamp,omitempty"`
	Category         string                 `json:"category,omitempty"`
	StepIndex        int                    `json:"step_index,omitempty"`
	StepID           string                 `json:"step_id,omitempty"`
	StepName         string                 `json:"step_name,omitempty"`
	Phase            string                 `json:"phase,omitempty"`
	Tactic           string                 `json:"tactic,omitempty"`
	TacticID         string                 `json:"tactic_id,omitempty"`
	TacticName       string                 `json:"tactic_name,omitempty"`
	Technique        string                 `json:"technique,omitempty"`
	TechniqueID      string                 `json:"technique_id,omitempty"`
	TechniqueName    string                 `json:"technique_name,omitempty"`
	MITREURL         string                 `json:"mitre_url,omitempty"`
	Command          string                 `json:"command,omitempty"`
	ExpectedEvent    string                 `json:"expected_event,omitempty"`
	ExpectedRelation string                 `json:"expected_relation,omitempty"`
	Actor            string                 `json:"actor,omitempty"`
	Object           string                 `json:"object,omitempty"`
	Malicious        bool                   `json:"malicious"`
	SourceFile       string                 `json:"source_file,omitempty"`
	Extra            map[string]interface{} `json:"extra,omitempty"`
}

type GroundTruthResponse struct {
	UpdatedAt  string              `json:"updated_at"`
	RunID      string              `json:"run_id,omitempty"`
	Files      []string            `json:"files"`
	Total      int                 `json:"total"`
	Malicious  int                 `json:"malicious"`
	Benign     int                 `json:"benign"`
	Phases     map[string]int      `json:"phases"`
	Records    []GroundTruthRecord `json:"records"`
	SourceHint string              `json:"source_hint,omitempty"`
}

type GroundTruthCorrelation struct {
	UpdatedAt       string                         `json:"updated_at"`
	RunID           string                         `json:"run_id,omitempty"`
	Total           int                            `json:"total"`
	Malicious       int                            `json:"malicious"`
	Benign          int                            `json:"benign"`
	MatchedRecords  int                            `json:"matched_records"`
	EventMatches    int                            `json:"event_matches"`
	AlertMatches    int                            `json:"alert_matches"`
	Traceable       int                            `json:"traceable"`
	CoveragePercent float64                        `json:"coverage_percent"`
	Records         []GroundTruthCorrelationRecord `json:"records"`
}

type GroundTruthCorrelationRecord struct {
	GroundTruth  GroundTruthRecord   `json:"ground_truth"`
	TraceNode    string              `json:"trace_node,omitempty"`
	EventMatches []EventRecord       `json:"event_matches,omitempty"`
	AlertMatches []AlertWorkflowItem `json:"alert_matches,omitempty"`
	Status       string              `json:"status"`
	Reason       string              `json:"reason,omitempty"`
}

type NotifyDeliverySummary struct {
	Delivered  int `json:"delivered"`
	Retrying   int `json:"retrying"`
	DeadLetter int `json:"dead_letter"`
}

type NotifyDeliveryRecord struct {
	ID            string `json:"id"`
	Notifier      string `json:"notifier"`
	AlertID       string `json:"alert_id"`
	Pattern       string `json:"pattern"`
	Severity      string `json:"severity"`
	Status        string `json:"status"`
	Attempt       int    `json:"attempt"`
	MaxAttempts   int    `json:"max_attempts"`
	LastAttemptAt string `json:"last_attempt_at,omitempty"`
	Error         string `json:"error,omitempty"`
	TicketKey     string `json:"ticket_key,omitempty"`
	TicketURL     string `json:"ticket_url,omitempty"`
	TicketType    string `json:"ticket_type,omitempty"`
}

type NotifyDeliveryCenter struct {
	UpdatedAt   string                 `json:"updated_at"`
	Summary     NotifyDeliverySummary  `json:"summary"`
	Recent      []NotifyDeliveryRecord `json:"recent"`
	DeadLetters []NotifyDeliveryRecord `json:"dead_letters"`
	History     []NotifyDeliveryAudit  `json:"history,omitempty"`
}

type NotifyDeliveryFunc func() NotifyDeliveryCenter

type ControlActionAudit struct {
	Action      string `json:"action"`
	Actor       string `json:"actor,omitempty"`
	Role        string `json:"role,omitempty"`
	TargetID    string `json:"target_id,omitempty"`
	Status      string `json:"status"`
	Message     string `json:"message,omitempty"`
	Note        string `json:"note,omitempty"`
	PerformedAt string `json:"performed_at"`
}

type NotifyDeliveryAudit struct {
	Action      string `json:"action"`
	Actor       string `json:"actor,omitempty"`
	Role        string `json:"role,omitempty"`
	Note        string `json:"note,omitempty"`
	DeliveryID  string `json:"delivery_id,omitempty"`
	Status      string `json:"status"`
	Message     string `json:"message,omitempty"`
	TicketKey   string `json:"ticket_key,omitempty"`
	TicketURL   string `json:"ticket_url,omitempty"`
	TicketType  string `json:"ticket_type,omitempty"`
	Processed   int    `json:"processed,omitempty"`
	Succeeded   int    `json:"succeeded,omitempty"`
	Failed      int    `json:"failed,omitempty"`
	Skipped     int    `json:"skipped,omitempty"`
	PerformedAt string `json:"performed_at"`
}

type NotifyDeliveryActionRequest struct {
	Action     string `json:"action"`
	DeliveryID string `json:"delivery_id,omitempty"`
	Actor      string `json:"actor,omitempty"`
	Role       string `json:"role,omitempty"`
	Note       string `json:"note,omitempty"`
}

type NotifyDeliveryActionResult struct {
	Status      string                 `json:"status"`
	Message     string                 `json:"message,omitempty"`
	Record      *NotifyDeliveryRecord  `json:"record,omitempty"`
	Records     []NotifyDeliveryRecord `json:"records,omitempty"`
	TicketKey   string                 `json:"ticket_key,omitempty"`
	TicketURL   string                 `json:"ticket_url,omitempty"`
	TicketType  string                 `json:"ticket_type,omitempty"`
	Processed   int                    `json:"processed,omitempty"`
	Succeeded   int                    `json:"succeeded,omitempty"`
	Failed      int                    `json:"failed,omitempty"`
	Skipped     int                    `json:"skipped,omitempty"`
	PerformedAt string                 `json:"performed_at"`
}

type NotifyDeliveryActionFunc func(req NotifyDeliveryActionRequest) (NotifyDeliveryActionResult, error)

type InvestigationNode struct {
	ID        string                 `json:"id"`
	Label     string                 `json:"label,omitempty"`
	Type      string                 `json:"type,omitempty"`
	ProvType  string                 `json:"prov_type,omitempty"`
	FirstSeen string                 `json:"first_seen,omitempty"`
	LastSeen  string                 `json:"last_seen,omitempty"`
	Attrs     map[string]interface{} `json:"attributes,omitempty"`
}

type InvestigationEdge struct {
	ID        string                 `json:"id"`
	Source    string                 `json:"source"`
	Target    string                 `json:"target"`
	Relation  string                 `json:"relation"`
	Timestamp string                 `json:"timestamp,omitempty"`
	Count     int                    `json:"count,omitempty"`
	Attrs     map[string]interface{} `json:"attributes,omitempty"`
}

type InvestigationReport struct {
	GeneratedAt     string              `json:"generated_at"`
	StartNode       string              `json:"start_node"`
	Direction       string              `json:"direction"`
	Depth           int                 `json:"depth"`
	NodeCount       int                 `json:"node_count"`
	EdgeCount       int                 `json:"edge_count"`
	ProcessCount    int                 `json:"process_count"`
	FileCount       int                 `json:"file_count"`
	NetworkCount    int                 `json:"network_count"`
	RiskSummary     string              `json:"risk_summary"`
	KeyObservations []string            `json:"key_observations"`
	Nodes           []InvestigationNode `json:"nodes"`
	Edges           []InvestigationEdge `json:"edges"`
}

type InvestigationReportBundle struct {
	Schema          string              `json:"schema"`
	GeneratedAt     string              `json:"generated_at"`
	Report          InvestigationReport `json:"report"`
	Markdown        string              `json:"markdown"`
	SVG             map[string]string   `json:"svg"`
	PNG             map[string]string   `json:"png"`
	KeyNodes        []InvestigationNode `json:"key_nodes"`
	Timeline        []InvestigationNode `json:"timeline"`
	SuspiciousPaths []string            `json:"suspicious_paths"`
	Aggregations    map[string]int      `json:"aggregations"`
	AnalystSteps    []string            `json:"analyst_steps"`
	ExportPackage   string              `json:"export_package"`
}
