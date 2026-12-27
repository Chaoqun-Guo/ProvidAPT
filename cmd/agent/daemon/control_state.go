// Copyright (c) 2026 Chaoqun-Guo
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package main

import (
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Chaoqun-Guo/ProvidAPT/pkg/api"
)

type deliveryActionAuditStore struct {
	mu      sync.RWMutex
	entries []api.NotifyDeliveryAudit
	limit   int
}

type controlActionAuditStore struct {
	mu      sync.RWMutex
	entries []api.ControlActionAudit
	limit   int
}

type supportBundleState struct {
	mu      sync.RWMutex
	summary api.SupportBundleSummary
}

type backupState struct {
	mu      sync.RWMutex
	summary api.BackupSummary
}

type securityState struct {
	mu      sync.RWMutex
	summary api.SecurityStatus
}

type upgradeState struct {
	mu      sync.RWMutex
	summary api.UpgradeReadiness
}

type complianceState struct {
	mu      sync.RWMutex
	summary api.ComplianceStatus
}

type approvalStore struct {
	mu      sync.RWMutex
	items   []api.ChangeApproval
	limit   int
	counter uint64
	path    string
}

type persistedApprovals struct {
	Counter uint64               `json:"counter"`
	Items   []api.ChangeApproval `json:"items"`
}

type upgradeManifestDocument struct {
	Version        string `json:"version"`
	DownloadURL    string `json:"download_url"`
	ExpectedSHA256 string `json:"expected_sha256"`
	SignatureURL   string `json:"signature_url"`
	ReleaseNotes   string `json:"release_notes"`
	PublishedAt    string `json:"published_at"`
	MinimumVersion string `json:"minimum_version"`
}

func newControlActionAuditStore(limit int) *controlActionAuditStore { //nolint:unparam
	if limit <= 0 {
		limit = controlActionHistoryLimit
	}
	return &controlActionAuditStore{
		entries: make([]api.ControlActionAudit, 0, limit),
		limit:   limit,
	}
}

func (s *controlActionAuditStore) record(action, actor, role, targetID, note, status, message string) {
	if s == nil {
		return
	}
	entry := api.ControlActionAudit{
		Action:      strings.TrimSpace(action),
		Actor:       strings.TrimSpace(actor),
		Role:        strings.TrimSpace(role),
		TargetID:    strings.TrimSpace(targetID),
		Status:      strings.TrimSpace(status),
		Message:     strings.TrimSpace(message),
		Note:        strings.TrimSpace(note),
		PerformedAt: time.Now().UTC().Format(time.RFC3339),
	}
	if entry.Status == "" {
		entry.Status = "unknown"
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.entries = append([]api.ControlActionAudit{entry}, s.entries...)
	if len(s.entries) > s.limit {
		s.entries = s.entries[:s.limit]
	}
}

func (s *controlActionAuditStore) snapshot() []api.ControlActionAudit {
	if s == nil {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]api.ControlActionAudit, len(s.entries))
	copy(out, s.entries)
	return out
}

func (s *supportBundleState) snapshot() api.SupportBundleSummary {
	if s == nil {
		return api.SupportBundleSummary{}
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := s.summary
	if out.History != nil {
		history := make([]api.ControlActionAudit, len(out.History))
		copy(history, out.History)
		out.History = history
	}
	return out
}

func (s *supportBundleState) update(bundlePath, reason, actor, role, status, performedAt string, history []api.ControlActionAudit) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.summary.LastBundlePath = strings.TrimSpace(bundlePath)
	s.summary.LastReason = strings.TrimSpace(reason)
	s.summary.LastActor = strings.TrimSpace(actor)
	s.summary.LastRole = strings.TrimSpace(role)
	s.summary.LastStatus = strings.TrimSpace(status)
	s.summary.LastBundleAt = strings.TrimSpace(performedAt)
	if history != nil {
		s.summary.History = make([]api.ControlActionAudit, len(history))
		copy(s.summary.History, history)
	}
}

func (s *supportBundleState) updateArchive(archivePath, archivedAt string, redacted bool) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.summary.LastArchivePath = strings.TrimSpace(archivePath)
	s.summary.LastArchiveAt = strings.TrimSpace(archivedAt)
	s.summary.Redacted = redacted
	s.summary.DownloadURL = ""
	if s.summary.LastArchivePath != "" {
		s.summary.DownloadURL = "/api/v1/control/support/download"
	}
}

func (s *backupState) snapshot() api.BackupSummary {
	if s == nil {
		return api.BackupSummary{}
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := s.summary
	if out.History != nil {
		history := make([]api.ControlActionAudit, len(out.History))
		copy(history, out.History)
		out.History = history
	}
	return out
}

func (s *backupState) update(summary api.BackupSummary) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.summary = summary
}

func (s *securityState) snapshot() api.SecurityStatus {
	if s == nil {
		return api.SecurityStatus{}
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := s.summary
	if out.History != nil {
		history := make([]api.ControlActionAudit, len(out.History))
		copy(history, out.History)
		out.History = history
	}
	return out
}

func (s *securityState) update(summary api.SecurityStatus) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.summary = summary
}

func (s *upgradeState) snapshot() api.UpgradeReadiness {
	if s == nil {
		return api.UpgradeReadiness{}
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := s.summary
	if out.History != nil {
		history := make([]api.ControlActionAudit, len(out.History))
		copy(history, out.History)
		out.History = history
	}
	return out
}

func (s *upgradeState) update(summary api.UpgradeReadiness) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.summary = summary
}

func (s *complianceState) snapshot() api.ComplianceStatus {
	if s == nil {
		return api.ComplianceStatus{}
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := s.summary
	if out.Approvals.Pending != nil {
		pending := make([]api.ChangeApproval, len(out.Approvals.Pending))
		copy(pending, out.Approvals.Pending)
		out.Approvals.Pending = pending
	}
	if out.Approvals.History != nil {
		history := make([]api.ChangeApproval, len(out.Approvals.History))
		copy(history, out.Approvals.History)
		out.Approvals.History = history
	}
	if out.RecommendedActions != nil {
		recommended := make([]string, len(out.RecommendedActions))
		copy(recommended, out.RecommendedActions)
		out.RecommendedActions = recommended
	}
	return out
}

func (s *complianceState) update(summary api.ComplianceStatus) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.summary = summary
}

func newApprovalStore(limit int) *approvalStore {
	if limit <= 0 {
		limit = controlActionHistoryLimit
	}
	return &approvalStore{items: make([]api.ChangeApproval, 0, limit), limit: limit}
}

func newPersistentApprovalStore(path string, limit int) *approvalStore {
	store := newApprovalStore(limit)
	store.path = strings.TrimSpace(path)
	if store.path == "" {
		return store
	}
	data, err := os.ReadFile(store.path)
	if err != nil {
		return store
	}
	var persisted persistedApprovals
	if err := json.Unmarshal(data, &persisted); err != nil {
		return store
	}
	store.counter = persisted.Counter
	store.items = append([]api.ChangeApproval(nil), persisted.Items...)
	if len(store.items) > store.limit {
		store.items = store.items[:store.limit]
	}
	return store
}

func (s *approvalStore) saveLocked() error {
	if s == nil || strings.TrimSpace(s.path) == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(persistedApprovals{Counter: s.counter, Items: s.items}, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, append(data, '\n'), 0600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

func (s *approvalStore) request(action, target, actor, note string, ttl time.Duration) api.ChangeApproval {
	if s == nil {
		return api.ChangeApproval{}
	}
	id := atomic.AddUint64(&s.counter, 1)
	now := time.Now().UTC()
	item := api.ChangeApproval{
		ID:          fmt.Sprintf("appr-%06d", id),
		Action:      strings.TrimSpace(action),
		Target:      strings.TrimSpace(target),
		Status:      "pending",
		RequestedBy: strings.TrimSpace(actor),
		RequestedAt: now.Format(time.RFC3339),
		Note:        strings.TrimSpace(note),
	}
	if ttl > 0 {
		item.ExpiresAt = now.Add(ttl).Format(time.RFC3339)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.expireLocked(now)
	s.items = append([]api.ChangeApproval{item}, s.items...)
	if len(s.items) > s.limit {
		s.items = s.items[:s.limit]
	}
	if err := s.saveLocked(); err != nil {
		log.Printf("[compliance] save approval request: %v", err)
	}
	return item
}

func (s *approvalStore) resolve(id, status, actor, note string) (api.ChangeApproval, bool) {
	if s == nil {
		return api.ChangeApproval{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.expireLocked(time.Now().UTC())
	for i := range s.items {
		if strings.EqualFold(s.items[i].ID, strings.TrimSpace(id)) {
			if s.items[i].Status == "pending" {
				s.items[i].Status = status
				s.items[i].ApprovedBy = strings.TrimSpace(actor)
				s.items[i].ApprovedAt = time.Now().UTC().Format(time.RFC3339)
				if strings.TrimSpace(note) != "" {
					s.items[i].Note = strings.TrimSpace(note)
				}
				if err := s.saveLocked(); err != nil {
					log.Printf("[compliance] save approval resolution: %v", err)
				}
			}
			return s.items[i], true
		}
	}
	return api.ChangeApproval{}, false
}

func (s *approvalStore) status(enabled bool, required []string, ttl string) api.ApprovalStatus {
	status := api.ApprovalStatus{
		Enabled:         enabled,
		RequiredActions: dedupeStrings(required),
		TTL:             strings.TrimSpace(ttl),
		Pending:         []api.ChangeApproval{},
		History:         []api.ChangeApproval{},
	}
	if s == nil {
		return status
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.expireLocked(time.Now().UTC())
	for _, item := range s.items {
		if item.Status == "pending" {
			status.Pending = append(status.Pending, item)
		}
		status.History = append(status.History, item)
	}
	return status
}

func (s *approvalStore) consumeApproved(action, actor string) bool {
	if s == nil {
		return false
	}
	action = strings.TrimSpace(action)
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC()
	s.expireLocked(now)
	for i := range s.items {
		item := s.items[i]
		if item.Status == "approved" && strings.EqualFold(item.Action, action) {
			s.items[i].Status = "used"
			s.items[i].UsedBy = strings.TrimSpace(actor)
			s.items[i].UsedAt = now.Format(time.RFC3339)
			if err := s.saveLocked(); err != nil {
				log.Printf("[compliance] save approval consumption: %v", err)
			}
			return true
		}
	}
	return false
}

func (s *approvalStore) expireLocked(now time.Time) {
	changed := false
	for i := range s.items {
		if s.items[i].Status != "pending" && s.items[i].Status != "approved" {
			continue
		}
		expiresAt := parseTimeOrZero(s.items[i].ExpiresAt)
		if !expiresAt.IsZero() && !expiresAt.After(now) {
			s.items[i].Status = "expired"
			changed = true
		}
	}
	if changed {
		if err := s.saveLocked(); err != nil {
			log.Printf("[compliance] save approval expiration: %v", err)
		}
	}
}

const maxUpgradeDownloadBytes = 256 << 20

func newDeliveryActionAuditStore(limit int) *deliveryActionAuditStore {
	if limit <= 0 {
		limit = deliveryAuditHistoryLimit
	}
	return &deliveryActionAuditStore{
		entries: make([]api.NotifyDeliveryAudit, 0, limit),
		limit:   limit,
	}
}

func (s *deliveryActionAuditStore) record(req api.NotifyDeliveryActionRequest, result api.NotifyDeliveryActionResult, err error) {
	if s == nil {
		return
	}
	entry := api.NotifyDeliveryAudit{
		Action:      strings.TrimSpace(req.Action),
		Actor:       strings.TrimSpace(req.Actor),
		Role:        strings.TrimSpace(req.Role),
		Note:        strings.TrimSpace(req.Note),
		DeliveryID:  strings.TrimSpace(req.DeliveryID),
		Status:      result.Status,
		Message:     result.Message,
		TicketKey:   result.TicketKey,
		TicketURL:   result.TicketURL,
		TicketType:  result.TicketType,
		Processed:   result.Processed,
		Succeeded:   result.Succeeded,
		Failed:      result.Failed,
		Skipped:     result.Skipped,
		PerformedAt: result.PerformedAt,
	}
	if entry.PerformedAt == "" {
		entry.PerformedAt = time.Now().UTC().Format(time.RFC3339)
	}
	if entry.Status == "" {
		entry.Status = "unknown"
	}
	if err != nil && entry.Message == "" {
		entry.Message = err.Error()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.entries = append([]api.NotifyDeliveryAudit{entry}, s.entries...)
	if len(s.entries) > s.limit {
		s.entries = s.entries[:s.limit]
	}
}

func (s *deliveryActionAuditStore) snapshot() []api.NotifyDeliveryAudit {
	if s == nil {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]api.NotifyDeliveryAudit, len(s.entries))
	copy(out, s.entries)
	return out
}
