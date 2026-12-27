// Copyright (c) 2026 Chaoqun-Guo
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package main

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/Chaoqun-Guo/ProvidAPT/pkg/alertflow"
	"github.com/Chaoqun-Guo/ProvidAPT/pkg/api"
	"github.com/Chaoqun-Guo/ProvidAPT/pkg/notify"
	"github.com/Chaoqun-Guo/ProvidAPT/pkg/ticketing"
)

func toAPIAlertWorkflowItem(item alertflow.Alert) api.AlertWorkflowItem {
	out := api.AlertWorkflowItem{
		ID:       item.ID,
		Severity: cleanWorkflowText(item.Severity),
		Pattern:  cleanWorkflowText(item.Pattern),
		Headline: cleanWorkflowText(item.Headline),
		Reason:   cleanWorkflowText(item.Reason),
		Source:   cleanWorkflowText(item.Source),
		Status:   string(item.Status),
		Assignee: cleanWorkflowText(item.Assignee),
		Count:    item.Count,
		Note:     cleanWorkflowText(item.Note),
		Details:  cleanWorkflowDetails(item.Details),
	}
	if !item.FirstSeen.IsZero() {
		out.FirstSeen = item.FirstSeen.UTC().Format(time.RFC3339)
	}
	if !item.LastSeen.IsZero() {
		out.LastSeen = item.LastSeen.UTC().Format(time.RFC3339)
	}
	if !item.LastNotifiedAt.IsZero() {
		out.LastNotifiedAt = item.LastNotifiedAt.UTC().Format(time.RFC3339)
	}
	if !item.SilenceUntil.IsZero() {
		out.SilenceUntil = item.SilenceUntil.UTC().Format(time.RFC3339)
	}
	if deadline, status, secondsLeft := alertWorkflowSLA(item); !deadline.IsZero() {
		out.SLADeadline = deadline.UTC().Format(time.RFC3339)
		out.SLAStatus = status
		out.SLASecondsLeft = secondsLeft
	}
	return out
}

func alertWorkflowSLA(item alertflow.Alert) (time.Time, string, int64) {
	if item.FirstSeen.IsZero() || item.Status == alertflow.StatusClosed {
		return time.Time{}, "", 0
	}
	duration := 24 * time.Hour
	switch strings.ToLower(strings.TrimSpace(item.Severity)) {
	case "critical":
		duration = 30 * time.Minute
	case "high":
		duration = 2 * time.Hour
	case "medium":
		duration = 8 * time.Hour
	case "low":
		duration = 24 * time.Hour
	}
	deadline := item.FirstSeen.Add(duration)
	secondsLeft := int64(time.Until(deadline).Seconds())
	status := "within_sla"
	if secondsLeft < 0 {
		status = "breached"
	} else if secondsLeft < int64((duration / 4).Seconds()) {
		status = "due_soon"
	}
	return deadline, status, secondsLeft
}

func toNotifyAlert(item alertflow.Alert) notify.Alert {
	return notify.Alert{
		ID:        item.ID,
		Timestamp: item.LastSeen,
		Severity:  notify.Severity(item.Severity),
		Pattern:   item.Pattern,
		Headline:  item.Headline,
		Reason:    item.Reason,
		Source:    item.Source,
		Details:   cloneStringMap(item.Details),
	}
}

func notifyMgrSnapshot(mgr *notify.Manager) notify.DeliverySnapshot {
	if mgr == nil {
		return notify.DeliverySnapshot{
			UpdatedAt:   time.Now().UTC().Format(time.RFC3339),
			Recent:      []notify.DeliveryRecord{},
			DeadLetters: []notify.DeliveryRecord{},
		}
	}
	return mgr.DeliverySnapshot()
}

func toAPINotifyDeliveryRecord(item notify.DeliveryRecord) api.NotifyDeliveryRecord {
	out := api.NotifyDeliveryRecord{
		ID:          item.ID,
		Notifier:    item.Notifier,
		AlertID:     item.AlertID,
		Pattern:     item.Pattern,
		Severity:    string(item.Severity),
		Status:      string(item.Status),
		Attempt:     item.Attempt,
		MaxAttempts: item.MaxAttempts,
		Error:       item.Error,
	}
	if !item.LastAttemptAt.IsZero() {
		out.LastAttemptAt = item.LastAttemptAt.UTC().Format(time.RFC3339)
	}
	if item.Ticket != nil {
		out.TicketKey = item.Ticket.Key
		out.TicketURL = item.Ticket.URL
		out.TicketType = item.Ticket.Provider
	}
	return out
}

func createTicketForDelivery(req api.NotifyDeliveryActionRequest, notifyMgr *notify.Manager, ticketClient ticketing.Client, record notify.DeliveryRecord) (api.NotifyDeliveryActionResult, error) {
	if record.Ticket != nil {
		apiRecord := toAPINotifyDeliveryRecord(record)
		return api.NotifyDeliveryActionResult{
			Status:      "ticket_exists",
			Message:     "ticket already linked to dead letter",
			Record:      &apiRecord,
			TicketKey:   record.Ticket.Key,
			TicketURL:   record.Ticket.URL,
			TicketType:  record.Ticket.Provider,
			PerformedAt: record.Ticket.LinkedAt.UTC().Format(time.RFC3339),
		}, nil
	}
	issue, err := ticketClient.CreateIssue(ticketRequestFromDelivery(record))
	if err != nil {
		return api.NotifyDeliveryActionResult{}, err
	}
	commentErr := syncTicketComment(ticketClient, issue, createTicketCommentFromDelivery(req, record))
	updatedRecord, err := notifyMgr.SetTicketReference(record.ID, notify.TicketReference{
		Provider:    issue.Provider,
		Key:         issue.Key,
		URL:         issue.URL,
		LinkedAt:    issue.CreatedAt,
		Idempotency: "delivery:" + record.ID,
	})
	if err != nil {
		return api.NotifyDeliveryActionResult{}, err
	}
	apiRecord := toAPINotifyDeliveryRecord(updatedRecord)
	return api.NotifyDeliveryActionResult{
		Status:      "ticket_created",
		Message:     appendCommentSyncMessage("delivery issue escalated to ticketing", commentErr),
		Record:      &apiRecord,
		TicketKey:   issue.Key,
		TicketURL:   issue.URL,
		TicketType:  issue.Provider,
		PerformedAt: issue.CreatedAt.UTC().Format(time.RFC3339),
	}, nil
}

func syncTicketComment(ticketClient ticketing.Client, issue ticketing.Issue, comment string) error {
	if ticketClient == nil || strings.TrimSpace(comment) == "" {
		return nil
	}
	return ticketClient.AddComment(issue, comment)
}

func appendCommentSyncMessage(message string, err error) string {
	if err == nil {
		return message + "; ticket comment synced"
	}
	return message + "; ticket comment sync failed: " + err.Error()
}

func createTicketCommentFromDelivery(req api.NotifyDeliveryActionRequest, record notify.DeliveryRecord) string {
	base := fmt.Sprintf(
		"ProvidAPT escalated this dead letter.\n\nActor: %s\nRole: %s\nDelivery ID: %s\nPattern: %s\nSeverity: %s\nNotifier: %s\nAttempt: %d/%d\nError: %s",
		fallbackActionActor(req),
		fallbackActionRole(req),
		record.ID,
		record.Pattern,
		record.Severity,
		record.Notifier,
		record.Attempt,
		record.MaxAttempts,
		record.Error,
	)
	if strings.TrimSpace(req.Note) != "" {
		base += "\nOperator note: " + strings.TrimSpace(req.Note)
	}
	return base
}

func replayCommentFromResult(req api.NotifyDeliveryActionRequest, record notify.DeliveryRecord) string {
	status := "replayed"
	if record.Status == notify.DeliveryStatusDeadLetter {
		status = "replay failed"
	}
	base := fmt.Sprintf(
		"ProvidAPT %s this delivery notification.\n\nActor: %s\nRole: %s\nDelivery ID: %s\nPattern: %s\nStatus: %s\nAttempt: %d/%d\nError: %s",
		status,
		fallbackActionActor(req),
		fallbackActionRole(req),
		record.ID,
		record.Pattern,
		record.Status,
		record.Attempt,
		record.MaxAttempts,
		record.Error,
	)
	if strings.TrimSpace(req.Note) != "" {
		base += "\nOperator note: " + strings.TrimSpace(req.Note)
	}
	return base
}

func alertWorkflowAuditMessage(item alertflow.Alert, action string) string {
	switch strings.ToLower(strings.TrimSpace(action)) {
	case "assign":
		if strings.TrimSpace(item.Assignee) != "" {
			return "alert assigned to " + item.Assignee
		}
		return "alert assignment updated"
	case "silence":
		if !item.SilenceUntil.IsZero() {
			return "alert silenced until " + item.SilenceUntil.UTC().Format(time.RFC3339)
		}
		return "alert silenced"
	case "unsilence":
		return "alert unsilenced"
	case "close":
		return "alert closed"
	case "reopen":
		return "alert reopened"
	default:
		return "alert workflow updated"
	}
}

func fallbackActionActor(req api.NotifyDeliveryActionRequest) string {
	if strings.TrimSpace(req.Actor) == "" {
		return "system"
	}
	return strings.TrimSpace(req.Actor)
}

func fallbackActionRole(req api.NotifyDeliveryActionRequest) string {
	if strings.TrimSpace(req.Role) == "" {
		return api.RoleAdmin
	}
	return strings.TrimSpace(req.Role)
}

func ticketRequestFromDelivery(record notify.DeliveryRecord) ticketing.CreateRequest {
	labels := []string{"providapt", "dead-letter", strings.ToLower(string(record.Severity))}
	metadata := map[string]string{
		"delivery_id":  record.ID,
		"alert_id":     record.AlertID,
		"notifier":     record.Notifier,
		"pattern":      record.Pattern,
		"status":       string(record.Status),
		"attempt":      strconv.Itoa(record.Attempt),
		"max_attempts": strconv.Itoa(record.MaxAttempts),
	}
	if record.Error != "" {
		metadata["error"] = record.Error
	}
	description := fmt.Sprintf(
		"ProvidAPT could not deliver alert notification.\n\nPattern: %s\nSeverity: %s\nNotifier: %s\nAttempt: %d/%d\nError: %s\n",
		record.Pattern,
		record.Severity,
		record.Notifier,
		record.Attempt,
		record.MaxAttempts,
		record.Error,
	)
	return ticketing.CreateRequest{
		Title:       fmt.Sprintf("[ProvidAPT] Dead letter for %s", record.Pattern),
		Description: description,
		Severity:    string(record.Severity),
		Labels:      labels,
		Metadata:    metadata,
	}
}

func cloneStringMap(input map[string]string) map[string]string {
	if len(input) == 0 {
		return nil
	}
	out := make(map[string]string, len(input))
	for key, value := range input {
		out[key] = value
	}
	return out
}

func cleanWorkflowDetails(input map[string]string) map[string]string {
	if len(input) == 0 {
		return nil
	}
	out := make(map[string]string, len(input))
	for key, value := range input {
		out[cleanWorkflowText(key)] = cleanWorkflowText(value)
	}
	return out
}

func cleanWorkflowText(input string) string {
	arrowQuestion := mojibakeToken(0x922b, "?")
	arrowDash := mojibakeToken(0x922b, "-")
	dashQuestion := mojibakeToken(0x9225, "?")
	dashDash := mojibakeToken(0x9225, "-")
	legacyDash := mojibakeToken(0x95b3, "?")
	alertArrow := mojibakeToken(0x920c, "?")
	replacer := strings.NewReplacer(
		" "+arrowQuestion+" ", " -> ",
		" "+arrowQuestion, " -> ",
		arrowQuestion+" ", " -> ",
		arrowQuestion, "->",
		" "+arrowDash+" ", " -> ",
		" "+arrowDash, " -> ",
		arrowDash+" ", " -> ",
		arrowDash, "->",
		dashQuestion, "-",
		dashDash, "-",
		legacyDash, "-",
		" "+alertArrow+" ", " -> ",
		" "+alertArrow, " -> ",
		alertArrow+" ", " -> ",
		alertArrow, "->",
	)
	return replacer.Replace(input)
}

func mojibakeToken(codepoint rune, suffix string) string {
	return string(codepoint) + suffix
}

// sdNotifyWatchdog sends a systemd watchdog heartbeat via NOTIFY_SOCKET.
