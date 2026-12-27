// Copyright (c) 2026 Chaoqun-Guo
// SPDX-License-Identifier: Apache-2.0

package heal

import (
	"context"
	"fmt"
	"log"
	"net"
	"os/exec"
	"strings"
	"time"
)

const firewallCommandTimeout = 10 * time.Second

// ═══════════════════════════════════════════════════════════════
// Firewall integration
// ═══════════════════════════════════════════════════════════════

// FirewallResult summarizes the firewall actions taken.
type FirewallResult struct {
	RulesAdded int      `json:"rules_added"`
	IPsBlocked []string `json:"ips_blocked"`
	Errors     []string `json:"errors,omitempty"`
	DryRun     bool     `json:"dry_run"`
	Backend    string   `json:"backend"` // "iptables" or "nftables"
}

// BlockC2IPs extracts C2 IPs from the impact report and blocks them.
// Auto-detects iptables vs nftables.
func BlockC2IPs(report *ImpactReport, dryRun bool) *FirewallResult {
	result := &FirewallResult{DryRun: dryRun}

	if len(report.C2Addresses) == 0 {
		return result
	}

	// Detect firewall backend
	switch {
	case cmdExists("nft"):
		result.Backend = "nftables"
		blockWithNFTables(report, result)
	case cmdExists("iptables"):
		result.Backend = "iptables"
		blockWithIPTables(report, result)
	default:
		result.Errors = append(result.Errors, "no firewall backend found (nft/iptables)")
	}

	return result
}

// blockWithIPTables adds iptables DROP rules for each C2 IP.
func blockWithIPTables(report *ImpactReport, result *FirewallResult) {
	for _, c2 := range report.C2Addresses {
		ip := extractIP(c2.Address)
		if net.ParseIP(ip) == nil {
			result.Errors = append(result.Errors, fmt.Sprintf("invalid C2 IP skipped: %q", c2.Address))
			continue
		}

		rules := [][]string{
			{"iptables", "-A", "OUTPUT", "-d", ip, "-j", "DROP"},
			{"iptables", "-A", "INPUT", "-s", ip, "-j", "DROP"},
			{"iptables", "-A", "FORWARD", "-d", ip, "-j", "DROP"},
		}

		addedForIP := 0
		for _, args := range rules {
			if result.DryRun {
				log.Printf("[heal] DRY-RUN: %s", strings.Join(args, " "))
				addedForIP++
				continue
			}
			ctx, cancel := context.WithTimeout(context.Background(), firewallCommandTimeout)
			cmd := exec.CommandContext(ctx, args[0], args[1:]...)
			if output, err := cmd.CombinedOutput(); err != nil {
				result.Errors = append(result.Errors,
					fmt.Sprintf("iptables fail: %v\n%s", err, string(output)))
			} else {
				addedForIP++
			}
			cancel()
		}
		if addedForIP > 0 {
			result.RulesAdded += addedForIP
			result.IPsBlocked = append(result.IPsBlocked, ip)
			log.Printf("[heal] blocked C2 IP: %s (iptables)", ip)
		}
	}
}

// blockWithNFTables adds nftables drop rules for each C2 IP.
func blockWithNFTables(report *ImpactReport, result *FirewallResult) {
	for _, c2 := range report.C2Addresses {
		ip := extractIP(c2.Address)
		parsed := net.ParseIP(ip)
		if parsed == nil || parsed.To4() == nil {
			result.Errors = append(result.Errors, fmt.Sprintf("invalid IPv4 C2 address skipped: %q", c2.Address))
			continue
		}

		if result.DryRun {
			log.Printf("[heal] DRY-RUN: nft add set ip filter providapt_c2 { type ipv4_addr; }")
			log.Printf("[heal] DRY-RUN: nft add rule ip filter OUTPUT drop ip daddr @providapt_c2")
			log.Printf("[heal] DRY-RUN: nft add element ip filter providapt_c2 { %s }", ip)
			result.RulesAdded++
			result.IPsBlocked = append(result.IPsBlocked, ip)
			continue
		}

		// Check if the set exists
		checkCtx, checkCancel := context.WithTimeout(context.Background(), firewallCommandTimeout)
		checkCmd := exec.CommandContext(checkCtx, "nft", "list", "set", "ip", "filter", "providapt_c2")
		if checkCmd.Run() != nil {
			checkCancel()
			ctx, cancel := context.WithTimeout(context.Background(), firewallCommandTimeout)
			if output, err := exec.CommandContext(ctx, "nft", "add", "set", "ip", "filter", "providapt_c2", "{", "type", "ipv4_addr;", "}").CombinedOutput(); err != nil {
				result.Errors = append(result.Errors,
					fmt.Sprintf("nft create set: %v\n%s", err, string(output)))
				cancel()
				continue
			}
			cancel()

			ctx, cancel = context.WithTimeout(context.Background(), firewallCommandTimeout)
			if err := exec.CommandContext(ctx, "nft", "add", "rule", "ip", "filter", "OUTPUT", "drop", "ip", "daddr", "@providapt_c2").Run(); err != nil {
				result.Errors = append(result.Errors,
					fmt.Sprintf("nft add rule: %v", err))
				cancel()
				continue
			}
			cancel()
		} else {
			checkCancel()
		}

		ctx, cancel := context.WithTimeout(context.Background(), firewallCommandTimeout)
		if output, err := exec.CommandContext(ctx, "nft", "add", "element", "ip", "filter", "providapt_c2", "{", ip, "}").CombinedOutput(); err != nil {
			result.Errors = append(result.Errors,
				fmt.Sprintf("nft add element: %v\n%s", err, string(output)))
			cancel()
			continue
		}
		cancel()

		result.RulesAdded++
		result.IPsBlocked = append(result.IPsBlocked, ip)
		log.Printf("[heal] blocked C2 IP: %s (nftables)", ip)
	}
}

// extractIP attempts to extract an IP address from a network node label.
func extractIP(label string) string {
	trimmed := strings.TrimSpace(label)
	if host, _, err := net.SplitHostPort(trimmed); err == nil {
		return host
	}
	if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
		return strings.TrimSuffix(strings.TrimPrefix(trimmed, "["), "]")
	}
	return trimmed
}
