// Copyright (c) 2026 Chaoqun-Guo
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package main

import (
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/Chaoqun-Guo/ProvidAPT/internal/version"
	"github.com/Chaoqun-Guo/ProvidAPT/pkg/api"
)

func validateRemoteUpgradeURL(rawURL string) error {
	parsed, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return fmt.Errorf("invalid upgrade URL: %w", err)
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" {
		return fmt.Errorf("unsupported upgrade URL scheme %q (only http/https allowed)", parsed.Scheme)
	}
	host := strings.TrimSpace(parsed.Hostname())
	if host == "" {
		return fmt.Errorf("upgrade URL missing host")
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() {
			return fmt.Errorf("upgrade URL host %q is not allowed", host)
		}
	}
	return nil
}

func fetchUpgradeManifest(endpoint string) (upgradeManifestDocument, error) {
	var manifest upgradeManifestDocument
	trimmedEndpoint := strings.TrimSpace(endpoint)
	if trimmedEndpoint == "" {
		return manifest, fmt.Errorf("upgrade manifest_url not configured")
	}
	if err := validateRemoteUpgradeURL(trimmedEndpoint); err != nil {
		return manifest, err
	}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, trimmedEndpoint, nil)
	if err != nil {
		return manifest, fmt.Errorf("create upgrade manifest request: %w", err)
	}
	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return manifest, fmt.Errorf("fetch upgrade manifest: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return manifest, fmt.Errorf("read upgrade manifest: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return manifest, fmt.Errorf("upgrade manifest returned %s: %s", resp.Status, strings.TrimSpace(string(data)))
	}
	if err := json.Unmarshal(data, &manifest); err != nil {
		return manifest, fmt.Errorf("decode upgrade manifest: %w", err)
	}
	if strings.TrimSpace(manifest.DownloadURL) == "" {
		return manifest, fmt.Errorf("upgrade manifest missing download_url")
	}
	return manifest, nil
}

func machineFingerprint() string {
	hostname, _ := os.Hostname()
	parts := []string{
		strings.ToLower(strings.TrimSpace(hostname)),
		runtime.GOOS,
		runtime.GOARCH,
	}
	sum := sha256.Sum256([]byte(strings.Join(parts, "|")))
	return strings.ToUpper(hex.EncodeToString(sum[:]))
}

func loadEd25519PublicKey(path string) (ed25519.PublicKey, error) {
	data, err := os.ReadFile(strings.TrimSpace(path))
	if err != nil {
		return nil, err
	}
	if block, _ := pem.Decode(data); block != nil {
		pubAny, parseErr := x509.ParsePKIXPublicKey(block.Bytes)
		if parseErr != nil {
			return nil, parseErr
		}
		pub, ok := pubAny.(ed25519.PublicKey)
		if !ok {
			return nil, fmt.Errorf("public key is not ed25519")
		}
		return pub, nil
	}
	raw := strings.TrimSpace(string(data))
	if decoded, decodeErr := hex.DecodeString(raw); decodeErr == nil && len(decoded) == ed25519.PublicKeySize {
		return ed25519.PublicKey(decoded), nil
	}
	decoded, decodeErr := base64.StdEncoding.DecodeString(raw)
	if decodeErr != nil {
		return nil, fmt.Errorf("unsupported public key encoding")
	}
	if len(decoded) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("unexpected public key size")
	}
	return ed25519.PublicKey(decoded), nil
}

func loadDetachedSignature(path string) ([]byte, error) {
	data, err := os.ReadFile(strings.TrimSpace(path))
	if err != nil {
		return nil, err
	}
	raw := strings.TrimSpace(string(data))
	if decoded, decodeErr := hex.DecodeString(raw); decodeErr == nil {
		return decoded, nil
	}
	decoded, decodeErr := base64.StdEncoding.DecodeString(raw)
	if decodeErr == nil {
		return decoded, nil
	}
	return nil, fmt.Errorf("unsupported signature encoding")
}

func verifyEd25519Signature(signaturePath, publicKeyPath, message string) (present bool, verified bool, err error) {
	signaturePath = strings.TrimSpace(signaturePath)
	publicKeyPath = strings.TrimSpace(publicKeyPath)
	if signaturePath == "" {
		return false, false, nil
	}
	signature, err := loadDetachedSignature(signaturePath)
	if err != nil {
		return false, false, err
	}
	present = true
	if publicKeyPath == "" {
		return true, false, fmt.Errorf("public key path not configured")
	}
	pub, err := loadEd25519PublicKey(publicKeyPath)
	if err != nil {
		return true, false, err
	}
	return true, ed25519.Verify(pub, []byte(message), signature), nil
}

func dedupeStrings(values []string) []string {
	seen := map[string]struct{}{}
	out := make([]string, 0, len(values))
	for _, value := range values {
		trimmed := strings.TrimSpace(value)
		if trimmed == "" {
			continue
		}
		key := strings.ToLower(trimmed)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, trimmed)
	}
	return out
}

func inspectUpgradePackage(packagePath, expectedSHA256, signaturePath, signingKey, publicKeyPath, rollbackPlan string) api.UpgradeReadiness {
	summary := api.UpgradeReadiness{
		UpdatedAt:      time.Now().UTC().Format(time.RFC3339),
		CurrentVersion: version.String(),
		GuidePath:      "docs/developer/testing.md",
		PackagePath:    strings.TrimSpace(packagePath),
		ExpectedSHA256: strings.TrimSpace(expectedSHA256),
		SignaturePath:  strings.TrimSpace(signaturePath),
		RollbackPlan:   strings.TrimSpace(rollbackPlan),
	}
	summary.RollbackReady = summary.RollbackPlan != ""
	if summary.PackagePath == "" {
		summary.LastError = "upgrade package path not configured"
		return summary
	}
	data, err := os.ReadFile(summary.PackagePath)
	if err != nil {
		summary.LastError = err.Error()
		return summary
	}
	summary.PackagePresent = true
	hash := sha256.Sum256(data)
	summary.PackageSHA256 = hex.EncodeToString(hash[:])
	if summary.ExpectedSHA256 == "" {
		summary.LastError = "expected upgrade checksum not configured"
		return summary
	}
	if strings.EqualFold(summary.ExpectedSHA256, summary.PackageSHA256) {
		summary.PackageVerified = true
		requireSignature := strings.TrimSpace(publicKeyPath) != "" || strings.TrimSpace(signingKey) != ""
		if strings.TrimSpace(publicKeyPath) != "" {
			present, verified, sigErr := verifyEd25519Signature(summary.SignaturePath, publicKeyPath, summary.PackageSHA256)
			summary.SignaturePresent = present
			summary.SignatureVerified = verified
			if sigErr != nil {
				summary.LastError = sigErr.Error()
			}
		} else {
			present, verified, sigErr := verifyUpgradeSignature(summary.SignaturePath, signingKey, summary.PackageSHA256)
			summary.SignaturePresent = present
			summary.SignatureVerified = verified
			if sigErr != nil {
				summary.LastError = sigErr.Error()
			}
		}
		if requireSignature && !summary.SignaturePresent && summary.LastError == "" {
			summary.LastError = "upgrade signature required but missing"
		}
		if summary.SignaturePresent && !summary.SignatureVerified && summary.LastError == "" {
			summary.LastError = "upgrade signature mismatch"
		}
		signatureOK := (!requireSignature && !summary.SignaturePresent) || summary.SignatureVerified
		summary.PreflightReady = summary.PackageVerified && signatureOK && summary.RollbackReady && summary.LastError == ""
		return summary
	}
	summary.LastError = "upgrade package checksum mismatch"
	return summary
}

func verifyUpgradeSignature(signaturePath, signingKey, packageSHA256 string) (present bool, verified bool, err error) {
	signaturePath = strings.TrimSpace(signaturePath)
	signingKey = strings.TrimSpace(signingKey)
	if signaturePath == "" {
		return false, false, nil
	}
	data, readErr := os.ReadFile(signaturePath)
	if readErr != nil {
		return false, false, readErr
	}
	present = true
	if signingKey == "" {
		return true, false, fmt.Errorf("upgrade signing key not configured")
	}
	mac := hmac.New(sha256.New, []byte(signingKey))
	_, _ = mac.Write([]byte(strings.TrimSpace(packageSHA256)))
	expected := hex.EncodeToString(mac.Sum(nil))
	actual := strings.ToLower(strings.TrimSpace(string(data)))
	return true, hmac.Equal([]byte(actual), []byte(expected)), nil
}

func downloadToPath(sourceURL, destPath string) error {
	sourceURL = strings.TrimSpace(sourceURL)
	destPath = strings.TrimSpace(destPath)
	if sourceURL == "" || destPath == "" {
		return fmt.Errorf("download source and destination are required")
	}
	if err := validateRemoteUpgradeURL(sourceURL); err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, sourceURL, nil)
	if err != nil {
		return err
	}
	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("download status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxUpgradeDownloadBytes+1))
	if err != nil {
		return err
	}
	if len(body) > maxUpgradeDownloadBytes {
		return fmt.Errorf("download exceeds max allowed size (%d bytes)", maxUpgradeDownloadBytes)
	}
	if err := os.MkdirAll(filepath.Dir(destPath), 0750); err != nil {
		return err
	}
	return os.WriteFile(destPath, body, 0640)
}

func runUpgradeCommand(command, packagePath, rollbackPlan string) (string, error) {
	command = strings.TrimSpace(command)
	if command == "" {
		return "", fmt.Errorf("upgrade command is required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/bin/sh", "-c", command)
	cmd.Env = append(os.Environ(),
		"PROVIDAPT_UPGRADE_PACKAGE="+strings.TrimSpace(packagePath),
		"PROVIDAPT_UPGRADE_ROLLBACK_PLAN="+strings.TrimSpace(rollbackPlan),
		"PROVIDAPT_VERSION="+version.String(),
	)
	output, err := cmd.CombinedOutput()
	if ctx.Err() == context.DeadlineExceeded {
		return string(output), fmt.Errorf("upgrade command timed out")
	}
	return string(output), err
}
