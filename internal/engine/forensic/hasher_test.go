// Copyright (c) 2026 Chaoqun-Guo
// SPDX-License-Identifier: Apache-2.0

package forensic

import (
	"os"
	"path/filepath"
	"testing"
)

func TestHashHexDeterministic(t *testing.T) {
	got := HashHex([]byte("providapt"))
	if len(got) != 64 {
		t.Fatalf("HashHex len = %d, want 64", len(got))
	}
	if HashHex([]byte("providapt")) != got {
		t.Fatal("HashHex must be deterministic")
	}
	if HashHex([]byte("other")) == got {
		t.Fatal("HashHex collision on distinct inputs")
	}
}

func TestHasherHashFileAndCache(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "bin")
	if err := os.WriteFile(path, []byte("hello"), 0644); err != nil {
		t.Fatal(err)
	}

	h := NewHasher()
	first, err := h.HashFile(path)
	if err != nil {
		t.Fatalf("HashFile: %v", err)
	}
	if first != HashHex([]byte("hello")) {
		t.Fatalf("hash = %q, want %q", first, HashHex([]byte("hello")))
	}

	// Modify file on disk to verify cached result is reused.
	if err := os.WriteFile(path, []byte("world"), 0644); err != nil {
		t.Fatal(err)
	}
	cached, err := h.HashFile(path)
	if err != nil {
		t.Fatalf("HashFile cached: %v", err)
	}
	if cached != first {
		t.Fatalf("cached hash = %q, want %q", cached, first)
	}
	if got := h.CacheStats()["cached_hashes"]; got != 1 {
		t.Fatalf("cached_hashes = %d, want 1", got)
	}

	if _, err := h.HashFile(filepath.Join(dir, "missing")); err == nil {
		t.Fatal("expected error for missing file")
	}
}

func TestHasherHashPathFromInode(t *testing.T) {
	h := NewHasher()
	if _, err := h.HashPathFromInode(""); err == nil {
		t.Fatal("expected error for empty path")
	}
	if _, err := h.HashPathFromInode("?"); err == nil {
		t.Fatal("expected error for '?' path")
	}

	dir := t.TempDir()
	target := filepath.Join(dir, "real")
	link := filepath.Join(dir, "link")
	if err := os.WriteFile(target, []byte("binary"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	got, err := h.HashPathFromInode(link)
	if err != nil {
		t.Fatalf("HashPathFromInode: %v", err)
	}
	if got != HashHex([]byte("binary")) {
		t.Fatalf("hash = %q, want %q", got, HashHex([]byte("binary")))
	}
}

func TestYARAScannerErrors(t *testing.T) {
	s := NewYARAScanner(&YARAConfig{Binary: "nonexistent-yara-binary-xyz"})
	if res := s.ScanFile("/tmp/x"); res.Error == "" {
		t.Fatal("expected error when no rules configured")
	}

	s2 := NewYARAScanner(&YARAConfig{
		Binary:    "nonexistent-yara-binary-xyz",
		RulesPath: "/tmp/rules.yar",
		Timeout:   1,
	})
	if res := s2.ScanFile("/tmp/x"); res.Error == "" {
		t.Fatal("expected error when yara binary is missing")
	}
}
