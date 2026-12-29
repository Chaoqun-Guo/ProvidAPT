// Copyright (c) 2026 Chaoqun-Guo
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package loader

import (
	"errors"
	"os"
	"strings"
	"testing"
)

func TestBpfObjectPathsDefault(t *testing.T) {
	t.Setenv(bpfObjectEnvVar, "")

	got := bpfObjectPaths("lsm")
	if len(got) != len(defaultLSMBpfObjectPaths) {
		t.Fatalf("len(bpfObjectPaths()) = %d, want %d", len(got), len(defaultLSMBpfObjectPaths))
	}
	for i := range defaultLSMBpfObjectPaths {
		if got[i] != defaultLSMBpfObjectPaths[i] {
			t.Fatalf("bpfObjectPaths()[%d] = %q, want %q", i, got[i], defaultLSMBpfObjectPaths[i])
		}
	}

	got = bpfObjectPaths("kprobe")
	if len(got) != len(defaultKprobeBpfObjectPaths) {
		t.Fatalf("len(bpfObjectPaths(kprobe)) = %d, want %d", len(got), len(defaultKprobeBpfObjectPaths))
	}
	for i := range defaultKprobeBpfObjectPaths {
		if got[i] != defaultKprobeBpfObjectPaths[i] {
			t.Fatalf("bpfObjectPaths(kprobe)[%d] = %q, want %q", i, got[i], defaultKprobeBpfObjectPaths[i])
		}
	}
}

func TestBpfObjectPathsEnvOverride(t *testing.T) {
	t.Setenv(bpfObjectEnvVar, "/tmp/custom-loader.bpf.o")

	got := bpfObjectPaths("lsm")
	if len(got) != 1 || got[0] != "/tmp/custom-loader.bpf.o" {
		t.Fatalf("bpfObjectPaths(lsm) = %#v, want custom override", got)
	}

	got = bpfObjectPaths("kprobe")
	if len(got) != 1 || got[0] != "/tmp/custom-loader.bpf.o" {
		t.Fatalf("bpfObjectPaths(kprobe) = %#v, want custom override", got)
	}
}

func TestBpfObjectPathsEnvOverrideLSMAllowsKprobeFallback(t *testing.T) {
	t.Setenv(bpfObjectEnvVar, "/opt/providapt/ebpf/lsm_hooks.bpf.o")

	lsmPaths := bpfObjectPaths("lsm")
	if len(lsmPaths) != 1 || lsmPaths[0] != "/opt/providapt/ebpf/lsm_hooks.bpf.o" {
		t.Fatalf("bpfObjectPaths(lsm) = %#v, want explicit LSM object", lsmPaths)
	}

	kprobePaths := bpfObjectPaths("kprobe")
	want := []string{
		"/opt/providapt/ebpf/kprobe_fallback.bpf.o",
		"/usr/local/lib/providapt/ebpf/kprobe_fallback.bpf.o",
		"build/ebpf/kprobe_fallback.bpf.o",
	}
	if len(kprobePaths) != len(want) {
		t.Fatalf("bpfObjectPaths(kprobe) = %#v, want %#v", kprobePaths, want)
	}
	for i := range want {
		if kprobePaths[i] != want[i] {
			t.Fatalf("bpfObjectPaths(kprobe)[%d] = %q, want %q", i, kprobePaths[i], want[i])
		}
	}

	// Ensure default LSM env path deduplicates the sibling kprobe path.
	t.Setenv(bpfObjectEnvVar, "/usr/local/lib/providapt/ebpf/lsm_hooks.bpf.o")
	deduped := bpfObjectPaths("kprobe")
	if len(deduped) != len(defaultKprobeBpfObjectPaths) {
		t.Fatalf("deduped bpfObjectPaths(kprobe) = %#v, want %#v", deduped, defaultKprobeBpfObjectPaths)
	}
	for i := range defaultKprobeBpfObjectPaths {
		if deduped[i] != defaultKprobeBpfObjectPaths[i] {
			t.Fatalf("deduped bpfObjectPaths(kprobe)[%d] = %q, want %q", i, deduped[i], defaultKprobeBpfObjectPaths[i])
		}
	}
}

func TestFormatBpfLoadErrorMissingObjects(t *testing.T) {
	paths := []string{"/a/one.bpf.o", "/b/two.bpf.o"}
	err := formatBpfLoadError(paths, []error{os.ErrNotExist, os.ErrNotExist})
	if err == nil {
		t.Fatal("expected error")
	}
	msg := err.Error()
	if !strings.Contains(msg, "no precompiled eBPF object found") {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(msg, "make build-ebpf") || !strings.Contains(msg, bpfObjectEnvVar) {
		t.Fatalf("expected remediation guidance in error: %v", err)
	}
}

func TestFormatBpfLoadErrorMixedFailures(t *testing.T) {
	paths := []string{"/a/one.bpf.o", "/b/two.bpf.o"}
	err := formatBpfLoadError(paths, []error{os.ErrNotExist, errors.New("invalid ELF")})
	if err == nil {
		t.Fatal("expected error")
	}
	msg := err.Error()
	if strings.Contains(msg, "no precompiled eBPF object found") {
		t.Fatalf("expected generic failure, got missing-object message: %v", err)
	}
	if !strings.Contains(msg, "invalid ELF") {
		t.Fatalf("expected underlying failure detail, got: %v", err)
	}
}
