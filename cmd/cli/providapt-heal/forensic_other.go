// Copyright (c) 2026 Chaoqun-Guo
// SPDX-License-Identifier: Apache-2.0

//go:build !linux

package main

import (
	"github.com/Chaoqun-Guo/ProvidAPT/internal/engine/forensic"
	"github.com/Chaoqun-Guo/ProvidAPT/internal/engine/memforensic"
)

func runForensicSummary(pid int) map[string]interface{} {
	yara := forensic.NewYARAScanner(forensic.DefaultYARAConfig())
	memScanner := memforensic.NewMemoryScanner(memforensic.DefaultScannerConfig())
	return map[string]interface{}{
		"pid":               pid,
		"platform":          "non-linux",
		"yara_available":    yara.IsAvailable(),
		"memforensic_ready": memScanner != nil,
	}
}
