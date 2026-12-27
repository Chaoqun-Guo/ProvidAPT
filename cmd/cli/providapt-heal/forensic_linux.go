// Copyright (c) 2026 Chaoqun-Guo
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package main

import (
	"github.com/Chaoqun-Guo/ProvidAPT/internal/engine/forensic"
	"github.com/Chaoqun-Guo/ProvidAPT/internal/engine/memforensic"
)

func runForensicSummary(pid int) map[string]interface{} {
	hasher := forensic.NewHasher()
	detector := forensic.NewAnomalyDetector(hasher)
	yara := forensic.NewYARAScanner(forensic.DefaultYARAConfig())
	memScanner := memforensic.NewMemoryScanner(memforensic.DefaultScannerConfig())
	summary := detector.QuickSummary(pid)
	if summary == nil {
		summary = map[string]interface{}{}
	}
	summary["yara_available"] = yara.IsAvailable()
	summary["memforensic_ready"] = memScanner != nil
	return summary
}
