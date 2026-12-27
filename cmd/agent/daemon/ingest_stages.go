// Copyright (c) 2026 Chaoqun-Guo
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package main

import (
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/Chaoqun-Guo/ProvidAPT/internal/engine/collector"
	"github.com/Chaoqun-Guo/ProvidAPT/internal/engine/filter"
	"github.com/Chaoqun-Guo/ProvidAPT/internal/engine/fold"
	"github.com/Chaoqun-Guo/ProvidAPT/internal/engine/ratelimit"
	"github.com/Chaoqun-Guo/ProvidAPT/internal/engine/syscall"
	"github.com/Chaoqun-Guo/ProvidAPT/internal/engine/taint"
	"github.com/Chaoqun-Guo/ProvidAPT/internal/policy/supplychain"
	"github.com/Chaoqun-Guo/ProvidAPT/pkg/logx"
)

// ingestStages wires optional in-process enrichment, telemetry, taint tracking,
// and supply-chain observation stages into the daemon event loop.
// None of these stages silently discard security events unless explicitly gated.
type ingestStages struct {
	filterEngine *filter.Engine
	ioAgg        *fold.IOAggregator
	redundancy   *fold.RedundancyFilter
	throttle     *fold.ThrottleController
	rateLimiter  *ratelimit.RateLimiter
	taintEngine  *taint.TaintEngine
	pmMonitor    *supplychain.PackageManagerMonitor
	scDetector   *supplychain.IllegalSourceDetector

	stopCh   chan struct{}
	stopOnce sync.Once
	wg       sync.WaitGroup
}

func newIngestStages() *ingestStages {
	baseline := filter.NewBaseline(nil)
	repute := filter.NewReputation()
	ioAgg := fold.NewIOAggregator()
	redundancy := fold.NewRedundancyFilter(5 * time.Second)
	throttle := fold.NewThrottleController(fold.DefaultThrottleConfig(), ioAgg, redundancy)
	rl := ratelimit.New(ratelimit.DefaultConfig(), nil)
	pmMonitor := supplychain.NewPackageManagerMonitor()
	scDetector := supplychain.NewIllegalSourceDetector(pmMonitor, nil)

	s := &ingestStages{
		filterEngine: filter.NewEngine(baseline, repute),
		ioAgg:        ioAgg,
		redundancy:   redundancy,
		throttle:     throttle,
		rateLimiter:  rl,
		taintEngine:  taint.New(taint.DefaultConfig()),
		pmMonitor:    pmMonitor,
		scDetector:   scDetector,
		stopCh:       make(chan struct{}),
	}
	s.throttle.Start()
	s.rateLimiter.Start()
	s.wg.Add(2)
	go s.drainSupplyChainAlerts()
	go s.runMaintenance()
	return s
}

func (s *ingestStages) runMaintenance() {
	defer s.wg.Done()
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-s.stopCh:
			return
		case <-ticker.C:
			s.taintEngine.DecayTaint()
			s.ioAgg.Tick(nil)
			s.pmMonitor.SweepSessions(time.Hour)
		}
	}
}

func (s *ingestStages) drainSupplyChainAlerts() {
	defer s.wg.Done()
	for {
		select {
		case <-s.stopCh:
			return
		case alert, ok := <-s.pmMonitor.AlertChan():
			if !ok {
				return
			}
			logx.System().Warn("supplychain package alert", "severity", alert.Severity, "path", alert.BinaryPath, "reason", alert.Reason)
		case alert, ok := <-s.scDetector.AlertChan():
			if !ok {
				return
			}
			logx.System().Warn("supplychain detector alert", "severity", alert.Severity, "path", alert.BinaryPath, "reason", alert.Reason)
		}
	}
}

func (s *ingestStages) process(evt *collector.Event) {
	if s == nil || evt == nil {
		return
	}
	_ = s.filterEngine.Decide(evt)
	_ = s.rateLimiter.ShouldDrop(uint32(evt.Type), evt.Pathname)

	procID := fmt.Sprintf("p:%d", evt.PID)
	switch evt.Type {
	case syscall.EventProcessFork:
		childID := fmt.Sprintf("p:%d", evt.ChildPID)
		s.taintEngine.PropagateFork(procID, childID)
	case syscall.EventProcessExec:
		s.pmMonitor.OnExecve(evt.PID, evt.PPID, evt.Comm, evt.Pathname)
		if evt.Pathname != "" {
			if risk := s.scDetector.OnBinaryExecution(evt.Pathname, evt.PID); risk != nil {
				logx.System().Warn("supplychain untrusted execution", "path", evt.Pathname, "pid", evt.PID, "level", risk.RiskLevel, "score", risk.RiskScore)
			}
		}
	case syscall.EventFileOpen:
		if evt.Pathname != "" {
			s.taintEngine.PropagateRead(procID, "f:"+evt.Pathname, evt.Comm)
			s.redundancy.Check(evt.PID, int32(evt.Type), evt.Pathname, 0)
		}
	case syscall.EventFileCreate, syscall.EventFileModify:
		if evt.Pathname != "" {
			s.taintEngine.PropagateWrite(procID, "f:"+evt.Pathname)
			s.pmMonitor.OnFileWrite(evt.PID, evt.Pathname, evt.Inode)
			s.scDetector.RecordWrite(evt.PID, evt.Comm, evt.Pathname)
			s.ioAgg.RecordIO(evt.PID, evt.Comm, -1, uint32(evt.Type), 0)
			if alert := s.taintEngine.CheckAction(procID, evt.Comm, "write", evt.Pathname); alert != nil {
				logx.System().Warn("taint write alert", "pid", evt.PID, "target", evt.Pathname, "severity", alert.Severity, "source", alert.TaintSource)
			}
		}
	case syscall.EventNetConnect:
		ip := ipv4String(evt.Daddr)
		if ip != "" && s.taintEngine.IsExternalIP(ip) {
			s.taintEngine.MarkSocketSource(procID, evt.Comm, ip)
			if alert := s.taintEngine.CheckAction(procID, evt.Comm, "connect", ip); alert != nil {
				logx.System().Warn("taint connect alert", "pid", evt.PID, "target", ip, "severity", alert.Severity, "source", alert.TaintSource)
			}
		}
	}
}

func (s *ingestStages) stats() map[string]interface{} {
	if s == nil {
		return nil
	}
	return map[string]interface{}{
		"filter":               s.filterEngine.Stats(),
		"io_agg":               s.ioAgg.Stats(),
		"dedup":                s.redundancy.Stats(),
		"throttle":             s.throttle.Stats(),
		"rate_limiter":         s.rateLimiter.Stats(),
		"taint":                s.taintEngine.Stats(),
		"supplychain_monitor":  s.pmMonitor.Stats(),
		"supplychain_detector": s.scDetector.Stats(),
	}
}

func (s *ingestStages) stop() {
	if s == nil {
		return
	}
	s.stopOnce.Do(func() {
		close(s.stopCh)
		s.throttle.Stop()
		s.rateLimiter.Stop()
		s.wg.Wait()
	})
}

func ipv4String(addr uint32) string {
	if addr == 0 {
		return ""
	}
	ip := net.IPv4(byte(addr), byte(addr>>8), byte(addr>>16), byte(addr>>24))
	return ip.String()
}
