// Copyright (c) 2026 Chaoqun-Guo
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"fmt"
	"net/url"
	"strings"
)

func renderTraceSVGViewer(alertID string) []byte {
	encodedID := strings.ReplaceAll(url.QueryEscape(alertID), "+", "%20")
	rawPath := "/api/v1/alerts/" + encodedID + "/svg"
	reportPath := "/api/v1/investigation/report?node=" + url.QueryEscape(alertID) + "&direction=backward&depth=5"
	reportMarkdownPath := reportPath + "&format=markdown"
	reportBundlePath := reportPath + "&format=bundle"
	var b strings.Builder
	fmt.Fprintf(&b, `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ProvidAPT Trace Viewer - %s</title>
<link rel="stylesheet" href="/assets/trace-viewer.css">
</head>
<body>
<div class="trace-shell" id="traceViewerApp" data-raw-url="%s" data-alert-id="%s">
  <header class="trace-header">
    <div class="brand">
      <div class="title">ProvidAPT Trace Viewer</div>
      <div class="scope">Focused alert: %s</div>
    </div>
    <div class="toolbar">
      <a class="tool-link" href="/dashboard">Dashboard</a>
      <input class="search" id="searchBox" placeholder="Search node, event, path, cmdline">
      <select class="tool-link" id="typeFilter" onchange="setTypeFilter(this.value)" aria-label="Filter trace by node type">
        <option value="all">All Types</option>
        <option value="process">Processes</option>
        <option value="file">Files</option>
        <option value="network">Network</option>
        <option value="credential">Credentials</option>
      </select>
      <button onclick="zoomBy(0.12)">Zoom In</button>
      <button onclick="zoomBy(-0.12)">Zoom Out</button>
      <button onclick="fitWidth()">Fit Width</button>
      <button data-layout-mode="tree" class="mode-active" onclick="applyLayoutMode('tree')">Tree</button>
      <button data-layout-mode="compact" onclick="applyLayoutMode('compact')">Compact</button>
      <button data-layout-mode="timeline" onclick="applyLayoutMode('timeline')">Timeline</button>
      <button data-layout-mode="grouped" onclick="applyLayoutMode('grouped')">Grouped</button>
      <button data-collapse-type="file" onclick="toggleTypeCollapse('file')">Fold Files</button>
      <button data-collapse-type="network" onclick="toggleTypeCollapse('network')">Fold Network</button>
      <button onclick="focusSelectedPath()">Path Only</button>
      <button onclick="expandTrace()">Expand All</button>
      <button onclick="toggleCrossLinks()">Cross Links</button>
      <button onclick="toggleClusters()">Clusters</button>
      <button onclick="exportPNG()">PNG</button>
      <button onclick="copyReportSnippet()">Report</button>
      <button onclick="downloadReportBundle()">Bundle</button>
      <a class="tool-link" href="%s" target="_blank" rel="noreferrer">Open Raw SVG</a>
      <a class="tool-link" href="%s" download="providapt-trace.svg">SVG</a>
      <a class="tool-link" href="%s" target="_blank" rel="noreferrer">MD Report</a>
      <a class="tool-link" href="%s" target="_blank" rel="noreferrer">JSON</a>
      <a class="tool-link" href="%s" download="providapt-investigation-bundle.json">Bundle JSON</a>
    </div>
  </header>
  <main class="viewer">
    <section class="canvas-wrap" id="canvasWrap" aria-label="Trace SVG canvas">
      <div class="canvas" id="canvas"><div class="card status">Loading trace SVG...</div></div>
    </section>
    <aside class="side" aria-label="Trace analysis summary">
      <div class="card">
        <h2>Trace Summary</h2>
        <div class="metric-grid">
          <div class="metric"><div class="value" id="nodeCount">--</div><div class="label">Nodes</div></div>
          <div class="metric"><div class="value" id="edgeCount">--</div><div class="label">Edges</div></div>
          <div class="metric"><div class="value" id="crossCount">--</div><div class="label">Cross Links</div></div>
          <div class="metric"><div class="value" id="clusterCount">--</div><div class="label">Clusters</div></div>
        </div>
      </div>
      <div class="card">
        <h2>Legend</h2>
        <div class="legend">
          <span class="process">Process node</span>
          <span class="file">File node</span>
          <span class="network">Network node</span>
          <span class="credential">Credential node</span>
          <span class="read">Read / use relation</span>
          <span class="write">Write / create relation</span>
          <span class="exec">Execution relation</span>
          <span class="context">Dashed context or cross-link</span>
          <span class="credential">Folded cluster: same layer/type nodes summarized for readability</span>
        </div>
      </div>
      <div class="card detail-panel">
        <h2>Selected Element</h2>
        <div id="detailPanel" class="detail-empty">Select a node, edge, or folded cluster in the trace.</div>
      </div>
      <div class="card">
        <h2>Export</h2>
        <div class="export-grid">
          <button onclick="downloadInlineSVG()">SVG</button>
          <button onclick="exportPNG()">PNG</button>
          <button onclick="copyReportSnippet()">Report</button>
          <button onclick="downloadReportBundle()">Bundle</button>
          <button onclick="copySelectedDetail()">Detail</button>
        </div>
      </div>
      <div class="card status" id="viewerStatus">
        Direction is source -> target. Use search to isolate a path, command line, file path, event type, or process node.
      </div>
    </aside>
  </main>
</div>
<script src="/assets/trace-viewer.js" defer></script>
</body>
</html>
`, escapeXML(alertID), escapeXML(rawPath), escapeXML(alertID), escapeXML(alertID), escapeXML(rawPath), escapeXML(rawPath), escapeXML(reportMarkdownPath), escapeXML(reportPath), escapeXML(reportBundlePath))
	return []byte(b.String())
}
