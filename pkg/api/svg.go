// Copyright (c) 2026 Chaoqun-Guo
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"fmt"
	"sort"
	"strings"

	"github.com/Chaoqun-Guo/ProvidAPT/internal/engine/provenance"
)

type svgLayout struct {
	nodes          []svgNode
	edges          []svgEdge
	clusters       []svgCluster
	width          int
	height         int
	graphH         int
	scope          string
	layoutMode     string
	truncate       bool
	collapsedNodes int
}

type svgNode struct {
	id      string
	label   string
	detail1 string
	detail2 string
	typ     string
	depth   int
	x       int
	y       int
	w       int
	h       int
}

type svgEdge struct {
	src     string
	dst     string
	rel     string
	kind    string
	event   string
	summary string
	detail  string
	tree    bool
}

type svgEventGroup struct {
	key        string
	title      string
	edges      []svgEdge
	crossLinks int
}

type svgCluster struct {
	id      string
	title   string
	count   int
	typ     string
	depth   int
	x       int
	y       int
	w       int
	h       int
	members []string
	reason  string
}

const (
	minNodeW    = 240
	maxNodeW    = 520
	minNodeH    = 82
	xPad        = 36
	yPad        = 42
	layerGap    = 120
	topY        = 120
	minGraphH   = 320
	edgeLabelDX = 10
	clusterMin  = 5
	clusterKeep = 3
)

func generateAlertSVG(alertID string, graph *provenance.Graph) []byte {
	return generateAlertSVGWithLayout(alertID, graph, "tree")
}

func generateAlertSVGWithLayout(alertID string, graph *provenance.Graph, mode string) []byte {
	nodes, edges, truncated := focusedGraph(alertID, graph, 4, 80, 120)
	if len(nodes) == 0 {
		return defaultSVG("No provenance events are available yet")
	}
	layout := layoutGraph(nodes, edges)
	applyServerSVGLayout(layout, normalizeSVGLayoutMode(mode))
	layout.scope = alertID
	layout.truncate = truncated
	return renderSVG(layout)
}

func focusedGraph(startID string, graph *provenance.Graph, maxDepth, maxNodes, maxEdges int) ([]*provenance.Node, []*provenance.Edge, bool) {
	allNodes := graph.Nodes()
	allEdges := graph.Edges()
	if startID == "" {
		return capGraph(allNodes, allEdges, maxNodes, maxEdges)
	}
	if _, ok := graph.LookupNode(startID); !ok {
		return capGraph(allNodes, allEdges, maxNodes, maxEdges)
	}

	nodeMap := map[string]*provenance.Node{}
	edgeMap := map[string]*provenance.Edge{}
	incident := make(map[string][]*provenance.Edge, len(allNodes))
	for _, edge := range allEdges {
		incident[edge.Source] = append(incident[edge.Source], edge)
		if edge.Target != edge.Source {
			incident[edge.Target] = append(incident[edge.Target], edge)
		}
	}
	queue := []string{startID}
	depth := map[string]int{startID: 0}
	truncated := false

	if n, ok := graph.LookupNode(startID); ok {
		nodeMap[startID] = n
	}
	for len(queue) > 0 {
		id := queue[0]
		queue = queue[1:]
		if depth[id] >= maxDepth {
			continue
		}
		for _, e := range incident[id] {
			if len(edgeMap) >= maxEdges {
				truncated = true
				continue
			}
			edgeMap[e.ID] = e
			for _, nextID := range []string{e.Source, e.Target} {
				if _, ok := nodeMap[nextID]; ok {
					continue
				}
				if len(nodeMap) >= maxNodes {
					truncated = true
					continue
				}
				if n, ok := graph.LookupNode(nextID); ok {
					nodeMap[nextID] = n
					depth[nextID] = depth[id] + 1
					queue = append(queue, nextID)
				}
			}
		}
	}

	nodes := make([]*provenance.Node, 0, len(nodeMap))
	for _, n := range nodeMap {
		nodes = append(nodes, n)
	}
	edges := make([]*provenance.Edge, 0, len(edgeMap))
	for _, e := range edgeMap {
		if nodeMap[e.Source] != nil && nodeMap[e.Target] != nil {
			edges = append(edges, e)
		}
	}
	sort.Slice(nodes, func(i, j int) bool { return nodes[i].ID < nodes[j].ID })
	sort.Slice(edges, func(i, j int) bool { return edges[i].Timestamp.Before(edges[j].Timestamp) })
	return nodes, edges, truncated
}

func capGraph(nodes []*provenance.Node, edges []*provenance.Edge, maxNodes, maxEdges int) ([]*provenance.Node, []*provenance.Edge, bool) {
	truncated := len(nodes) > maxNodes || len(edges) > maxEdges
	if len(nodes) > maxNodes {
		nodes = nodes[:maxNodes]
	}
	allowed := make(map[string]bool, len(nodes))
	for _, n := range nodes {
		allowed[n.ID] = true
	}
	filtered := make([]*provenance.Edge, 0, minInt(len(edges), maxEdges))
	for _, e := range edges {
		if allowed[e.Source] && allowed[e.Target] {
			filtered = append(filtered, e)
			if len(filtered) >= maxEdges {
				truncated = true
				break
			}
		}
	}
	return nodes, filtered, truncated
}

func layoutGraph(nodes []*provenance.Node, edges []*provenance.Edge) *svgLayout {
	lay := &svgLayout{}
	roots := findRoots(nodes, edges)
	depth, treeParent, orderedIDs := treeLayoutOrder(nodes, edges, roots)
	clusteredIDs, clusters := clusterSVGNodes(nodes, orderedIDs, depth)
	lay.clusters = clusters
	lay.collapsedNodes = len(orderedIDs) - len(clusteredIDs)
	if len(clusteredIDs) > 0 {
		orderedIDs = clusteredIDs
	}

	maxDepth := 0
	for _, id := range orderedIDs {
		maxDepth = maxInt(maxDepth, depth[id])
	}
	for _, cluster := range lay.clusters {
		maxDepth = maxInt(maxDepth, cluster.depth)
	}
	measured := make([]svgNode, 0, len(orderedIDs))
	colWidths := make([]int, maxDepth+1)
	for _, id := range orderedIDs {
		n := findNodeByID(nodes, id)
		if n == nil {
			continue
		}
		node := makeSVGNode(n, depth[id])
		measured = append(measured, node)
		colWidths[depth[id]] = maxInt(colWidths[depth[id]], node.w)
	}
	for _, cluster := range lay.clusters {
		colWidths[cluster.depth] = maxInt(colWidths[cluster.depth], minNodeW)
	}

	graphW := 0
	for depthIndex, width := range colWidths {
		graphW += width
		if depthIndex > 0 {
			graphW += layerGap
		}
	}
	lay.width = maxInt(1120, xPad*2+graphW)
	contentX := maxInt(xPad, (lay.width-graphW)/2)
	colX := make([]int, len(colWidths))
	x := contentX
	for i, width := range colWidths {
		colX[i] = x
		x += width + layerGap
	}
	y := topY
	for _, node := range measured {
		nodeDepth := depth[node.id]
		node.x = colX[nodeDepth]
		node.y = y
		lay.nodes = append(lay.nodes, node)
	}
	colY := make([]int, len(colWidths))
	for i := range colY {
		colY[i] = topY
	}
	for i := range lay.nodes {
		node := &lay.nodes[i]
		nodeDepth := depth[node.id]
		node.y = colY[nodeDepth]
		colY[nodeDepth] += node.h + yPad
	}
	for i := range lay.clusters {
		cluster := &lay.clusters[i]
		cluster.x = colX[cluster.depth]
		cluster.y = colY[cluster.depth]
		cluster.w = maxInt(minNodeW, colWidths[cluster.depth])
		cluster.h = 88
		colY[cluster.depth] += cluster.h + yPad
	}
	y = topY
	for _, nextY := range colY {
		y = maxInt(y, nextY)
	}

	graphH := y + 20
	lay.graphH = maxInt(minGraphH, graphH)
	usedTreeEdges := map[string]bool{}
	visibleNode := make(map[string]bool, len(lay.nodes))
	for _, node := range lay.nodes {
		visibleNode[node.id] = true
	}
	for _, e := range edges {
		if !visibleNode[e.Source] || !visibleNode[e.Target] {
			continue
		}
		tree := treeParent[e.Target] == e.Source && !usedTreeEdges[e.Source+"\x00"+e.Target]
		if tree {
			usedTreeEdges[e.Source+"\x00"+e.Target] = true
		}
		lay.edges = append(lay.edges, svgEdge{
			src:     e.Source,
			dst:     e.Target,
			rel:     shortRel(e.Relation),
			kind:    edgeKind(e),
			event:   stringAttr(e.Attributes, "event", shortRel(e.Relation)),
			summary: edgeSummary(e),
			detail:  edgeDetail(e),
			tree:    tree,
		})
	}
	lay.height = lay.graphH + eventTableHeight(lay.edges) + 50
	return lay
}

func normalizeSVGLayoutMode(mode string) string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "compact", "timeline", "grouped":
		return strings.ToLower(strings.TrimSpace(mode))
	default:
		return "tree"
	}
}

func applyServerSVGLayout(lay *svgLayout, mode string) {
	if lay == nil {
		return
	}
	lay.layoutMode = mode
	if mode == "tree" {
		return
	}
	switch mode {
	case "compact":
		arrangeSVGCompact(lay)
	case "timeline":
		arrangeSVGTimeline(lay)
	case "grouped":
		arrangeSVGGrouped(lay)
	}
	lay.graphH = maxInt(minGraphH, maxSVGContentY(lay)+40)
	lay.height = lay.graphH + eventTableHeight(lay.edges) + 50
}

func arrangeSVGCompact(lay *svgLayout) {
	byDepth := map[int][]int{}
	for i, node := range lay.nodes {
		byDepth[node.depth] = append(byDepth[node.depth], i)
	}
	depths := sortedIntKeys(byDepth)
	maxX := 0
	for col, depth := range depths {
		y := topY
		x := xPad + col*300
		for _, idx := range byDepth[depth] {
			lay.nodes[idx].x = x
			lay.nodes[idx].y = y
			y += lay.nodes[idx].h + 18
			maxX = maxInt(maxX, x+lay.nodes[idx].w)
		}
		for i := range lay.clusters {
			if lay.clusters[i].depth != depth {
				continue
			}
			lay.clusters[i].x = x
			lay.clusters[i].y = y
			lay.clusters[i].w = maxInt(minNodeW, columnWidth(lay, depth))
			y += lay.clusters[i].h + 18
			maxX = maxInt(maxX, lay.clusters[i].x+lay.clusters[i].w)
		}
	}
	lay.width = maxInt(1120, maxX+xPad)
}

func arrangeSVGTimeline(lay *svgLayout) {
	sort.SliceStable(lay.nodes, func(i, j int) bool {
		if lay.nodes[i].x == lay.nodes[j].x {
			return lay.nodes[i].y < lay.nodes[j].y
		}
		return lay.nodes[i].x < lay.nodes[j].x
	})
	maxX := 0
	for i := range lay.nodes {
		lay.nodes[i].x = 96 + lay.nodes[i].depth*28
		lay.nodes[i].y = topY + i*88
		maxX = maxInt(maxX, lay.nodes[i].x+lay.nodes[i].w)
	}
	y := topY + len(lay.nodes)*88 + 24
	for i := range lay.clusters {
		lay.clusters[i].x = 96 + lay.clusters[i].depth*28
		lay.clusters[i].y = y
		y += lay.clusters[i].h + 18
		maxX = maxInt(maxX, lay.clusters[i].x+lay.clusters[i].w)
	}
	lay.width = maxInt(1120, maxX+xPad)
}

func arrangeSVGGrouped(lay *svgLayout) {
	order := []string{"process", "file", "network", "credential", ""}
	rank := map[string]int{}
	for i, typ := range order {
		rank[typ] = i
	}
	sort.SliceStable(lay.nodes, func(i, j int) bool {
		left := rankOrDefault(rank, lay.nodes[i].typ)
		right := rankOrDefault(rank, lay.nodes[j].typ)
		if left == right {
			if lay.nodes[i].depth == lay.nodes[j].depth {
				return lay.nodes[i].id < lay.nodes[j].id
			}
			return lay.nodes[i].depth < lay.nodes[j].depth
		}
		return left < right
	})
	byType := map[string][]int{}
	for i, node := range lay.nodes {
		byType[node.typ] = append(byType[node.typ], i)
	}
	types := sortedSVGTypes(byType)
	maxX := 0
	for col, typ := range types {
		x := xPad + col*320
		y := topY
		for _, idx := range byType[typ] {
			lay.nodes[idx].x = x
			lay.nodes[idx].y = y
			y += lay.nodes[idx].h + 22
			maxX = maxInt(maxX, x+lay.nodes[idx].w)
		}
		for i := range lay.clusters {
			if lay.clusters[i].typ != typ {
				continue
			}
			lay.clusters[i].x = x
			lay.clusters[i].y = y
			lay.clusters[i].w = maxInt(minNodeW, typeColumnWidth(lay, typ))
			y += lay.clusters[i].h + 22
			maxX = maxInt(maxX, lay.clusters[i].x+lay.clusters[i].w)
		}
	}
	lay.width = maxInt(1120, maxX+xPad)
}

func maxSVGContentY(lay *svgLayout) int {
	y := topY
	for _, node := range lay.nodes {
		y = maxInt(y, node.y+node.h)
	}
	for _, cluster := range lay.clusters {
		y = maxInt(y, cluster.y+cluster.h)
	}
	return y
}

func columnWidth(lay *svgLayout, depth int) int {
	width := minNodeW
	for _, node := range lay.nodes {
		if node.depth == depth {
			width = maxInt(width, node.w)
		}
	}
	return width
}

func typeColumnWidth(lay *svgLayout, typ string) int {
	width := minNodeW
	for _, node := range lay.nodes {
		if node.typ == typ {
			width = maxInt(width, node.w)
		}
	}
	return width
}

func sortedIntKeys(groups map[int][]int) []int {
	keys := make([]int, 0, len(groups))
	for key := range groups {
		keys = append(keys, key)
	}
	sort.Ints(keys)
	return keys
}

func sortedSVGTypes(groups map[string][]int) []string {
	keys := make([]string, 0, len(groups))
	for key := range groups {
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool {
		left := svgTypeRank(keys[i])
		right := svgTypeRank(keys[j])
		if left == right {
			return keys[i] < keys[j]
		}
		return left < right
	})
	return keys
}

func svgTypeRank(typ string) int {
	switch typ {
	case "process":
		return 0
	case "file":
		return 1
	case "network":
		return 2
	case "credential":
		return 3
	default:
		return 9
	}
}

func rankOrDefault(rank map[string]int, key string) int {
	if value, ok := rank[key]; ok {
		return value
	}
	return 9
}

func clusterSVGNodes(nodes []*provenance.Node, orderedIDs []string, depth map[string]int) ([]string, []svgCluster) {
	byID := make(map[string]*provenance.Node, len(nodes))
	for _, node := range nodes {
		byID[node.ID] = node
	}
	type groupKey struct {
		depth int
		typ   string
	}
	groups := map[groupKey][]string{}
	for _, id := range orderedIDs {
		node := byID[id]
		if node == nil {
			continue
		}
		key := groupKey{depth: depth[id], typ: node.Subtype}
		groups[key] = append(groups[key], id)
	}
	collapsed := map[string]bool{}
	var clusters []svgCluster
	for key, ids := range groups {
		if len(ids) < clusterMin {
			continue
		}
		sort.Strings(ids)
		members := ids[clusterKeep:]
		for _, id := range members {
			collapsed[id] = true
		}
		clusters = append(clusters, svgCluster{
			id:      fmt.Sprintf("cluster:%d:%s", key.depth, key.typ),
			title:   fmt.Sprintf("Folded %s nodes", displayType(key.typ)),
			count:   len(members),
			typ:     key.typ,
			depth:   key.depth,
			members: members,
			reason:  fmt.Sprintf("same layer/type exceeded %d visible node limit", clusterKeep),
		})
	}
	sort.Slice(clusters, func(i, j int) bool {
		if clusters[i].depth == clusters[j].depth {
			return clusters[i].typ < clusters[j].typ
		}
		return clusters[i].depth < clusters[j].depth
	})
	out := make([]string, 0, len(orderedIDs))
	for _, id := range orderedIDs {
		if !collapsed[id] {
			out = append(out, id)
		}
	}
	return out, clusters
}

func findRoots(nodes []*provenance.Node, edges []*provenance.Edge) []string {
	targets := make(map[string]bool)
	for _, e := range edges {
		targets[e.Target] = true
	}
	var roots []string
	for _, n := range nodes {
		if !targets[n.ID] {
			roots = append(roots, n.ID)
		}
	}
	if len(roots) == 0 && len(nodes) > 0 {
		roots = append(roots, nodes[0].ID)
	}
	sort.Strings(roots)
	return roots
}

func treeLayoutOrder(nodes []*provenance.Node, edges []*provenance.Edge, roots []string) (map[string]int, map[string]string, []string) {
	nodeIDs := make([]string, 0, len(nodes))
	nodeSet := make(map[string]bool, len(nodes))
	for _, n := range nodes {
		nodeIDs = append(nodeIDs, n.ID)
		nodeSet[n.ID] = true
	}
	sort.Strings(nodeIDs)

	adj := make(map[string][]string)
	for _, e := range edges {
		if !nodeSet[e.Source] || !nodeSet[e.Target] {
			continue
		}
		adj[e.Source] = append(adj[e.Source], e.Target)
	}
	for src := range adj {
		sort.Strings(adj[src])
	}

	depth := make(map[string]int, len(nodes))
	treeParent := make(map[string]string, len(nodes))
	seen := make(map[string]bool, len(nodes))
	queue := append([]string{}, roots...)
	sort.Strings(queue)
	for _, root := range queue {
		seen[root] = true
		depth[root] = 0
	}
	for len(queue) > 0 {
		id := queue[0]
		queue = queue[1:]
		for _, child := range adj[id] {
			if seen[child] {
				continue
			}
			seen[child] = true
			treeParent[child] = id
			depth[child] = depth[id] + 1
			queue = append(queue, child)
		}
	}
	for _, id := range nodeIDs {
		if seen[id] {
			continue
		}
		seen[id] = true
		depth[id] = 0
		roots = append(roots, id)
	}

	var ordered []string
	visited := make(map[string]bool, len(nodes))
	var walk func(string)
	walk = func(id string) {
		if visited[id] {
			return
		}
		visited[id] = true
		ordered = append(ordered, id)
		children := append([]string{}, adj[id]...)
		sort.SliceStable(children, func(i, j int) bool {
			left := subtreeWeight(children[i], adj, treeParent, map[string]bool{})
			right := subtreeWeight(children[j], adj, treeParent, map[string]bool{})
			if left == right {
				return children[i] < children[j]
			}
			return left > right
		})
		for _, child := range children {
			if treeParent[child] == id {
				walk(child)
			}
		}
	}
	sort.Strings(roots)
	for _, root := range roots {
		walk(root)
	}
	for _, id := range nodeIDs {
		walk(id)
	}
	return depth, treeParent, ordered
}

func subtreeWeight(id string, adj map[string][]string, treeParent map[string]string, seen map[string]bool) int {
	if seen[id] {
		return 0
	}
	seen[id] = true
	total := 1
	for _, child := range adj[id] {
		if treeParent[child] == id {
			total += subtreeWeight(child, adj, treeParent, seen)
		}
	}
	return total
}
