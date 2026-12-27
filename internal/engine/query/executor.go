// Copyright (c) 2026 Chaoqun-Guo
// SPDX-License-Identifier: Apache-2.0

package query

import (
	"fmt"
	"strings"
	"time"

	"github.com/Chaoqun-Guo/ProvidAPT/internal/engine/provenance"
)

// ═══════════════════════════════════════════════════════════════
// Query executor
//
// Translates a ProvQL AST into DFS traversals on the provenance
// graph.  Supports:
//   - Label-based node matching
//   - Edge traversal (forward only)
//   - WHERE clause filtering
//   - DURING time window
//   - RETURN projection
// ═══════════════════════════════════════════════════════════════

// Executor runs ProvQL queries against a provenance graph.
type Executor struct {
	graph *provenance.Graph
}

// NewExecutor creates a query executor attached to a graph.
func NewExecutor(graph *provenance.Graph) *Executor {
	return &Executor{graph: graph}
}

// Execute parses and runs a ProvQL query.
func (e *Executor) Execute(queryStr string) (*Result, error) {
	q, err := Parse(queryStr)
	if err != nil {
		return nil, fmt.Errorf("parse: %w", err)
	}
	return e.Run(q)
}

const maxQueryResultRows = 10000

// Run executes a parsed query.
func (e *Executor) Run(q *Query) (*Result, error) {
	if q == nil || q.Match == nil || len(q.Match.Nodes) == 0 {
		return nil, fmt.Errorf("query has no MATCH node pattern")
	}
	start := time.Now()
	result := &Result{}

	// Determine projected column names
	for _, p := range q.Return {
		if p.Field != "" {
			result.Columns = append(result.Columns, p.Variable+"."+p.Field)
		} else {
			result.Columns = append(result.Columns, p.Variable)
		}
	}

	// Build adjacency index once per query instead of copying all edges per DFS step.
	type adjEdge struct {
		edge   *provenance.Edge
		nextID string
	}
	adj := make(map[string][]adjEdge)
	for _, edge := range e.graph.Edges() {
		adj[edge.Source] = append(adj[edge.Source], adjEdge{edge: edge, nextID: edge.Target})
		adj[edge.Target] = append(adj[edge.Target], adjEdge{edge: edge, nextID: edge.Source})
	}

	// DFS traversal from the first node pattern
	firstNode := q.Match.Nodes[0]
	subtype := labelToSubtype[firstNode.Label]

	// Find candidate starting nodes
	var candidates []*provenance.Node
	for _, n := range e.graph.Nodes() {
		if subtype != "" && n.Subtype != subtype {
			continue
		}
		if !e.matchesWhere(n, firstNode.Variable, q.Where) {
			continue
		}
		candidates = append(candidates, n)
	}

	var traverse func(node *provenance.Node, nodeIdx, edgeIdx int, bindings map[string]*provenance.Node)
	traverse = func(node *provenance.Node, nodeIdx, edgeIdx int, bindings map[string]*provenance.Node) {
		if len(result.Rows) >= maxQueryResultRows {
			return
		}
		bindings[q.Match.Nodes[nodeIdx].Variable] = node
		if nodeIdx >= len(q.Match.Nodes)-1 {
			result.Rows = append(result.Rows, e.buildRow(bindings, q.Match))
			return
		}
		edgeRel := q.Match.Edges[edgeIdx].Relation
		provRel := relationMapping[edgeRel]
		nextLabel := q.Match.Nodes[nodeIdx+1].Label
		nextSubtype := labelToSubtype[nextLabel]

		for _, item := range adj[node.ID] {
			if len(result.Rows) >= maxQueryResultRows {
				return
			}
			if provRel != "" && item.edge.Relation != provRel {
				continue
			}
			if q.During != nil && (item.edge.Timestamp.Before(q.During.Start) || item.edge.Timestamp.After(q.During.End)) {
				continue
			}
			targetNode, ok := e.graph.LookupNode(item.nextID)
			if !ok || targetNode == nil {
				continue
			}
			if nextSubtype != "" && targetNode.Subtype != nextSubtype {
				continue
			}
			if !e.matchesWhere(targetNode, q.Match.Nodes[nodeIdx+1].Variable, q.Where) {
				continue
			}
			traverse(targetNode, nodeIdx+1, edgeIdx+1, copyBindings(bindings))
		}
	}

	// For each candidate, traverse the path
	for _, startNode := range candidates {
		if len(result.Rows) >= maxQueryResultRows {
			break
		}
		traverse(startNode, 0, 0, make(map[string]*provenance.Node))
	}

	result.Elapsed = time.Since(start)
	return result, nil
}

// matchesWhere checks a node against WHERE conditions for its variable.
func (e *Executor) matchesWhere(n *provenance.Node, variable string, where []Condition) bool {
	for _, c := range where {
		if !strings.HasPrefix(c.Field, variable+".") {
			continue
		}
		field := strings.TrimPrefix(c.Field, variable+".")
		val := e.getField(n, field)
		if !e.evaluate(val, c.Op, c.Value) {
			return false
		}
	}
	return true
}

// getField extracts a named field from a node.
func (e *Executor) getField(n *provenance.Node, field string) string {
	switch strings.ToLower(field) {
	case "id":
		return n.ID
	case "label", "name", "comm":
		return n.Label
	case "type", "subtype":
		return n.Subtype
	case "pid":
		return fmt.Sprintf("%v", n.Attributes["pid"])
	case "uid":
		return fmt.Sprintf("%v", n.Attributes["uid"])
	case "inode":
		return fmt.Sprintf("%v", n.Attributes["inode"])
	case "path":
		return n.Label
	case "mode":
		return fmt.Sprintf("%v", n.Attributes["mode"])
	default:
		return fmt.Sprintf("%v", n.Attributes[field])
	}
}

// evaluate compares a node field value against a condition.
func (e *Executor) evaluate(actual string, op Op, expected string) bool {
	switch op {
	case OpEQ:
		return actual == expected
	case OpSTARTSWITH:
		return strings.HasPrefix(actual, expected)
	case OpCONTAINS:
		return strings.Contains(actual, expected)
	default:
		return actual == expected
	}
}

// buildRow creates a ResultRow from the current bindings.
func (e *Executor) buildRow(bindings map[string]*provenance.Node, path *PathPattern) *ResultRow {
	row := &ResultRow{Values: make(map[string]interface{})}
	for _, np := range path.Nodes {
		if n, ok := bindings[np.Variable]; ok && n != nil {
			row.Values[np.Variable] = n.ID
			row.Values[np.Variable+".id"] = n.ID
			row.Values[np.Variable+".label"] = n.Label
			row.Values[np.Variable+".type"] = n.Subtype
			for k, v := range n.Attributes {
				row.Values[np.Variable+"."+k] = v
			}
		}
	}
	return row
}

func copyBindings(src map[string]*provenance.Node) map[string]*provenance.Node {
	dst := make(map[string]*provenance.Node, len(src))
	for k, v := range src {
		dst[k] = v
	}
	return dst
}
