package ascode

import (
	"fmt"
	"strings"
)

// orderDocs sorts the manifests so every object comes after the objects it references (E8): a
// topological sort over references, ties broken by the kind ranking of Kinds and then the
// manifests' own order, so with no references between them the order is the fixed one. A cycle
// of references is an error naming it. References to objects outside docs (live ones) add no edge.
func orderDocs(docs []Doc) ([]Doc, error) {
	idx := make(map[string]int, len(docs))
	for i, d := range docs {
		idx[d.Kind+"/"+d.Metadata.Name] = i
	}
	deps := make([][]int, len(docs)) // deps[i]: the docs i references
	users := make([][]int, len(docs))
	missing := make([]int, len(docs))
	for i, d := range docs {
		k := ByKind(d.Kind)
		if k == nil {
			continue
		}
		seen := map[int]bool{}
		for _, t := range refTargets(k, d.Spec) {
			if j, ok := idx[t]; ok && j != i && !seen[j] {
				seen[j] = true
				deps[i] = append(deps[i], j)
				users[j] = append(users[j], i)
				missing[i]++
			}
		}
	}
	less := func(a, b int) bool {
		ra, rb := kindRank(docs[a].Kind), kindRank(docs[b].Kind)
		return ra < rb || (ra == rb && a < b)
	}
	var ready []int
	for i := range docs {
		if missing[i] == 0 {
			ready = append(ready, i)
		}
	}
	out := make([]Doc, 0, len(docs))
	done := make([]bool, len(docs))
	for len(ready) > 0 {
		best := 0
		for r := range ready {
			if less(ready[r], ready[best]) {
				best = r
			}
		}
		i := ready[best]
		ready = append(ready[:best], ready[best+1:]...)
		done[i] = true
		out = append(out, docs[i])
		for _, u := range users[i] {
			if missing[u]--; missing[u] == 0 {
				ready = append(ready, u)
			}
		}
	}
	if len(out) < len(docs) {
		return nil, fmt.Errorf("reference cycle: %s", cycle(docs, deps, done))
	}
	return out, nil
}

// cycle walks references from a doc left unsorted until one repeats, and names that loop.
func cycle(docs []Doc, deps [][]int, done []bool) string {
	at := -1
	for i := range docs {
		if !done[i] {
			at = i
			break
		}
	}
	pos := map[int]int{}
	var path []int
	for at >= 0 {
		if p, ok := pos[at]; ok {
			var names []string
			for _, i := range append(path[p:], at) {
				names = append(names, docs[i].Kind+"/"+docs[i].Metadata.Name)
			}
			return strings.Join(names, " -> ")
		}
		pos[at] = len(path)
		path = append(path, at)
		next := -1
		for _, j := range deps[at] {
			if !done[j] {
				next = j
				break
			}
		}
		at = next
	}
	return "unknown"
}
