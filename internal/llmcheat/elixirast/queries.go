// Copyright 2026 anti-cheat-scorecard Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package elixirast

import (
	"path/filepath"
	"strings"
)

var silentSwallowBodies = map[string]struct{}{
	":ok":        {},
	"nil":        {},
	"[]":         {},
	"%{}":        {},
	"true":       {},
	"false":      {},
	"{:ok, nil}": {},
	"{:ok, []}":  {},
	"{:ok, %{}}": {},
	"{:ok, :ok}": {},
}

// AllModules returns every module in a in pre-order, including nested modules.
func AllModules(a *AST) []ModuleDef {
	if a == nil {
		return nil
	}
	var out []ModuleDef
	appendModules(&out, a.Modules)
	return out
}

func appendModules(out *[]ModuleDef, mods []ModuleDef) {
	for i := range mods {
		*out = append(*out, mods[i])
		if len(mods[i].NestedModules) > 0 {
			appendModules(out, mods[i].NestedModules)
		}
	}
}

// AllFuncs returns every function definition at top level and in all modules.
func AllFuncs(a *AST) []FuncDef {
	if a == nil {
		return nil
	}
	out := make([]FuncDef, 0, len(a.TopLevelFuncs))
	out = append(out, a.TopLevelFuncs...)
	mods := AllModules(a)
	for i := range mods {
		out = append(out, mods[i].Funcs...)
	}
	return out
}

// AllCalls returns every call at top level, in all modules, and in all funcs.
func AllCalls(a *AST) []Call {
	if a == nil {
		return nil
	}
	out := make([]Call, 0, len(a.TopLevelCalls))
	out = append(out, a.TopLevelCalls...)
	mods := AllModules(a)
	for i := range mods {
		out = append(out, mods[i].Calls...)
	}
	funcs := AllFuncs(a)
	for i := range funcs {
		out = append(out, funcs[i].Calls...)
	}
	return out
}

// AllClauses returns clauses at top level, in all modules, and in all funcs,
// deduplicated by Span (since rescue/catch/else clauses are attached to both
// their enclosing FuncDef and ModuleDef).
// If kind is empty, all clauses are returned.
func AllClauses(a *AST, kind string) []Clause {
	if a == nil {
		return nil
	}
	var out []Clause
	seen := make(map[Span]bool)
	appendDedup := func(clauses []Clause) {
		for i := range clauses {
			if kind != "" && clauses[i].Kind != kind {
				continue
			}
			if seen[clauses[i].Span] {
				continue
			}
			seen[clauses[i].Span] = true
			out = append(out, clauses[i])
		}
	}
	appendDedup(a.TopLevelClauses)
	mods := AllModules(a)
	for i := range mods {
		appendDedup(mods[i].Clauses)
	}
	funcs := AllFuncs(a)
	for i := range funcs {
		appendDedup(funcs[i].Rescues)
		appendDedup(funcs[i].Catches)
		appendDedup(funcs[i].ElseClauses)
	}
	return out
}

// AllRescues returns all rescue clauses in a, deduplicated by Span.
func AllRescues(a *AST) []Clause {
	return collectClausesByKind(a, "rescue", func(f *FuncDef) []Clause {
		return f.Rescues
	})
}

// AllCatches returns all catch clauses in a, deduplicated by Span.
func AllCatches(a *AST) []Clause {
	return collectClausesByKind(a, "catch", func(f *FuncDef) []Clause {
		return f.Catches
	})
}

func collectClausesByKind(a *AST, kind string, funcSlice func(*FuncDef) []Clause) []Clause {
	if a == nil {
		return nil
	}
	var out []Clause
	seen := make(map[Span]struct{})
	add := func(c Clause) {
		if _, dup := seen[c.Span]; dup {
			return
		}
		seen[c.Span] = struct{}{}
		out = append(out, c)
	}

	matched := AllClauses(a, kind)
	for i := range matched {
		add(matched[i])
	}
	funcs := AllFuncs(a)
	for i := range funcs {
		extra := funcSlice(&funcs[i])
		for j := range extra {
			add(extra[j])
		}
	}
	return out
}

// AllAttrs returns module attributes at top level and in all modules.
// If name is empty, all attributes are returned. Name is matched without "@".
func AllAttrs(a *AST, name string) []Attr {
	if a == nil {
		return nil
	}
	var out []Attr
	appendMatchingAttrs(&out, a.Attrs, name)
	mods := AllModules(a)
	for i := range mods {
		appendMatchingAttrs(&out, mods[i].Attrs, name)
	}
	return out
}

func appendMatchingAttrs(out *[]Attr, attrs []Attr, name string) {
	for i := range attrs {
		if name == "" || attrs[i].Name == name {
			*out = append(*out, attrs[i])
		}
	}
}

// FindCallsByName returns all calls matching name and receiver.
// If receiver is empty, calls with any receiver are matched.
func FindCallsByName(a *AST, receiver, name string) []Call {
	if a == nil {
		return nil
	}
	calls := AllCalls(a)
	var out []Call
	for i := range calls {
		if (receiver == "" || calls[i].Receiver == receiver) && calls[i].Name == name {
			out = append(out, calls[i])
		}
	}
	return out
}

// IsSilentSwallowBody reports whether body is empty, comment-only, or a literal
// no-op / silent-ok expression that discards failure context.
func IsSilentSwallowBody(body string) bool {
	var cleanedLines []string
	for _, line := range strings.Split(body, "\n") {
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = line[:idx]
		}
		if t := strings.TrimSpace(line); t != "" {
			cleanedLines = append(cleanedLines, t)
		}
	}
	trimmed := strings.Join(cleanedLines, "\n")
	if trimmed == "" {
		return true
	}
	if _, ok := silentSwallowBodies[trimmed]; ok {
		return true
	}
	if len(trimmed) < 2 || trimmed[0] != '{' || trimmed[len(trimmed)-1] != '}' {
		return false
	}
	inner := trimmed[1 : len(trimmed)-1]
	left, right, ok := strings.Cut(inner, ",")
	if !ok || strings.Contains(right, ",") {
		return false
	}
	normalized := "{" + strings.TrimSpace(left) + ", " + strings.TrimSpace(right) + "}"
	_, ok = silentSwallowBodies[normalized]
	return ok
}

// IsElixirFile reports whether path has an Elixir source extension (.ex or .exs).
func IsElixirFile(path string) bool {
	ext := strings.ToLower(filepath.Ext(path))
	return ext == ".ex" || ext == ".exs"
}

// IsCodeClean reports whether a is non-nil and has no parse errors.
func IsCodeClean(a *AST) bool {
	return a != nil && len(a.Errors) == 0
}
