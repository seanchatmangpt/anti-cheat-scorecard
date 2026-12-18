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

package raw

import (
	"bytes"
	"fmt"
	"io"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/ossf/scorecard/v5/checker"
	"github.com/ossf/scorecard/v5/internal/llmcheat"
	_ "github.com/ossf/scorecard/v5/internal/llmcheat/patterns" // registers every pattern via init()
)

// maxAntiCheatFileBytes bounds how much of any single file is read for
// pattern scanning. Generated lockfiles, vendored bundles, and other huge
// non-authored files are exactly the kind of thing a hand-written cheat
// pattern would never appear in, and reading them in full would dominate
// scan wall-clock for zero real detection value.
const maxAntiCheatFileBytes = 2 << 20 // 2 MiB

// antiCheatSkipDirs are path segments that never contain hand-authored
// source worth scanning for cheat patterns — VCS internals, dependencies,
// and tool-specific caches.
var antiCheatSkipDirs = []string{
	"/vendor/", "/node_modules/", "/.git/",
	"/_build/", "/deps/",
	"/.next/", "/venv/", "/.venv/", "/__pycache__/",
	// Stale agent session worktrees: each is a full duplicate copy of the
	// repo tree from a past agent session, not authored source. Real
	// benchmark evidence (BENCHMARKS.md, 38K-file stress test): re-scanning
	// these duplicates was a meaningful fraction of total scan wall-clock.
	"/.claude/worktrees/",
}

// antiCheatRootSkipDirs are generic build-output directory names that are only
// skipped when anchored at the repository root so authored subdirs such as
// src/target/check.ex or app/build/bench.exs remain scanned.
var antiCheatRootSkipDirs = []string{
	"/dist/", "/build/", "/target/",
}

// antiCheatScanExtensions are the file extensions worth running pattern
// detectors against. Deliberately broad across languages and evidence/report
// formats: fabricated standing often lives in receipts, logs, SARIF, JSON,
// or prose rather than in application source.
var antiCheatScanExtensions = map[string]bool{
	".go": true, ".py": true, ".rs": true, ".ts": true, ".tsx": true,
	".js": true, ".jsx": true, ".ex": true, ".exs": true, ".eex": true,
	".heex": true, ".leex": true, ".tmpl": true, ".java": true,
	".rb": true, ".ttl": true, ".n3": true, ".rq": true, ".shacl": true,
	".tera": true, ".sh": true, ".bash": true, ".zsh": true, ".toml": true, ".sql": true,
	".lock": true, ".mod": true, ".yml": true, ".yaml": true, ".md": true, ".txt": true,
	".log": true, ".json": true, ".jsonl": true, ".sarif": true,
}

func shouldScanForAntiCheat(path string) (bool, error) {
	slashed := "/" + strings.TrimPrefix(filepath.ToSlash(path), "/") + "/"
	for _, skip := range antiCheatSkipDirs {
		if strings.Contains(slashed, skip) {
			return false, nil
		}
	}
	for _, skip := range antiCheatRootSkipDirs {
		if strings.HasPrefix(slashed, skip) {
			return false, nil
		}
	}
	ext := strings.ToLower(filepath.Ext(path))
	if ext != "" {
		return antiCheatScanExtensions[ext], nil
	}
	// Extensionless executable/gate scripts (e.g. bin/conform, bin/gate, bin/receipt)
	// and canonical build files often hold real verification logic.
	base := filepath.Base(path)
	if base == "Makefile" || base == "Dockerfile" || strings.Contains(slashed, "/bin/") {
		return true, nil
	}
	return false, nil
}

// AntiCheat retrieves the raw data for the Anti-Cheat check: it walks every
// non-vendored, non-generated text file in the repository via the real
// RepoClient (github/gitlab/localdir — all three, since llmcheat patterns
// depend on nothing but file content) and runs every registered
// internal/llmcheat pattern detector against each one.
func AntiCheat(c *checker.CheckRequest) (checker.AntiCheatData, error) {
	paths, err := c.RepoClient.ListFiles(shouldScanForAntiCheat)
	if err != nil {
		return checker.AntiCheatData{}, fmt.Errorf("listing files for anti-cheat scan: %w", err)
	}

	patterns := llmcheat.All()
	var matches []checker.AntiCheatMatch
	xf := crossFileInputs{
		workflows:    map[string][]byte{},
		templates:    map[string][]byte{},
		verifiedKeys: map[string]bool{},
	}

	for _, path := range paths {
		reader, err := c.RepoClient.GetFileReader(path)
		if err != nil {
			// A file listed but unreadable (broken symlink, race with a
			// concurrent checkout mutation) is non-fatal, but emit an explicit
			// low-severity skip finding so gaming attempts remain visible.
			matches = append(matches, checker.AntiCheatMatch{
				PatternID: "scan-file-read-error",
				Category:  "governed-execution-integrity",
				Path:      path,
				Line:      0,
				Severity:  string(llmcheat.SeverityLow),
				Message:   fmt.Sprintf("file %q could not be opened for anti-cheat scanning: %v", path, err),
			})
			continue
		}
		buf, err := io.ReadAll(io.LimitReader(reader, maxAntiCheatFileBytes+1))
		reader.Close()
		if err != nil {
			matches = append(matches, checker.AntiCheatMatch{
				PatternID: "scan-file-read-error",
				Category:  "governed-execution-integrity",
				Path:      path,
				Line:      0,
				Severity:  string(llmcheat.SeverityMedium),
				Message:   fmt.Sprintf("file %q could not be read completely for anti-cheat scanning: %v", path, err),
			})
			continue
		}
		truncated := len(buf) > maxAntiCheatFileBytes
		content := buf
		if truncated {
			content = buf[:maxAntiCheatFileBytes]
		}
		// A binary file that slipped past the extension filter (rare, but a
		// mislabeled extension is real) is skipped rather than scanned —
		// pattern detectors are text/regex-shaped and a NUL byte is the
		// standard cheap binary signal. Emit a low-severity skip finding so
		// injecting NUL bytes cannot hide a file silently.
		if bytes.IndexByte(content, 0) != -1 {
			matches = append(matches, checker.AntiCheatMatch{
				PatternID: "scan-file-skipped-binary",
				Category:  "governed-execution-integrity",
				Path:      path,
				Line:      0,
				Severity:  string(llmcheat.SeverityLow),
				Message:   fmt.Sprintf("file %q contains NUL byte(s) and was skipped as binary during anti-cheat scanning", path),
			})
			continue
		}
		if truncated {
			matches = append(matches, checker.AntiCheatMatch{
				PatternID: "scan-file-truncated",
				Category:  "governed-execution-integrity",
				Path:      path,
				Line:      0,
				Severity:  string(llmcheat.SeverityMedium),
				Message:   fmt.Sprintf("file %q exceeds maxAntiCheatFileBytes (%d bytes); unread tail was not scanned", path, maxAntiCheatFileBytes),
			})
		}
		recordCrossFileInput(&xf, path, content)

		for _, p := range patterns {
			for _, m := range p.Detect(path, content) {
				matches = append(matches, checker.AntiCheatMatch{
					PatternID: m.PatternID,
					Category:  m.Category,
					Path:      m.Path,
					Line:      m.Line,
					Message:   m.Message,
					Severity:  string(m.Severity),
				})
			}
		}
	}

	matches = append(matches, checkCrossFile(&xf)...)

	return checker.AntiCheatData{Matches: matches}, nil
}

type crossFileInputs struct {
	rootCargoTOML []byte
	workflows     map[string][]byte
	templates     map[string][]byte
	verifiedKeys  map[string]bool
}

var (
	sealHashKeyLineRe  = regexp.MustCompile(`^\s*([a-z0-9_]+_sha(?:256|512))\s*=`)
	verifierKeyProbeRe = regexp.MustCompile(`\.get\s*\(\s*"(?:projection_seal\.)?([a-z0-9_]+_sha(?:256|512))"`)
	workspaceMemberRe  = regexp.MustCompile(`"([^"]+)"`)
	workflowPathsKeyRe = regexp.MustCompile(`^(\s*)paths:\s*$`)
	workflowListItemRe = regexp.MustCompile(`^\s*-\s*['"]?([^'"#\n]+?)['"]?\s*(?:#.*)?$`)
)

func recordCrossFileInput(xf *crossFileInputs, path string, content []byte) {
	slashed := "/" + filepath.ToSlash(path)
	ext := strings.ToLower(filepath.Ext(path))
	if filepath.ToSlash(path) == "Cargo.toml" || slashed == "/Cargo.toml" {
		xf.rootCargoTOML = content
	}
	if strings.Contains(slashed, "/.github/workflows/") && (ext == ".yml" || ext == ".yaml") {
		xf.workflows[path] = content
	}
	if ext == ".tera" {
		xf.templates[path] = content
	}
	if ext == ".rs" || ext == ".go" || ext == ".py" {
		for _, line := range strings.Split(string(content), "\n") {
			t := strings.TrimSpace(line)
			if strings.HasPrefix(t, "//") || strings.HasPrefix(t, "#") || strings.Contains(t, "if let Some(") {
				continue
			}
			for _, m := range verifierKeyProbeRe.FindAllStringSubmatch(line, -1) {
				xf.verifiedKeys[m[1]] = true
			}
		}
	}
}

func checkCrossFile(xf *crossFileInputs) []checker.AntiCheatMatch {
	var matches []checker.AntiCheatMatch
	members := parseWorkspaceMembers(xf.rootCargoTOML)
	if len(members) > 0 {
		wfPaths := make([]string, 0, len(xf.workflows))
		for p := range xf.workflows {
			wfPaths = append(wfPaths, p)
		}
		sort.Strings(wfPaths)
		for _, wfPath := range wfPaths {
			wfText := string(xf.workflows[wfPath])
			if !strings.Contains(wfText, "--workspace") {
				continue
			}
			globs, pathsLine := extractWorkflowPaths(wfText)
			if len(globs) == 0 {
				continue
			}
			for _, member := range members {
				if !coveredByAnyGlob(member, globs) {
					matches = append(matches, checker.AntiCheatMatch{
						PatternID: "workspace-member-bypassed-by-ci-paths",
						Category:  "governed-execution-integrity",
						Path:      wfPath,
						Line:      pathsLine,
						Severity:  string(llmcheat.SeverityHigh),
						Message:   fmt.Sprintf("workflow %q runs --workspace but paths: filter omits workspace member %q", wfPath, member),
					})
				}
			}
		}
	}

	tplPaths := make([]string, 0, len(xf.templates))
	for p := range xf.templates {
		tplPaths = append(tplPaths, p)
	}
	sort.Strings(tplPaths)
	for _, tplPath := range tplPaths {
		inSeal := false
		for idx, line := range strings.Split(string(xf.templates[tplPath]), "\n") {
			t := strings.TrimSpace(line)
			if strings.HasPrefix(t, "[") {
				inSeal = t == "[projection_seal]"
				continue
			}
			if !inSeal || strings.HasPrefix(t, "#") {
				continue
			}
			m := sealHashKeyLineRe.FindStringSubmatch(line)
			if m == nil {
				continue
			}
			key := m[1]
			if !xf.verifiedKeys[key] {
				matches = append(matches, checker.AntiCheatMatch{
					PatternID: "declared-seal-key-never-verified",
					Category:  "governed-execution-integrity",
					Path:      tplPath,
					Line:      uint(idx + 1), //nolint:gosec
					Severity:  string(llmcheat.SeverityHigh),
					Message:   fmt.Sprintf("template declares seal hash %q under [projection_seal], but no non-optional verifier lookup was found in repo source", key),
				})
			}
		}
	}
	return matches
}

func parseWorkspaceMembers(cargoTOML []byte) []string {
	if len(cargoTOML) == 0 {
		return nil
	}
	var members []string
	inWorkspace := false
	inMembers := false
	for _, raw := range strings.Split(string(cargoTOML), "\n") {
		line := raw
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = line[:idx]
		}
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "[") && !inMembers {
			inWorkspace = t == "[workspace]"
			continue
		}
		if !inWorkspace {
			continue
		}
		if !inMembers && strings.HasPrefix(t, "members") && strings.Contains(t, "[") {
			inMembers = true
			rest := t[strings.IndexByte(t, '[')+1:]
			for _, m := range workspaceMemberRe.FindAllStringSubmatch(rest, -1) {
				members = append(members, m[1])
			}
			if strings.Contains(rest, "]") {
				inMembers = false
			}
			continue
		}
		if inMembers {
			for _, m := range workspaceMemberRe.FindAllStringSubmatch(t, -1) {
				members = append(members, m[1])
			}
			if strings.Contains(t, "]") {
				inMembers = false
			}
		}
	}
	return members
}

func extractWorkflowPaths(wfText string) ([]string, uint) {
	lines := strings.Split(wfText, "\n")
	var globs []string
	var firstLine uint
	for i := 0; i < len(lines); i++ {
		m := workflowPathsKeyRe.FindStringSubmatch(lines[i])
		if m == nil {
			continue
		}
		indent := len(m[1])
		if firstLine == 0 {
			firstLine = uint(i + 1) //nolint:gosec
		}
		for j := i + 1; j < len(lines); j++ {
			t := strings.TrimSpace(lines[j])
			if t == "" || strings.HasPrefix(t, "#") {
				continue
			}
			curIndent := len(lines[j]) - len(strings.TrimLeft(lines[j], " "))
			if curIndent < indent || (curIndent == indent && !strings.HasPrefix(t, "-")) {
				break
			}
			if lm := workflowListItemRe.FindStringSubmatch(lines[j]); lm != nil {
				globs = append(globs, strings.TrimSpace(lm[1]))
			}
		}
	}
	return globs, firstLine
}

func coveredByAnyGlob(member string, globs []string) bool {
	m := strings.Trim(filepath.ToSlash(member), "/")
	for _, raw := range globs {
		g := strings.Trim(strings.TrimSpace(raw), "/")
		if g == "" || strings.HasPrefix(g, "!") {
			continue
		}
		if g == "**" || g == m {
			return true
		}
		if strings.HasSuffix(g, "/**") {
			prefix := strings.TrimSuffix(g, "/**")
			if m == prefix || strings.HasPrefix(m, prefix+"/") {
				return true
			}
		}
		if strings.HasSuffix(g, "/*") {
			prefix := strings.TrimSuffix(g, "/*")
			if m == prefix || (strings.HasPrefix(m, prefix+"/") && !strings.Contains(strings.TrimPrefix(m, prefix+"/"), "/")) {
				return true
			}
		}
	}
	return false
}
