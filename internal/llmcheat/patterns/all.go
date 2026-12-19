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

// Package patterns is the single aggregation point for every real
// internal/llmcheat.Pattern implementation, consumed by checks/raw/anti_cheat.go.
//
// All 65 admitted pattern detectors are consolidated into 7 domain files in
// this package (group_*.go) whose init() functions register directly with
// internal/llmcheat:
//   - group_claims.go (12 detectors)
//   - group_hollow.go (10 detectors)
//   - group_test_integrity.go (11 detectors)
//   - group_generated_deps.go (8 detectors)
//   - group_semantic_web.go (7 detectors)
//   - group_determinism_contract.go (9 detectors)
//   - group_receipts_governance.go (8 detectors)
package patterns
