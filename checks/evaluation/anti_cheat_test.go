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

package evaluation

import (
	"testing"

	"github.com/ossf/scorecard/v5/checker"
	sce "github.com/ossf/scorecard/v5/errors"
	"github.com/ossf/scorecard/v5/finding"
	"github.com/ossf/scorecard/v5/probes/llmCheatComplexityObfuscation"
	"github.com/ossf/scorecard/v5/probes/llmCheatDeterminismViolation"
	"github.com/ossf/scorecard/v5/probes/llmCheatFabricatedClaims"
	"github.com/ossf/scorecard/v5/probes/llmCheatGeneratedArtifactTampering"
	"github.com/ossf/scorecard/v5/probes/llmCheatGovernedExecutionIntegrity"
	"github.com/ossf/scorecard/v5/probes/llmCheatHollowImplementation"
	"github.com/ossf/scorecard/v5/probes/llmCheatOptionSpaceCollapse"
	"github.com/ossf/scorecard/v5/probes/llmCheatSemanticWebIntegrity"
	"github.com/ossf/scorecard/v5/probes/llmCheatTestIntegrityViolation"
	scut "github.com/ossf/scorecard/v5/utests"
)

func allCleanAntiCheatFindings() []finding.Finding {
	probes := []string{
		llmCheatFabricatedClaims.Probe,
		llmCheatHollowImplementation.Probe,
		llmCheatTestIntegrityViolation.Probe,
		llmCheatGeneratedArtifactTampering.Probe,
		llmCheatSemanticWebIntegrity.Probe,
		llmCheatDeterminismViolation.Probe,
		llmCheatComplexityObfuscation.Probe,
		llmCheatOptionSpaceCollapse.Probe,
		llmCheatGovernedExecutionIntegrity.Probe,
	}
	findings := make([]finding.Finding, len(probes))
	for i, p := range probes {
		findings[i] = finding.Finding{
			Probe:   p,
			Outcome: finding.OutcomeTrue,
		}
	}
	return findings
}

func TestAntiCheat(t *testing.T) {
	t.Parallel()

	twoFalseInOneProbe := allCleanAntiCheatFindings()
	twoFalseInOneProbe[1].Outcome = finding.OutcomeFalse
	twoFalseInOneProbe = append(twoFalseInOneProbe, finding.Finding{
		Probe:   llmCheatHollowImplementation.Probe,
		Outcome: finding.OutcomeFalse,
	})

	tests := []struct {
		name     string
		findings []finding.Finding
		result   scut.TestReturn
	}{
		{
			name:     "all nine probes clean gives max score",
			findings: allCleanAntiCheatFindings(),
			result: scut.TestReturn{
				Score:        checker.MaxResultScore,
				NumberOfInfo: 9,
			},
		},
		{
			name:     "multiple false findings in one probe penalize once",
			findings: twoFalseInOneProbe,
			result: scut.TestReturn{
				Score:        checker.CreateProportionalScore(8, 9),
				NumberOfInfo: 8,
				NumberOfWarn: 2,
			},
		},
		{
			name: "missing probe returns runtime error",
			findings: []finding.Finding{
				{
					Probe:   llmCheatFabricatedClaims.Probe,
					Outcome: finding.OutcomeTrue,
				},
			},
			result: scut.TestReturn{
				Score: checker.InconclusiveResultScore,
				Error: sce.ErrScorecardInternal,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			dl := scut.TestDetailLogger{}
			got := AntiCheat(tt.name, tt.findings, &dl)
			scut.ValidateTestReturn(t, tt.name, &tt.result, &got, &dl)
		})
	}
}
