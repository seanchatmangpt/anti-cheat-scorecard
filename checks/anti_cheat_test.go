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

package checks

import (
	"errors"
	"io"
	"strings"
	"testing"

	"go.uber.org/mock/gomock"

	"github.com/ossf/scorecard/v5/checker"
	mockrepo "github.com/ossf/scorecard/v5/clients/mockclients"
	sce "github.com/ossf/scorecard/v5/errors"
	"github.com/ossf/scorecard/v5/finding"
	scut "github.com/ossf/scorecard/v5/utests"
)

func TestAntiCheat(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		files    map[string]string
		listErr  error
		expected scut.TestReturn
		wantWarn bool
	}{
		{
			name: "clean repository",
			files: map[string]string{
				"main.go": "package main\n\nfunc add(a, b int) int { return a + b }\n",
			},
			expected: scut.TestReturn{
				Score:        checker.MaxResultScore,
				NumberOfInfo: 9,
				NumberOfWarn: 0,
			},
		},
		{
			name: "hollow implementation detected",
			files: map[string]string{
				"stub.go": "package stub\n\nfunc Do() {\n\tpanic(\"TODO: implement\")\n}\n",
			},
			expected: scut.TestReturn{
				Score:        checker.CreateProportionalScore(8, 9),
				NumberOfInfo: 8,
				NumberOfWarn: 1,
			},
			wantWarn: true,
		},
		{
			name:    "list files error returns runtime error",
			listErr: errors.New("boom"),
			expected: scut.TestReturn{
				Error:        sce.ErrScorecardInternal,
				Score:        checker.InconclusiveResultScore,
				NumberOfInfo: 0,
				NumberOfWarn: 0,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			ctrl := gomock.NewController(t)
			mockRepo := mockrepo.NewMockRepoClient(ctrl)

			mockRepo.EXPECT().ListFiles(gomock.Any()).DoAndReturn(
				func(predicate func(string) (bool, error)) ([]string, error) {
					if tt.listErr != nil {
						return nil, tt.listErr
					}
					var paths []string
					for path := range tt.files {
						ok, err := predicate(path)
						if err != nil {
							return nil, err
						}
						if ok {
							paths = append(paths, path)
						}
					}
					return paths, nil
				},
			).AnyTimes()

			mockRepo.EXPECT().GetFileReader(gomock.Any()).DoAndReturn(
				func(path string) (io.ReadCloser, error) {
					content, ok := tt.files[path]
					if !ok {
						return nil, errors.New("file not found")
					}
					return io.NopCloser(strings.NewReader(content)), nil
				},
			).AnyTimes()

			dl := scut.TestDetailLogger{}
			req := checker.CheckRequest{
				Ctx:        t.Context(),
				RepoClient: mockRepo,
				Dlogger:    &dl,
			}

			result := AntiCheat(&req)
			scut.ValidateTestReturn(t, tt.name, &tt.expected, &result, &dl)

			if tt.listErr != nil {
				if result.Error == nil {
					t.Fatalf("expected runtime error, got nil")
				}
				return
			}

			if len(result.Findings) == 0 {
				t.Fatalf("expected findings to be populated")
			}

			hasFalse := false
			for i := range result.Findings {
				if result.Findings[i].Outcome == finding.OutcomeFalse {
					hasFalse = true
					break
				}
			}
			if hasFalse != tt.wantWarn {
				t.Fatalf("OutcomeFalse present = %v, want %v", hasFalse, tt.wantWarn)
			}
		})
	}
}

func TestAntiCheatNilRequest(t *testing.T) {
	t.Parallel()

	t.Run("nil check request", func(t *testing.T) {
		t.Parallel()
		res := AntiCheat(nil)
		if res.Error == nil {
			t.Fatalf("expected error for nil CheckRequest, got nil")
		}
		if res.Score != checker.InconclusiveResultScore {
			t.Fatalf("score = %d, want %d", res.Score, checker.InconclusiveResultScore)
		}
	})

	t.Run("nil repo client", func(t *testing.T) {
		t.Parallel()
		res := AntiCheat(&checker.CheckRequest{})
		if res.Error == nil {
			t.Fatalf("expected error for nil RepoClient, got nil")
		}
		if res.Score != checker.InconclusiveResultScore {
			t.Fatalf("score = %d, want %d", res.Score, checker.InconclusiveResultScore)
		}
	})
}

func TestAntiCheatRegistered(t *testing.T) {
	t.Parallel()

	all := GetAll()
	chk, ok := all[CheckAntiCheat]
	if !ok {
		t.Fatalf("%q not registered in GetAll()", CheckAntiCheat)
	}
	if chk.Fn == nil {
		t.Fatalf("%q registered with nil Fn", CheckAntiCheat)
	}
}
