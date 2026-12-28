package action_test

import (
	"encoding/json"
	"fmt"
	"testing"

	"github.com/sharpintelligence/peephole/internal/github"
)

// TestRangesAsMaintainersWriteThem has ranges and suffixes that the advisories of
// public repositories had on 2026-12-28, some of them shortened or with other
// numbers. Those from "<= 2.6.1;<= 3.0.3" on are made up. The old version has no
// order, so an advisory is new whenever its range may cover the new version.
func TestRangesAsMaintainersWriteThem(t *testing.T) {
	t.Parallel()

	for versions, test := range map[string]struct {
		affected, unaffected []string
	}{
		"<= 2.6.1, <= 3.0.3":                        {[]string{"2.6.1", "2.6.2", "3.0.3"}, []string{"3.0.4", "4.0.0"}},
		"<= v3.0.5, <= v2.6.2":                      {[]string{"2.6.2", "3.0.5"}, []string{"3.0.6"}},
		"<=3.20.1,<=4.1.3":                          {[]string{"3.20.1", "4.1.3"}, []string{"4.1.4"}},
		"< 1.6.38, < 1.7.27, <2.0.4":                {[]string{"1.6.37", "1.7.26", "2.0.3"}, []string{"2.0.4"}},
		"<=1.2.7, <=1.3.2, <=1.4.0-rc.2":            {[]string{"1.3.2", "1.4.0-rc.2", "1.4.0"}, []string{"1.4.1"}},
		">=v1.36.0,<v1.37.1, <v1.36.5":              {[]string{"1.36.4", "1.37.0"}, []string{"1.37.1"}},
		"<= 3.17.3, >= 3.18.0, <= 3.18.3 ":          {[]string{"3.17.3", "3.18.0", "3.18.3"}, []string{"3.17.4", "3.18.4"}},
		">= 2.2.0, < 2.2.10, >= 2.3.0, < 2.3.7":     {[]string{"2.2.0", "2.2.9", "2.3.0", "2.3.6"}, []string{"2.1.9", "2.2.10", "2.3.7", "3.0.0"}},
		"<= v25.0.18, > v26.0.0":                    {[]string{"25.0.18", "26.0.1", "29.0.0"}, []string{"25.0.19", "26.0.0"}},
		">=v2.8.1, >=2.9.0, >=2.10.0":               {[]string{"2.8.1", "2.10.0", "3.0.0"}, []string{"2.8.0"}},
		"< 9.0.3, < 8.5.9, >= 5.3":                  {[]string{"5.3.0", "8.5.8", "9.0.2"}, nil},
		"<=9.1.x, <= 8.5.x":                         {[]string{"8.5.9", "9.1.0", "9.1.9"}, []string{"9.2.0"}},
		"<= 9.+,  <= 8.+":                           {[]string{"8.1.0", "9.4.2"}, []string{"10.0.0"}},
		">= 0.22.0, <= 0.31.0":                      {[]string{"0.22.0", "0.31.0"}, []string{"0.21.9", "0.31.1"}},
		"< 26.0.0-rc3":                              {[]string{"25.0.0", "26.0.0"}, []string{"26.0.1"}},
		">= 1.0.0-M2, < 1.0.0-M47":                  {[]string{"1.0.0"}, []string{"0.9.9", "1.0.1"}},
		">= 4.3-milestone-1":                        {[]string{"4.3.0", "4.4.0"}, []string{"4.2.9"}},
		"< 2.3.2-p2":                                {[]string{"2.3.1", "2.3.2"}, []string{"2.3.3"}},
		"< 2026.7.1-beta.3":                         {[]string{"2026.7.0", "2026.7.1"}, []string{"2026.7.2"}},
		"<= 5.0.0-alpha-1":                          {[]string{"4.9.0", "5.0.0"}, []string{"5.0.1"}},
		"< 15.6.0-canary.61":                        {[]string{"15.5.0", "15.6.0"}, []string{"15.6.1"}},
		"< 2.0.0-dev.2":                             {[]string{"1.9.0", "2.0.0"}, []string{"2.0.1"}},
		"< 3.7.0-ea.1":                              {[]string{"3.6.9", "3.7.0"}, []string{"3.7.1"}},
		"<= 2.0.0-preview.2":                        {[]string{"1.9.0", "2.0.0"}, []string{"2.0.1"}},
		"<= 3.5.0-latest":                           {[]string{"3.4.0", "3.5.0"}, []string{"3.5.1"}},
		"< 1.15.47-nightly-20260729.1":              {[]string{"1.15.46", "1.15.47"}, []string{"1.15.48"}},
		"< 1.0.0-rc9.0.20200122160610-2fc03cc11c77": {[]string{"0.9.0", "1.0.0"}, []string{"1.0.1"}},
		"<= 2.6.1;<= 3.0.3":                         {[]string{"2.6.1", "3.0.3"}, nil},
		"<= 2.6.1||<= 3.0.3":                        {[]string{"2.6.1", "3.0.3"}, nil},
		"<= 2.6.1-3.0.3":                            {[]string{"2.6.1", "3.0.3"}, nil},
		"<= 2.6.1-v3.0.3":                           {[]string{"2.6.1", "3.0.3"}, nil},
		"<= 2.6.1-and-3.0.3":                        {[]string{"2.6.1", "3.0.3"}, nil},
		"<= 2.6.1-to-3.0.3":                         {[]string{"2.6.1", "3.0.3"}, nil},
		"<= 2.6.1-to-3":                             {[]string{"2.6.1", "3.0.3"}, nil},
		"<= 2.6.1-v3":                               {[]string{"2.6.1", "3.0.3"}, nil},
		"<= 2.6.1-rc.1-3.0.3":                       {[]string{"2.6.1", "3.0.3"}, nil},
		"<= 2.6.1-rc.3.0.3":                         {[]string{"2.6.1", "3.0.3"}, nil},
		"<= 2.6.1-nightly-3.0.3":                    {[]string{"2.6.1", "3.0.3"}, nil},
		"< 9999999999999999999":                     {[]string{"1.0.0"}, nil},
		"< 1.2.3.4.5":                               {[]string{"1.2.3", "2.0.0"}, nil},
	} {
		t.Run(versions, func(t *testing.T) {
			t.Parallel()

			var own github.RepositoryAdvisory
			if err := json.Unmarshal(fmt.Appendf(nil, `{"ghsa_id":"GHSA-gggg-gggg-gggg","vulnerabilities":[{"vulnerable_version_range":%q}]}`, versions), &own); err != nil {
				t.Fatal(err)
			}
			source := &fakeRepositories{entries: map[string][]github.RepositoryAdvisory{"acme/tool": {own}}}
			for want, all := range map[bool][]string{true: test.affected, false: test.unaffected} {
				for _, next := range all {
					found, err := lookUpTool(t, source, toolUpdate("nightly", next))
					if err != nil || (len(found.Introduced) == 1) != want {
						t.Errorf("%s: introduced %t, %v", next, !want, err)
					}
				}
			}
		})
	}
}
