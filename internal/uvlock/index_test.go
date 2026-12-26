package uvlock_test

import (
	"cmp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/pypi"
	"github.com/sharpintelligence/peephole/internal/pypi/pypitest"
	"github.com/sharpintelligence/peephole/internal/review"
	"github.com/sharpintelligence/peephole/internal/upstream"
	"github.com/sharpintelligence/peephole/internal/uvlock"
)

const (
	lockPath   = "uv.lock"
	botAccount = 4242
	headCommit = "1111111111111111111111111111111111111111"
	lockRules  = `
version: 1
update_bot: {id: 4242, login: "update-bot[bot]"}
required_checks: {acme/shop: [{name: test, app_id: 15368}]}
rules:
  - {name: python packages, datasources: [pypi], packages: ["**"], paths: [uv.lock], kinds: [patch, minor], soak: 7d}
`
)

// mirror puts everything that is out on the made-up index onto a stand-in for
// the API of pypi.org, which answers about one release at a time.
func (i *index) mirror(t *testing.T) *pypitest.Index {
	t.Helper()
	i.mutex.Lock()
	out := slices.Clone(i.out)
	i.mutex.Unlock()
	stand := pypitest.New(t)
	for _, known := range out {
		name, version := split(known)
		stand.Publish(name, version, pypitest.Release{Files: mirrored(t, known)})
	}
	return stand
}

func mirrored(t *testing.T, known string) []pypitest.File {
	t.Helper()
	var files []pypitest.File
	for _, file := range filesOf(t, known) {
		files = append(files, pypitest.File{Name: file.Name, URL: publicIndex + "/packages/" + file.Name, SHA256: file.Hashes["sha256"], Size: int64(file.Size), Uploaded: file.Uploaded})
	}
	return files
}

// decide judges the packages a lock file moves as the controller does: each
// is asked about at the index, its known vulnerabilities are compared, and
// the compiled checks decide about a pull request that is fine otherwise.
func decide(t *testing.T, stand *pypitest.Index, rules string, moved []uvlock.Package, now time.Time) policy.Decision {
	t.Helper()
	parsed, err := policy.Parse([]byte(rules))
	if err != nil {
		t.Fatal(err)
	}
	clock := func() time.Time { return now }
	client := pypi.NewClient(stand.Client())
	resolver := upstream.New(stand.Client(), upstream.DockerHub, clock).WithPackages(client)
	bot := facts.Account{ID: botAccount, Login: "update-bot[bot]"}
	snapshot := facts.Snapshot{
		CollectedAt: now, Subject: facts.Subject{Repository: "acme/shop", Number: 7, HeadSHA: headCommit, BaseBranch: "main"},
		Title: "Lock file maintenance", DefaultBranch: "main", HeadRepository: "acme/shop", Open: true, Mergeable: new(true), Author: bot,
		Commits: []facts.Commit{{SHA: headCommit, Verified: true, Origin: facts.OriginForge, Author: botAccount}},
		Pushes:  []facts.Push{{Actor: bot, Action: "branch_creation", After: headCommit, At: now.Add(-time.Hour)}},
		Files:   []string{lockPath}, PackageFiles: []string{lockPath},
		Checks: []facts.Check{{Name: "test", AppID: 15368, State: facts.CheckPassed}},
	}
	for _, one := range moved {
		update := one.Update(lockPath)
		if update.Release, err = resolver.Resolve(t.Context(), update, upstream.MergeAnswerAge); err != nil {
			t.Logf("%s: %v", update.Package, err)
		}
		snapshot.Updates = append(snapshot.Updates, update)
	}
	if err := (&pypi.Enricher{Client: client, Now: clock}).Enrich(t.Context(), &snapshot); err != nil {
		t.Logf("known vulnerabilities: %v", err)
	}
	verdict := &review.Verdict{Subject: snapshot.Subject, Recommendation: review.Approve, Model: "test-model", ExpiresAt: now.Add(time.Hour)}
	return parsed.Evaluate(snapshot, verdict, now)
}

// TestTheIndexJudgesWhatUvLocked lets the real uv write the lock files and the
// index say how old, how vulnerable and how withdrawn the releases are (T7).
func TestTheIndexJudgesWhatUvLocked(t *testing.T) {
	t.Parallel()

	const (
		glob = "acme-example-glob 3.4.1"
		fast = "acme-example-fast 1.1.0"
	)
	old := []string{"acme-example-glob 3.4.0", "acme-example-brace 2.0.0", "acme-example-match 1.0.0", "acme-example-fast 1.0.0"}
	requires := []string{"acme-example-glob", "acme-example-match", "acme-example-fast"}
	summer := time.Date(2026, 8, 1, 12, 0, 0, 0, time.UTC)
	republish := func(known string, edit func(*pypitest.Release)) func(*testing.T, *pypitest.Index) {
		return func(t *testing.T, stand *pypitest.Index) {
			t.Helper()
			release := pypitest.Release{Files: mirrored(t, known)}
			edit(&release)
			name, version := split(known)
			stand.Publish(name, version, release)
		}
	}
	nothing := func(*testing.T, *pypitest.Index) {}
	for _, test := range []struct {
		name    string
		out     []string
		upgrade []string
		rules   string
		edit    func(*testing.T, *pypitest.Index)
		now     time.Time
		outcome policy.Outcome
		want    []string
	}{
		{name: "releases that are months old", out: []string{glob, "acme-example-match 1.0.1", "acme-example-brace 2.1.0"}, upgrade: requires, edit: nothing, now: summer, outcome: policy.Merge},
		{
			name: "a package that only others name needs a rule too", out: []string{"acme-example-match 1.0.1", "acme-example-brace 2.1.0"}, upgrade: []string{"acme-example-match"},
			rules: strings.Replace(lockRules, `"**"`, "acme-example-match", 1), edit: nothing, now: summer, outcome: policy.NeedsPerson,
			want: []string{"not-allowed: no rule allows acme-example-brace 2.1.0 in uv.lock"},
		},
		{
			name: "a release of yesterday", out: []string{glob}, upgrade: requires, edit: nothing, now: time.Date(2026, 3, 2, 9, 30, 15, 0, time.UTC), outcome: policy.Hold,
			want: []string{"soaking: acme-example-glob 3.4.1 until 2026-03-08T09:30:15Z"},
		},
		{
			name: "an old release with one named wheel of yesterday", out: []string{fast}, upgrade: requires, edit: nothing, now: time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC), outcome: policy.Hold,
			want: []string{"soaking: acme-example-fast 1.1.0 until 2026-06-07T12:00:00Z"},
		},
		{name: "the same release a week after that wheel came", out: []string{fast}, upgrade: requires, edit: nothing, now: time.Date(2026, 6, 7, 12, 0, 0, 0, time.UTC), outcome: policy.Merge},
		{
			name: "a yanked release", out: []string{glob}, upgrade: requires, edit: republish(glob, func(release *pypitest.Release) { release.Yanked = true }), now: summer, outcome: policy.Hold,
			want: []string{"release-withdrawn: acme-example-glob 3.4.1: yanked on pypi.org"},
		},
		{
			name: "a yanked wheel", out: []string{fast}, upgrade: requires, edit: republish(fast, func(release *pypitest.Release) { release.Files[2].Yanked = true }), now: summer, outcome: policy.Hold,
			want: []string{"release-withdrawn: acme-example-fast 1.1.0: yanked on pypi.org in one of the files the lock file names"},
		},
		{
			name: "a newly vulnerable release", out: []string{glob}, upgrade: requires, now: summer, outcome: policy.Hold,
			edit: republish(glob, func(release *pypitest.Release) {
				release.Vulnerabilities = []pypitest.Vulnerability{{ID: "PYSEC-2026-9"}}
			}),
			want: []string{"advisory-introduced: acme-example-glob 3.4.1: new is PYSEC-2026-9 (unknown) in acme-example-glob"},
		},
		{
			name: "a vulnerability that the old release has too", out: []string{glob}, upgrade: requires, now: summer, outcome: policy.Merge,
			edit: func(t *testing.T, stand *pypitest.Index) {
				t.Helper()
				for _, known := range []string{"acme-example-glob 3.4.0", glob} {
					republish(known, func(release *pypitest.Release) {
						release.Vulnerabilities = []pypitest.Vulnerability{{ID: "PYSEC-2026-9"}}
					})(t, stand)
				}
			},
		},
		{
			name: "malware that the old release is too", out: []string{glob}, upgrade: requires, now: summer, outcome: policy.Hold,
			edit: func(t *testing.T, stand *pypitest.Index) {
				t.Helper()
				for _, known := range []string{"acme-example-glob 3.4.0", glob} {
					republish(known, func(release *pypitest.Release) {
						release.Vulnerabilities = []pypitest.Vulnerability{{ID: "MAL-2026-9"}}
					})(t, stand)
				}
			},
			want: []string{"advisory-introduced: acme-example-glob 3.4.1: new is MAL-2026-9 (unknown) in acme-example-glob"},
		},
		{
			name: "a release that a post-release followed the next day", out: []string{glob}, upgrade: requires, now: summer, outcome: policy.NeedsPerson,
			edit: func(_ *testing.T, stand *pypitest.Index) {
				stand.Publish("acme-example-glob", "3.4.1.post1", pypitest.Release{Files: []pypitest.File{pypitest.Wheel("acme-example-glob", "3.4.1.post1", "2026-03-02T09:30:15.000000Z")}})
			},
			want: []string{"quickly-replaced: acme-example-glob 3.4.1 was followed within days by 3.4.1.post1, so it may have been replaced because it was broken; today's version 3.4.0 is older than both"},
		},
		{
			name: "a wheel that the index has with another hash", out: []string{glob}, upgrade: requires, now: summer, outcome: policy.NeedsPerson,
			edit: republish(glob, func(release *pypitest.Release) { release.Files[1].SHA256 = strings.Repeat("0", 64) }),
			want: []string{
				"content-mismatch: acme-example-glob 3.4.1: the pinned content is not what the registry serves for this version, and peephole never saw it there",
				"soaking: acme-example-glob 3.4.1: starts when the registry serves this content",
			},
		},
		{
			name: "a release that the index no longer has", out: []string{glob}, upgrade: requires, now: summer, outcome: policy.NeedsPerson,
			edit: func(_ *testing.T, stand *pypitest.Index) { stand.Answer("/pypi/acme-example-glob/3.4.1/json", 404, "") },
			want: []string{
				"release-missing: acme-example-glob 3.4.1: the registry does not have this version",
				"content-mismatch: acme-example-glob 3.4.1: the pinned content is not what the registry serves for this version, and peephole never saw it there",
				"soaking: acme-example-glob 3.4.1: starts when the registry serves this content",
				"scan-impossible: acme-example-glob 3.4.1: pypi.org does not have version 3.4.1, so its known vulnerabilities cannot be compared",
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			before := newProject(t, requires, old...)
			after := before.upgrade(t, test.upgrade, test.out...)
			result := uvlock.Compare([]byte(before.lock), []byte(after.lock))
			if len(result.Problems) > 0 || len(result.Moved) == 0 {
				t.Fatalf("result = %+v\n%s", result, after.lock)
			}
			stand := after.index.mirror(t)
			test.edit(t, stand)
			decision := decide(t, stand, cmp.Or(test.rules, lockRules), result.Moved, test.now)
			var got []string
			for _, reason := range decision.Reasons {
				got = append(got, string(reason.Code)+": "+reason.Detail)
			}
			if !slices.Equal(got, test.want) || decision.Outcome != test.outcome {
				t.Errorf("%s because of\n%s\nwant %s because of\n%s", decision.Outcome, strings.Join(got, "\n"), test.outcome, strings.Join(test.want, "\n"))
			}
		})
	}
}
