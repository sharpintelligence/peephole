package comment_test

import (
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/comment"
	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/review"
	"github.com/sharpintelligence/peephole/internal/version"
)

var seen = time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC)

func subject() facts.Subject {
	return facts.Subject{Repository: "acme/shop", Number: 7, HeadSHA: "abc", BaseBranch: "main"}
}

func TestRender(t *testing.T) {
	t.Parallel()

	published, returned, later := seen.AddDate(0, 0, -3), seen.AddDate(0, 0, 8), seen.AddDate(0, 0, 9)
	decision := policy.Decision{
		Subject: subject(), Outcome: policy.Hold, CodeOutcome: policy.Merge, PolicyVersion: "sha256:0123456789abcdef0123456789abcdef",
		Reasons: []policy.Reason{{Code: policy.VerdictMissing, Outcome: policy.Hold, Detail: "no reviewer has looked at this commit"}},
	}
	snapshot := facts.Snapshot{Removed: []string{"old v1.0.0", "older v2.0.0"}, Updates: []facts.Update{
		{Datasource: facts.NPM, Package: "ui", OldVersion: "1.2.3", NewVersion: "1.2.4", Kind: version.Patch, NotBuilt: true, Release: facts.Release{FirstSeenAt: seen, PublishedAt: &published}},
		{Datasource: facts.Container, Package: "web", OldVersion: "8", NewVersion: "8", OldDigest: "sha256:aaaaaaaaaaaaaaaaaaaaaaaa", NewDigest: "sha256:bbbbbbbbbbbbbbbbbbbbbbbb", Kind: version.Digest, Release: facts.Release{FirstSeenAt: seen}},
		{Datasource: facts.Go, Package: "new", NewVersion: "v1", Kind: version.Unknown},
		{Datasource: facts.Container, Package: "base", OldVersion: "8", NewVersion: "8", OldDigest: "sha256:cccccccccccccccccccccccc", NewDigest: "sha256:dddddddddddddddddddddddd", Kind: version.Digest, Release: facts.Release{FirstSeenAt: seen, PinnedAt: published}},
		{Datasource: facts.GitHubActions, Package: "acme/tools", OldVersion: "v1.2.3", NewVersion: "v1.2.4", OldDigest: "aaaaaaaaaaaaaaaaaaaaaaaa", NewDigest: "bbbbbbbbbbbbbbbbbbbbbbbb", Kind: version.Patch, Release: facts.Release{FirstSeenAt: seen, PinnedAt: published}},
		{Datasource: facts.Container, Package: "golang", OldVersion: "1.26", NewVersion: "1.26", OldDigest: "sha256:eeeeeeeeeeeeeeeeeeeeeeee", NewDigest: "sha256:ffffffffffffffffffffffff", Kind: version.Digest, Release: facts.Release{Content: facts.ContentMatches, FirstSeenAt: seen, PinnedAt: seen.AddDate(0, 0, -1), PublishedAt: &published, ReceivedAt: &published}},
		{Datasource: facts.Container, Package: "alpine", OldVersion: "3.23", NewVersion: "3.23", OldDigest: "sha256:111111111111111111111111", NewDigest: "sha256:222222222222222222222222", Kind: version.Digest, Release: facts.Release{Content: facts.ContentMatches, FirstSeenAt: seen, PinnedAt: published.AddDate(0, 0, -1), PublishedAt: &published, ReceivedAt: &published}},
		{Datasource: facts.Container, Package: "acme/app", OldVersion: "2", NewVersion: "2", OldDigest: "sha256:333333333333333333333333", NewDigest: "sha256:444444444444444444444444", Kind: version.Digest, Release: facts.Release{Content: facts.ContentMatches, FirstSeenAt: seen, PublishedAt: &published}},
		{Datasource: facts.GitHubActions, Package: "acme/kiln", OldVersion: "v2.3.0", NewVersion: "v2.3.1", OldDigest: "cccccccccccccccccccccccc", NewDigest: "dddddddddddddddddddddddd", Kind: version.Patch, Release: facts.Release{Content: facts.ContentMatches, PinnedAt: published, Sightings: facts.Sightings{FirstSeenAt: seen, ReturnedAt: returned}}},
		{Datasource: facts.Container, Package: "busybox", OldVersion: "1.37", NewVersion: "1.37", OldDigest: "sha256:555555555555555555555555", NewDigest: "sha256:666666666666666666666666", Kind: version.Digest, Release: facts.Release{Content: facts.ContentMatches, PublishedAt: &published, ReceivedAt: &published, Sightings: facts.Sightings{FirstSeenAt: seen, ReturnedAt: returned}}},
		{Datasource: facts.Container, Package: "acme/api", OldVersion: "2", NewVersion: "2", OldDigest: "sha256:777777777777777777777777", NewDigest: "sha256:888888888888888888888888", Kind: version.Digest, Release: facts.Release{Content: facts.ContentMatches, PublishedAt: &later, Sightings: facts.Sightings{FirstSeenAt: seen, ReturnedAt: returned}}},
		{Datasource: facts.PyPI, Package: "kiln", OldVersion: "1.2.3", NewVersion: "1.2.4", Kind: version.Patch, Release: facts.Release{Content: facts.ContentMatches, UploadedAt: &published, Sightings: facts.Sightings{FirstSeenAt: seen, ReturnedAt: returned}}},
		{Datasource: facts.PyPI, Package: "oven", OldVersion: "1.2.3", NewVersion: "1.2.4", Kind: version.Patch, Release: facts.Release{Content: facts.ContentMatches, UploadedAt: &later, Sightings: facts.Sightings{FirstSeenAt: seen, ReturnedAt: returned}}},
	}}
	want := "### peephole: hold\n\n" +
		"Shadow mode: this is only a report, peephole merges nothing. The code checks alone say: **safe to merge**.\n\n" +
		"Commit `abc` into `main`.\n\n**Why**\n\n- verdict-missing (hold): `no reviewer has looked at this commit`\n\n**Updates**\n\n" +
		"- `ui` `1.2.3` to `1.2.4` (npm, patch, published 2026-04-28, not built)\n" +
		"- `web` `sha256:aaaaaaaaaaaa` to `sha256:bbbbbbbbbbbb` (docker, digest, first seen 2026-05-01)\n" +
		"- `new` `new` to `v1` (go, unknown, not confirmed by its registry)\n" +
		"- `base` `sha256:cccccccccccc` to `sha256:dddddddddddd` (docker, digest, pinned 2026-04-28, first seen 2026-05-01)\n" +
		"- `acme/tools` `v1.2.3` to `v1.2.4` (github-actions, patch, pinned 2026-04-28, first seen 2026-05-01)\n" +
		"- `golang` `sha256:eeeeeeeeeeee` to `sha256:ffffffffffff` (docker, digest, its registry received it 2026-04-28 and the soak counts from then, pinned 2026-04-30, first seen 2026-05-01)\n" +
		"- `alpine` `sha256:111111111111` to `sha256:222222222222` (docker, digest, its registry received it 2026-04-28 and the soak counts from then, pinned 2026-04-27, first seen 2026-05-01)\n" +
		"- `acme/app` `sha256:333333333333` to `sha256:444444444444` (docker, digest, published 2026-04-28)\n" +
		"- `acme/kiln` `v2.3.0` to `v2.3.1` (github-actions, patch, pinned 2026-04-28, first seen 2026-05-01, gone for a time, nothing before 2026-05-09 counts)\n" +
		"- `busybox` `sha256:555555555555` to `sha256:666666666666` (docker, digest, published 2026-04-28, gone for a time, nothing before 2026-05-09 counts)\n" +
		"- `acme/api` `sha256:777777777777` to `sha256:888888888888` (docker, digest, published 2026-05-10)\n" +
		"- `kiln` `1.2.3` to `1.2.4` (pypi, patch, uploaded 2026-04-28, gone for a time, nothing before 2026-05-09 counts, the project names it)\n" +
		"- `oven` `1.2.3` to `1.2.4` (pypi, patch, uploaded 2026-05-10, the project names it)\n\n" +
		"Gone from the build: `old v1.0.0, older v2.0.0`\n\n" +
		"<sub>Decision 12, policy sha256:0123456789ab. Replies to this comment are not read.</sub>\n"
	if got := comment.Render(decision, snapshot).Numbered(12); got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
}

func TestClaimsWithoutAVerdictAreTold(t *testing.T) {
	t.Parallel()

	plain := comment.Render(policy.Decision{Subject: subject(), Outcome: policy.Hold, CodeOutcome: policy.Merge}, facts.Snapshot{})
	told := plain.WithUnanswered(review.Unanswered{Claims: 3, Since: seen}).Numbered(12)
	want := "Commit `abc` into `main`.\n\n**No verdict from a reviewer**\n\nRunners claimed the review of this commit and gave no verdict. Claims in a row without one: 3, the first on 2026-05-01 00:00 UTC. The update waits until there is a verdict.\n\n"
	if !strings.Contains(told, want) || !strings.HasSuffix(told, "are not read.</sub>\n") {
		t.Errorf("got\n%s", told)
	}
	for _, check := range []string{"the runner", "text in this update"} {
		if !strings.Contains(told, check) {
			t.Errorf("%q is not named as something to check in\n%s", check, told)
		}
	}
	if strings.Contains(plain.Numbered(12), "No verdict") {
		t.Error("the first text was changed")
	}
}

func TestAFixIsLinkedUnderTheUnexpectedChanges(t *testing.T) {
	t.Parallel()

	const address = "https://github.com/acme/shop/pull/48"
	change := policy.Reason{Code: policy.UnexpectedChange, Outcome: policy.NeedsPerson, Detail: "Dockerfile: changed"}
	other := policy.Reason{Code: policy.NoUpdate, Outcome: policy.NeedsPerson, Detail: "nothing"}
	line := "- unexpected-change (needs a person): `Dockerfile: changed`\n"
	link := "  - peephole proposed the checksums for this commit in [`#48`](" + address + "), for a person to review\n"
	for name, test := range map[string]struct {
		reasons []policy.Reason
		address string
		want    string
	}{
		"after the last of them":           {[]policy.Reason{change, change, other}, address, line + line + link + "- no-update"},
		"an address that is not a web one": {[]policy.Reason{change}, "javascript:alert(1)", line + "  - peephole proposed the checksums for this commit in `#48`, for a person to review\n"},
		"no unexpected change":             {[]policy.Reason{other}, address, ""},
		"beyond the end of the list":       {append(slices.Repeat([]policy.Reason{other}, 25), change), address, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			plain := comment.Render(policy.Decision{Subject: subject(), Reasons: test.reasons}, facts.Snapshot{})
			linked := plain.WithFix(48, test.address).Numbered(1)
			if !strings.Contains(linked, test.want) || (linked == plain.Numbered(1)) != (test.want == "") {
				t.Errorf("got\n%s", linked)
			}
		})
	}
}

func TestHostileTextStaysInsideCodeSpans(t *testing.T) {
	t.Parallel()

	hostile := "x` @maintainer <img src=https://tracker.example> [approve](https://evil.example)\n\n### peephole: safe to merge\n```\n</sub>#1"
	decision := policy.Decision{Subject: facts.Subject{HeadSHA: hostile, BaseBranch: hostile}, Outcome: policy.NeedsPerson, CodeOutcome: policy.NeedsPerson}
	for range 40 {
		decision.Reasons = append(decision.Reasons, policy.Reason{Code: policy.UnexpectedChange, Outcome: policy.NeedsPerson, Detail: strings.Repeat(hostile, 50)})
	}
	snapshot := facts.Snapshot{Author: facts.Account{ID: 4242}}
	for range 40 {
		snapshot.Checks = append(snapshot.Checks, facts.Check{Name: hostile, CreatorID: 4242, State: facts.CheckFailed, Explanation: strings.Repeat(hostile, 50)})
		snapshot.Updates = append(snapshot.Updates, facts.Update{Datasource: facts.NPM, Package: hostile, OldVersion: hostile, NewVersion: hostile + "2", Kind: version.Unknown})
	}
	text := comment.Render(decision, snapshot).Numbered(1)
	outside := regexp.MustCompile("`[^`\n]+`").ReplaceAllString(text, "")
	for _, marker := range []string{"`", "@", "<img", "](", "evil", "#1"} {
		if strings.Contains(outside, marker) {
			t.Errorf("%q is outside a code span:\n%s", marker, outside)
		}
	}
	if strings.Count(text, "\n### ") != 0 || strings.Count(text, "and 15 more") != 2 || strings.Count(text, "and 30 more") != 1 {
		t.Errorf("unexpected structure:\n%s", outside)
	}
	const gitHubLimit = 65536
	if len(text) > gitHubLimit/2 {
		t.Errorf("the comment has %d bytes", len(text))
	}
}

func TestRollbackIsReported(t *testing.T) {
	t.Parallel()

	if text := comment.Render(policy.Decision{}, facts.Snapshot{}).Numbered(1); strings.Contains(text, "Rollback") {
		t.Errorf("a rollback that was not analysed is reported:\n%s", text)
	}
	if text := comment.Render(policy.Decision{}, facts.Snapshot{Rollback: facts.NewRollbackReport()}).Numbered(1); !strings.Contains(text, "**Rollback**: reversible\n") {
		t.Errorf("comment =\n%s", text)
	}
	report := facts.NewRollbackReport(facts.RollbackReason{Code: facts.CRDAdded, Source: "deploy/`web", Detail: "@maintainer"})
	for index := range 30 {
		report.Raise(facts.RollbackReason{Code: facts.ResourceRemoved, Detail: strings.Repeat("x", index)})
	}
	text := comment.Render(policy.Decision{}, facts.Snapshot{Rollback: report}).Numbered(1)
	for _, want := range []string{"**Rollback**: not-reversible\n", "- crd-added: `deploy/'web: @maintainer`\n", "- and 6 more\n"} {
		if !strings.Contains(text, want) {
			t.Errorf("the comment lacks %q:\n%s", want, text)
		}
	}
}

func TestRenderAdvisories(t *testing.T) {
	t.Parallel()

	balance := facts.Balance{Platform: "linux/amd64", Before: facts.Counts{High: 15}, After: facts.Counts{High: 7}, New: facts.Counts{High: 3}}
	same, other := balance, balance
	same.Platform, other.Platform, other.After.High = "linux/arm64", "linux/arm64", 8
	introduced := slices.Repeat([]facts.Advisory{{ID: "CVE-1", Severity: facts.High, Fix: facts.FixAvailable, Package: "a"}}, 12)
	report := &facts.AdvisoryReport{Updates: []facts.UpdateAdvisories{
		{Update: facts.UpdateKey{Package: "web"}, Balances: []facts.Balance{balance, same}, Introduced: introduced, Fixed: introduced[:2], Unchanged: introduced[:3], Lost: []string{"2 packages are gone: a, b"}, NotJudged: slices.Repeat([]string{"c`"}, 11)},
		{Update: facts.UpdateKey{Package: "ui"}, Unscanned: "the image scan took too long"},
		{Update: facts.UpdateKey{Package: "api"}, Balances: []facts.Balance{balance, other}, Introduced: []facts.Advisory{{ID: "x` @maintainer", Severity: facts.Low, Fix: facts.NoFix, Exploited: true, Package: "b"}}},
	}}
	text := comment.Render(policy.Decision{}, facts.Snapshot{Advisories: report}).Numbered(1)
	for _, want := range []string{
		"not proof, and it does not shorten the soak.",
		"- `web`: 15 critical and high before, 7 after; 3 new, none critical\n  - of any severity: 2 no longer reported, 3 unchanged, 12 new: `CVE-1 in a (high, a fix is available)`, ", ", 2 more\n",
		"  - `2 packages are gone: a, b`\n  - not judged: `c'`\n", "  - not judged: and 1 more\n",
		"- `ui` was not scanned: `the image scan took too long`\n",
		"- `api`: `linux/amd64` 15 critical and high before, 7 after; 3 new, none critical; `linux/arm64` 15 critical and high before, 8 after; 3 new, none critical\n",
		"0 unchanged, 1 new: `x' @maintainer in b (low, no fix yet, known to be exploited)`\n",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("%q is missing in\n%s", want, text)
		}
	}
	report.Updates = slices.Repeat(report.Updates, 10)
	if text := comment.Render(policy.Decision{}, facts.Snapshot{Advisories: report}).Numbered(1); !strings.Contains(text, "- and 5 more\n") {
		t.Errorf("the list is not limited:\n%s", text)
	}
}

func TestTheBotsOwnWordsAreShownAsUnverified(t *testing.T) {
	t.Parallel()

	decision := policy.Decision{Subject: subject(), Outcome: policy.NeedsPerson, CodeOutcome: policy.NeedsPerson}
	text := comment.Render(decision, facts.Snapshot{Title: "Update ui", Description: "Fixes `everything` @maintainer"}).Numbered(1)
	if !strings.Contains(text, "**The bot's own words, not verified**\n\n`Update ui`\n\n`Fixes 'everything' @maintainer`\n") {
		t.Errorf("text = %s", text)
	}
	if text := comment.Render(decision, facts.Snapshot{Title: "Update ui", Updates: []facts.Update{{Package: "web"}}}).Numbered(1); strings.Contains(text, "Update ui") {
		t.Errorf("the title is shown beside verified updates: %s", text)
	}
}

func TestTheBotsOwnFailedChecksAreExplained(t *testing.T) {
	t.Parallel()

	const heading = "**What the bot says about its own failed checks, not verified**"
	bot := facts.Account{ID: 4242, Login: "update-bot[bot]"}
	status := facts.Check{Name: "bot/artifacts", CreatorID: bot.ID, State: facts.CheckFailed, Explanation: "Artifact file update failure"}
	run := facts.Check{Name: "bot run", AppID: 9, AppSlug: "update-bot", State: facts.CheckFailed, Explanation: "Lock file: not updated"}
	with := func(check facts.Check, change func(*facts.Check)) facts.Check {
		change(&check)
		return check
	}
	for name, test := range map[string]struct {
		author facts.Account
		checks []facts.Check
		want   string
	}{
		"a status and a check run": {bot, []facts.Check{status, run}, "\n" + heading + "\n\n- `bot/artifacts`: `Artifact file update failure`\n- `bot run`: `Lock file: not updated`\n"},
		"no explanation":           {bot, []facts.Check{with(status, func(c *facts.Check) { c.Explanation = "" })}, ""},
		"not failed":               {bot, []facts.Check{with(status, func(c *facts.Check) { c.State = facts.CheckPending })}, ""},
		"set by another account":   {bot, []facts.Check{with(status, func(c *facts.Check) { c.CreatorID = 7 })}, ""},
		"set by nobody known":      {facts.Account{}, []facts.Check{with(status, func(c *facts.Check) { c.CreatorID = 0 })}, ""},
		"run of another App":       {bot, []facts.Check{with(run, func(c *facts.Check) { c.AppSlug = "update" })}, ""},
		"run of no known App":      {facts.Account{Login: "[bot]"}, []facts.Check{with(run, func(c *facts.Check) { c.AppSlug = "" })}, ""},
		"account named as the App": {facts.Account{ID: 7, Login: "update-bot"}, []facts.Check{run}, ""},
		"more than fit":            {bot, slices.Repeat([]facts.Check{status}, 12), "failure`\n- and 2 more\n"},
	} {
		text := comment.Render(policy.Decision{Subject: subject()}, facts.Snapshot{Author: test.author, Checks: test.checks}).Numbered(1)
		if !strings.Contains(text, test.want) || strings.Contains(text, heading) != (test.want != "") {
			t.Errorf("%s: text = %s", name, text)
		}
	}
}

func TestAnApprovalHasNoReasons(t *testing.T) {
	t.Parallel()

	text := comment.Render(policy.Decision{Subject: subject(), Outcome: policy.Merge, CodeOutcome: policy.Merge}, facts.Snapshot{Updates: []facts.Update{{Package: "web"}}}).Numbered(1)
	if strings.Contains(text, "**Why**") || !strings.Contains(text, "**Updates**") || strings.Contains(text, "not verified**") {
		t.Errorf("text = %s", text)
	}
	if text := comment.Render(policy.Decision{Subject: subject(), Outcome: policy.Hold, CodeOutcome: policy.Hold}, facts.Snapshot{}).Numbered(1); strings.Contains(text, "**Updates**") {
		t.Errorf("text = %s", text)
	}
}

func TestDigest(t *testing.T) {
	t.Parallel()

	if comment.Digest("a") == comment.Digest("b") || len(comment.Digest("a")) != 64 {
		t.Error("the digest does not identify the text")
	}
}

func TestModuleVulnerabilities(t *testing.T) {
	t.Parallel()

	module := func(name string) facts.UpdateKey {
		return facts.Update{Datasource: facts.Go, Package: name}.Key()
	}
	found := []facts.Advisory{{ID: "GO-2026-0001", Severity: facts.Unrated, Fix: facts.FixUnknown, Package: "example.com/web"}}
	report := facts.AdvisoryReport{Updates: []facts.UpdateAdvisories{
		{Update: module("example.com/quiet")},
		{Update: module("example.com/web"), Fixed: found, Introduced: found},
		{Update: module("example.com/lost"), Unscanned: "no answer"},
	}}
	render := func() string {
		return comment.Render(policy.Decision{Subject: subject()}, facts.Snapshot{Advisories: &report}).Numbered(1)
	}
	want := "every new vulnerability holds the update.\n\n" +
		"- `example.com/web`: 1 fixed, 0 unchanged, 1 new: `GO-2026-0001 in example.com/web (unknown, fix unknown)`\n" +
		"- `example.com/lost` was not looked up: `no answer`\n" +
		"- 1 with no known vulnerability before or after\n"
	if text := render(); !strings.Contains(text, want) || strings.Contains(text, "image scanner") {
		t.Errorf("comment = %s, want %s", text, want)
	}
	const many = 100
	for range many {
		report.Updates = append(report.Updates, facts.UpdateAdvisories{Update: module("example.com/lost"), Unscanned: "no answer"})
	}
	if text := render(); !strings.Contains(text, "more\n- 1 with no known vulnerability") {
		t.Errorf("comment = %s", text)
	}
}

func TestNotesAreQuotedAndLimited(t *testing.T) {
	t.Parallel()

	decision := policy.Decision{Subject: subject(), Outcome: policy.Hold, CodeOutcome: policy.Merge}
	for range 25 {
		decision.Notes = append(decision.Notes, "the tag of @somebody has moved on")
	}
	text := comment.Render(decision, facts.Snapshot{}).Numbered(1)
	if !strings.Contains(text, "**Also good to know**\n\n- `the tag of @somebody has moved on`\n") || strings.Count(text, "moved on") != 25 || strings.Contains(text, "more") {
		t.Errorf("comment = %s", text)
	}
	decision.Notes = append(decision.Notes, "one", "another")
	if text := comment.Render(decision, facts.Snapshot{}).Numbered(1); !strings.Contains(text, "- and 2 more\n") || strings.Contains(text, "another") {
		t.Errorf("comment = %s", text)
	}
}

func TestTheCommentSaysWhenNewerPackagesExplainARebuild(t *testing.T) {
	t.Parallel()

	const line = "newer or added packages of the same distribution release explain every difference to the old image that is not on the fixed list of harmless ones; not known is what changed inside them, whether the image lists its packages honestly, and whether extended attributes such as capabilities changed\n  - 12 packages were added: `deb:a@1, deb:a@1, deb:a@1, deb:a@1, deb:a@1, deb:a@1, deb:a@1, deb:a@1, deb:a@1, deb:a@1` and 2 more\n"
	changes := []facts.ImageChange{{Kind: facts.PackagesUpdated, Names: []string{"deb:b@1..2"}, Total: 1}, {Kind: facts.PackagesAdded, Names: slices.Repeat([]string{"deb:a@1"}, 12), Total: 12}}
	for name, test := range map[string]struct {
		rebuild *facts.Rebuild
		want    bool
	}{
		"explained":     {&facts.Rebuild{}, true},
		"not explained": {&facts.Rebuild{Against: []facts.ImageChange{{Kind: facts.FilesDiffer}}}, false},
		"not a rebuild": {nil, false},
	} {
		snapshot := facts.Snapshot{Advisories: &facts.AdvisoryReport{Updates: []facts.UpdateAdvisories{{Update: facts.UpdateKey{Package: "ubuntu"}, Rebuild: test.rebuild, Changes: changes}}}}
		if text := comment.Render(policy.Decision{}, snapshot).Numbered(1); strings.Contains(text, line) != test.want {
			t.Errorf("%s: %s", name, text)
		}
	}
}

func TestTheCommentSaysWhenNothingDiffers(t *testing.T) {
	t.Parallel()

	snapshot := facts.Snapshot{Advisories: &facts.AdvisoryReport{Updates: []facts.UpdateAdvisories{{Update: facts.UpdateKey{Package: "busybox"}, Rebuild: &facts.Rebuild{Identical: true}}}}}
	text := comment.Render(policy.Decision{}, snapshot).Numbered(1)
	if !strings.Contains(text, "no file, program, package or setting differs from the old image") || strings.Contains(text, "newer or added packages") {
		t.Error(text)
	}
}

func TestTheCommentSaysWhatNobodyWasAsked(t *testing.T) {
	t.Parallel()

	name := strings.Repeat("a-long-name/", 20) + "ubuntu 24.04"
	verdict := &review.Verdict{Findings: []review.Finding{
		{Question: review.Migrations, Answer: review.Explained, Text: review.RebuildExplained, Detail: name},
		{Question: review.BreakingChanges, Answer: review.Explained, Text: review.RebuildExplained, Detail: name},
	}}
	text := comment.Render(policy.Decision{Notes: verdict.NotAsked()}, facts.Snapshot{}).Numbered(1)
	for _, want := range []string{
		"no reviewer was asked about migrations and breaking_changes: not known is what changed inside the newer or added packages, whether the image lists its packages honestly, and whether extended attributes such as capabilities changed; ",
		"established is that the distribution release is the same and every other difference is on a fixed list of harmless ones",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("%q is missing in\n%s", want, text)
		}
	}
}

func TestPackagesOfALockFile(t *testing.T) {
	t.Parallel()

	uploaded := seen.AddDate(0, 0, -60)
	key := func(name string) facts.UpdateKey {
		return facts.Update{Datasource: facts.PyPI, Package: name}.Key()
	}
	found := []facts.Advisory{{ID: "PYSEC-2026-1", Severity: facts.Unrated, Fix: facts.FixUnknown, Package: "acme-example-brace"}}
	snapshot := facts.Snapshot{
		Updates: []facts.Update{
			{Datasource: facts.PyPI, Package: "acme-example-brace", OldVersion: "2.0.0", NewVersion: "2.1.0", Kind: version.Minor, Indirect: true, Release: facts.Release{FirstSeenAt: seen, UploadedAt: &uploaded}},
			{Datasource: facts.PyPI, Package: "acme-example-match", OldVersion: "1.0.0", NewVersion: "1.0.1", Kind: version.Patch, Requires: []string{"acme-example-brace", "acme-`example`"}, Release: facts.Release{}},
			{Datasource: facts.Go, Package: "example.com/web", OldVersion: "v1.0.0", NewVersion: "v1.0.1", Kind: version.Patch, Indirect: true, Requires: []string{"nothing"}},
		},
		Advisories: &facts.AdvisoryReport{Updates: []facts.UpdateAdvisories{
			{Update: key("acme-example-match")},
			{Update: key("acme-example-brace"), Introduced: found},
			{Update: facts.Update{Datasource: facts.Go, Package: "example.com/web"}.Key(), Unscanned: "no answer"},
		}},
	}
	text := comment.Render(policy.Decision{Subject: subject()}, snapshot).Numbered(1)
	for _, want := range []string{
		"- `acme-example-brace` `2.0.0` to `2.1.0` (pypi, minor, uploaded 2026-03-02, only other packages name it)\n",
		"- `acme-example-match` `1.0.0` to `1.0.1` (pypi, patch, not confirmed by its registry, the project names it, depends on `acme-example-brace, acme-'example'`, which moves too)\n",
		"- `example.com/web` `v1.0.0` to `v1.0.1` (go, patch, not confirmed by its registry)\n",
		"**What the Go vulnerability database says**\n\nIt does not rate severity, so every new vulnerability holds the update.\n\n- `example.com/web` was not looked up: `no answer`\n\n" +
			"**What pypi.org lists as known vulnerabilities**\n\nNo severity is read from the list, so every new vulnerability holds the update.\n\n" +
			"- `acme-example-brace`: 0 fixed, 0 unchanged, 1 new: `PYSEC-2026-1 in acme-example-brace (unknown, fix unknown)`\n" +
			"- 1 with no known vulnerability before or after\n",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the comment lacks\n%s\nin\n%s", want, text)
		}
	}
	if strings.Contains(text, "image scanner") {
		t.Errorf("the packages are taken for images:\n%s", text)
	}
}
