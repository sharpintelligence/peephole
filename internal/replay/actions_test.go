package replay_test

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/replay"
)

const (
	spelledKiln     = "Acme-Example/Setup-Kiln"
	builtWorkflow   = "files/.github/workflows/build.yml"
	actionCase      = "action-patch"
	innerCase       = "action-moves-a-pin-inside"
	kiln            = "acme-example/setup-kiln"
	kilnFiles       = "actions/" + kiln + "/"
	kilnAnswers     = kilnFiles + "repository.yaml"
	fetchFiles      = "actions/acme-example/fetch-tool/"
	oldKiln         = "bf47416e34aca7c17013082fe3e7a4d80e3b746c"
	newKiln         = "6cd5dc89dc7a22f2576c764b21c69a386fdbc206"
	mainOfKiln      = "b66891ada4708eb91d5a661eded6a9d80fbebe8e"
	otherCommit     = "1234567890123456789012345678901234567890"
	reviewedList    = "actions/advisories/reviewed.json"
	malwareList     = "actions/advisories/malware.json"
	formerName      = "acme-example/kiln-setup"
	formerAnswers   = "actions/" + formerName + "/repository.yaml"
	minimalAnswers  = "id: %d\ndefault_branch: main\n"
	oldTag          = "  - {name: v2.3.0, commit: " + oldKiln + "}\n"
	newTag          = "  - {name: v2.3.1, commit: " + newKiln + "}\n"
	oldRelease      = "  - {tag: v2.3.0, published_at: 2026-04-02T10:00:00Z}\n"
	newRelease      = "  - {tag: v2.3.1, published_at: 2026-05-01T10:00:00Z}\n"
	mainBranch      = "  - {name: main, head: " + mainOfKiln + ", contains: [" + newKiln + "]}\n"
	notesOfTheCase  = "release_notes:"
	workflowChange  = "diff --git a/.github/workflows/ci.yml b/.github/workflows/ci.yml\n@@ -1 +1 @@\n-a\n+b\ndiff --git"
	changedWorkflow = "files/.github/workflows/ci.yml"
)

// removed takes a file or a whole directory out of a copied case.
func removed(path string) func(*testing.T, string) {
	return func(t *testing.T, directory string) {
		t.Helper()
		if err := os.RemoveAll(filepath.Join(directory, path)); err != nil {
			t.Fatal(err)
		}
	}
}

// replaced puts another text in the place of one in a file of a copied case.
func replaced(file, old, replacement string) func(*testing.T, string) {
	return func(t *testing.T, directory string) {
		t.Helper()
		edit(t, filepath.Join(directory, file), old, replacement)
	}
}

func written(file, content string) func(*testing.T, string) {
	return func(t *testing.T, directory string) {
		t.Helper()
		write(t, filepath.Join(directory, file), content)
	}
}

// cutFrom ends a file of a copied case before a text.
func cutFrom(file, marker string) func(*testing.T, string) {
	return func(t *testing.T, directory string) {
		t.Helper()
		path := filepath.Join(directory, file)
		before, _, found := strings.Cut(string(readFile(t, path)), marker)
		if !found {
			t.Fatalf("%s does not contain %q", path, marker)
		}
		write(t, path, before)
	}
}

func changed(t *testing.T, from string, changes ...func(*testing.T, string)) string {
	t.Helper()
	directory := copyCase(t, from)
	for _, change := range changes {
		change(t, directory)
	}
	return directory
}

// advisoryAbout is an entry of the advisory database that covers only the new
// version of the case, filed under a name.
func advisoryAbout(name string) func(*testing.T, string) {
	entry := `[
  {
    "ghsa_id": "GHSA-0000-0000-0003",
    "html_url": "https://github.com/advisories/GHSA-0000-0000-0003",
    "type": "reviewed",
    "severity": "high",
    "published_at": "2026-05-15T09:00:00Z",
    "vulnerabilities": [{"package": {"ecosystem": "actions", "name": "` + name + `"}, "vulnerable_version_range": "= 2.3.1"}]
  },`
	return replaced(reviewedList, "[", entry)
}

// manyReleases fills the list of releases of the action with a full page of
// another line, so that the releases of the line of the case are behind it.
func manyReleases(t *testing.T, directory string) {
	t.Helper()
	var tags, releases strings.Builder
	for number := range github.NewestReleases {
		fmt.Fprintf(&tags, "  - {name: v3.0.%d, commit: %040d}\n", number, number)
		fmt.Fprintf(&releases, "  - {tag: v3.0.%d, published_at: 2026-05-02T10:00:00Z}\n", number)
	}
	path := filepath.Join(directory, kilnAnswers)
	edit(t, path, newTag, newTag+"  - {name: v2.3.2, commit: "+otherCommit+"}\n"+tags.String())
	edit(t, path, newRelease, releases.String()+newRelease+"  - {tag: v2.3.2, published_at: 2026-04-30T10:00:00Z}\n")
}

// spelled writes the action of the case as a workflow may: with upper case.
func spelled(t *testing.T, directory string) {
	t.Helper()
	for _, commit := range []string{oldKiln, newKiln} {
		edit(t, filepath.Join(directory, replay.DiffName), "uses: "+kiln+"@"+commit, "uses: "+spelledKiln+"@"+commit)
	}
	edit(t, filepath.Join(directory, builtWorkflow), "uses: "+kiln, "uses: "+spelledKiln)
}

func TestAnActionCaseRecordsExactlyWhatGitHubIsAsked(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		from    string
		changes []func(*testing.T, string)
		want    string
	}{
		"repository not recorded":            {actionCase, []func(*testing.T, string){removed(kilnFiles)}, kilnAnswers + " is asked for and not there, and private_sources does not name " + kiln},
		"old commit not recorded":            {actionCase, []func(*testing.T, string){removed(kilnFiles + "commits/" + oldKiln)}, kilnFiles + "commits/" + oldKiln + " is asked for and not there"},
		"new commit not recorded":            {actionCase, []func(*testing.T, string){removed(kilnFiles + "commits/" + newKiln)}, kilnFiles + "commits/" + newKiln + " is asked for and not there"},
		"reviewed advisories not recorded":   {actionCase, []func(*testing.T, string){removed(reviewedList)}, reviewedList + " is asked for and not there"},
		"malware advisories not recorded":    {actionCase, []func(*testing.T, string){removed(malwareList)}, malwareList + " is asked for and not there"},
		"inner repository not recorded":      {innerCase, []func(*testing.T, string){removed(fetchFiles)}, fetchFiles + "repository.yaml is asked for and not there"},
		"repository only an advisory names":  {actionCase, []func(*testing.T, string){advisoryAbout(formerName)}, formerAnswers + " is asked for and not there, and private_sources does not name " + formerName},
		"notes under another spelling":       {actionCase, []func(*testing.T, string){spelled, replaced(replay.CaseName, "package: "+kiln, "package: "+spelledKiln)}, "release_notes has no entry for " + spelledKiln + " v2.3.1, which " + kilnAnswers + " lists as a release"},
		"sightings under another spelling":   {actionCase, []func(*testing.T, string){spelled, replaced(replay.CaseName, "repository: "+kiln, "repository: "+spelledKiln)}, "the change does not move to " + kiln + " v2.3.1"},
		"notes of a listed release":          {actionCase, []func(*testing.T, string){cutFrom(replay.CaseName, notesOfTheCase)}, "release_notes has no entry for " + kiln + " v2.3.1, which " + kilnAnswers + " lists as a release"},
		"repository nobody asks about":       {actionCase, []func(*testing.T, string){written("actions/acme-example/other/repository.yaml", fmt.Sprintf(minimalAnswers, 9))}, "nothing asks for actions/acme-example/other/repository.yaml"},
		"commit nobody reads":                {actionCase, []func(*testing.T, string){written(kilnFiles+"commits/"+otherCommit+"/action.yml", "name: x\n")}, "nothing asks for " + kilnFiles + "commits/" + otherCommit},
		"sightings of another version":       {actionCase, []func(*testing.T, string){replaced(replay.CaseName, "    version: v2.3.1", "    version: v2.3.9")}, "the change does not move to " + kiln + " v2.3.9"},
		"notes of a release nobody asks for": {actionCase, []func(*testing.T, string){replaced(replay.CaseName, notesOfTheCase, notesOfTheCase+"\n  - {repository: "+kiln+", tag: v2.3.0, published_at: 2026-04-02T10:00:00Z, url: \"https://example.org/\", text: x}")}, "nothing asks for the release notes of " + kiln + " v2.3.0"},
		"private repository with its notes":  {actionCase, []func(*testing.T, string){removed(kilnFiles), replaced(replay.CaseName, notesOfTheCase, "private_sources: ["+kiln+"]\n"+notesOfTheCase)}, "nothing asks for the release notes of " + kiln + " v2.3.1"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			loaded, err := replay.Load(t.Context(), changed(t, test.from, test.changes...))
			if err != nil {
				t.Fatal(err)
			}
			if _, err = replay.Rehearse(t.Context(), loaded, syntheticPolicy(t)); !errors.Is(err, replay.ErrCase) || !strings.Contains(err.Error(), test.want) {
				t.Errorf("error = %v, want %q", err, test.want)
			}
		})
	}
}

func TestLoadRefusesWhatGitHubCouldNotHaveSaidAboutAnAction(t *testing.T) {
	t.Parallel()

	answers := func(old, replacement string) func(*testing.T, string) { return replaced(kilnAnswers, old, replacement) }
	document := func(old, replacement string) func(*testing.T, string) {
		return replaced(replay.CaseName, old, replacement)
	}
	for name, test := range map[string]struct {
		from   string
		change func(*testing.T, string)
		want   string
	}{
		"file of no kind":                       {actionCase, written("actions/notes.txt", "x"), "actions/notes.txt: does not belong to a case"},
		"another advisory list":                 {actionCase, written("actions/advisories/unreviewed.json", "[]"), "actions/advisories/unreviewed.json: does not belong to a case"},
		"file beside the commits":               {actionCase, written(kilnFiles+"notes.txt", "x"), kilnFiles + "notes.txt: does not belong to a case"},
		"file in the place of a commit":         {actionCase, written(kilnFiles+"commits/"+otherCommit, "x"), otherCommit + ": does not belong to a case"},
		"commit with a short name":              {actionCase, written(kilnFiles+"commits/6cd5dc8/action.yml", "x"), "6cd5dc8 is not the full hash of a commit"},
		"commit of an unrecorded repository":    {actionCase, written("actions/acme-example/other/commits/"+otherCommit+"/action.yml", "x"), "is of a repository without repository.yaml"},
		"repository in upper case":              {actionCase, written("actions/Other-Owner/tool/repository.yaml", fmt.Sprintf(minimalAnswers, 9)), "is not below owner/name in lower case"},
		"repository of no name":                 {actionCase, written("actions/other owner/tool/repository.yaml", fmt.Sprintf(minimalAnswers, 9)), "is not below owner/name in lower case"},
		"unknown field":                         {actionCase, answers("id: 7101", "id: 7101\ndraft: true"), "draft"},
		"no number":                             {actionCase, answers("id: 7101", "id: 0"), "id and default_branch are required"},
		"no default branch":                     {actionCase, answers("default_branch: main\n", ""), "id and default_branch are required"},
		"full name that is the same":            {actionCase, answers("id: 7101", "id: 7101\nfull_name: Acme-Example/setup-kiln"), "full_name is only for a name that leads to a repository of another name"},
		"full name that is no repository":       {actionCase, answers("id: 7101", "id: 7101\nfull_name: elsewhere"), "full_name is only for"},
		"tag at a short commit":                 {actionCase, answers(oldKiln, "bf47416"), `tags: "v2.3.0" needs a name and the full hash of its commit`},
		"tag listed twice":                      {actionCase, answers(oldTag, oldTag+oldTag), "tags: v2.3.0 is listed twice"},
		"branch at a short commit":              {actionCase, answers(mainOfKiln, "b66891a"), `branches: "main" needs a name and the full hash`},
		"branch that contains a short commit":   {actionCase, answers("contains: ["+newKiln, "contains: [6cd5dc8"), `branches: "main" needs a name and the full hash`},
		"branch listed twice":                   {actionCase, answers(mainBranch, mainBranch+mainBranch), "branches: main is listed twice"},
		"two branches that differ at one head":  {actionCase, answers(mainBranch, mainBranch+"  - {name: v2, head: "+mainOfKiln+"}\n"), "branches: main and v2 have the same head and must contain the same commits"},
		"release without a date":                {actionCase, answers(oldRelease, "  - {tag: v2.3.0}\n"), `releases: "v2.3.0" needs tag and published_at`},
		"release from later":                    {actionCase, answers("published_at: 2026-05-01T10:00:00Z", "published_at: "+afterTheCase), "releases: v2.3.1 was published after as_of"},
		"release of no tag":                     {actionCase, answers(oldTag, ""), "releases: v2.3.0 is not one of tags"},
		"release listed twice":                  {actionCase, answers(oldRelease, oldRelease+oldRelease), "releases: v2.3.0 is listed twice"},
		"releases oldest first":                 {actionCase, answers(newRelease+oldRelease, oldRelease+newRelease), "releases must be newest first"},
		"earlier number without dates":          {actionCase, answers("id: 7101", "id: 7101\nseen_before: [{id: 6550}]"), "seen_before needs id, first_seen_at and last_seen_at"},
		"earlier number seen later":             {actionCase, answers("id: 7101", "id: 7101\nseen_before: [{id: 6550, first_seen_at: 2026-01-10T08:00:00Z, last_seen_at: "+afterTheCase+"}]"), "seen_before needs id, first_seen_at and last_seen_at"},
		"advisory from later":                   {actionCase, replaced(reviewedList, "2025-11-04T09:00:00Z", afterTheCase), reviewedList + ": has a date after as_of"},
		"advisory withdrawn later":              {actionCase, replaced(reviewedList, `"withdrawn_at": null`, `"withdrawn_at": "`+afterTheCase+`"`), reviewedList + ": has a date after as_of"},
		"advisories that are no list":           {actionCase, written(malwareList, "{}"), malwareList + ": json:"},
		"reviewed advisory in the malware list": {actionCase, written(malwareList, `[{"ghsa_id": "GHSA-0000-0000-0004", "type": "reviewed"}]`), malwareList + `: GHSA-0000-0000-0004 has the type "reviewed", and GitHub serves only the type malware in this list`},
		"malware in the reviewed list":          {actionCase, replaced(reviewedList, `"type": "reviewed"`, `"type": "malware"`), reviewedList + `: GHSA-0000-0000-0001 has the type "malware", and GitHub serves only the type reviewed in this list`},
		"advisory of no type":                   {actionCase, replaced(reviewedList, `"type": "reviewed",`, ""), reviewedList + `: GHSA-0000-0000-0001 has the type ""`},
		"no reviewed advisory":                  {actionCase, written(reviewedList, "[]"), reviewedList + ": lists no entry"},
		"actions of a change of no workflow":    {plainCase, written(malwareList, "[]"), "actions is only for a change of a workflow"},
		"action that says what it serves":       {actionCase, document("    version: v2.3.1", "    version: v2.3.1\n    availability: available"), kiln + " is a GitHub Action, so only package, version, digest and sightings can be set; the files in actions say the rest"},
		"action without a version":              {actionCase, document("    version: v2.3.1\n", ""), "a GitHub Action needs package and version"},
		"notes dated otherwise":                 {actionCase, document("    published_at: 2026-05-01T10:00:00Z", "    published_at: 2026-05-01T11:00:00Z"), "release_notes: v2.3.1 must be a release of " + kilnAnswers + " with the same published_at"},
		"notes of no release":                   {actionCase, document("    tag: v2.3.1", "    tag: v2.3.4"), "release_notes: v2.3.4 must be a release of " + kilnAnswers},
		"bare tag that has a release":           {actionCase, document(notesOfTheCase, "bare_tags: [{repository: "+kiln+", tag: v2.3.0}]\n"+notesOfTheCase), "bare_tags: v2.3.0 must be a tag without a release in " + kilnAnswers},
		"bare tag that is not listed":           {actionCase, document(notesOfTheCase, "bare_tags: [{repository: "+kiln+", tag: v2.2.0}]\n"+notesOfTheCase), "bare_tags: v2.2.0 must be a tag without a release in " + kilnAnswers},
		"private and recorded":                  {actionCase, document(notesOfTheCase, "private_sources: [Acme-Example/setup-kiln]\n"+notesOfTheCase), "private_sources: Acme-Example/setup-kiln cannot be private and have " + kilnAnswers},
		"renamed and recorded":                  {actionCase, document(notesOfTheCase, "renamed_sources: {Acme-Example/setup-kiln: acme-example/kiln}\n"+notesOfTheCase), "renamed_sources: Acme-Example/setup-kiln has " + kilnAnswers + ", whose full_name says its name today"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if _, err := replay.Load(t.Context(), changed(t, test.from, test.change)); !errors.Is(err, replay.ErrCase) || !strings.Contains(err.Error(), test.want) {
				t.Errorf("error = %v, want %q", err, test.want)
			}
		})
	}
}

// TestAnActionCaseIsJudgedByWhatItRecords changes one answer of a complete
// case at a time. The checks of production then conclude what they would from
// that answer of GitHub.
func TestAnActionCaseIsJudgedByWhatItRecords(t *testing.T) {
	t.Parallel()

	answers := func(old, replacement string) func(*testing.T, string) { return replaced(kilnAnswers, old, replacement) }
	withoutNotes := cutFrom(replay.CaseName, notesOfTheCase)
	newerTag := answers(newTag, newTag+"  - {name: v2.3.2, commit: "+otherCommit+"}\n")
	for name, test := range map[string]struct {
		changes []func(*testing.T, string)
		want    []policy.Code
	}{
		"as recorded":                                 {nil, []policy.Code{}},
		"bare tag of another repository":              {[]func(*testing.T, string){replaced(replay.CaseName, notesOfTheCase, "bare_tags: [{repository: acme-example/other, tag: v1.0.0}]\n"+notesOfTheCase)}, []policy.Code{}},
		"version without a release":                   {[]func(*testing.T, string){answers(newRelease, ""), withoutNotes}, []policy.Code{policy.ReviewImpossible}},
		"old tag at another commit":                   {[]func(*testing.T, string){answers(oldTag, "  - {name: v2.3.0, commit: "+otherCommit+"}\n")}, []policy.Code{policy.OldVersionWrong}},
		"old tag that is not listed":                  {[]func(*testing.T, string){answers(oldTag, ""), answers(oldRelease, "")}, []policy.Code{policy.OldVersionWrong}},
		"new tag that is not listed":                  {[]func(*testing.T, string){answers(newTag, ""), answers(newRelease, ""), withoutNotes}, []policy.Code{policy.ReleaseMissing, policy.Soaking}},
		"new tag at another commit":                   {[]func(*testing.T, string){answers(newTag, "  - {name: v2.3.1, commit: "+otherCommit+"}\n")}, []policy.Code{policy.ContentMismatch, policy.Soaking, policy.TagMoved}},
		"no definition at the new commit":             {[]func(*testing.T, string){removed(kilnFiles + "commits/" + newKiln + "/action.yml")}, []policy.Code{policy.ActionUnreadable}},
		"action spelled with upper case":              {[]func(*testing.T, string){spelled, replaced(replay.CaseName, "package: "+kiln, "package: "+spelledKiln), replaced(replay.CaseName, "repository: "+kiln, "repository: "+spelledKiln)}, []policy.Code{}},
		"commit that is the head of its branch":       {[]func(*testing.T, string){answers(mainBranch, "  - {name: main, head: "+newKiln+"}\n")}, []policy.Code{}},
		"commit on no branch":                         {[]func(*testing.T, string){answers(mainBranch, "  - {name: main, head: "+mainOfKiln+"}\n")}, []policy.Code{policy.CommitNotOnBranch}},
		"commit on a release branch":                  {[]func(*testing.T, string){answers(mainBranch, "  - {name: main, head: "+mainOfKiln+"}\n  - {name: releases/v2, head: "+otherCommit+", contains: ["+newKiln+"]}\n")}, []policy.Code{}},
		"commit on a branch with a proposal":          {[]func(*testing.T, string){answers(mainBranch, "  - {name: main, head: "+mainOfKiln+"}\n  - {name: fix/download, head: "+otherCommit+", contains: ["+newKiln+"]}\n")}, []policy.Code{policy.CommitNotOnBranch}},
		"newer release of the line":                   {[]func(*testing.T, string){newerTag, answers(newRelease, "  - {tag: v2.3.2, published_at: 2026-05-05T10:00:00Z}\n"+newRelease)}, []policy.Code{policy.NewerRelease}},
		"newer tag without a release":                 {[]func(*testing.T, string){newerTag}, []policy.Code{}},
		"newer pre-release":                           {[]func(*testing.T, string){newerTag, answers(newRelease, "  - {tag: v2.3.2, published_at: 2026-05-05T10:00:00Z, prerelease: true}\n"+newRelease)}, []policy.Code{}},
		"release replaced within hours":               {[]func(*testing.T, string){newerTag, answers(newRelease, "  - {tag: v2.3.2, published_at: 2026-05-01T16:00:00Z}\n"+newRelease)}, []policy.Code{policy.NewerRelease, policy.QuicklyReplaced}},
		"pre-release":                                 {[]func(*testing.T, string){answers(newRelease, "  - {tag: v2.3.1, published_at: 2026-05-01T10:00:00Z, prerelease: true}\n")}, []policy.Code{policy.ReleaseWithdrawn}},
		"newer release behind a full page":            {[]func(*testing.T, string){manyReleases}, []policy.Code{policy.NewerRelease}},
		"repository that is not public":               {[]func(*testing.T, string){removed(kilnFiles), withoutNotes, replaced(replay.CaseName, "checks:", "private_sources: ["+kiln+"]\nchecks:")}, []policy.Code{policy.ActionUnreadable, policy.CommitNotOnBranch, policy.ContentUnverified, policy.OldVersionWrong, policy.Soaking}},
		"name that leads to another repository":       {[]func(*testing.T, string){answers("id: 7101", "id: 7101\nfull_name: someone-else/setup-kiln"), withoutNotes}, []policy.Code{policy.ActionUnreadable, policy.CommitNotOnBranch, policy.ContentUnverified, policy.OldVersionWrong, policy.Soaking}},
		"advisory under a former name":                {[]func(*testing.T, string){advisoryAbout(formerName), written(formerAnswers, fmt.Sprintf(minimalAnswers, 7101))}, []policy.Code{policy.AdvisoryIntroduced}},
		"advisory about another repository":           {[]func(*testing.T, string){advisoryAbout(formerName), written(formerAnswers, fmt.Sprintf(minimalAnswers, 7999))}, []policy.Code{}},
		"advisory under a name that leads nowhere":    {[]func(*testing.T, string){advisoryAbout(formerName), replaced(replay.CaseName, "checks:", "private_sources: ["+formerName+"]\nchecks:")}, []policy.Code{}},
		"advisory under the name in another spelling": {[]func(*testing.T, string){advisoryAbout("https://github.com/Acme-Example/Setup-Kiln")}, []policy.Code{policy.AdvisoryIntroduced}},
		"malware": {[]func(*testing.T, string){written(malwareList, `[{"ghsa_id": "GHSA-0000-0000-0004", "type": "malware", "vulnerabilities": [{"package": {"ecosystem": "actions", "name": "`+kiln+`"}, "vulnerable_version_range": ">= 2.3.0"}]}]`)}, []policy.Code{policy.AdvisoryIntroduced}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			loaded, err := replay.Load(t.Context(), changed(t, actionCase, test.changes...))
			if err != nil {
				t.Fatal(err)
			}
			rehearsal, err := replay.Rehearse(t.Context(), loaded, syntheticPolicy(t))
			if err != nil {
				t.Fatal(err)
			}
			if codes := rehearsal.Codes(); !slices.Equal(codes, test.want) {
				t.Errorf("codes = %v, want %v\n%+v", codes, test.want, rehearsal.Code.Reasons)
			}
		})
	}
}

func TestAnActionCaseShowsWhatGitHubSaid(t *testing.T) {
	t.Parallel()

	rehearsal := synthetic(t, actionCase)[0]
	if len(rehearsal.Snapshot.Updates) != 1 {
		t.Fatalf("updates = %+v", rehearsal.Snapshot.Updates)
	}
	update := rehearsal.Snapshot.Updates[0]
	release := update.Release
	if update.Datasource != facts.GitHubActions || update.Package != kiln || update.OldDigest != oldKiln || update.NewDigest != newKiln || update.OldVersion != "v2.3.0" || update.NewVersion != "v2.3.1" {
		t.Errorf("update = %+v", update)
	}
	if release.RepositoryID != 7101 || release.ServedDigest != newKiln || release.Content != facts.ContentMatches || release.AnotherRepository || !release.CheckedAt.Equal(rehearsal.Case.AsOf) ||
		release.PublishedAt == nil || release.PublishedAt.Format("2006-01-02T15:04") != "2026-05-01T10:00" || release.FirstSeenAt.Format("2006-01-02") != "2026-05-02" {
		t.Errorf("release = %+v", release)
	}
	if found := update.Action; found == nil || found.Branch != "main" || found.ReplacedCommit != oldKiln || found.Unreadable != "" || len(found.Differs) != 0 ||
		len(found.Differences) != 1 || !slices.Equal(found.Differences[0].Names, []string{"dist/index.js"}) {
		t.Errorf("action = %+v", update.Action)
	}
	advisories := rehearsal.Snapshot.Advisories
	if advisories == nil || len(advisories.Updates) != 1 || advisories.Updates[0].Unscanned != "" || !advisories.Updates[0].ScannedAt.Equal(rehearsal.Case.AsOf) || len(advisories.Updates[0].Introduced) != 0 {
		t.Errorf("advisories = %+v", advisories)
	}
	if notes := rehearsal.Material.ReleaseNotes; len(notes) != 1 || notes[0].URL != "https://github.com/"+kiln+"/releases/tag/v2.3.1" {
		t.Errorf("notes = %+v", notes)
	}
}

func TestAPinInsideACompositeActionIsReplayedAsAnUpdateOfItsOwn(t *testing.T) {
	t.Parallel()

	updates := synthetic(t, innerCase)[0].Snapshot.Updates
	if len(updates) != 2 {
		t.Fatalf("updates = %+v", updates)
	}
	inner := updates[1]
	if inner.Package != "acme-example/fetch-tool" || inner.NewVersion != "v1.0.5" || inner.Inside == nil || inner.Inside.Action != kiln || inner.Inside.Commit != newKiln ||
		inner.Release.RepositoryID != 7102 || inner.Action == nil || inner.Action.Branch != "main" {
		t.Errorf("inner = %+v", inner)
	}
	if outer := updates[0].Action; outer == nil || len(outer.Differs) != 0 {
		t.Errorf("outer = %+v", updates[0].Action)
	}
}

func TestWhatGitHubSaidAboutAnActionIsPartOfTheDigestOfACase(t *testing.T) {
	t.Parallel()

	digestOf := func(t *testing.T, directory string) string {
		t.Helper()
		loaded, err := replay.Load(t.Context(), directory)
		if err != nil {
			t.Fatal(err)
		}
		return loaded.Digest
	}
	directory := copyCase(t, actionCase)
	recorded := digestOf(t, directory)
	edit(t, filepath.Join(directory, kilnFiles, "commits", oldKiln, "dist/index.js"), "run()", "run(1)")
	if digestOf(t, directory) == recorded {
		t.Error("another file of a commit leaves the digest as it was")
	}
	withoutActions := copyCase(t, plainCase)
	if err := os.Mkdir(filepath.Join(withoutActions, replay.ActionsName), ownerMode); err != nil {
		t.Fatal(err)
	}
	if digestOf(t, withoutActions) != digestOf(t, filepath.Join(syntheticCases, plainCase)) {
		t.Error("a case that records nothing of an action has another digest than before")
	}
}

// TestAPolicyWithoutARuleForActionsAsksNothingAboutThem replays an action case
// under a policy that does not allow actions in its repository. Production
// then reads the workflow as a file nobody may change and asks GitHub nothing,
// so nothing the case records of the action is missed.
func TestAPolicyWithoutARuleForActionsAsksNothingAboutThem(t *testing.T) {
	t.Parallel()

	withoutActions := policyWith(t, "repositories: [acme/works]", "repositories: [acme/other]")
	recorded, err := replay.Load(t.Context(), filepath.Join(syntheticCases, actionCase))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := replay.Rehearse(t.Context(), recorded, withoutActions); err == nil || strings.Contains(err.Error(), "actions/") || strings.Contains(err.Error(), "does not move to") ||
		!strings.Contains(err.Error(), "nothing asks for the release notes of "+kiln+" v2.3.1") {
		t.Errorf("without being told that the policy is another one: %v", err)
	}
	rehearsal, err := replay.RehearseUnderAnotherPolicy(t.Context(), recorded, withoutActions)
	if err != nil {
		t.Fatal(err)
	}
	if rehearsal.CodeOutcome() != policy.NeedsPerson || !slices.Contains(rehearsal.Codes(), policy.WorkflowChange) || rehearsal.CodeAsExpected() || len(rehearsal.Unused) != 1 || len(rehearsal.Snapshot.Updates) != 0 {
		t.Errorf("codes = %v, outcome = %s, unused = %+v, updates = %+v", rehearsal.Codes(), rehearsal.CodeOutcome(), rehearsal.Unused, rehearsal.Snapshot.Updates)
	}
}

// TestNotesOfAnActionAreNotSparedUnderThePolicyThatAsksForThem replays an
// action case as if its policy were another one. A note of the repository of
// the action that nothing asks for is still an error, because the repository
// is the source of an update.
func TestNotesOfAnActionAreNotSparedUnderThePolicyThatAsksForThem(t *testing.T) {
	t.Parallel()

	unread := replaced(replay.CaseName, notesOfTheCase, notesOfTheCase+"\n  - {repository: "+kiln+", tag: v2.3.0, published_at: 2026-04-02T10:00:00Z, url: \"https://example.org/\", text: x}")
	for name, test := range map[string]struct {
		changes []func(*testing.T, string)
		want    string
	}{
		"as recorded":                      {nil, ""},
		"note of a release nobody reads":   {[]func(*testing.T, string){unread}, "nothing asks for the release notes of " + kiln + " v2.3.0"},
		"commit nobody reads all the same": {[]func(*testing.T, string){written(kilnFiles+"commits/"+otherCommit+"/action.yml", "name: x\n")}, "nothing asks for " + kilnFiles + "commits/" + otherCommit},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			loaded, err := replay.Load(t.Context(), changed(t, actionCase, test.changes...))
			if err != nil {
				t.Fatal(err)
			}
			rehearsal, err := replay.RehearseUnderAnotherPolicy(t.Context(), loaded, syntheticPolicy(t))
			if test.want == "" {
				if err != nil {
					t.Fatal(err)
				}
				if len(rehearsal.Unused) != 0 || len(rehearsal.Codes()) != 0 {
					t.Errorf("codes = %v, unused = %+v", rehearsal.Codes(), rehearsal.Unused)
				}
				return
			}
			if !errors.Is(err, replay.ErrCase) || !strings.Contains(err.Error(), test.want) {
				t.Errorf("error = %v, want %q", err, test.want)
			}
		})
	}
}

// TestAWorkflowChangeThatMovesNoActionAsksNothing replays a change of a
// workflow that pins nothing, under a policy that allows actions or tools. It goes to a
// person, and what a case records of actions then is asked for by nothing.
func TestAWorkflowChangeThatMovesNoActionAsksNothing(t *testing.T) {
	t.Parallel()

	actions, tools := policyWith(t, "[docker]", "[docker, github-actions]"), policyWith(t, "[docker]", "[docker, github-releases]")
	workflow := []func(*testing.T, string){replaced(replay.DiffName, "diff --git", workflowChange), written(changedWorkflow, "b\n")}
	for name, test := range map[string]struct {
		rules   *policy.Policy
		changes []func(*testing.T, string)
		want    string
	}{
		"nothing recorded": {actions, nil, ""},
		"advisories":       {actions, []func(*testing.T, string){written(malwareList, "[]")}, "nothing asks for " + malwareList},
		"repository":       {actions, []func(*testing.T, string){written(kilnAnswers, fmt.Sprintf(minimalAnswers, 7101))}, "nothing asks for " + kilnAnswers},
		"nothing recorded, with a rule for tools": {tools, nil, ""},
		"advisories, with a rule for tools":       {tools, []func(*testing.T, string){written(malwareList, "[]")}, "nothing asks for " + malwareList},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			loaded, err := replay.Load(t.Context(), changed(t, plainCase, slices.Concat(workflow, test.changes)...))
			if err != nil {
				t.Fatal(err)
			}
			rehearsal, err := replay.Rehearse(t.Context(), loaded, test.rules)
			if test.want == "" {
				if err != nil {
					t.Fatal(err)
				}
				if rehearsal.CodeOutcome() != policy.NeedsPerson || rehearsal.Offered || !slices.Equal(rehearsal.Codes(), []policy.Code{policy.UnexpectedChange}) {
					t.Errorf("codes = %v, outcome = %s, offered = %t", rehearsal.Codes(), rehearsal.CodeOutcome(), rehearsal.Offered)
				}
				return
			}
			if !errors.Is(err, replay.ErrCase) || !strings.Contains(err.Error(), test.want) {
				t.Errorf("error = %v, want %q", err, test.want)
			}
		})
	}
}
