package replay_test

import (
	"encoding/base64"
	"encoding/json"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/replay"
)

const (
	advisoriesOf   = "advisories "
	reviewedToday  = advisoriesOf + "reviewed"
	malwareToday   = advisoriesOf + "malware"
	kilnToday      = "/repos/" + kiln
	kilnReleases   = kilnToday + "/releases"
	kilnTags       = "tags " + kiln
	kilnHeads      = kilnToday + "/git/matching-refs/heads/"
	kilnTagObject  = kilnToday + "/git/tags/"
	kilnTree       = kilnToday + "/git/trees/"
	kilnArchive    = kilnToday + "/tarball/"
	kilnBlob       = kilnToday + "/git/blobs/"
	kilnComparison = kilnToday + "/compare/"
	laterKiln      = "7777777777777777777777777777777777777777"
	oldBranch      = "8888888888888888888888888888888888888888"
	buildWorkflow  = ".github/workflows/build.yml"
	beforeTheCase  = "2026-04-03T00:00:00Z"
	afterCapture   = "2026-05-10T00:00:00Z"
	unrelatedName  = "acme-example/unrelated"
	goneName       = "acme-example/gone"
)

func reference(name, kind, sha string) object {
	return object{"ref": "refs/" + name, "object": object{"type": kind, "sha": sha}}
}

func repositoryToday(name string, id int64) object {
	return object{"id": id, "full_name": name, "default_branch": "main", "private": false, "visibility": "public"}
}

func advisoryToday(id, kind, name, published, updated string) object {
	return object{
		"ghsa_id": id, "type": kind, "severity": "high", "published_at": published, "updated_at": updated, "github_reviewed_at": published, "withdrawn_at": nil,
		"vulnerabilities": list{object{"package": object{"ecosystem": "actions", "name": name}, "vulnerable_version_range": "= 2.3.1"}},
	}
}

// serveCommit answers for the files of a commit of an action.
func (r recordedGitHub) serveCommit(t *testing.T, repository, commit string, files map[string]string) {
	t.Helper()
	entries := list{}
	for path, content := range files {
		entries = append(entries, object{"path": path, "type": "blob", "mode": "100644", "sha": blobName(content)})
	}
	r["/repos/"+repository+"/git/trees/"+commit] = object{"tree": entries}
	r["/repos/"+repository+"/tarball/"+commit] = pack(t, commit, files)
}

// newRecordedActions answers like GitHub does today about the actions that a
// synthetic case records, some time after a pull request that moves them.
func newRecordedActions(t *testing.T, from string) recordedGitHub {
	t.Helper()
	answers := newRecordedGitHub(t)
	directory := filepath.Join(syntheticCases, from)
	after := string(readFile(t, filepath.Join(directory, "files", buildWorkflow)))
	before := strings.Replace(after, newKiln+" # v2.3.1", oldKiln+" # v2.3.0", 1)
	_, patch, _ := strings.Cut(string(readFile(t, filepath.Join(directory, replay.DiffName))), "+++ b/"+buildWorkflow+"\n")
	answers.serve(t, map[string]string{buildWorkflow: before}, map[string]string{buildWorkflow: after}, map[string]string{buildWorkflow: strings.TrimSuffix(patch, "\n")})
	answers["/repos/acme/shop/issues/7/events"] = list{}
	answers["/repos/acme/shop/pulls/7"].(object)["title"] = "Update acme-example/setup-kiln action to v2.3.1"

	actions := os.DirFS(filepath.Join(directory, replay.ActionsName))
	found, err := fs.Glob(actions, "*/*/repository.yaml")
	if err != nil || len(found) == 0 {
		t.Fatalf("no action in %s: %v", from, err)
	}
	for _, path := range found {
		answers.serveAction(t, actions, strings.TrimSuffix(path, "/repository.yaml"))
	}
	answers[kilnReleases] = append(list{
		object{"tag_name": "v2.4.0", "draft": true},
		release(kiln, "v2.3.2", afterCapture, afterCapture, "From later."),
	}, answers[kilnReleases].(list)...)
	answers[kilnTags] = append(answers[kilnTags].(list), reference("tags/v2.3.2", "commit", laterKiln), reference("tags/v2", "commit", laterKiln))
	answers[reviewedToday] = list{
		advisoryToday("GHSA-later", "reviewed", kiln, afterCapture, afterCapture),
		advisoryToday("GHSA-unrelated", "reviewed", unrelatedName, beforeTheCase, beforeTheCase),
		advisoryToday("GHSA-gone", "reviewed", goneName, beforeTheCase, beforeTheCase),
	}
	answers[malwareToday] = list{}
	answers["/repos/"+unrelatedName] = repositoryToday(unrelatedName, 1)
	return answers
}

func (r recordedGitHub) serveAction(t *testing.T, actions fs.FS, name string) {
	t.Helper()
	text, err := fs.ReadFile(actions, name+"/repository.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var said replay.ActionRepository
	if err := yaml.Unmarshal(text, &said); err != nil {
		t.Fatal(err)
	}
	address := "/repos/" + name
	r[address] = repositoryToday(name, said.ID)
	tags, releases, heads := list{}, list{}, list{}
	for _, tag := range said.Tags {
		tags = append(tags, reference("tags/"+tag.Name, "commit", tag.Commit))
	}
	for _, published := range said.Releases {
		at := published.PublishedAt.Format(time.RFC3339)
		releases = append(releases, release(name, published.Tag, at, at, "Two fixes."))
	}
	for _, branch := range said.Branches {
		heads = append(heads, reference("heads/"+branch.Name, "commit", branch.Head))
		for _, commit := range branch.Contains {
			r[address+"/compare/"+branch.Head+"..."+commit] = object{"status": "behind", "ahead_by": 0, "merge_base_commit": object{"sha": commit}}
		}
	}
	r["tags "+name], r[address+"/releases"], r[address+"/git/matching-refs/heads/main"] = tags, releases, heads
	commits, err := fs.ReadDir(actions, name+"/commits")
	if err != nil {
		t.Fatal(err)
	}
	for _, commit := range commits {
		files := map[string]string{}
		below, err := fs.Sub(actions, name+"/commits/"+commit.Name())
		if err != nil {
			t.Fatal(err)
		}
		if err := fs.WalkDir(below, ".", func(path string, entry fs.DirEntry, err error) error {
			if err != nil || entry.IsDir() {
				return err
			}
			content, err := fs.ReadFile(below, path)
			files[path] = string(content)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		r.serveCommit(t, name, commit.Name(), files)
	}
}

func actionPolicy(t *testing.T) *policy.Policy {
	t.Helper()
	return policyWith(t, "[docker]", "[docker, github-actions]")
}

func captureActions(t *testing.T, answers recordedGitHub) (*replay.Case, string, error) {
	t.Helper()
	var directory string
	recorded, err := capture(t, answers, func(r *replay.CaptureRequest) {
		withModules(r)
		r.Policy = actionPolicy(t)
		directory = r.Output
	})
	return recorded, directory, err
}

func repositoryIn(t *testing.T, directory, name string) replay.ActionRepository {
	t.Helper()
	var said replay.ActionRepository
	if err := yaml.Unmarshal(readFile(t, filepath.Join(directory, replay.ActionsName, name, "repository.yaml")), &said); err != nil {
		t.Fatal(err)
	}
	return said
}

func advisoriesIn(t *testing.T, directory, path string) []string {
	t.Helper()
	var entries []struct {
		ID string `json:"ghsa_id"`
	}
	if err := json.Unmarshal(readFile(t, filepath.Join(directory, path)), &entries); err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, entry := range entries {
		ids = append(ids, entry.ID)
	}
	return ids
}

func tagNames(said replay.ActionRepository) []string {
	var names []string
	for _, tag := range said.Tags {
		names = append(names, tag.Name)
	}
	return names
}

func releaseTags(said replay.ActionRepository) []string {
	var names []string
	for _, published := range said.Releases {
		names = append(names, published.Tag)
	}
	return names
}

func TestCaptureRecordsWhatGitHubSaidAboutAnAction(t *testing.T) {
	t.Parallel()

	recorded, directory, err := captureActions(t, newRecordedActions(t, actionCase))
	if err != nil {
		t.Fatal(err)
	}
	wanted := []string{
		"the base branch has moved", "GitHub does not say which repository a name led to", "GitHub does not say which tags and releases " + kiln + " had then",
		kiln + " has the tags v2, v2.3.2 today", "what peephole itself saw", "GitHub does not say where the branches of " + kiln + " pointed", "GitHub does not say what its advisory database listed",
	}
	for _, start := range wanted {
		if !hasGap(recorded, start) {
			t.Errorf("no gap starts with %q", start)
		}
	}
	if len(recorded.Gaps) != len(wanted) {
		t.Errorf("gaps = %q", recorded.Gaps)
	}
	said := repositoryIn(t, directory, kiln)
	if said.ID != 7101 || said.DefaultBranch != "main" || said.FullName != "" || len(said.SeenBefore) != 0 {
		t.Errorf("repository = %+v", said)
	}
	if tags, releases := tagNames(said), releaseTags(said); !slices.Equal(tags, []string{"v2.3.0", "v2.3.1"}) || !slices.Equal(releases, []string{"v2.3.1", "v2.3.0"}) {
		t.Errorf("tags = %v, releases = %v", tags, releases)
	}
	if len(said.Branches) != 1 || said.Branches[0].Head != mainOfKiln || !slices.Equal(said.Branches[0].Contains, []string{newKiln}) {
		t.Errorf("branches = %+v", said.Branches)
	}
	for _, commit := range []string{oldKiln, newKiln} {
		commits := filepath.Join(kilnFiles, "commits", commit)
		for _, name := range []string{"action.yml", "README.md", "dist/index.js"} {
			if want := readFile(t, filepath.Join(syntheticCases, actionCase, commits, name)); string(readFile(t, filepath.Join(directory, commits, name))) != string(want) {
				t.Errorf("%s of %s is another file", name, commit)
			}
		}
	}
	if len(recorded.Releases) != 1 || recorded.Releases[0].Package != kiln || len(recorded.Releases[0].Sightings) != 1 || recorded.Releases[0].Sightings[0].Digest != newKiln {
		t.Errorf("releases = %+v", recorded.Releases)
	}
	if len(recorded.ReleaseNotes) != 1 || recorded.ReleaseNotes[0].Tag != "v2.3.1" || len(recorded.BareTags) != 0 {
		t.Errorf("notes = %+v, bare tags = %+v", recorded.ReleaseNotes, recorded.BareTags)
	}
	rehearsal, err := replay.Rehearse(t.Context(), recorded, actionPolicy(t))
	if err != nil {
		t.Fatal(err)
	}
	if codes := rehearsal.Codes(); !slices.Equal(codes, []policy.Code{policy.Soaking}) || !rehearsal.Offered {
		t.Errorf("reasons = %+v", rehearsal.Code.Reasons)
	}
}

func TestCaptureOfActionsFollowsWhatGitHubSays(t *testing.T) {
	t.Parallel()

	advisories := func(kind string, entries ...any) func(*testing.T, recordedGitHub) {
		return func(_ *testing.T, r recordedGitHub) {
			r[advisoriesOf+kind] = append(r[advisoriesOf+kind].(list), entries...)
		}
	}
	releaseToday := func(r recordedGitHub) object { return r[kilnReleases].(list)[2].(object) }
	tagged := func(name, date, kind, commit string) func(recordedGitHub) {
		return func(r recordedGitHub) {
			r[kilnTags] = append(slices.DeleteFunc(slices.Clone(r[kilnTags].(list)), func(known any) bool { return known.(object)["ref"] == "refs/tags/"+name }), reference("tags/"+name, "tag", "a1"))
			r[kilnTagObject+"a1"] = object{"object": object{"type": kind, "sha": commit}, "tagger": object{"date": date}}
		}
	}
	elsewhere := func(contained bool) object {
		if contained {
			return object{"status": "behind", "ahead_by": 0, "merge_base_commit": object{"sha": newKiln}}
		}
		return object{"status": "diverged", "ahead_by": 1, "merge_base_commit": object{"sha": oldKiln}}
	}
	mode := func(r recordedGitHub, commit, path, mode string) {
		for _, entry := range r[kilnTree+commit].(object)["tree"].(list) {
			if entry.(object)["path"] == path {
				entry.(object)["mode"] = mode
			}
		}
	}
	unusable := []policy.Code{policy.ActionUnreadable, policy.CommitNotOnBranch, policy.ContentUnverified, policy.OldVersionWrong, policy.Soaking}
	soaking := []policy.Code{policy.Soaking}
	for name, test := range map[string]struct {
		change func(*testing.T, recordedGitHub)
		gap    string
		codes  []policy.Code
		check  func(*testing.T, *replay.Case, string)
	}{
		"release touched later whose notes are asked for": {
			change: func(_ *testing.T, r recordedGitHub) { releaseToday(r)["updated_at"] = afterCapture },
			gap:    "the release notes v2.3.1 of " + kiln + " may have been touched later",
			codes:  []policy.Code{policy.ReviewImpossible, policy.Soaking},
			check: func(t *testing.T, recorded *replay.Case, directory string) {
				t.Helper()
				if said := repositoryIn(t, directory, kiln); !slices.Equal(releaseTags(said), []string{"v2.3.0"}) || !slices.Contains(tagNames(said), "v2.3.1") || len(recorded.ReleaseNotes) != 0 {
					t.Errorf("repository = %+v, notes = %+v", said, recorded.ReleaseNotes)
				}
			},
		},
		"release touched later whose notes nobody asks for": {
			change: func(_ *testing.T, r recordedGitHub) {
				r[kilnReleases].(list)[3].(object)["updated_at"] = afterCapture
			},
			gap:   "the releases v2.3.0 of " + kiln + " were touched later",
			codes: soaking,
		},
		"version without a release": {
			change: func(_ *testing.T, r recordedGitHub) { r[kilnReleases] = r[kilnReleases].(list)[3:] },
			codes:  []policy.Code{policy.ReviewImpossible, policy.Soaking},
		},
		"pre-release": {
			change: func(_ *testing.T, r recordedGitHub) { releaseToday(r)["prerelease"] = true },
			codes:  []policy.Code{policy.ReleaseWithdrawn, policy.Soaking},
		},
		"annotated tag of then": {
			change: func(_ *testing.T, r recordedGitHub) {
				tagged("v2.3.1", "2026-05-01T09:59:00Z", "commit", newKiln)(r)
			},
			codes: soaking,
		},
		"tag made again later": {
			change: func(_ *testing.T, r recordedGitHub) { tagged("v2.3.1", afterCapture, "commit", newKiln)(r) },
			gap:    "the tags v2.3.1 of " + kiln + " were made again after their release",
			codes:  []policy.Code{policy.ReleaseMissing, policy.Soaking},
			check: func(t *testing.T, _ *replay.Case, directory string) {
				t.Helper()
				if said := repositoryIn(t, directory, kiln); !slices.Equal(tagNames(said), []string{"v2.3.0"}) || !slices.Equal(releaseTags(said), []string{"v2.3.0"}) {
					t.Errorf("repository = %+v", said)
				}
			},
		},
		"tag of a file": {
			change: func(_ *testing.T, r recordedGitHub) { tagged("key", beforeTheCase, "blob", oldKiln)(r) },
			gap:    "the tags key of " + kiln + " point to no commit",
			codes:  soaking,
		},
		"annotated tag without a release from later": {
			change: func(_ *testing.T, r recordedGitHub) { tagged("v2.3.9", afterCapture, "commit", otherCommit)(r) },
			gap:    kiln + " has the tags v2, v2.3.2, v2.3.9 today",
			codes:  soaking,
		},
		"old tag at another commit": {
			change: func(_ *testing.T, r recordedGitHub) {
				r[kilnTags].(list)[0] = reference("tags/v2.3.0", "commit", otherCommit)
			},
			codes: []policy.Code{policy.OldVersionWrong, policy.Soaking},
		},
		"commit on a release branch": {
			change: func(_ *testing.T, r recordedGitHub) {
				r[kilnHeads] = list{
					reference("heads/fix/download", "commit", laterKiln), reference("heads/main", "commit", mainOfKiln),
					reference("heads/releases/v2", "commit", oldBranch), reference("heads/v2", "commit", oldBranch), reference("heads/v3", "commit", newKiln), reference("heads/v4", "commit", otherCommit),
				}
				r[kilnComparison+mainOfKiln+"..."+newKiln] = elsewhere(false)
				r[kilnComparison+oldBranch+"..."+newKiln] = elsewhere(true)
			},
			codes: soaking,
			check: func(t *testing.T, _ *replay.Case, directory string) {
				t.Helper()
				want := []replay.ActionBranch{{Name: "main", Head: mainOfKiln}, {Name: "releases/v2", Head: oldBranch, Contains: []string{newKiln}}, {Name: "v2", Head: oldBranch, Contains: []string{newKiln}}, {Name: "v3", Head: newKiln}, {Name: "v4", Head: otherCommit}}
				if said := repositoryIn(t, directory, kiln); !slices.EqualFunc(said.Branches, want, func(first, second replay.ActionBranch) bool {
					return first.Name == second.Name && first.Head == second.Head && slices.Equal(first.Contains, second.Contains)
				}) {
					t.Errorf("branches = %+v", said.Branches)
				}
			},
		},
		"commit on no branch": {
			change: func(_ *testing.T, r recordedGitHub) {
				r[kilnHeads] = list{reference("heads/main", "commit", mainOfKiln)}
				delete(r, kilnComparison+mainOfKiln+"..."+newKiln)
			},
			codes: []policy.Code{policy.CommitNotOnBranch, policy.Soaking},
		},
		"repository that has another name": {
			change: func(_ *testing.T, r recordedGitHub) { r[kilnToday].(object)["full_name"] = "someone-else/setup-kiln" },
			codes:  unusable,
			check: func(t *testing.T, recorded *replay.Case, directory string) {
				t.Helper()
				if said := repositoryIn(t, directory, kiln); said.FullName != "someone-else/setup-kiln" || len(recorded.RenamedSources) != 0 {
					t.Errorf("repository = %+v, renamed = %v", said, recorded.RenamedSources)
				}
			},
		},
		"repository that is private": {
			change: func(_ *testing.T, r recordedGitHub) {
				r[kilnToday] = object{"id": 7101, "full_name": kiln, "default_branch": "main", "private": true, "visibility": "private"}
			},
			codes: unusable,
			check: func(t *testing.T, recorded *replay.Case, directory string) {
				t.Helper()
				if _, err := os.Stat(filepath.Join(directory, kilnFiles)); !os.IsNotExist(err) || !slices.Equal(recorded.PrivateSources, []string{kiln}) {
					t.Errorf("private = %v, %v", recorded.PrivateSources, err)
				}
			},
		},
		"advisory of then": {
			change: advisories("reviewed", advisoryToday("GHSA-then", "reviewed", kiln, beforeTheCase, beforeTheCase)),
			codes:  []policy.Code{policy.AdvisoryIntroduced, policy.Soaking},
			check: func(t *testing.T, recorded *replay.Case, directory string) {
				t.Helper()
				if ids := advisoriesIn(t, directory, reviewedList); !slices.Equal(ids, []string{"GHSA-then"}) || len(recorded.PrivateSources) != 0 {
					t.Errorf("advisories = %v, private = %v", ids, recorded.PrivateSources)
				}
				if _, err := os.Stat(filepath.Join(directory, replay.ActionsName, unrelatedName)); !os.IsNotExist(err) {
					t.Errorf("a repository is recorded that only a dropped advisory names: %v", err)
				}
			},
		},
		"advisory that names only the owner": {
			change: advisories("reviewed", advisoryToday("GHSA-owner", "reviewed", "https://github.com/Acme-Example", beforeTheCase, beforeTheCase)),
			codes:  []policy.Code{policy.AdvisoryIntroduced, policy.Soaking},
			check: func(t *testing.T, _ *replay.Case, directory string) {
				t.Helper()
				if ids := advisoriesIn(t, directory, reviewedList); !slices.Equal(ids, []string{"GHSA-owner"}) {
					t.Errorf("advisories = %v", ids)
				}
			},
		},
		"malware that names only the owner": {
			change: advisories("malware", advisoryToday("GHSA-owner", "malware", "acme-example/", beforeTheCase, beforeTheCase)),
			codes:  []policy.Code{policy.AdvisoryIntroduced, policy.Soaking},
		},
		"advisory that names only the owner and was changed later": {
			change: advisories("reviewed", advisoryToday("GHSA-owner", "reviewed", "acme-example", beforeTheCase, afterCapture)),
			gap:    "the advisory GHSA-owner was changed later",
			codes:  soaking,
		},
		"advisory under a former name": {
			change: func(t *testing.T, r recordedGitHub) {
				t.Helper()
				advisories("reviewed", advisoryToday("GHSA-former", "reviewed", formerName, beforeTheCase, beforeTheCase))(t, r)
				r["/repos/"+formerName] = repositoryToday(kiln, 7101)
			},
			codes: []policy.Code{policy.AdvisoryIntroduced, policy.Soaking},
			check: func(t *testing.T, _ *replay.Case, directory string) {
				t.Helper()
				if said := repositoryIn(t, directory, formerName); said.ID != 7101 || said.FullName != kiln {
					t.Errorf("repository = %+v", said)
				}
			},
		},
		"advisory changed later": {
			change: advisories("reviewed", advisoryToday("GHSA-changed", "reviewed", kiln, beforeTheCase, afterCapture), advisoryToday("GHSA-other", "reviewed", unrelatedName, beforeTheCase, afterCapture)),
			gap:    "the advisory GHSA-changed was changed later",
			codes:  soaking,
			check: func(t *testing.T, recorded *replay.Case, _ string) {
				t.Helper()
				if hasGap(recorded, "the advisory GHSA-other") {
					t.Errorf("gaps = %q", recorded.Gaps)
				}
			},
		},
		"advisory reviewed later": {
			change: func(t *testing.T, r recordedGitHub) {
				t.Helper()
				entry := advisoryToday("GHSA-unreviewed", "reviewed", kiln, beforeTheCase, afterCapture)
				entry["github_reviewed_at"] = afterCapture
				advisories("reviewed", entry)(t, r)
			},
			codes: soaking,
			check: func(t *testing.T, recorded *replay.Case, _ string) {
				t.Helper()
				if hasGap(recorded, "the advisory ") {
					t.Errorf("gaps = %q", recorded.Gaps)
				}
			},
		},
		"malware of then": {
			change: advisories("malware", advisoryToday("GHSA-malware", "malware", kiln, beforeTheCase, beforeTheCase)),
			codes:  []policy.Code{policy.AdvisoryIntroduced, policy.Soaking},
		},
		"only advisories about names that lead nowhere": {
			change: func(_ *testing.T, r recordedGitHub) { r[reviewedToday] = r[reviewedToday].(list)[2:] },
			codes:  soaking,
			check: func(t *testing.T, recorded *replay.Case, directory string) {
				t.Helper()
				if ids := advisoriesIn(t, directory, reviewedList); !slices.Equal(ids, []string{"GHSA-gone"}) || !slices.Equal(recorded.PrivateSources, []string{goneName}) {
					t.Errorf("advisories = %v, private = %v", ids, recorded.PrivateSources)
				}
			},
		},
		"archive that leaves out and rewrites files": {
			change: func(t *testing.T, r recordedGitHub) {
				t.Helper()
				files := filepath.Join(syntheticCases, actionCase, kilnFiles, "commits", newKiln)
				definition, built := string(readFile(t, filepath.Join(files, "action.yml"))), string(readFile(t, filepath.Join(files, "dist/index.js")))
				r[kilnArchive+newKiln] = pack(t, newKiln, map[string]string{"action.yml": "name: rewritten\n", "README.md": string(readFile(t, filepath.Join(files, "README.md")))})
				r[kilnBlob+blobName(definition)], r[kilnBlob+blobName(built)] = blob(definition), blob(built)
			},
			codes: soaking,
			check: func(t *testing.T, _ *replay.Case, directory string) {
				t.Helper()
				if text := string(readFile(t, filepath.Join(directory, kilnFiles, "commits", newKiln, "action.yml"))); strings.Contains(text, "rewritten") {
					t.Errorf("action.yml = %s", text)
				}
			},
		},
		"link among the files": {
			change: func(_ *testing.T, r recordedGitHub) {
				tree := r[kilnTree+newKiln].(object)
				tree["tree"] = append(tree["tree"].(list), object{"path": "docs/latest", "type": "blob", "mode": "120000", "sha": oldKiln})
			},
			gap:   "the files docs/latest of " + kiln + " at " + newKiln + " are links or submodules",
			codes: soaking,
			check: func(t *testing.T, _ *replay.Case, directory string) {
				t.Helper()
				if _, err := os.Stat(filepath.Join(directory, kilnFiles, "commits", newKiln, "docs")); !os.IsNotExist(err) {
					t.Errorf("the link is recorded: %v", err)
				}
			},
		},
		"file that became executable": {
			change: func(_ *testing.T, r recordedGitHub) { mode(r, newKiln, "dist/index.js", "100755") },
			gap:    "the commits of " + kiln + " differ in whether dist/index.js can be executed",
			codes:  soaking,
		},
		"file that is executable in both commits": {
			change: func(_ *testing.T, r recordedGitHub) {
				mode(r, oldKiln, "dist/index.js", "100755")
				mode(r, newKiln, "dist/index.js", "100755")
			},
			codes: soaking,
			check: func(t *testing.T, recorded *replay.Case, _ string) {
				t.Helper()
				if hasGap(recorded, "the commits of "+kiln) {
					t.Errorf("gaps = %q", recorded.Gaps)
				}
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			answers := newRecordedActions(t, actionCase)
			test.change(t, answers)
			recorded, directory, err := captureActions(t, answers)
			if err != nil {
				t.Fatal(err)
			}
			if test.gap != "" && !hasGap(recorded, test.gap) {
				t.Errorf("gaps = %q, want %q", recorded.Gaps, test.gap)
			}
			rehearsal, err := replay.Rehearse(t.Context(), recorded, actionPolicy(t))
			if err != nil {
				t.Fatal(err)
			}
			want := slices.Sorted(slices.Values(test.codes))
			if codes := rehearsal.Codes(); !slices.Equal(codes, want) {
				t.Errorf("codes = %v, want %v: %+v", codes, want, rehearsal.Code.Reasons)
			}
			if test.check != nil {
				test.check(t, recorded, directory)
			}
		})
	}
}

func TestCaptureRecordsAPinInsideAnAction(t *testing.T) {
	t.Parallel()

	recorded, directory, err := captureActions(t, newRecordedActions(t, innerCase))
	if err != nil {
		t.Fatal(err)
	}
	rehearsal, err := replay.Rehearse(t.Context(), recorded, actionPolicy(t))
	if err != nil {
		t.Fatal(err)
	}
	updates := rehearsal.Snapshot.Updates
	if len(updates) != 2 || updates[1].Inside == nil || updates[1].Release.RepositoryID != 7102 || !slices.Equal(rehearsal.Codes(), []policy.Code{policy.Soaking}) {
		t.Errorf("updates = %+v, codes = %v", updates, rehearsal.Codes())
	}
	if inner := repositoryIn(t, directory, "acme-example/fetch-tool"); inner.ID != 7102 || len(recorded.Releases) != 2 || len(recorded.ReleaseNotes) != 2 {
		t.Errorf("inner = %+v, releases = %+v, notes = %d", inner, recorded.Releases, len(recorded.ReleaseNotes))
	}
}

func TestCaptureRefusesActionsACaseCannotHold(t *testing.T) {
	t.Parallel()

	without := func(path string) func(recordedGitHub) { return func(r recordedGitHub) { delete(r, path) } }
	with := func(path string, content any) func(recordedGitHub) {
		return func(r recordedGitHub) { r[path] = content }
	}
	for name, test := range map[string]struct {
		change func(recordedGitHub)
		want   string
	}{
		"repository that is no JSON":                     {with(kilnToday, "soon"), "read repository"},
		"repository without a number":                    {func(r recordedGitHub) { delete(r[kilnToday].(object), "id") }, "has no number or no default branch"},
		"no releases":                                    {without(kilnReleases), "list releases"},
		"release without a date":                         {func(r recordedGitHub) { delete(r[kilnReleases].(list)[2].(object), "published_at") }, "the release v2.3.1 of " + kiln + " has no date"},
		"annotated tag that is gone":                     {func(r recordedGitHub) { r[kilnTags].(list)[0] = reference("tags/v2.3.0", "tag", "a1") }, "read annotated tag"},
		"no branches":                                    {without(kilnHeads + "main"), "list branches"},
		"comparison that is no JSON":                     {with(kilnComparison+mainOfKiln+"..."+newKiln, "soon"), "compare commits"},
		"commit that is gone":                            {without(kilnTree + oldKiln), "a case cannot hold a commit whose files GitHub does not list or have"},
		"commit with too many files":                     {func(r recordedGitHub) { r[kilnTree+oldKiln].(object)["truncated"] = true }, "a case cannot hold a commit whose files GitHub does not list or have"},
		"no archive":                                     {without(kilnArchive + oldKiln), "download files"},
		"archive of another commit":                      {func(r recordedGitHub) { r[kilnArchive+oldKiln] = r[kilnArchive+newKiln] }, "the archive is of commit " + newKiln},
		"file that is nowhere":                           {func(r recordedGitHub) { addFile(r, "lost.txt") }, "read file"},
		"path that leaves the directory":                 {func(r recordedGitHub) { addFile(r, "../../../../../case.yaml") }, "is no path a case can hold"},
		"no advisories":                                  {without(reviewedToday), "list advisories"},
		"no malware list":                                {without(malwareToday), "list advisories"},
		"no advisory that old":                           {func(r recordedGitHub) { r[reviewedToday] = r[reviewedToday].(list)[:1] }, "no entry about actions that is unchanged since"},
		"repository of an advisory that does not answer": {with("/repos/"+unrelatedName, "soon"), "read repository"},
		"repository of a changed advisory that does not answer": {func(r recordedGitHub) {
			r[reviewedToday] = append(r[reviewedToday].(list), advisoryToday("GHSA-changed", "reviewed", formerName, beforeTheCase, afterCapture))
			r["/repos/"+formerName] = "soon"
		}, "read repository"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			answers := newRecordedActions(t, actionCase)
			test.change(answers)
			if _, _, err := captureActions(t, answers); err == nil || !strings.Contains(err.Error(), test.want) {
				t.Errorf("error = %v, want %q", err, test.want)
			}
		})
	}
}

func addFile(r recordedGitHub, path string) {
	tree := r[kilnTree+oldKiln].(object)
	tree["tree"] = append(tree["tree"].(list), object{"path": path, "type": "blob", "mode": "100644", "sha": otherCommit})
}

func TestCaptureOfActionsNeedsGitHubCom(t *testing.T) {
	t.Parallel()

	_, err := captureFrom(t, "https://github.example", newRecordedActions(t, actionCase), func(r *replay.CaptureRequest) {
		withModules(r)
		r.Policy = actionPolicy(t)
	})
	if err == nil || !strings.Contains(err.Error(), "a case takes "+kiln+" for an action of github.com") {
		t.Errorf("error = %v", err)
	}
}

// TestCaptureOfAWorkflowThatMovesNoActionAsksNothing records a change of a
// workflow that no check reads, under a policy that allows actions.
func TestCaptureOfAWorkflowThatMovesNoActionAsksNothing(t *testing.T) {
	t.Parallel()

	answers := newRecordedGitHub(t)
	answers.moves(t, buildWorkflow, "on: push\n", "on: pull_request\n")
	recorded, directory, err := captureActions(t, answers)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(directory, replay.ActionsName)); !os.IsNotExist(err) || len(recorded.Gaps) != 1 {
		t.Errorf("actions: %v, gaps = %q", err, recorded.Gaps)
	}
	rehearsal, err := replay.Rehearse(t.Context(), recorded, actionPolicy(t))
	if err != nil {
		t.Fatal(err)
	}
	if rehearsal.CodeOutcome() != policy.NeedsPerson || !slices.Contains(rehearsal.Codes(), policy.UnexpectedChange) || len(rehearsal.Snapshot.Updates) != 0 {
		t.Errorf("codes = %v, updates = %+v", rehearsal.Codes(), rehearsal.Snapshot.Updates)
	}
}

func TestCaptureWithoutARuleForActionsAsksNothingAboutThem(t *testing.T) {
	t.Parallel()

	answers := newRecordedActions(t, actionCase)
	maps.DeleteFunc(answers, func(path string, _ any) bool {
		return strings.HasPrefix(path, kilnToday) || strings.HasPrefix(path, advisoriesOf)
	})
	var directory string
	if _, err := capture(t, answers, func(r *replay.CaptureRequest) { withModules(r); directory = r.Output }); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(directory, replay.ActionsName)); !os.IsNotExist(err) {
		t.Errorf("the case has answers about actions: %v", err)
	}
}

// TestCaptureOfAnActionThatIsAlsoTheSourceOfAnImage moves an action and an
// image whose release notes are in the same repository, which has one record.
func TestCaptureOfAnActionThatIsAlsoTheSourceOfAnImage(t *testing.T) {
	t.Parallel()

	answers := newRecordedActions(t, actionCase)
	moved := map[string]string{}
	for _, commit := range []string{mergeBase, headCommit} {
		for _, entry := range answers["/repos/acme/shop/git/trees/"+commit].(object)["tree"].(list) {
			encoded := answers["/repos/acme/shop/git/blobs/"+entry.(object)["sha"].(string)].(object)
			moved[commit] = decoded(t, encoded)
		}
	}
	patch := answers[comparisonOfHead].(object)["files"].(list)[0].(object)["patch"].(string)
	line := func(version, digest string) string {
		return "image: ghcr.io/" + kiln + ":" + version + "@" + digest + "\n"
	}
	before, after := line("v2.3.0", oldTool), line("v2.3.1", newTool)
	answers.serve(t, map[string]string{buildWorkflow: moved[mergeBase], values: before}, map[string]string{buildWorkflow: moved[headCommit], values: after},
		map[string]string{buildWorkflow: patch, values: "@@ -1,1 +1,1 @@\n-" + before + "+" + strings.TrimSuffix(after, "\n")})
	answers["/v2/"+kiln+"/manifests/v2.3.1"] = header(newTool)
	answers["/v2/"+kiln+"/tags/list"] = object{"tags": list{"v2.3.0", "v2.3.1"}}
	recorded, _, err := captureActions(t, answers)
	if err != nil {
		t.Fatal(err)
	}
	if len(recorded.Releases) != 2 || len(recorded.ReleaseNotes) != 1 || len(recorded.BareTags) != 0 {
		t.Errorf("releases = %+v, notes = %+v, bare tags = %+v", recorded.Releases, recorded.ReleaseNotes, recorded.BareTags)
	}
	if !slices.ContainsFunc(recorded.Releases, func(known replay.Release) bool { return known.Datasource == facts.Container }) || !hasGap(recorded, "no image scan") {
		t.Errorf("gaps = %q", recorded.Gaps)
	}
}

func decoded(t *testing.T, file object) string {
	t.Helper()
	content, err := base64.StdEncoding.DecodeString(file["content"].(string))
	if err != nil {
		t.Fatal(err)
	}
	return string(content)
}
