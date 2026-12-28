package replay_test

import (
	"crypto/rand"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/mod/module"
	"golang.org/x/mod/sumdb"
	"golang.org/x/mod/sumdb/note"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/replay"
)

const (
	checksumLog      = "checksum log"
	checksumKeys     = "checksum keys"
	retractedCase    = "module-retracted"
	quillProxy       = "/" + quill + "/@v/"
	quillLatest      = "/" + quill + "/@latest"
	vulnerableModule = "github.com/acme-example/harbor"
	oldVulnerability = "GO-0000-0003"
	newVulnerability = "GO-0000-0004"
	datedLaterInfo   = `{"Version": "v1.4.4", "Time": "2026-05-12T09:30:00Z"}`
	datedBeforeInfo  = `{"Version": "v1.4.4", "Time": "2026-05-03T09:30:00Z"}`
	pseudoVersion    = "v1.4.5-0.20260601000000-abcdefabcdef"
	comparisonOfHead = "/repos/acme/shop/compare/" + baseTip + "..." + headCommit
)

func withModules(r *replay.CaptureRequest) {
	r.Scans = ""
	r.Expect = replay.Expectation{Outcome: policy.Merge, Why: "An ordinary patch release."}
}

// serve makes the answers those of a pull request that changes the files.
func (r recordedGitHub) serve(t *testing.T, before, after, patches map[string]string) {
	t.Helper()
	entries := func(files map[string]string) object {
		listed := list{}
		for _, path := range slices.Sorted(maps.Keys(files)) {
			listed = append(listed, object{"path": path, "type": "blob", "mode": "100644", "sha": blobName(files[path])})
			r["/repos/acme/shop/git/blobs/"+blobName(files[path])] = blob(files[path])
		}
		return object{"tree": listed}
	}
	changed := list{}
	for _, path := range slices.Sorted(maps.Keys(patches)) {
		changed = append(changed, object{"filename": path, "status": "modified", "sha": blobName(after[path]), "patch": patches[path]})
	}
	r["/repos/acme/shop/git/trees/"+mergeBase], r["/repos/acme/shop/git/trees/"+headCommit] = entries(before), entries(after)
	r["/repos/acme/shop/tarball/"+headCommit] = pack(t, headCommit, after)
	r[comparisonOfHead].(object)["files"] = changed
	r["/repos/acme/shop/pulls/7"].(object)["changed_files"] = len(changed)
}

// newRecordedModules answers like the services for Go modules do today, two
// months after the pull request: a version, a retraction and entries of the
// vulnerability database came later.
func newRecordedModules(t *testing.T) recordedGitHub {
	t.Helper()
	answers := newRecordedGitHub(t)
	text := func(path string) string {
		return string(readFile(t, filepath.Join(syntheticCases, retractedCase, path)))
	}

	after := map[string]string{"go.mod": text("files/go.mod"), "go.sum": text("files/go.sum")}
	before, patches := map[string]string{}, map[string]string{}
	var oldSums []string
	for _, line := range strings.Split(text(replay.DiffName), "\n") {
		if removed, isSum := strings.CutPrefix(line, "-"+quill); isSum {
			oldSums = append(oldSums, quill+removed+"\n")
		}
	}
	before["go.mod"], before["go.sum"] = strings.Replace(after["go.mod"], "v1.4.3", "v1.4.2", 1), strings.Join(oldSums, "")
	for path := range after {
		_, patch, _ := strings.Cut(text(replay.DiffName), "+++ b/"+path+"\n")
		patch, _, _ = strings.Cut(patch, "\ndiff --git")
		patches[path] = strings.TrimSuffix(patch, "\n")
	}
	answers.serve(t, before, after, patches)
	answers["/repos/acme/shop/issues/7/events"] = list{}
	answers["/repos/acme/shop/pulls/7"].(object)["title"] = "Update module " + quill + " to v1.4.3"

	answers["/repos/acme-example/quill"] = object{"full_name": "acme-example/quill", "private": false, "visibility": "public"}
	answers["tags acme-example/quill"] = "v1.4.2 v1.4.3"
	answers["/repos/acme-example/quill/releases"] = list{}
	answers["/repos/acme-example/quill/releases/tags/v1.4.3"] = release("acme-example/quill", "v1.4.3", "2026-05-01T10:00:00Z", "2026-05-01T10:00:00Z", "Two fixes.")

	answers[quillProxy+"list"] = "v1.4.4\nv1.3.0\nv1.4.2\nv1.4.3\n"
	for _, version := range []string{"v1.4.2", "v1.4.3", "v1.4.4"} {
		answers[quillProxy+version+".mod"] = text(quillFiles + version + ".mod")
	}
	answers[quillProxy+"v1.3.0.info"] = `{"Version": "v1.3.0", "Time": "2025-01-01T00:00:00Z"}`
	answers[quillProxy+"v1.4.2.info"] = `{"Version": "v1.4.2", "Time": "2026-02-01T00:00:00Z"}`
	answers[quillProxy+"v1.4.3.info"] = text(quillFiles + "v1.4.3.info")
	answers[quillProxy+"v1.4.4.info"] = datedLaterInfo

	answers["/index/db.json"] = object{"modified": "2026-06-15T00:00:00Z"}
	answers["/index/modules.json"] = list{
		object{"path": "github.com/acme-example/anvil", "vulns": list{object{"id": "GO-0000-0001", "modified": "2026-03-01T00:00:00Z"}}},
		object{"path": vulnerableModule, "vulns": list{object{"id": "GO-0000-0002", "modified": "2026-04-20T00:00:00Z"}, object{"id": "GO-0000-0001", "modified": "2026-03-01T00:00:00Z"}}},
		object{"path": quill, "vulns": list{object{"id": oldVulnerability, "modified": "2026-04-01T00:00:00Z", "fixed": "1.4.0"}, object{"id": newVulnerability, "modified": "2026-06-15T00:00:00Z"}}},
	}
	entry := func(id, published, modified string, events ...any) object {
		return object{"id": id, "published": published, "modified": modified, "affected": list{object{"package": object{"name": quill}, "ranges": list{object{"type": "SEMVER", "events": events}}}}}
	}
	answers["/ID/"+oldVulnerability+".json"] = entry(oldVulnerability, "2026-03-20T00:00:00Z", "2026-04-01T00:00:00Z", object{"introduced": "0"}, object{"fixed": "1.4.0"})
	answers["/ID/"+newVulnerability+".json"] = entry(newVulnerability, "2026-06-01T00:00:00Z", "2026-06-15T00:00:00Z", object{"introduced": "1.4.3"})

	signer, verifier, err := note.GenerateKey(rand.Reader, "sum.example")
	if err != nil {
		t.Fatal(err)
	}
	sums := text("go/sums")
	answers[checksumKeys] = []string{verifier}
	answers[checksumLog] = http.Handler(sumdb.NewServer(sumdb.NewTestServer(signer, func(path, version string) ([]byte, error) {
		var lines strings.Builder
		for line := range strings.Lines(sums) {
			if strings.HasPrefix(line, path+" "+version+" ") || strings.HasPrefix(line, path+" "+version+"/go.mod ") {
				lines.WriteString(line)
			}
		}
		if lines.Len() == 0 {
			return nil, fmt.Errorf("no record of %s", module.Version{Path: path, Version: version})
		}
		return []byte(lines.String()), nil
	})))
	return answers
}

// captureModules records the pull request and returns its case with the
// directory it is in.
func captureModules(t *testing.T, answers recordedGitHub) (*replay.Case, string, error) {
	t.Helper()
	var directory string
	recorded, err := capture(t, answers, func(r *replay.CaptureRequest) {
		withModules(r)
		r.Policy = modulePolicy(t)
		directory = r.Output
	})
	return recorded, directory, err
}

func modulePolicy(t *testing.T) *policy.Policy {
	t.Helper()
	return policyWith(t, "[docker]", "[docker, go]")
}

func hasGap(recorded *replay.Case, start string) bool {
	return slices.ContainsFunc(recorded.Gaps, func(gap string) bool { return strings.HasPrefix(gap, start) })
}

func TestCaptureRecordsWhatTheGoServicesServedThen(t *testing.T) {
	t.Parallel()

	recorded, directory, err := captureModules(t, newRecordedModules(t))
	if err != nil {
		t.Fatal(err)
	}
	for _, start := range []string{
		"the base branch has moved", "the module proxy does not say when it first had a version", "the list of versions of " + quill + " names v1.4.4 today", "what peephole itself saw",
	} {
		if !hasGap(recorded, start) {
			t.Errorf("no gap starts with %q", start)
		}
	}
	if len(recorded.Gaps) != 4 {
		t.Errorf("gaps = %q", recorded.Gaps)
	}

	services := map[string]string{}
	root := filepath.Join(directory, replay.GoName)
	if err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return err
		}
		name, err := filepath.Rel(root, path)
		services[filepath.ToSlash(name)] = string(readFile(t, path))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	proxied := "proxy" + quillProxy
	want := []string{
		proxied + "list", proxied + "v1.4.2.mod", proxied + "v1.4.3.info", proxied + "v1.4.3.mod", "sums",
		"vulnerabilities/ID/" + oldVulnerability + ".json", "vulnerabilities/index/db.json", "vulnerabilities/index/modules.json",
	}
	if names := slices.Sorted(maps.Keys(services)); !slices.Equal(names, want) {
		t.Errorf("files = %q, want %q", names, want)
	}
	if services[proxied+"list"] != "v1.3.0\nv1.4.2\nv1.4.3\n" || services["sums"] != string(readFile(t, filepath.Join(syntheticCases, moduleCase, "go/sums"))) {
		t.Errorf("list = %q, sums = %q", services[proxied+"list"], services["sums"])
	}
	if state := services["vulnerabilities/index/db.json"]; state != `{"modified":"2026-04-20T00:00:00Z"}` {
		t.Errorf("state = %s", state)
	}
	index := services["vulnerabilities/index/modules.json"]
	for text, there := range map[string]bool{oldVulnerability: true, `"fixed": "1.4.0"`: true, vulnerableModule: true, "GO-0000-0002": true, "GO-0000-0001": false, "anvil": false, newVulnerability: false} {
		if strings.Contains(index, text) != there {
			t.Errorf("the index has %s: %t\n%s", text, !there, index)
		}
	}

	rehearsal, err := replay.Rehearse(t.Context(), recorded, modulePolicy(t))
	if err != nil {
		t.Fatal(err)
	}
	if codes := rehearsal.Codes(); !slices.Equal(codes, []policy.Code{policy.Soaking}) || !rehearsal.Offered {
		t.Errorf("reasons = %+v", rehearsal.Code.Reasons)
	}

	repository := t.TempDir()
	for _, name := range []string{"go.mod", "go.sum"} {
		write(t, filepath.Join(repository, name), string(readFile(t, filepath.Join(syntheticCases, retractedCase, "files", name))))
	}
	selected, err := selectedBy(t, repository, filepath.Join(root, "proxy"), nil)
	if err != nil || selected[quill] != "v1.4.3" {
		t.Errorf("the go command selects %v, %v", selected, err)
	}
}

func TestCaptureOfModulesFollowsWhatTheServicesSay(t *testing.T) {
	t.Parallel()

	entry := func(r recordedGitHub, id string) object { return r["/ID/"+id+".json"].(object) }
	untagged := func(latest string) func(recordedGitHub) {
		return func(r recordedGitHub) { r[quillProxy+"list"], r[quillLatest] = "", latest }
	}
	for name, test := range map[string]struct {
		change func(recordedGitHub)
		gap    string
		codes  []policy.Code
		check  func(*testing.T, string, *replay.Rehearsal)
	}{
		"retracted by a version of then": {
			change: func(r recordedGitHub) { r[quillProxy+"v1.4.4.info"] = datedBeforeInfo },
			codes:  []policy.Code{policy.ReleaseSuperseded, policy.ReleaseWithdrawn, policy.Soaking},
		},
		"vulnerability changed later": {
			change: func(r recordedGitHub) { entry(r, newVulnerability)["published"] = "2026-04-10T00:00:00Z" },
			gap:    "the vulnerability " + newVulnerability + " of " + quill + " was changed later",
			codes:  []policy.Code{policy.Soaking},
		},
		"vulnerability of unknown age": {
			change: func(r recordedGitHub) { delete(entry(r, newVulnerability), "published") },
			gap:    "the vulnerability " + newVulnerability + " of " + quill + " was changed later",
			codes:  []policy.Code{policy.Soaking},
		},
		"vulnerability of then": {
			change: func(r recordedGitHub) {
				entry(r, oldVulnerability)["affected"].(list)[0].(object)["ranges"].(list)[0].(object)["events"] = list{object{"introduced": "1.4.3"}}
			},
			codes: []policy.Code{policy.AdvisoryIntroduced, policy.Soaking},
		},
		"moved module has the newest vulnerability": {
			change: func(r recordedGitHub) {
				r["/index/modules.json"].(list)[2].(object)["vulns"].(list)[0].(object)["modified"] = "2026-04-20T00:00:00Z"
				entry(r, oldVulnerability)["modified"] = "2026-04-20T00:00:00Z"
			},
			codes: []policy.Code{policy.Soaking},
			check: func(t *testing.T, directory string, _ *replay.Rehearsal) {
				t.Helper()
				if index := string(readFile(t, filepath.Join(directory, listOfModules))); strings.Contains(index, vulnerableModule) {
					t.Errorf("index = %s", index)
				}
			},
		},
		"many later versions": {
			change: func(r recordedGitHub) {
				for patch := 5; patch < 12; patch++ {
					version := fmt.Sprintf("v1.4.%d", patch)
					r[quillProxy+"list"] = r[quillProxy+"list"].(string) + version + "\n"
					r[quillProxy+version+".info"] = strings.ReplaceAll(datedLaterInfo, "v1.4.4", version)
				}
			},
			gap:   "the list of versions of " + quill + " names v1.4.4, v1.4.5, v1.4.6, v1.4.7, v1.4.8 and 3 more up to v1.4.11 today",
			codes: []policy.Code{policy.Soaking},
		},
		"no tagged version, latest from later": {
			change: untagged(`{"Version": "` + pseudoVersion + `", "Time": "2026-06-01T00:00:00Z"}`),
			gap:    "the proxy names " + pseudoVersion + " as the latest version of " + quill + " today, dated later; v1.4.3 is recorded",
			codes:  []policy.Code{policy.Soaking, policy.TagsUnlisted},
		},
		"no tagged version, latest of then": {
			change: untagged(datedBeforeInfo),
			codes:  []policy.Code{policy.ReleaseWithdrawn, policy.Soaking, policy.TagsUnlisted},
		},
		"repository renamed": {
			change: func(r recordedGitHub) {
				r["/repos/acme-example/quill"].(object)["full_name"] = "acme-example/feather"
			},
			codes: []policy.Code{policy.ReviewImpossible, policy.Soaking},
			check: func(t *testing.T, _ string, rehearsal *replay.Rehearsal) {
				t.Helper()
				if want := map[string]string{"acme-example/quill": "acme-example/feather"}; !maps.Equal(rehearsal.Case.RenamedSources, want) {
					t.Errorf("renamed = %v, want %v", rehearsal.Case.RenamedSources, want)
				}
			},
		},
		"go.sum has the version already": {
			change: func(r recordedGitHub) {
				sums := string(readFile(t, filepath.Join(syntheticCases, moduleCase, "files/go.sum")))
				after := string(readFile(t, filepath.Join(syntheticCases, moduleCase, "files/go.mod")))
				var old strings.Builder
				for line := range strings.Lines(string(readFile(t, filepath.Join(syntheticCases, moduleCase, replay.DiffName)))) {
					if removed, isSum := strings.CutPrefix(line, "-"+quill); isSum {
						old.WriteString(quill + removed)
					}
				}
				both := old.String() + sums
				patch := r[comparisonOfHead].(object)["files"].(list)[0].(object)["patch"].(string)
				r.serve(t, map[string]string{"go.mod": strings.Replace(after, "v1.4.3", "v1.4.2", 1), "go.sum": both}, map[string]string{"go.mod": after, "go.sum": both}, map[string]string{"go.mod": patch})
			},
			codes: []policy.Code{policy.Soaking},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			answers := newRecordedModules(t)
			test.change(answers)
			recorded, directory, err := captureModules(t, answers)
			if err != nil {
				t.Fatal(err)
			}
			if test.gap != "" && !hasGap(recorded, test.gap) {
				t.Errorf("gaps = %q, want %q", recorded.Gaps, test.gap)
			}
			rehearsal, err := replay.Rehearse(t.Context(), recorded, modulePolicy(t))
			if err != nil {
				t.Fatal(err)
			}
			slices.Sort(test.codes)
			if codes := rehearsal.Codes(); !slices.Equal(codes, test.codes) {
				t.Errorf("codes = %v, want %v: %+v", codes, test.codes, rehearsal.Code.Reasons)
			}
			if update := rehearsal.Snapshot.Updates; len(update) != 1 || update[0].Datasource != facts.Go || update[0].NewVersion != "v1.4.3" {
				t.Errorf("updates = %+v", update)
			}
			if test.check != nil {
				test.check(t, directory, rehearsal)
			}
		})
	}
}

func TestCaptureRefusesModulesWhoseServicesACaseCannotHold(t *testing.T) {
	t.Parallel()

	without := func(path string) func(recordedGitHub) { return func(r recordedGitHub) { delete(r, path) } }
	with := func(path string, content any) func(recordedGitHub) {
		return func(r recordedGitHub) { r[path] = content }
	}
	for name, test := range map[string]struct {
		change func(recordedGitHub)
		want   string
	}{
		"no go.mod file":                     {without(quillProxy + "v1.4.2.mod"), "v1.4.2.mod answered 404 today, which does not say what it answered then"},
		"no list":                            {without(quillProxy + "list"), "list answered 404"},
		"a listed version without a date":    {without(quillProxy + "v1.3.0.info"), "v1.3.0.info answered 404"},
		"a date that is no JSON":             {with(quillProxy+"v1.3.0.info", "soon"), "malformed answer of the module proxy"},
		"the version itself dated later":     {with(quillProxy+"v1.4.3.info", `{"Version": "v1.4.3", "Time": "2026-05-20T00:00:00Z"}`), "the publisher dated " + quill + "/@v/v1.4.3.info after"},
		"no latest version":                  {with(quillProxy+"list", ""), "@latest answered 404"},
		"a latest version that is no JSON":   {func(r recordedGitHub) { r[quillProxy+"list"], r[quillLatest] = "", "soon" }, "malformed answer of the module proxy"},
		"no checksum database":               {without(checksumLog), "answered 404"},
		"a checksum database of another key": {with(checksumKeys, []string{"sum.golang.org+033de0ae+Ac4zctda0e5eza+HJyk9SxEdh+s3Ux18htTTAD8OuAn8"}), "checksum database"},
		"no state of the vulnerabilities":    {without("/index/db.json"), "db.json answered 404"},
		"no list of vulnerable modules":      {without("/index/modules.json"), "modules.json answered 404"},
		"a list of modules that is no JSON":  {with("/index/modules.json", "soon"), "malformed answer of the vulnerability database"},
		"an index of another state":          {with("/index/db.json", object{"modified": "2026-06-16T00:00:00Z"}), "try again"},
		"no vulnerability that old": {func(r recordedGitHub) {
			r["/index/modules.json"] = r["/index/modules.json"].(list)[2:]
			r["/index/modules.json"].(list)[0].(object)["vulns"] = list{object{"id": newVulnerability, "modified": "2026-06-15T00:00:00Z"}}
		}, "no entry that is unchanged since"},
		"no vulnerability of an entry":          {without("/ID/" + oldVulnerability + ".json"), oldVulnerability + ".json answered 404"},
		"no vulnerability of a later entry":     {without("/ID/" + newVulnerability + ".json"), newVulnerability + ".json answered 404"},
		"a later vulnerability that is no JSON": {with("/ID/"+newVulnerability+".json", "soon"), "malformed answer about " + newVulnerability},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			answers := newRecordedModules(t)
			test.change(answers)
			if _, _, err := captureModules(t, answers); err == nil || !strings.Contains(err.Error(), test.want) {
				t.Errorf("error = %v, want %q", err, test.want)
			}
		})
	}
}

func TestCaptureOfModulesWithoutAnUpdateAsksForNoScan(t *testing.T) {
	t.Parallel()

	answers := newRecordedModules(t)
	files := map[string]string{}
	for _, name := range []string{"go.mod", "go.sum"} {
		files[name] = string(readFile(t, filepath.Join(syntheticCases, retractedCase, "files", name)))
	}
	files["tools/go.mod"] = "module example.com/tools\n\ngo 1.24\n"
	patches := map[string]string{}
	for _, changed := range answers[comparisonOfHead].(object)["files"].(list) {
		patches[changed.(object)["filename"].(string)] = changed.(object)["patch"].(string)
	}
	before := maps.Clone(files)
	before["go.mod"] = strings.Replace(files["go.mod"], "v1.4.3", "v1.4.2", 1)
	answers.serve(t, before, files, patches)
	recorded, _, err := captureModules(t, answers)
	if err != nil {
		t.Fatal(err)
	}
	if hasGap(recorded, "no image scan") {
		t.Errorf("gaps = %q", recorded.Gaps)
	}
	rehearsal, err := replay.Rehearse(t.Context(), recorded, modulePolicy(t))
	if err != nil {
		t.Fatal(err)
	}
	if len(rehearsal.Snapshot.Updates) != 0 || slices.Contains(rehearsal.Codes(), policy.AdvisoriesUnscanned) {
		t.Errorf("updates = %+v, codes = %v", rehearsal.Snapshot.Updates, rehearsal.Codes())
	}
}

func TestCaptureAsksNobodyAboutPrivateModules(t *testing.T) {
	t.Parallel()

	answers := newRecordedModules(t)
	maps.DeleteFunc(answers, func(path string, _ any) bool { return strings.HasPrefix(path, quillProxy) || path == checksumLog })
	_, err := capture(t, answers, func(r *replay.CaptureRequest) {
		withModules(r)
		r.Policy = modulePolicy(t)
		r.PrivateModules = []string{"github.com/acme-example/*"}
	})
	if !errors.Is(err, replay.ErrCapture) || strings.Contains(err.Error(), "answered 404") || !strings.Contains(err.Error(), quill+"/@v/v1.4.2.mod is asked for and not there") {
		t.Errorf("error = %v", err)
	}
}

func TestCaptureOfModulesNeedsGitHubCom(t *testing.T) {
	t.Parallel()

	_, err := captureFrom(t, "https://github.example", newRecordedModules(t), func(r *replay.CaptureRequest) {
		withModules(r)
		r.Policy = modulePolicy(t)
	})
	if err == nil || !strings.Contains(err.Error(), "the path of "+quill+" says where its releases are only on github.com") {
		t.Errorf("error = %v", err)
	}
}

func TestCaptureWithoutARuleForModulesAsksNoGoService(t *testing.T) {
	t.Parallel()

	answers := newRecordedModules(t)
	maps.DeleteFunc(answers, func(path string, _ any) bool {
		return strings.HasPrefix(path, quillProxy) || strings.HasPrefix(path, "/index/") || path == checksumLog
	})
	var directory string
	if _, err := capture(t, answers, func(r *replay.CaptureRequest) { withModules(r); directory = r.Output }); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(directory, replay.GoName)); !os.IsNotExist(err) {
		t.Errorf("the case has answers of the Go services: %v", err)
	}
}
