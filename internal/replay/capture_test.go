package replay_test

import (
	"context"
	"crypto/sha1" //nolint:gosec // git names its objects this way
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/pypi"
	"github.com/sharpintelligence/peephole/internal/pypi/pypitest"
	"github.com/sharpintelligence/peephole/internal/replay"
	"github.com/sharpintelligence/peephole/internal/review"
	"github.com/sharpintelligence/peephole/internal/upstream"
)

const (
	firstCommit  = "1111111111111111111111111111111111111111"
	headCommit   = "2222222222222222222222222222222222222222"
	laterCommit  = "3333333333333333333333333333333333333333"
	baseTip      = "4444444444444444444444444444444444444444"
	mergeBase    = "5555555555555555555555555555555555555555"
	webFlow      = 19864447
	values       = "deploy/values.yaml"
	notes        = "docs/tool.md"
	oldTool      = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	newTool      = "sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"
	oldAnvil     = "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
	newAnvil     = "sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
	valuesBefore = "tool:\n  image: ghcr.io/acme-example/tool:v1.2.3@" + oldTool + "\nanvil:\n  image: docker.io/acmeexample/anvil:v2.0.0@" + oldAnvil + "\n"
	valuesAfter  = "tool:\n  image: ghcr.io/acme-example/tool:v1.2.4@" + newTool + "\nanvil:\n  image: docker.io/acmeexample/anvil:v2.0.1@" + newAnvil + "\n"
	valuesPatch  = "@@ -1,4 +1,4 @@\n tool:\n-  image: ghcr.io/acme-example/tool:v1.2.3@" + oldTool + "\n+  image: ghcr.io/acme-example/tool:v1.2.4@" + newTool +
		"\n anvil:\n-  image: docker.io/acmeexample/anvil:v2.0.0@" + oldAnvil + "\n+  image: docker.io/acmeexample/anvil:v2.0.1@" + newAnvil
	toolIndex     = "/v2/acme-example/tool/manifests/" + newTool
	toolManifest  = "/v2/acme-example/tool/manifests/v1.2.4"
	anvilManifest = "/v2/acmeexample/anvil/manifests/v2.0.1"
	anvilTag      = "/v2/namespaces/acmeexample/repositories/anvil/tags/v2.0.1"
	toolRelease   = "/repos/acme-example/tool/releases/tags/v1.2.4"
	toolReleases  = "/repos/acme-example/tool/releases"
)

type object = map[string]any

type list = []any

func bot() object { return object{"id": 4242, "login": "update-bot[bot]"} }

func blobName(content string) string {
	return fmt.Sprintf("%x", sha1.Sum([]byte(fmt.Sprintf("blob %d\x00%s", len(content), content)))) //nolint:gosec // git names its objects this way
}

// objectAt is what a tag of an upstream repository points to.
func objectAt(tag string) string { return blobName("tag " + tag) }

const notesText = "We use ghcr.io/acme-example/tool for everything.\n"

func tree(content string) object {
	return object{"tree": list{object{"path": "deploy", "type": "tree", "mode": "040000"}, object{"path": values, "type": "blob", "mode": "100644", "sha": blobName(content)}, object{"path": notes, "type": "blob", "mode": "100644", "sha": blobName(notesText)}}}
}

func blob(content string) object {
	return object{"encoding": "base64", "content": base64.StdEncoding.EncodeToString([]byte(content))}
}

func commit(sha string) object {
	return object{"sha": sha, "parents": list{object{"sha": mergeBase}}, "author": bot(), "committer": object{"id": webFlow}, "commit": object{"verification": object{"verified": true, "reason": "valid"}}}
}

func push(sha, action, at string) object {
	return object{"actor": bot(), "activity_type": action, "after": sha, "timestamp": at}
}

func release(source, tag, published, updated, body string) object {
	return object{"tag_name": tag, "immutable": true, "published_at": published, "updated_at": updated, "html_url": "https://github.com/" + source + "/releases/tag/" + tag, "body": body}
}

func checkRun(name, started, finished string) object {
	return object{"name": name, "status": "completed", "conclusion": "success", "started_at": started, "completed_at": finished, "app": object{"id": 15368}}
}

// recordedGitHub answers like GitHub does today, after the pull request was
// merged, renamed and followed by others.
type recordedGitHub map[string]any

func newRecordedGitHub(t *testing.T) recordedGitHub {
	t.Helper()
	branch := func(name, sha string) object {
		return object{"ref": name, "sha": sha, "repo": object{"full_name": "acme/shop", "default_branch": "main"}}
	}
	public := func(name string) object {
		return object{"private": false, "visibility": "public", "full_name": name}
	}
	return recordedGitHub{
		"/repos/acme/shop/pulls/7": object{
			"number": 7, "title": "A title from later", "state": "closed", "closed_at": "2026-05-05T12:00:00Z", "user": bot(), "commits": 2, "changed_files": 1,
			"head": branch("update/tool", laterCommit), "base": branch("main", baseTip),
		},
		"/repos/acme/shop/activity": list{
			push(laterCommit, "branch_creation", "2026-06-01T00:00:00Z"), push(strings.Repeat("0", 40), "branch_deletion", "2026-05-05T12:00:05Z"),
			push(laterCommit, "push", "2026-05-04T12:00:00Z"), push(headCommit, "force_push", "2026-05-02T12:00:00Z"), push(firstCommit, "branch_creation", "2026-05-01T12:00:00Z"),
			push(firstCommit, "push", "2026-04-01T12:00:00Z"),
		},
		"/repos/acme/shop/issues/7/events": list{
			object{"event": "renamed", "created_at": "2026-05-01T13:00:00Z", "rename": object{"from": "The first title"}},
			object{"event": "renamed", "created_at": "2026-05-06T13:00:00Z", "rename": object{"from": "Update tool to v1.2.4"}},
			object{"event": "renamed", "created_at": "2026-05-07T13:00:00Z", "rename": object{"from": "Another title"}},
			object{"event": "labeled", "created_at": "2026-05-07T13:00:00Z"},
		},
		"/repos/acme/shop/compare/" + baseTip + "..." + headCommit: object{
			"total_commits": 1, "merge_base_commit": object{"sha": mergeBase}, "commits": list{commit(headCommit)},
			"files": list{object{"filename": values, "status": "modified", "sha": blobName(valuesAfter), "patch": valuesPatch}},
		},
		"/repos/acme/shop/git/trees/" + mergeBase:                tree(valuesBefore),
		"/repos/acme/shop/git/trees/" + headCommit:               tree(valuesAfter),
		"/repos/acme/shop/git/blobs/" + blobName(valuesBefore):   blob(valuesBefore),
		"/repos/acme/shop/git/blobs/" + blobName(valuesAfter):    blob(valuesAfter),
		"/repos/acme/shop/git/blobs/" + blobName(notesText):      blob(notesText),
		"/repos/acme/shop/tarball/" + headCommit:                 pack(t, headCommit, map[string]string{values: valuesAfter, notes: notesText}),
		"/repos/acme/shop/commits/" + headCommit + "/check-runs": object{"total_count": 1, "check_runs": list{checkRun("test", "2026-05-02T12:01:00Z", "2026-05-02T12:05:00Z")}},
		"/repos/acme/shop/commits/" + headCommit + "/status":     object{"total_count": 0, "statuses": list{}},
		"/repos/acme/shop/actions/runs":                          object{"total_count": 0, "workflow_runs": list{}},
		"/repos/acme-example/tool":                               public("acme-example/tool"),
		"tags acme-example/tool":                                 "v1.2.2 v1.2.3 v1.2.4 v1.2.5 v1.2.4.1",
		toolReleases: list{
			release("acme-example/tool", "v1.2.5", "2026-05-10T00:00:00Z", "2026-05-10T00:00:00Z", "Fixes what v1.2.4 broke."),
			release("acme-example/tool", "v1.2.4.1", "2026-05-09T00:00:00Z", "2026-05-09T00:00:00Z", "An urgent fix."),
		},
		toolRelease:                                      release("acme-example/tool", "v1.2.4", "2026-04-20T00:00:00Z", "2026-04-20T00:10:00Z", "Two fixes."),
		"/repos/acme-example/anvil":                      public("acme-example/anvil"),
		"tags acme-example/anvil":                        "v2.0.0 v2.0.1",
		"/repos/acme-example/anvil/releases":             list{},
		"/repos/acme-example/anvil/releases/tags/v2.0.1": release("acme-example/anvil", "v2.0.1", "2026-04-21T00:00:00Z", "2026-04-21T00:00:00Z", "A patch."),
		toolManifest:                                     header(newTool),
		anvilManifest:                                    header(newAnvil),
		anvilTag:                                         object{"digest": newAnvil, "tag_last_pushed": "2026-04-21T00:00:00Z"},
	}
}

// moves makes the pull request change one other file, and nothing else.
func (r recordedGitHub) moves(t *testing.T, file, before, after string) {
	t.Helper()
	tree := func(content string) object {
		return object{"tree": list{object{"path": file, "type": "blob", "mode": "100644", "sha": blobName(content)}, object{"path": notes, "type": "blob", "mode": "100644", "sha": blobName(notesText)}}}
	}
	lines := func(sign, content string) string {
		return sign + strings.ReplaceAll(strings.TrimSuffix(content, "\n"), "\n", "\n"+sign)
	}
	patch := fmt.Sprintf("@@ -1,%d +1,%d @@\n%s\n%s", strings.Count(before, "\n"), strings.Count(after, "\n"), lines("-", before), lines("+", after))
	r["/repos/acme/shop/compare/"+baseTip+"..."+headCommit].(object)["files"] = list{object{"filename": file, "status": "modified", "sha": blobName(after), "patch": patch}}
	r["/repos/acme/shop/git/trees/"+mergeBase], r["/repos/acme/shop/git/trees/"+headCommit] = tree(before), tree(after)
	r["/repos/acme/shop/git/blobs/"+blobName(before)], r["/repos/acme/shop/git/blobs/"+blobName(after)] = blob(before), blob(after)
	r["/repos/acme/shop/tarball/"+headCommit] = pack(t, headCommit, map[string]string{file: after, notes: notesText})
}

// tagImage makes the registry serve an index for one platform under a tag and
// under its digest, which it returns.
func (r recordedGitHub) tagImage(tag, platformDigest string) string {
	index := `{"manifests":[{"digest":"` + platformDigest + `","platform":{"os":"linux","architecture":"amd64"}}]}`
	digest := fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(index)))
	r["/v2/acme-example/tool/manifests/"+tag], r["/v2/acme-example/tool/manifests/"+digest] = header(digest), index
	return digest
}

// header is the digest a registry answers with.
type header string

func (r recordedGitHub) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	if repository, prefix, isTags := strings.Cut(strings.TrimPrefix(request.URL.Path, "/repos/"), "/git/matching-refs/tags/"); isTags {
		references := list{}
		listed, _ := r["tags "+repository].(list)
		for _, reference := range listed {
			if strings.HasPrefix(reference.(object)["ref"].(string), "refs/tags/"+prefix) {
				references = append(references, reference)
			}
		}
		if listed != nil {
			_ = json.NewEncoder(writer).Encode(references)
			return
		}
		for tag := range strings.FieldsSeq(fmt.Sprint(r["tags "+repository])) {
			if strings.HasPrefix(tag, prefix) {
				references = append(references, object{"ref": "refs/tags/" + tag, "object": object{"sha": objectAt(tag)}})
			}
		}
		_ = json.NewEncoder(writer).Encode(references)
		return
	}
	if log, isLog := r[checksumLog].(http.Handler); isLog && (strings.HasPrefix(request.URL.Path, "/lookup/") || strings.HasPrefix(request.URL.Path, "/tile/")) {
		log.ServeHTTP(writer, request)
		return
	}
	address := request.URL.Path
	if strings.Contains(address, "/contents/") {
		address += "?ref=" + request.URL.Query().Get("ref")
	}
	answer, found := r[address]
	if kind := request.URL.Query().Get("type"); kind != "" {
		answer, found = r[advisoriesOf+kind]
	}
	if !found && strings.HasSuffix(request.URL.Path, "/tags/list") {
		answer, found = object{"tags": list{"v1.2.4", "v2.0.1"}}, true
	}
	if !found {
		writer.WriteHeader(http.StatusNotFound)
		return
	}
	if digest, isHeader := answer.(header); isHeader {
		writer.Header().Set("Docker-Content-Digest", string(digest))
		return
	}
	if text, isText := answer.(string); isText {
		_, _ = io.WriteString(writer, text)
		return
	}
	_ = json.NewEncoder(writer).Encode(answer)
}

// everywhere sends every request to one server, whatever its address.
type everywhere struct {
	server *httptest.Server
}

// besidePyPI answers for pypi.org from another place than for the rest.
type besidePyPI struct {
	packages, others http.RoundTripper
}

func (b besidePyPI) RoundTrip(request *http.Request) (*http.Response, error) {
	if request.URL.Host == pypi.Host {
		return b.packages.RoundTrip(request)
	}
	return b.others.RoundTrip(request)
}

func (e everywhere) RoundTrip(request *http.Request) (*http.Response, error) {
	target, err := url.Parse(e.server.URL)
	if err != nil {
		return nil, err
	}
	request = request.Clone(request.Context())
	request.URL.Scheme, request.URL.Host = target.Scheme, target.Host
	return e.server.Client().Transport.RoundTrip(request)
}

// scansOf writes a clean scan of both updates.
func scansOf(t *testing.T, databaseBuiltAt string) string {
	t.Helper()
	contents := object{"packages": list{object{"name": "deb:libc6", "version": "2.41"}}, "findings": list{}, "system": "debian 13"}
	var scans list
	for image, digests := range map[string][2]string{"ghcr.io/acme-example/tool": {oldTool, newTool}, "docker.io/acmeexample/anvil": {oldAnvil, newAnvil}} {
		scans = append(scans, object{
			"image": image, "old_digest": digests[0], "new_digest": digests[1], "platforms": list{"linux/amd64"}, "scanner": "invented", "database_built_at": databaseBuiltAt,
			"images": list{object{"platform": "linux/amd64", "old": contents, "new": contents, "programs": object{"gone": list{}}}},
		})
	}
	encoded, err := json.Marshal(scans)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "scans.json")
	write(t, path, string(encoded))
	return path
}

type staticToken string

func (s staticToken) Token(context.Context, string) (string, error) { return string(s), nil }

func capture(t *testing.T, answers recordedGitHub, change func(*replay.CaptureRequest)) (*replay.Case, error) {
	t.Helper()
	return captureFrom(t, "https://api.github.com", answers, change)
}

func captureFrom(t *testing.T, address string, answers recordedGitHub, change func(*replay.CaptureRequest)) (*replay.Case, error) {
	t.Helper()
	return captureWith(t, address, answers, pypitest.New(t).Client().Transport, change)
}

func captureWith(t *testing.T, address string, answers recordedGitHub, packages http.RoundTripper, change func(*replay.CaptureRequest)) (*replay.Case, error) {
	t.Helper()
	server := httptest.NewServer(answers)
	t.Cleanup(server.Close)
	client, err := github.New(github.Options{APIURL: address, Credentials: staticToken("secret"), HTTPClient: &http.Client{Transport: everywhere{server}}})
	if err != nil {
		t.Fatal(err)
	}
	request := replay.CaptureRequest{
		Repository: "acme/shop", Number: 7, Commit: headCommit, Policy: syntheticPolicy(t), Scans: scansOf(t, "2026-05-04T01:00:00Z"), Output: filepath.Join(t.TempDir(), "cases", "recorded"),
		Expect: replay.Expectation{
			Outcome: policy.Hold, CaughtBy: replay.ByReviewer, Why: "It was fixed later.",
			Objections: []replay.Objection{{Question: review.BreakingChanges, Answer: review.Yes, Sources: []string{notes}}},
		},
	}
	if change != nil {
		change(&request)
	}
	keys, _ := answers[checksumKeys].([]string)
	recorded, err := replay.Capture(t.Context(), replay.Origin{
		GitHub: client, HTTP: &http.Client{Transport: besidePyPI{packages, everywhere{server}}}, DockerHub: upstream.DockerHub, ChecksumKeys: keys, Now: func() time.Time { return time.Date(2026, 7, 1, 0, 0, 0, 0, time.UTC) },
	}, request)
	if _, statErr := os.Stat(request.Output); err != nil && statErr == nil {
		entries, _ := os.ReadDir(request.Output)
		if len(entries) > 0 && entries[0].Name() != "already-here" {
			t.Errorf("a failed capture leaves %v", entries)
		}
	}
	return recorded, err
}

func TestCaptureFromAnotherGitHubNeedsNamedSources(t *testing.T) {
	t.Parallel()

	const address = "https://github.example"
	if _, err := captureFrom(t, address, newRecordedGitHub(t), nil); !errors.Is(err, replay.ErrCapture) || !strings.Contains(err.Error(), "ghcr.io/acme-example/tool") || !strings.Contains(err.Error(), "release_sources") {
		t.Errorf("error = %v", err)
	}
	recorded, err := captureFrom(t, address, newRecordedGitHub(t), func(request *replay.CaptureRequest) {
		const anvil = "{image: docker.io/acmeexample/anvil, repository: acme-example/anvil}"
		request.Policy = policyWith(t, anvil, anvil+"\n  - {image: ghcr.io/acme-example/tool, repository: acme-example/tool}")
	})
	if err != nil || len(recorded.ReleaseNotes) != 2 {
		t.Errorf("recorded = %+v, %v", recorded, err)
	}
}

func TestCaptureRecordsWhatWasKnownThen(t *testing.T) {
	t.Parallel()

	recorded, err := capture(t, newRecordedGitHub(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	pull := recorded.PullRequest
	if pull.Title != "Update tool to v1.2.4" || pull.Base.SHA != mergeBase || pull.Head.SHA != headCommit {
		t.Errorf("pull request = %+v", pull)
	}
	if want := time.Date(2026, 5, 4, 11, 59, 59, 0, time.UTC); !recorded.AsOf.Equal(want) {
		t.Errorf("as_of = %s, want just before the next push", recorded.AsOf)
	}
	if len(recorded.Pushes) != 2 || recorded.Pushes[0].After != headCommit || recorded.Pushes[1].After != firstCommit || len(recorded.Checks) != 1 {
		t.Errorf("pushes = %+v, checks = %+v", recorded.Pushes, recorded.Checks)
	}
	var tags []string
	for _, note := range recorded.ReleaseNotes {
		tags = append(tags, note.Tag)
	}
	if !slices.Equal(tags, []string{"v2.0.1", "v1.2.4"}) || len(recorded.BareTags) != 0 {
		t.Errorf("notes = %v, gaps = %v, bare tags = %v", tags, recorded.Gaps, recorded.BareTags)
	}
	if want := []string{"the base branch has moved", "what peephole itself saw"}; len(recorded.Gaps) != len(want) || !strings.HasPrefix(recorded.Gaps[0], want[0]) || !strings.HasPrefix(recorded.Gaps[1], want[1]) {
		t.Errorf("gaps = %q", recorded.Gaps)
	}
	rehearsal, err := replay.Rehearse(t.Context(), recorded, syntheticPolicy(t))
	if err != nil {
		t.Fatal(err)
	}
	if codes := rehearsal.Codes(); !slices.Equal(codes, []policy.Code{policy.Soaking}) || !rehearsal.Offered {
		t.Errorf("reasons = %+v", rehearsal.Code.Reasons)
	}
	text := bundleText(t, rehearsal)
	for _, later := range []string{"A title from later", laterCommit, baseTip, "v1.2.5", "2026-06", "It was fixed later"} {
		if strings.Contains(text, later) {
			t.Errorf("the bundle holds %q", later)
		}
	}
	if !strings.Contains(text, "We use ghcr.io/acme-example/tool for everything.") || !strings.Contains(text, "Two fixes.") {
		t.Error("the bundle lacks the files or the notes")
	}
}

func TestCaptureSaysWhatItCannotKnow(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		change  func(recordedGitHub)
		request func(*replay.CaptureRequest)
		gap     string
		check   func(*replay.Case) bool
	}{
		"check that ran later": {
			func(r recordedGitHub) {
				r["/repos/acme/shop/commits/"+headCommit+"/check-runs"] = object{"total_count": 1, "check_runs": list{checkRun("test", "2026-05-09T00:00:00Z", "2026-05-09T00:01:00Z")}}
			}, nil, "the check test ran later", func(c *replay.Case) bool { return len(c.Checks) == 0 },
		},
		"check that finished later": {
			nil, func(r *replay.CaptureRequest) { r.At = time.Date(2026, 5, 2, 12, 3, 0, 0, time.UTC) },
			"the check test finished later", func(c *replay.Case) bool { return c.Checks[0].State == facts.CheckPending },
		},
		"failure that finished later": {
			func(r recordedGitHub) {
				failed := checkRun("test", "2026-05-02T12:00:00Z", "2026-05-02T12:05:00Z")
				failed["conclusion"], failed["output"] = "failure", object{"title": "A failure from later"}
				failed["app"] = object{"id": 15368, "slug": "acme-ci"}
				r["/repos/acme/shop/commits/"+headCommit+"/check-runs"] = object{"total_count": 1, "check_runs": list{failed}}
			}, func(r *replay.CaptureRequest) { r.At = time.Date(2026, 5, 2, 12, 3, 0, 0, time.UTC) },
			"the check test finished later", func(c *replay.Case) bool {
				return c.Checks[0] == replay.Check{Name: "test", AppID: 15368, State: facts.CheckPending}
			},
		},
		"failed status set by nobody known": {
			func(r recordedGitHub) {
				r["/repos/acme/shop/commits/"+headCommit+"/status"] = object{"total_count": 1, "statuses": list{object{"id": 7, "context": "artifacts", "state": "failure", "description": "Not updated", "created_at": "2026-05-02T12:01:00Z"}}}
			}, nil, "GitHub did not say who set the failed statuses", func(c *replay.Case) bool {
				return slices.Contains(c.Checks, replay.Check{Name: "artifacts", State: facts.CheckFailed, Explanation: "Not updated"})
			},
		},
		"base changed later": {
			func(r recordedGitHub) {
				r["/repos/acme/shop/issues/7/events"] = list{object{"event": "base_ref_changed", "created_at": "2026-05-06T13:00:00Z"}}
			}, nil, "the base branch changed later", func(c *replay.Case) bool { return c.PullRequest.Title == "A title from later" },
		},
		"nothing scanned": {
			nil, func(r *replay.CaptureRequest) { r.Scans = "" }, "no image scan", func(c *replay.Case) bool { return true },
		},
		"scanned today": {
			nil, func(r *replay.CaptureRequest) { r.Scans = scansOf(t, "2026-06-30T00:00:00Z") },
			"the scan of ghcr.io/acme-example/tool used vulnerability data from 2026-06-30", func(c *replay.Case) bool { return true },
		},
		"notes touched later": {
			func(r recordedGitHub) {
				r[toolRelease] = release("acme-example/tool", "v1.2.4", "2026-04-20T00:00:00Z", "2026-05-20T00:10:00Z", "Do not use this version.")
			}, nil, "the release notes v1.2.4 of acme-example/tool may have been touched later", func(c *replay.Case) bool { return len(c.ReleaseNotes) == 1 && len(c.BareTags) == 1 },
		},
		"published again later": {
			func(r recordedGitHub) {
				r[anvilTag] = object{"digest": newAnvil, "tag_last_pushed": "2026-06-21T00:00:00Z"}
			}, nil,
			"docker.io/acmeexample/anvil v2.0.1 was pushed again later", func(c *replay.Case) bool { return c.Releases[0].PublishedAt == nil },
		},
		"tag moved": {
			func(r recordedGitHub) { r[toolManifest], r[toolIndex] = header(oldAnvil), "{}" }, nil,
			"ghcr.io/acme-example/tool v1.2.4 serves something else today", func(c *replay.Case) bool {
				return c.Releases[1].Serves == oldAnvil && len(c.Releases[1].Sightings) == 0
			},
		},
		"pinned image gone": {
			func(r recordedGitHub) { r[toolManifest] = header(oldAnvil) }, nil,
			"ghcr.io/acme-example/tool v1.2.4: the pinned content can no longer be pulled from the registry today", func(c *replay.Case) bool { return c.Releases[1].Gone == "" },
		},
		"notes of unknown age": {
			func(r recordedGitHub) { delete(r[toolRelease].(object), "updated_at") }, nil, "the release notes v1.2.4 of acme-example/tool may have been touched later", func(c *replay.Case) bool { return len(c.BareTags) == 1 },
		},
		"source on a Forgejo host": {
			func(r recordedGitHub) {
				for address := range r {
					if strings.Contains(address, "acme-example/anvil") {
						delete(r, address)
					}
				}
			}, func(r *replay.CaptureRequest) {
				r.Policy = policyWith(t, "{image: docker.io/acmeexample/anvil, repository: acme-example/anvil}", "{image: docker.io/acmeexample/anvil, repository: acme-example/anvil, forgejo: git.example.org}")
			}, "the releases of git.example.org/acme-example/anvil are on a Forgejo host", func(c *replay.Case) bool {
				return len(c.ReleaseNotes) == 1 && c.ReleaseNotes[0].Repository == "acme-example/tool" && len(c.BareTags) == 0 && len(c.PrivateSources) == 0
			},
		},
		"description": {
			func(r recordedGitHub) { r["/repos/acme/shop/pulls/7"].(object)["body"] = "Fixed in the next commit." }, nil, "the description is left out", func(c *replay.Case) bool { return c.PullRequest.Description == "" },
		},
		"newer release today": {
			func(r recordedGitHub) {
				r["/v2/acme-example/tool/tags/list"] = object{"tags": list{"v1.2.5", "v1.2.4"}}
			}, nil,
			"the registry has v1.2.5 today, which is newer than ghcr.io/acme-example/tool v1.2.4", func(c *replay.Case) bool {
				return len(c.Releases[1].Tags) == 0 && c.Releases[1].TagsUnlisted == ""
			},
		},
		"release of two numbers apart from its patch releases": {
			func(r recordedGitHub) {
				digest := r.tagImage("3.10", oldTool)
				r.tagImage("3.10.2", oldAnvil)
				r["/v2/acme-example/tool/tags/list"] = object{"tags": list{"3.9", "3.10", "3.10.2"}}
				r.moves(t, values, "image: ghcr.io/acme-example/tool:3.9@"+oldTool+"\n", "image: ghcr.io/acme-example/tool:3.10@"+digest+"\n")
			}, func(r *replay.CaptureRequest) { r.Scans = "" },
			"ghcr.io/acme-example/tool 3.10 does not serve the content of 3.10.2 today", func(c *replay.Case) bool {
				return len(c.Releases) == 1 && c.Releases[0].ApartFrom == "" && len(c.Releases[0].Tags) == 0 && c.Releases[0].TagsUnlisted == ""
			},
		},
		"tag gone": {
			func(r recordedGitHub) { delete(r, toolManifest) }, nil,
			"the registry does not have ghcr.io/acme-example/tool v1.2.4 today", func(c *replay.Case) bool { return c.Releases[1].Availability == facts.Missing },
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			answers := newRecordedGitHub(t)
			if test.change != nil {
				test.change(answers)
			}
			recorded, err := capture(t, answers, test.request)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.ContainsFunc(recorded.Gaps, func(gap string) bool { return strings.HasPrefix(gap, test.gap) }) || !test.check(recorded) {
				t.Errorf("gaps = %q, releases = %+v, checks = %+v", recorded.Gaps, recorded.Releases, recorded.Checks)
			}
		})
	}
}

func TestCaptureUndoesBeingADraft(t *testing.T) {
	t.Parallel()

	for name, then := range map[string]bool{"ready_for_review": true, "convert_to_draft": false} {
		answers := newRecordedGitHub(t)
		answers["/repos/acme/shop/pulls/7"].(object)["draft"] = !then
		answers["/repos/acme/shop/issues/7/events"] = list{object{"event": name, "created_at": "2026-05-06T00:00:00Z"}, object{"event": "ready_for_review", "created_at": "2026-05-07T00:00:00Z"}}
		if recorded, err := capture(t, answers, nil); err != nil || recorded.PullRequest.Draft != then {
			t.Errorf("%s: error = %v", name, err)
		}
	}
}

func TestParseObjection(t *testing.T) {
	t.Parallel()

	objection, err := replay.ParseObjection("companion_pins=yes@a.yaml:3,https://x.example/n")
	if err != nil || objection.Question != review.CompanionPins || objection.Answer != review.Yes || len(objection.Sources) != 2 {
		t.Errorf("objection = %+v, %v", objection, err)
	}
	for _, text := range []string{"", "companion_pins", "companion_pins=yes"} {
		if _, err := replay.ParseObjection(text); err == nil {
			t.Errorf("%q is accepted", text)
		}
	}
}

func TestCaptureKeepsWhatUpstreamLacks(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		change func(recordedGitHub)
		check  func(*replay.Case) bool
	}{
		"private source": {func(r recordedGitHub) {
			r["/repos/acme-example/tool"] = object{"private": true, "visibility": "private"}
		}, func(c *replay.Case) bool {
			return slices.Equal(c.PrivateSources, []string{"acme-example/tool"})
		}},
		"no source": {func(r recordedGitHub) { delete(r, "/repos/acme-example/tool") }, func(c *replay.Case) bool {
			return slices.Equal(c.PrivateSources, []string{"acme-example/tool"})
		}},
		"too many releases": {func(r recordedGitHub) {
			r["tags acme-example/tool"] = "v1.2.3 v1.2.4 v1.2.3.1 v1.2.3.2 v1.2.3.3 v1.2.3.4 v1.2.3.5 v1.2.3.6 v1.2.3.7 v1.2.3.8 v1.2.3.9 v1.2.3.10 v1.2.3.11 v1.2.3.12"
		}, func(c *replay.Case) bool { return len(c.BareTags) == 14 }},
		"diff too large": {func(r recordedGitHub) {
			delete(r["/repos/acme/shop/compare/"+baseTip+"..."+headCommit].(object)["files"].(list)[0].(object), "patch")
		}, func(c *replay.Case) bool { return len(c.ReleaseNotes) == 2 }},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			answers := newRecordedGitHub(t)
			test.change(answers)
			recorded, err := capture(t, answers, nil)
			if err != nil {
				t.Fatal(err)
			}
			if !test.check(recorded) {
				t.Errorf("notes %d, bare tags %v, private %v", len(recorded.ReleaseNotes), recorded.BareTags, recorded.PrivateSources)
			}
			rehearsal, err := replay.Rehearse(t.Context(), recorded, syntheticPolicy(t))
			if err != nil || rehearsal.Offered || !slices.Contains(rehearsal.Codes(), policy.ReviewImpossible) {
				t.Errorf("error = %v, codes = %v", err, rehearsal.Codes())
			}
		})
	}
}

func TestCaptureRecordsTheNameOfARenamedSource(t *testing.T) {
	t.Parallel()

	answers := newRecordedGitHub(t)
	answers["/repos/acme-example/tool"].(object)["full_name"] = "acme-example/new-tool"
	answers["/repos/acme-example/anvil"].(object)["full_name"] = "Acme-Example/Anvil"
	recorded, err := capture(t, answers, nil)
	if err != nil {
		t.Fatal(err)
	}
	if want := map[string]string{"acme-example/tool": "acme-example/new-tool"}; !maps.Equal(recorded.RenamedSources, want) || len(recorded.PrivateSources) != 0 {
		t.Errorf("renamed %v, private %v, want %v", recorded.RenamedSources, recorded.PrivateSources, want)
	}
}

func TestCaptureRefusesWhatItCannotRecordFaithfully(t *testing.T) {
	t.Parallel()

	without := func(path string) func(recordedGitHub) { return func(r recordedGitHub) { delete(r, path) } }
	for name, test := range map[string]struct {
		change  func(recordedGitHub)
		request func(*replay.CaptureRequest)
		want    string
	}{
		"no such pull request": {without("/repos/acme/shop/pulls/7"), nil, "read pull request"},
		"from a fork": {func(r recordedGitHub) {
			r["/repos/acme/shop/pulls/7"].(object)["head"].(object)["repo"].(object)["full_name"] = "stranger/shop"
		}, nil, "another repository"},
		"no history":             {without("/repos/acme/shop/activity"), nil, "branch activity"},
		"unknown commit":         {nil, func(r *replay.CaptureRequest) { r.Commit = strings.Repeat("a", 40) }, "no record of a push"},
		"another commit by then": {nil, func(r *replay.CaptureRequest) { r.At = time.Date(2026, 5, 5, 0, 0, 0, 0, time.UTC) }, "was at another commit"},
		"after it was closed":    {nil, func(r *replay.CaptureRequest) { r.At = time.Date(2026, 5, 6, 0, 0, 0, 0, time.UTC) }, "closed already"},
		"branch without a start": {func(r recordedGitHub) {
			r["/repos/acme/shop/activity"] = list{push(headCommit, "push", "2026-05-02T12:00:00Z")}
		}, nil, "creation of its branch"},
		"no events":     {without("/repos/acme/shop/issues/7/events"), nil, "list events"},
		"no comparison": {without("/repos/acme/shop/compare/" + baseTip + "..." + headCommit), nil, "compare commits"},
		"a merge on the branch": {func(r recordedGitHub) {
			comparison := r["/repos/acme/shop/compare/"+baseTip+"..."+headCommit].(object)
			comparison["commits"].(list)[0].(object)["parents"] = list{object{"sha": mergeBase}, object{"sha": baseTip}}
		}, nil, "contains a merge"},
		"a workflow under a rule for tools, before anything is downloaded": {func(r recordedGitHub) {
			r["/repos/acme/shop/compare/"+baseTip+"..."+headCommit].(object)["files"].(list)[0].(object)["filename"] = ".github/workflows/ci.yml"
			delete(r, "/repos/acme/shop/tarball/"+headCommit)
		}, func(r *replay.CaptureRequest) { r.Policy = policyWith(t, "[docker]", "[docker, github-releases]") }, "it changes a workflow, whose tool versions the policy allows and capture does not record"},
		"files of mise under a rule for tools, before anything is downloaded": {func(r recordedGitHub) {
			r["/repos/acme/shop/compare/"+baseTip+"..."+headCommit].(object)["files"].(list)[0].(object)["filename"] = "tools/mise.lock"
			delete(r, "/repos/acme/shop/tarball/"+headCommit)
		}, func(r *replay.CaptureRequest) { r.Policy = policyWith(t, "[docker]", "[docker, github-releases]") }, "it changes mise.toml or mise.lock, whose tool versions the policy allows and capture does not record; write the case by hand"},
		"a Dockerfile under a rule for tools, before anything is downloaded": {func(r recordedGitHub) {
			r["/repos/acme/shop/compare/"+baseTip+"..."+headCommit].(object)["files"].(list)[0].(object)["filename"] = "build/Dockerfile"
			delete(r, "/repos/acme/shop/tarball/"+headCommit)
		}, func(r *replay.CaptureRequest) { r.Policy = policyWith(t, "[docker]", "[docker, github-releases]") }, "it changes a Dockerfile, whose tool versions the policy allows and capture does not record; write the case by hand"},
		"no files":  {without("/repos/acme/shop/tarball/" + headCommit), nil, "download files"},
		"no checks": {without("/repos/acme/shop/commits/" + headCommit + "/check-runs"), nil, "check runs"},
		"other commit": {func(r recordedGitHub) {
			r["/repos/acme/shop/tarball/"+headCommit] = pack(t, laterCommit, map[string]string{values: valuesAfter})
		}, nil, "archive is of commit " + laterCommit},
		"files from later": {func(r recordedGitHub) {
			r["/repos/acme/shop/tarball/"+headCommit] = pack(t, "", map[string]string{values: strings.ReplaceAll(valuesAfter, "v1.2.4", "v1.2.5")})
		}, nil, "not what the diff says"},
		"registry broken": {func(r recordedGitHub) { r[anvilTag] = "no JSON" }, nil, "malformed answer"},
		"releases broken": {func(r recordedGitHub) { r[toolReleases] = "no JSON" }, nil, "list releases"},
		"release broken":  {func(r recordedGitHub) { r[toolRelease] = "no JSON" }, nil, "read release"},
		"release without a date": {func(r recordedGitHub) {
			r[toolRelease] = object{"tag_name": "v1.2.4", "updated_at": "2026-04-20T00:00:00Z"}
		}, nil, "has no date"},
		"no tree":       {without("/repos/acme/shop/git/trees/" + mergeBase), nil, "list files"},
		"no blob":       {without("/repos/acme/shop/git/blobs/" + blobName(valuesAfter)), nil, "read file"},
		"no such scans": {nil, func(r *replay.CaptureRequest) { r.Scans = t.TempDir() }, "is a directory"},
		"odd change": {func(r recordedGitHub) {
			r["/repos/acme/shop/compare/"+baseTip+"..."+headCommit].(object)["files"].(list)[0].(object)["status"] = "changed"
		}, nil, "cannot be recorded"},
		"directory exists": {nil, func(r *replay.CaptureRequest) { _ = os.MkdirAll(filepath.Join(r.Output, "already-here"), ownerMode) }, "file exists"},
		"directory below a file": {nil, func(r *replay.CaptureRequest) {
			_ = os.WriteFile(filepath.Dir(filepath.Dir(r.Output))+"/file", nil, fileMode)
			r.Output = filepath.Dir(filepath.Dir(r.Output)) + "/file/case"
		}, "not a directory"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			answers := newRecordedGitHub(t)
			if test.change != nil {
				test.change(answers)
			}
			if _, err := capture(t, answers, test.request); err == nil || !strings.Contains(err.Error(), test.want) {
				t.Errorf("error = %v, want %q", err, test.want)
			}
		})
	}
}

func TestARequestMustBeComplete(t *testing.T) {
	t.Parallel()

	complete := replay.CaptureRequest{Repository: "acme/shop", Number: 7, Output: "x", Expect: replay.Expectation{Outcome: policy.Merge, Why: "routine"}}
	if !complete.Complete() {
		t.Error("a complete request is refused")
	}
	caughtByCode := complete
	caughtByCode.Expect = replay.Expectation{
		Outcome: policy.NeedsPerson, CaughtBy: replay.ByCode, Reasons: []policy.Code{policy.PinLeftBehind}, Why: "A pin stayed.",
		Objections: []replay.Objection{{Question: review.CompanionPins, Answer: review.Yes, Sources: []string{"deploy/backup.yaml:17"}}},
	}
	if !caughtByCode.Complete() {
		t.Error("what a reviewer would have to find where code catches it is refused")
	}
	if caughtByCode.Expect.Reasons = nil; caughtByCode.Complete() {
		t.Error("what code has to catch is accepted without a reason")
	}
	for name, change := range map[string]func(*replay.CaptureRequest){
		"repository": func(r *replay.CaptureRequest) { r.Repository = "shop" }, "number": func(r *replay.CaptureRequest) { r.Number = 0 },
		"output": func(r *replay.CaptureRequest) { r.Output = "" }, "why": func(r *replay.CaptureRequest) { r.Expect.Why = "" },
		"commit": func(r *replay.CaptureRequest) { r.Commit = "abc" }, "outcome": func(r *replay.CaptureRequest) { r.Expect.Outcome = policy.Hold },
	} {
		request := complete
		if change(&request); request.Complete() {
			t.Errorf("a request without a usable %s is accepted", name)
		}
	}
}
