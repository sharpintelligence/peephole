package replay_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/replay"
	"github.com/sharpintelligence/peephole/internal/upstream"
)

const (
	firstCommit  = "1111111111111111111111111111111111111111"
	headCommit   = "2222222222222222222222222222222222222222"
	laterCommit  = "3333333333333333333333333333333333333333"
	baseTip      = "4444444444444444444444444444444444444444"
	mergeBase    = "5555555555555555555555555555555555555555"
	toolCommit   = "6666666666666666666666666666666666666666"
	oldTool      = "7777777777777777777777777777777777777777"
	webFlow      = 19864447
	steps        = "ci/steps.yaml"
	stepsContent = "steps:\n  - uses: acme-example/tool@" + toolCommit + " # v1.2.4\n  - run: echo ready\n"
	stepsPatch   = "@@ -1,3 +1,3 @@\n steps:\n-  - uses: acme-example/tool@" + oldTool + " # v1.2.3\n+  - uses: acme-example/tool@" + toolCommit + " # v1.2.4\n   - run: echo ready"
	makeContent  = "# renovate: datasource=npm depName=left-tool\nLEFT_TOOL := 2.0.1\n"
	makePatch    = "@@ -1,2 +1,2 @@\n # renovate: datasource=npm depName=left-tool\n-LEFT_TOOL := 2.0.0\n+LEFT_TOOL := 2.0.1"
)

type object = map[string]any

type list = []any

func bot() object { return object{"id": 4242, "login": "update-bot[bot]"} }

func commit(sha string) object {
	return object{"sha": sha, "author": bot(), "committer": object{"id": webFlow}, "commit": object{"verification": object{"verified": true, "reason": "valid"}}}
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
	public := object{"private": false, "visibility": "public"}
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
			"files": list{
				object{"filename": "Makefile", "status": "modified", "additions": 1, "deletions": 1, "patch": makePatch},
				object{"filename": steps, "status": "modified", "additions": 1, "deletions": 1, "patch": stepsPatch},
			},
		},
		"/repos/acme/shop/tarball/" + headCommit:                 pack(t, headCommit, map[string]string{steps: stepsContent, "Makefile": makeContent, "docs/tool.md": "We use acme-example/tool 1.2.3.\n"}),
		"/repos/acme/shop/commits/" + headCommit + "/check-runs": object{"total_count": 1, "check_runs": list{checkRun("test", "2026-05-02T12:01:00Z", "2026-05-02T12:05:00Z")}},
		"/repos/acme/shop/commits/" + headCommit + "/status":     object{"total_count": 0, "statuses": list{}},
		"/repos/acme/shop/actions/runs":                          object{"total_count": 0, "workflow_runs": list{}},
		"/repos/acme-example/tool":                               public,
		"/repos/acme-example/tool/releases": list{
			release("acme-example/tool", "v1.2.5", "2026-05-10T00:00:00Z", "2026-05-10T00:00:00Z", "Fixes what v1.2.4 broke."),
			release("acme-example/tool", "v1.2.4", "2026-04-20T00:00:00Z", "2026-04-20T00:10:00Z", "Two fixes."),
			release("acme-example/tool", "v1.2.3", "2026-03-20T00:00:00Z", "2026-03-20T00:10:00Z", "The old one."),
			release("acme-example/tool", "v1.2.2", "2026-03-01T00:00:00Z", "2026-03-01T00:10:00Z", "Older."),
		},
		"/repos/acme-example/tool/releases/tags/v1.2.4": release("acme-example/tool", "v1.2.4", "2026-04-20T00:00:00Z", "2026-04-20T00:10:00Z", "Two fixes."),
		"/repos/acme-example/tool/git/ref/tags/v1.2.4":  object{"object": object{"sha": toolCommit, "type": "commit"}},
		"/repos/acme-example/left-tool":                 public,
		"/repos/acme-example/left-tool/releases":        list{release("acme-example/left-tool", "v2.0.1", "2026-04-21T00:00:00Z", "2026-04-21T00:00:00Z", "Patch.")},
		"/left-tool":                                    object{"time": object{"2.0.1": "2026-04-21T00:00:00Z"}, "versions": object{"2.0.1": object{"dist": object{}}}},
		"/left-tool/latest":                             object{"repository": "https://github.com/acme-example/left-tool"},
	}
}

func (r recordedGitHub) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	answer, found := r[request.URL.Path]
	if !found {
		writer.WriteHeader(http.StatusNotFound)
		return
	}
	if text, isText := answer.(string); isText {
		_, _ = io.WriteString(writer, text)
		return
	}
	_ = json.NewEncoder(writer).Encode(answer)
}

type staticToken string

func (s staticToken) Token(context.Context, string) (string, error) { return string(s), nil }

func capture(t *testing.T, answers recordedGitHub, change func(*replay.CaptureRequest)) (*replay.Case, error) {
	t.Helper()
	server := httptest.NewServer(answers)
	t.Cleanup(server.Close)
	client, err := github.New(github.Options{APIURL: server.URL, Credentials: staticToken("secret")})
	if err != nil {
		t.Fatal(err)
	}
	request := replay.CaptureRequest{
		Repository: "acme/shop", Number: 7, Commit: headCommit, AssumeNoAdvisories: true, Output: filepath.Join(t.TempDir(), "cases", "recorded"),
		Expect: replay.Expectation{Outcome: policy.Hold, CaughtBy: replay.ByReviewer, Why: "It was fixed later."},
	}
	if change != nil {
		change(&request)
	}
	recorded, err := replay.Capture(t.Context(), replay.Origin{
		GitHub: client, HTTP: server.Client(), Endpoints: upstream.Endpoints{NPM: server.URL}, Now: func() time.Time { return time.Date(2026, 7, 1, 0, 0, 0, 0, time.UTC) },
	}, request)
	if _, statErr := os.Stat(request.Output); err != nil && statErr == nil {
		entries, _ := os.ReadDir(request.Output)
		if len(entries) > 0 && entries[0].Name() != "already-here" {
			t.Errorf("a failed capture leaves %v", entries)
		}
	}
	return recorded, err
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
	if !slices.Equal(tags, []string{"v1.2.4", "v1.2.3", "v2.0.1"}) || len(recorded.Gaps) != 0 || len(recorded.Sources) != 1 {
		t.Errorf("notes = %v, gaps = %v, sources = %v", tags, recorded.Gaps, recorded.Sources)
	}
	rehearsal, err := replay.Rehearse(t.Context(), recorded, syntheticPolicy(t))
	if err != nil {
		t.Fatal(err)
	}
	text := bundleText(t, rehearsal)
	for _, later := range []string{"A title from later", laterCommit, baseTip, "v1.2.5", "2026-06", "It was fixed later"} {
		if strings.Contains(text, later) {
			t.Errorf("the bundle holds %q", later)
		}
	}
	if !strings.Contains(text, "We use acme-example/tool 1.2.3.") || !strings.Contains(text, "Two fixes.") {
		t.Error("the bundle lacks the files or the notes")
	}
}

func TestCaptureSaysWhatItCannotKnow(t *testing.T) {
	t.Parallel()

	const day = "2026-05-03T"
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
		"base changed later": {
			func(r recordedGitHub) {
				r["/repos/acme/shop/issues/7/events"] = list{object{"event": "base_ref_changed", "created_at": "2026-05-06T13:00:00Z"}}
			}, nil, "the base branch changed later", func(c *replay.Case) bool { return c.PullRequest.Title == "A title from later" },
		},
		"nothing scanned": {
			nil, func(r *replay.CaptureRequest) { r.AssumeNoAdvisories = false }, "no advisory scan", func(c *replay.Case) bool { return c.Advisories == nil },
		},
		"notes touched later": {
			func(r recordedGitHub) {
				r["/repos/acme-example/tool/releases"] = list{release("acme-example/tool", "v1.2.4", "2026-04-20T00:00:00Z", "2026-05-20T00:10:00Z", "Do not use this version.")}
				r["/repos/acme-example/tool/releases/tags/v1.2.4"] = release("acme-example/tool", "v1.2.4", "2026-04-20T00:00:00Z", "2026-05-20T00:10:00Z", "Do not use this version.")
			}, nil, "the release notes v1.2.4 of acme-example/tool were touched later", func(c *replay.Case) bool { return len(c.ReleaseNotes) == 1 },
		},
		"withdrawn today": {
			func(r recordedGitHub) {
				r["/left-tool"] = object{"time": object{"2.0.1": "2026-04-21T00:00:00Z"}, "versions": object{"2.0.1": object{"deprecated": "broken", "dist": object{}}}}
			}, nil, "left-tool 2.0.1 is withdrawn today", func(c *replay.Case) bool { return c.Releases[1].Withdrawn == "" },
		},
		"superseded after the moment": {
			func(r recordedGitHub) {
				r["/left-tool"] = object{"time": object{"2.0.1": day + "10:00:00Z", "2.0.2": "2026-05-05T10:00:00Z"}, "versions": object{"2.0.1": object{"dist": object{}}, "2.0.2": object{"dist": object{}}}}
			}, nil, "2.0.2 followed left-tool 2.0.1, but only later", func(c *replay.Case) bool { return c.Releases[1].SupersededBy == "" },
		},
		"published again later": {
			func(r recordedGitHub) {
				r["/left-tool"] = object{"time": object{"2.0.1": "2026-06-21T00:00:00Z"}, "versions": object{"2.0.1": object{"dist": object{}}}}
			}, nil, "left-tool 2.0.1 was published again later", func(c *replay.Case) bool { return c.Releases[1].PublishedAt == nil },
		},
		"tag moved": {
			func(r recordedGitHub) {
				r["/repos/acme-example/tool/git/ref/tags/v1.2.4"] = object{"object": object{"sha": laterCommit, "type": "commit"}}
			}, nil, "what the registry serves for acme-example/tool v1.2.4 today is not", func(c *replay.Case) bool { return c.Releases[0].Content == facts.ContentDiffers },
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

func TestCaptureKeepsASuccessorThatWasThere(t *testing.T) {
	t.Parallel()

	answers := newRecordedGitHub(t)
	answers["/left-tool"] = object{"time": object{"2.0.1": "2026-04-21T00:00:00Z", "2.0.2": "2026-04-22T00:00:00Z"}, "versions": object{"2.0.1": object{"dist": object{}}, "2.0.2": object{"dist": object{}}}}
	recorded, err := capture(t, answers, nil)
	if err != nil {
		t.Fatal(err)
	}
	if recorded.Releases[1].SupersededBy != "2.0.2" || len(recorded.Gaps) != 0 {
		t.Errorf("releases = %+v, gaps = %v", recorded.Releases, recorded.Gaps)
	}
}

func TestCaptureRemembersThatTheListOfReleasesWasCut(t *testing.T) {
	t.Parallel()

	answers := newRecordedGitHub(t)
	published := list{}
	for patch := range 120 {
		published = append(published, release("acme-example/tool", fmt.Sprintf("v1.2.4-build%d", patch), "2026-04-20T00:00:00Z", "2026-04-20T00:10:00Z", "Again."))
	}
	answers["/repos/acme-example/tool/releases"] = published
	recorded, err := capture(t, answers, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(recorded.CutReleaseLists, []string{"acme-example/tool"}) {
		t.Errorf("cut lists = %v", recorded.CutReleaseLists)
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
		"no files":      {without("/repos/acme/shop/tarball/" + headCommit), nil, "download files"},
		"no checks":     {without("/repos/acme/shop/commits/" + headCommit + "/check-runs"), nil, "check runs"},
		"other commit": {func(r recordedGitHub) {
			r["/repos/acme/shop/tarball/"+headCommit] = pack(t, laterCommit, map[string]string{steps: stepsContent, "Makefile": makeContent})
		}, nil, "archive is of commit " + laterCommit},
		"files from later": {func(r recordedGitHub) {
			r["/repos/acme/shop/tarball/"+headCommit] = pack(t, "", map[string]string{steps: strings.ReplaceAll(stepsContent, "v1.2.4", "v1.2.5"), "Makefile": makeContent})
		}, nil, "not what the diff says"},
		"registry broken":          {func(r recordedGitHub) { r["/left-tool"] = "no JSON" }, nil, "malformed answer"},
		"registry of notes broken": {func(r recordedGitHub) { r["/repos/acme-example/left-tool/releases"] = "no JSON" }, nil, "list releases"},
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
