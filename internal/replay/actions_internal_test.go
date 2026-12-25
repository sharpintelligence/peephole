package replay

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/controller"
	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/github"
)

const (
	recordedAction     = "acme-example/setup-kiln"
	recordedActionCase = "../../cases/synthetic/action-patch"
	recordedHead       = "b66891ada4708eb91d5a661eded6a9d80fbebe8e"
	recordedCommit     = "6cd5dc89dc7a22f2576c764b21c69a386fdbc206"
	unrecordedCommit   = "1234567890123456789012345678901234567890"
	recordedAnswers    = "actions/acme-example/setup-kiln/repository.yaml"
)

func recordedActions(t *testing.T) actionAnswers {
	t.Helper()
	recorded, err := Load(t.Context(), filepath.FromSlash(recordedActionCase))
	if err != nil {
		t.Fatal(err)
	}
	recorded.PrivateSources = []string{"acme-example/Hidden"}
	return actionAnswers{answers: newPlayback(recorded)}
}

// asked is every question production has about the repository of an action.
func asked(a actionAnswers, repository string) map[string]func(context.Context) error {
	return map[string]func(context.Context) error{
		"repository": func(ctx context.Context) error { _, err := a.Repository(ctx, repository); return err },
		"tag":        func(ctx context.Context) error { _, err := a.TagCommit(ctx, repository, "v2.3.1"); return err },
		"tags":       func(ctx context.Context) error { _, err := a.Tags(ctx, repository, "v2."); return err },
		"releases":   func(ctx context.Context) error { _, err := a.Releases(ctx, repository); return err },
		"release":    func(ctx context.Context) error { _, err := a.Release(ctx, repository, "v2.3.1"); return err },
		"branches":   func(ctx context.Context) error { _, err := a.Branches(ctx, repository, ""); return err },
		"contains": func(ctx context.Context) error {
			_, err := a.Contains(ctx, repository, recordedHead, recordedCommit)
			return err
		},
		"tree": func(ctx context.Context) error { _, err := a.Tree(ctx, repository, recordedCommit); return err },
		"blob": func(ctx context.Context) error {
			_, err := a.Blob(ctx, repository, blobOf("require('./install').run().catch(fail)\n"))
			return err
		},
	}
}

func TestEveryQuestionAboutARepositoryNeedsItsRecord(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		repository string
		want       error
		lacks      string
	}{
		"recorded":                 {recordedAction, nil, ""},
		"recorded, written larger": {"Acme-Example/Setup-Kiln", nil, ""},
		"not public":               {"acme-example/hidden", github.ErrNotFound, ""},
		"not recorded":             {"acme-example/other", errNotRecorded, "actions/acme-example/other/repository.yaml is asked for and not there, and private_sources does not name acme-example/other"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			answers := recordedActions(t)
			for question, ask := range asked(answers, test.repository) {
				err := ask(t.Context())
				if !errors.Is(err, test.want) || test.want != nil && errors.Is(err, errNotRecorded) != (test.lacks != "") {
					t.Errorf("%s: error = %v, want %v", question, err, test.want)
				}
			}
			if missing := strings.Join(answers.answers.missing, "; "); !strings.Contains(missing, test.lacks) || test.lacks == "" && missing != "" {
				t.Errorf("missing = %q, want %q", missing, test.lacks)
			}
			if used := answers.answers.used[recordedAnswers]; used != (test.want == nil) {
				t.Errorf("used = %t", used)
			}
		})
	}
}

// TestWhatARecordedRepositoryLeavesOutIsNotThereOrNotRecorded asks a recorded
// repository for what its record does not have. A tag, a release or a branch
// that is not listed is not there, as GitHub says of it. A commit, a file or
// the head of a branch that nothing records is a gap in the case.
func TestWhatARecordedRepositoryLeavesOutIsNotThereOrNotRecorded(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		ask   func(context.Context, actionAnswers) (any, error)
		want  error
		lacks string
	}{
		"tag": {func(ctx context.Context, a actionAnswers) (any, error) {
			return a.TagCommit(ctx, recordedAction, "v9.0.0")
		}, github.ErrNotFound, ""},
		"release": {func(ctx context.Context, a actionAnswers) (any, error) {
			return a.Release(ctx, recordedAction, "v9.0.0")
		}, github.ErrNotFound, ""},
		"tags of another line": {func(ctx context.Context, a actionAnswers) (any, error) { return a.Tags(ctx, recordedAction, "v9.") }, nil, ""},
		"branches of other name": {func(ctx context.Context, a actionAnswers) (any, error) {
			return a.Branches(ctx, recordedAction, "releases/")
		}, nil, ""},
		"commit not on a branch": {func(ctx context.Context, a actionAnswers) (any, error) {
			return a.Contains(ctx, recordedAction, recordedHead, unrecordedCommit)
		}, nil, ""},
		"head of no branch": {func(ctx context.Context, a actionAnswers) (any, error) {
			return a.Contains(ctx, recordedAction, unrecordedCommit, recordedCommit)
		}, errNotRecorded, recordedAnswers + " has no branch whose head is " + unrecordedCommit},
		"files of a commit": {func(ctx context.Context, a actionAnswers) (any, error) {
			return a.Tree(ctx, recordedAction, unrecordedCommit)
		}, errNotRecorded, "actions/acme-example/setup-kiln/commits/" + unrecordedCommit + " is asked for and not there"},
		"file of no commit": {func(ctx context.Context, a actionAnswers) (any, error) {
			return a.Blob(ctx, recordedAction, unrecordedCommit)
		}, errNotRecorded, "no recorded commit of actions/acme-example/setup-kiln has a file with the hash " + unrecordedCommit},
		"advisories of no kind": {func(ctx context.Context, a actionAnswers) (any, error) {
			return a.Advisories(ctx, "actions", "unreviewed")
		}, errNotRecorded, "actions/advisories/unreviewed.json is asked for and not there"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			answers := recordedActions(t)
			found, err := test.ask(t.Context(), answers)
			if !errors.Is(err, test.want) || errors.Is(err, github.ErrNotFound) && errors.Is(err, errNotRecorded) {
				t.Errorf("error = %v, want %v", err, test.want)
			}
			switch found := found.(type) {
			case []github.Tag:
				if len(found) != 0 {
					t.Errorf("tags = %v", found)
				}
			case []github.Branch:
				if len(found) != 0 {
					t.Errorf("branches = %v", found)
				}
			case bool:
				if found {
					t.Error("the commit counts as part of the branch")
				}
			}
			if missing := strings.Join(answers.answers.missing, "; "); missing != test.lacks {
				t.Errorf("missing = %q, want %q", missing, test.lacks)
			}
		})
	}
}

func TestNothingWasSeenBehindANameTheCaseDoesNotRecord(t *testing.T) {
	t.Parallel()

	answers := recordedActions(t).answers
	seen, err := answers.find(facts.Update{Datasource: facts.GitHubActions, Package: "acme-example/other", NewVersion: controller.RepositoryVersion, NewDigest: "9"})
	if err != nil || len(seen.Sightings) != 0 || len(answers.missing) != 0 {
		t.Errorf("seen = %+v, error = %v, missing = %v", seen, err, answers.missing)
	}
}
