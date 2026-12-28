package controller_test

import (
	"archive/tar"
	"bytes"
	"cmp"
	"compress/gzip"
	"context"
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/controller"
	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/material"
	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/store"
)

const (
	mergedInto      = "base"
	publisherNumber = 7
)

// publishers is GitHub as the desk reads it: a repository without files, and
// the releases and changelog files of other repositories by "owner/name@tag". A
// repository without a number of its own has publisherNumber.
type publishers struct {
	numbers  owners
	releases map[string]string
	files    map[string]string
	objects  map[string]string
	gone     bool
	asked    []string
}

func (p *publishers) Compare(context.Context, string, string, string) (github.Comparison, error) {
	return github.Comparison{MergeBase: mergedInto, Linear: true, Commits: make([]facts.Commit, 1)}, nil
}

func (p *publishers) Archive(context.Context, string, string) ([]byte, error) {
	var packed bytes.Buffer
	compressed := gzip.NewWriter(&packed)
	err := errors.Join(tar.NewWriter(compressed).Close(), compressed.Close())
	return packed.Bytes(), err
}

func (p *publishers) BranchHead(context.Context, string, string) (string, error) {
	return mergedInto, nil
}

func (p *publishers) Tree(context.Context, string, string) ([]github.TreeEntry, error) {
	return nil, nil
}

func (p *publishers) Blob(context.Context, string, string) ([]byte, error) {
	return nil, github.ErrNotFound
}

func (p *publishers) Repository(_ context.Context, _, name string) (github.Repository, error) {
	p.asked = append(p.asked, name)
	if p.gone {
		return github.Repository{}, github.ErrNotFound
	}
	return github.Repository{ID: cmp.Or(p.numbers[name], int64(publisherNumber)), FullName: name, Public: true}, nil
}

func (p *publishers) Tags(_ context.Context, _, upstream, prefix string) ([]github.Tag, error) {
	if p.gone {
		return nil, github.ErrNotFound
	}
	var tags []github.Tag
	for _, name := range slices.Concat(slices.Collect(maps.Keys(p.releases)), slices.Collect(maps.Keys(p.files))) {
		if tag, found := strings.CutPrefix(name, upstream+"@"); found && strings.HasPrefix(tag, prefix) {
			tags = append(tags, github.Tag{Name: tag, Object: cmp.Or(p.objects[name], tag)})
		}
	}
	return tags, nil
}

func (p *publishers) File(_ context.Context, _, upstream, object, _ string) (github.File, error) {
	content, found := p.files[upstream+"@"+object]
	if !found {
		return github.File{}, github.ErrNotFound
	}
	return github.File{Content: []byte(content)}, nil
}

func (p *publishers) Release(_ context.Context, _, upstream, tag string) (github.Release, error) {
	body, found := p.releases[upstream+"@"+tag]
	if !found {
		return github.Release{}, github.ErrNotFound
	}
	return github.Release{Tag: tag, Body: body}, nil
}

// TestAModuleIsOfferedForReviewWhenItsNotesAreComplete runs the controller
// with the desk that collects what a reviewer reads.
func TestAModuleIsOfferedForReviewWhenItsNotesAreComplete(t *testing.T) {
	t.Parallel()

	const sources = "\nmodule_sources: [{module: go.example.org/lib, repository: acme/lib}, {module: github.com/acme/tagged, changelog: NEWS}]\n"
	for name, test := range map[string]struct {
		module  string
		outcome policy.Outcome
		codes   string
		offered int
		asked   int
		comment string
	}{
		"on GitHub with a release": {"github.com/acme/lib", policy.Hold, "verdict-missing", 1, 1, ""},
		"on another host":          {"golang.org/x/lib", policy.NeedsPerson, "review-impossible verdict-missing", 0, 0, "the module is not on github.com"},
		"on another host, named":   {"go.example.org/lib", policy.Hold, "verdict-missing", 1, 1, ""},
		"with a changelog file":    {"github.com/acme/tagged", policy.Hold, "verdict-missing", 1, 1, ""},
		"without a release":        {"github.com/acme/quiet", policy.NeedsPerson, "review-impossible verdict-missing", 0, 1, "no release for the new version"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			f, modules := withModules(t, modulePolicy+sources)
			modules.result.Updates[0].Package, f.releases.release.RepositoryID = test.module, publisherNumber
			database := f.options.Store.(*store.Store)
			upstream := &publishers{releases: map[string]string{"acme/lib@v1.2.4": "Fixes a crash."}, files: map[string]string{"acme/tagged@v1.2.3": "1.2.3\n", "acme/tagged@v1.2.4": "1.2.4\nFixes a crash.\n1.2.3\n"}}
			f.options.Reviews = &material.Desk{GitHub: upstream, Store: database, Policy: f.options.Policy, Sources: "digest", GitHubCom: true}
			f.soaked(t)
			if err := controller.New(f.options).Poll(t.Context()); err != nil {
				t.Fatal(err)
			}
			if got := f.latest(t); got.outcome != test.outcome || got.codes != test.codes || got.codeOutcome != policy.Merge {
				t.Errorf("decision = %+v", got)
			}
			offers, err := database.Offers(t.Context(), store.ClaimLimits{MaxAttempts: 1})
			if err != nil || len(offers) != test.offered || len(upstream.asked) != test.asked {
				t.Errorf("%d offers, %v, asked about %q", len(offers), err, upstream.asked)
			}
			if text := f.gitHub.comments[firstComment]; !strings.Contains(text, test.comment) {
				t.Errorf("the comment does not say %q: %s", test.comment, text)
			}
		})
	}
}

// TestTheNotesOfAModuleAreTiedToItsRepositoryAndItsTags runs the controller
// against a database that remembers what an earlier poll saw, for a module whose
// path names its repository, for one whose repository the policy names and for
// one with a changelog file.
func TestTheNotesOfAModuleAreTiedToItsRepositoryAndItsTags(t *testing.T) {
	t.Parallel()

	const (
		tag   = "Acme/lib@v1.2.4"
		named = "\nmodule_sources: [{module: go.example.org/lib, repository: Acme/lib}]\n"
		filed = "\nmodule_sources: [{module: github.com/Acme/lib, changelog: NEWS}]\n"
	)
	for name, test := range map[string]struct {
		change  func(*fixture, *fakeModules, *publishers)
		outcome policy.Outcome
		codes   string
		comment string
	}{
		"nothing changed": {func(*fixture, *fakeModules, *publishers) {}, policy.Hold, "verdict-missing", ""},
		"another repository has the name": {func(f *fixture, _ *fakeModules, _ *publishers) {
			f.releases.release.RepositoryID = 8
		}, policy.NeedsPerson, "repository-replaced verdict-missing", "the name of its repository belonged to another repository before"},
		"another repository has the name, for another module of it": {func(f *fixture, m *fakeModules, _ *publishers) {
			m.result.Updates[0].Package, f.releases.release.RepositoryID = "github.com/acme/lib/sub", 8
		}, policy.NeedsPerson, "repository-replaced", "the name of its repository belonged to another repository before"},
		"the tag moved": {func(_ *fixture, _ *fakeModules, p *publishers) {
			p.objects = map[string]string{tag: "second"}
		}, policy.NeedsPerson, "source-tag-moved verdict-missing", "the git tag v1.2.4 of Acme/lib points to second"},
	} {
		for _, source := range []struct{ module, list string }{{"github.com/Acme/lib", named}, {"go.example.org/lib", named}, {"github.com/Acme/lib", filed}} {
			t.Run(name+", "+source.module+source.list, func(t *testing.T) {
				t.Parallel()

				f, modules := withModules(t, modulePolicy+source.list)
				modules.result.Updates[0].Package, f.releases.release.RepositoryID = source.module, publisherNumber
				sources := &publishers{releases: map[string]string{tag: "Fixes a crash."}}
				if source.list == filed {
					sources = &publishers{files: map[string]string{"Acme/lib@v1.2.3": "1.2.3\n", tag: "1.2.4\nFixes a crash.\n1.2.3\n"}}
				}
				f.options.Reviews = &material.Desk{GitHub: sources, Store: f.options.Store.(*store.Store), Policy: f.options.Policy, Sources: "digest", GitHubCom: true}
				f.soaked(t)
				if err := controller.New(f.options).Poll(t.Context()); err != nil {
					t.Fatal(err)
				}
				if got := f.latest(t); got.outcome != policy.Hold || got.codes != "verdict-missing" {
					t.Fatalf("the first decision = %+v", got)
				}
				test.change(f, modules, sources)
				if err := controller.New(f.options).Poll(t.Context()); err != nil {
					t.Fatal(err)
				}
				if got := f.latest(t); got.outcome != test.outcome || !strings.Contains(got.codes, test.codes) {
					t.Errorf("decision = %+v, want %s because of %s", got, test.outcome, test.codes)
				}
				if text := f.gitHub.comments[firstComment]; !strings.Contains(text, test.comment) {
					t.Errorf("the comment does not say %q: %s", test.comment, text)
				}
			})
		}
	}
}

// TestANameThatWasGoneInBetweenIsStillKnown has a repository without a number
// between the two numbers, so only what the first poll recorded shows that the
// name changed hands.
func TestANameThatWasGoneInBetweenIsStillKnown(t *testing.T) {
	t.Parallel()

	f, modules := withModules(t, modulePolicy)
	modules.result.Updates[0].Package, f.releases.release.RepositoryID = "github.com/acme/lib", publisherNumber
	sources := &publishers{releases: map[string]string{"acme/lib@v1.2.4": "Fixes a crash."}}
	f.options.Reviews = &material.Desk{GitHub: sources, Store: f.options.Store.(*store.Store), Policy: f.options.Policy, Sources: "digest", GitHubCom: true}
	f.soaked(t)
	for _, poll := range []struct {
		number   int64
		outcome  policy.Outcome
		code     string
		replaced bool
	}{{publisherNumber, policy.Hold, "verdict-missing", false}, {0, policy.NeedsPerson, "source-tag-moved", false}, {8, policy.NeedsPerson, "repository-replaced", true}} {
		f.releases.release.RepositoryID, sources.gone = poll.number, poll.number == 0
		if err := controller.New(f.options).Poll(t.Context()); err != nil {
			t.Fatal(err)
		}
		got := f.latest(t)
		if got.outcome != poll.outcome || !strings.Contains(got.codes, poll.code) || strings.Contains(got.codes, "repository-replaced") != poll.replaced {
			t.Errorf("with the number %d the decision = %+v, want %s because of %s", poll.number, got, poll.outcome, poll.code)
		}
	}
}
