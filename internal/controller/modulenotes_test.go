package controller_test

import (
	"archive/tar"
	"bytes"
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

const mergedInto = "base"

// publishers is GitHub as the desk reads it: a repository without files, and
// the releases and changelog files of other repositories by "owner/name@tag".
type publishers struct {
	releases map[string]string
	files    map[string]string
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
	return github.Repository{FullName: name, Public: true}, nil
}

func (p *publishers) Tags(_ context.Context, _, upstream, prefix string) ([]github.Tag, error) {
	var tags []github.Tag
	for _, name := range slices.Concat(slices.Collect(maps.Keys(p.releases)), slices.Collect(maps.Keys(p.files))) {
		if tag, found := strings.CutPrefix(name, upstream+"@"); found && strings.HasPrefix(tag, prefix) {
			tags = append(tags, github.Tag{Name: tag, Object: tag})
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
			modules.result.Updates[0].Package = test.module
			database := f.options.Store.(*store.Store)
			upstream := &publishers{releases: map[string]string{"acme/lib@v1.2.4": "Fixes a crash."}, files: map[string]string{"acme/tagged@v1.2.3": "1.2.3\n", "acme/tagged@v1.2.4": "1.2.4 fixes a crash\n1.2.3\n"}}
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
