package replay

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"

	"github.com/sharpintelligence/peephole/internal/github"
)

func (f SourceFile) name() string {
	return fmt.Sprintf("%s of %s at %s", f.Path, f.Repository, f.Tag)
}

func (f SourceFile) problems(found *problemList) {
	found.require(github.ValidRepository(f.Repository) && f.Tag != "" && f.Path != "", "source_files: %q needs repository, tag and path", f.Path)
	found.require((f.Text != nil) != f.Absent, "source_files: %s needs either text or absent", f.name())
}

func sourceFileProblems(files []SourceFile, found *problemList) {
	seen := map[string]bool{}
	for _, file := range files {
		file.problems(found)
		found.require(!seen[file.name()], "source_files: %s is listed twice", file.name())
		seen[file.name()] = true
	}
}

// objectOf returns what a tag of a release source points to. A case does not
// record that, except for the repository of an action, so it is made up from
// the names. Only its being the same each time has a meaning.
func (p *playback) objectOf(repository, tag string) string {
	if recorded, known := p.recorded.actions.repositories[strings.ToLower(repository)]; known {
		listed, _ := recorded.tag(tag)
		return listed.Commit
	}
	return blobOf(repository + " " + tag)
}

// addressOf is where GitHub shows a file of a release source.
func addressOf(file SourceFile) string {
	address := url.URL{Path: file.Repository + "/blob/" + file.Tag + "/" + file.Path}
	return webAddress + address.EscapedPath()
}

// File answers for a file of a release source at the object of a tag.
func (p *playback) File(_ context.Context, _, source, object, path string) (github.File, error) {
	index := slices.IndexFunc(p.recorded.SourceFiles, func(file SourceFile) bool {
		return file.Repository == source && file.Path == path && p.objectOf(source, file.Tag) == object
	})
	if index < 0 {
		return github.File{}, p.lacks("source_files has no entry for %s of %s at a tag it is asked for", path, source)
	}
	file := p.recorded.SourceFiles[index]
	p.used[file.name()] = true
	switch {
	case file.Absent:
		return github.File{}, github.ErrNotFound
	case len(*file.Text) > github.MaxFileBytes:
		return github.File{}, github.ErrTooLarge
	}
	return github.File{Content: []byte(*file.Text), URL: addressOf(file)}, nil
}

// File keeps a file of a release source at a tag. What is there cannot have
// changed since; only the tag can have moved. A file that a case cannot hold
// ends the recording.
func (r *recorder) File(ctx context.Context, repository, source, object, path string) (github.File, error) {
	history := r.upstream[source]
	history.compared = true
	tag := history.pointed[object]
	recorded := SourceFile{Repository: source, Tag: tag.Name, Path: path}
	file, err := r.origin.GitHub.File(ctx, repository, source, tag.Object, path)
	switch {
	case errors.Is(err, github.ErrNotFound):
		recorded.Absent = true
	case err != nil:
		r.failures = append(r.failures, fmt.Errorf("%s: %w", recorded.name(), err))
		return github.File{}, err
	default:
		text := string(file.Content)
		recorded.Text, file.URL = &text, addressOf(recorded)
	}
	if !slices.ContainsFunc(r.document.SourceFiles, func(known SourceFile) bool { return known.name() == recorded.name() }) {
		r.document.SourceFiles = append(r.document.SourceFiles, recorded)
	}
	return file, err
}
