package rendering

import (
	"context"
	"errors"
	"fmt"
	"path"
	"slices"
	"strings"
	"sync"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/render"
)

const (
	maxSourceBytes     = 32 << 20
	simultaneousReads  = 8
	legacyDependencies = "requirements.yaml"
)

type problem struct {
	code   facts.RollbackCode
	detail string
}

func (p problem) Error() string {
	return p.detail
}

func problemf(code facts.RollbackCode, format string, values ...any) error {
	return problem{code: code, detail: fmt.Sprintf(format, values...)}
}

// blobs reads files by their hash and keeps them for one analysis.
type blobs struct {
	repository string
	source     Repository
	mutex      sync.Mutex
	known      map[string][]byte
}

func (b *blobs) read(ctx context.Context, sha string) ([]byte, error) {
	b.mutex.Lock()
	content, found := b.known[sha]
	b.mutex.Unlock()
	if found {
		return content, nil
	}
	content, err := b.source.Blob(ctx, b.repository, sha)
	if err != nil {
		return nil, err
	}
	b.mutex.Lock()
	defer b.mutex.Unlock()
	b.known[sha] = content
	return content, nil
}

type revision struct {
	entries map[string]github.TreeEntry
	blobs   *blobs
}

func newRevision(entries []github.TreeEntry, contents *blobs) revision {
	byPath := make(map[string]github.TreeEntry, len(entries))
	for _, entry := range entries {
		byPath[entry.Path] = entry
	}
	return revision{entries: byPath, blobs: contents}
}

func (r revision) has(file string) bool {
	_, found := r.entries[file]
	return found
}

func (r revision) read(ctx context.Context, file string) ([]byte, error) {
	entry := r.entries[file]
	if !entry.Regular() {
		return nil, problemf(facts.PathUnsafe, "%s is a link or a submodule", file)
	}
	if entry.Size > maxSourceBytes {
		return nil, problemf(facts.RenderTooLarge, "%s is too large", file)
	}
	return r.blobs.read(ctx, entry.SHA)
}

func (r revision) below(directory string) []string {
	var found []string
	for file := range r.entries {
		if directory == repositoryRoot || strings.HasPrefix(file, directory+"/") {
			found = append(found, file)
		}
	}
	slices.Sort(found)
	return found
}

func (r revision) kustomizationFile(directory string) (string, bool) {
	for _, name := range render.KustomizationNames {
		if file := path.Join(directory, name); r.has(file) {
			return file, true
		}
	}
	return "", false
}

func (r revision) holds(unit render.Unit) bool {
	if unit.Kind == render.Chart {
		return r.has(path.Join(unit.Directory, render.ChartFile))
	}
	_, found := r.kustomizationFile(unit.Directory)
	return found
}

type inputs struct {
	files   []string
	remotes []string
}

func (i inputs) contain(file string) bool {
	_, found := slices.BinarySearch(i.files, file)
	return found
}

func (r revision) inputs(ctx context.Context, unit render.Unit) (inputs, error) {
	if unit.Kind == render.Chart {
		files := r.below(unit.Directory)
		for _, file := range unit.Values {
			if r.has(file) {
				files = append(files, file)
			}
		}
		return sorted(files, nil), nil
	}
	var files, remotes []string
	waiting, seen := []string{unit.Directory}, map[string]bool{}
	for len(waiting) > 0 {
		directory := waiting[0]
		waiting = waiting[1:]
		if seen[directory] {
			continue
		}
		seen[directory] = true
		files = append(files, r.below(directory)...)
		file, found := r.kustomizationFile(directory)
		if !found {
			continue
		}
		content, err := r.read(ctx, file)
		if err != nil {
			return sorted(files, remotes), err
		}
		bases, err := render.Bases(content)
		if err != nil {
			return sorted(files, remotes), problemf(facts.RenderFailed, "%s cannot be read", file)
		}
		for _, entry := range bases {
			if render.IsRemote(entry) {
				remotes = append(remotes, entry)
			} else if local, err := render.Within(directory, entry); err == nil && !r.has(local) {
				waiting = append(waiting, local)
			}
		}
	}
	return sorted(files, remotes), nil
}

func sorted(files, remotes []string) inputs {
	slices.Sort(files)
	slices.Sort(remotes)
	return inputs{files: slices.Compact(files), remotes: slices.Compact(remotes)}
}

func (r revision) load(ctx context.Context, files []string) ([]render.File, error) {
	if len(files) > render.MaxFiles {
		return nil, problemf(facts.RenderTooLarge, "more than %d files are needed", render.MaxFiles)
	}
	var total int64
	for _, file := range files {
		total += r.entries[file].Size
	}
	if total > maxSourceBytes {
		return nil, problemf(facts.RenderTooLarge, "the files needed to render it are too large")
	}
	loaded, failures := make([]render.File, len(files)), make([]error, len(files))
	slots := make(chan struct{}, simultaneousReads)
	var group sync.WaitGroup
	for index, file := range files {
		slots <- struct{}{}
		group.Go(func() {
			defer func() { <-slots }()
			content, err := r.read(ctx, file)
			loaded[index], failures[index] = render.File{Path: file, Content: content}, err
		})
	}
	group.Wait()
	return loaded, errors.Join(failures...)
}

func changedPaths(before, after revision) []string {
	var changed []string
	for file, entry := range before.entries {
		if current := after.entries[file]; current.SHA != entry.SHA || current.Mode != entry.Mode {
			changed = append(changed, file)
		}
	}
	for file := range after.entries {
		if !before.has(file) {
			changed = append(changed, file)
		}
	}
	slices.Sort(changed)
	return changed
}
