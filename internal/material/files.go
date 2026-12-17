package material

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha1" //nolint:gosec // git names its objects this way
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"

	"github.com/sharpintelligence/peephole/internal/github"
)

const (
	maxUnpackedBytes    = 1 << 30
	maxSearchedFile     = 16 << 20
	maxFetchedFiles     = 50
	maxFetchedAfter     = 300
	maxFetchedBytes     = 32 << 20
	maxKeptRepositories = 8
)

var (
	errTooManyFiles  = errors.New("too many files of the repository cannot be taken from its archive")
	errBrokenArchive = errors.New("the archive of the repository cannot be read")
	errWrongContent  = errors.New("a file is not what its hash says")
	errTooLarge      = errors.New("the files of the repository are too large in total")
)

// kept is what is at hand of one repository: the archive of some commit, and
// files that were read one by one since then. Git names a file after its
// content, so it does not matter which commit it came from.
type kept struct {
	archive []byte
	commit  string
	held    map[string]bool
	extra   map[string][]byte
}

// needed lists the objects of the files that are searched.
func needed(files []github.TreeEntry) (map[string]bool, error) {
	objects := map[string]bool{}
	var total int64
	for _, entry := range files {
		if searchable(entry) && !objects[entry.SHA] {
			objects[entry.SHA] = true
			total += entry.Size
		}
	}
	if total > maxUnpackedBytes {
		return nil, errTooLarge
	}
	return objects, nil
}

func searchable(entry github.TreeEntry) bool {
	return entry.Regular() && entry.Size <= maxSearchedFile
}

func (k *kept) lacks(objects map[string]bool) []string {
	var missing []string
	for object := range objects {
		if _, read := k.extra[object]; !read && !k.held[object] {
			missing = append(missing, object)
		}
	}
	return missing
}

// provide makes the content of every object available. The whole repository is
// downloaded only the first time, and when too many files are new. What an
// archive lacks or changes is read one by one and kept for the next archive.
func (d *Desk) provide(ctx context.Context, repository, base string, objects map[string]bool) (*kept, error) {
	store := d.kept[repository]
	if store == nil {
		if len(d.kept) >= maxKeptRepositories {
			clear(d.kept)
		}
		store = &kept{}
	}
	missing := store.lacks(objects)
	if len(store.extra)+len(missing) > maxFetchedAfter {
		store.forget(objects)
	}
	tooMany := len(missing) > maxFetchedFiles || len(store.extra)+len(missing) > maxFetchedAfter
	if store.archive == nil || tooMany && store.commit != base {
		archive, err := d.GitHub.Archive(ctx, repository, base)
		if errors.Is(err, github.ErrIncomplete) {
			return nil, fmt.Errorf("%w: %w", errTooLarge, err)
		}
		if err != nil {
			return nil, err
		}
		earlier := store.extra
		store = &kept{archive: archive, commit: base, held: map[string]bool{}, extra: map[string][]byte{}}
		if err := store.each(func(object string, _ []byte) { store.held[object] = true }); err != nil {
			return nil, fmt.Errorf("%w: %w", errBrokenArchive, err)
		}
		for _, object := range store.lacks(objects) {
			if content, read := earlier[object]; read {
				store.extra[object] = content
			}
		}
		missing = store.lacks(objects)
	}
	if d.kept == nil {
		d.kept = map[string]*kept{}
	}
	d.kept[repository] = store
	if len(store.extra)+len(missing) > maxFetchedAfter {
		return nil, errTooManyFiles
	}
	size := 0
	for _, content := range store.extra {
		size += len(content)
	}
	for _, object := range missing {
		content, err := d.GitHub.Blob(ctx, repository, object)
		if err != nil {
			return nil, err
		}
		if objectName(content) != object {
			return nil, fmt.Errorf("%w: %s", errWrongContent, object)
		}
		if size += len(content); size > maxFetchedBytes {
			delete(d.kept, repository)
			return nil, errTooLarge
		}
		store.extra[object] = content
	}
	return store, nil
}

// forget drops the files that were read one by one and are not among objects.
func (k *kept) forget(objects map[string]bool) {
	for object := range k.extra {
		if !objects[object] {
			delete(k.extra, object)
		}
	}
}

// each reads the content of every file of the archive with the name of its
// object. An archive can change a file on the way, and then has another name
// for it than the tree.
func (k *kept) each(read func(object string, content []byte)) error {
	unpacked, err := gzip.NewReader(bytes.NewReader(k.archive))
	if err != nil {
		return err
	}
	files := tar.NewReader(io.LimitReader(unpacked, maxUnpackedBytes))
	for {
		header, err := files.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if header.Typeflag != tar.TypeReg || header.Size > maxSearchedFile {
			continue
		}
		content, err := io.ReadAll(files)
		if err != nil {
			return err
		}
		read(objectName(content), content)
	}
}

// contents hands every needed object over once.
func (k *kept) contents(objects map[string]bool, read func(object string, content []byte)) error {
	left := maps.Clone(objects)
	hand := func(object string, content []byte) {
		if left[object] {
			delete(left, object)
			read(object, content)
		}
	}
	for object, content := range k.extra {
		hand(object, content)
	}
	return k.each(hand)
}

func objectName(content []byte) string {
	sum := sha1.New() //nolint:gosec // git names its objects this way
	_, _ = fmt.Fprintf(sum, "blob %d\x00", len(content))
	_, _ = sum.Write(content)
	return hex.EncodeToString(sum.Sum(nil))
}
