package renderworker

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/render"
)

const (
	directoryMode   = 0o700
	fileMode        = 0o600
	remotePrefix    = ".peephole-remote-"
	maxArchiveBytes = 64 << 20
	maxArchiveFiles = 20000
)

type failure struct {
	code   facts.RollbackCode
	detail string
}

func (f failure) Error() string {
	return f.detail
}

func failed(code facts.RollbackCode, format string, values ...any) error {
	return failure{code: code, detail: fmt.Sprintf(format, values...)}
}

type fileSet struct {
	files       map[string][]byte
	directories map[string]bool
	remotes     map[string]string
	originals   map[string][]byte
}

func newFileSet(source render.Source) (*fileSet, error) {
	if len(source.Files) > render.MaxFiles {
		return nil, failed(facts.RenderTooLarge, "more than %d files are needed", render.MaxFiles)
	}
	set := &fileSet{files: map[string][]byte{}, directories: map[string]bool{".": true}, remotes: map[string]string{}, originals: map[string][]byte{}}
	for _, file := range source.Files {
		if err := set.add(file.Path, file.Content); err != nil {
			return nil, err
		}
	}
	copies := map[string]int{}
	for _, remote := range source.Remotes {
		parsed, pinned := render.ParseRemote(remote.Entry)
		if !pinned {
			return nil, failed(facts.SourceUnpinned, "%s does not name a commit", remote.Entry)
		}
		root := fmt.Sprintf("%s%s-%d", remotePrefix, strings.ReplaceAll(parsed.Repository, "/", "-"), copies[parsed.Repository])
		copies[parsed.Repository]++
		if err := set.extract(root, remote.Archive); err != nil {
			return nil, err
		}
		set.remotes[remote.Entry] = path.Join(root, parsed.Directory)
	}
	return set, nil
}

func (s *fileSet) add(name string, content []byte) error {
	_, taken := s.files[name]
	if !filepath.IsLocal(name) || path.Clean(name) != name || strings.ContainsAny(name, "\\\x00") || taken || s.directories[name] {
		return failed(facts.PathUnsafe, "the path %s is not usable", name)
	}
	for parent := path.Dir(name); !s.directories[parent]; parent = path.Dir(parent) {
		if _, isFile := s.files[parent]; isFile {
			return failed(facts.PathUnsafe, "the path %s is below a file", name)
		}
		s.directories[parent] = true
	}
	s.files[name] = content
	return nil
}

func (s *fileSet) original(name string) ([]byte, bool) {
	if content, isEdited := s.originals[name]; isEdited {
		return content, true
	}
	content, found := s.files[name]
	return content, found
}

func (s *fileSet) has(name string) bool {
	_, found := s.files[name]
	return found
}

func (s *fileSet) below(directory string) []string {
	var found []string
	for name := range s.files {
		if strings.HasPrefix(name, directory+"/") {
			found = append(found, name)
		}
	}
	slices.Sort(found)
	return found
}

func (s *fileSet) extract(root string, archive []byte) error {
	return unpack(archive, func(header *tar.Header, content []byte) error {
		_, inside, isBelow := strings.Cut(header.Name, "/")
		if header.Typeflag != tar.TypeReg || !isBelow {
			return nil
		}
		return s.add(root+"/"+inside, content)
	})
}

func unpack(archive []byte, keep func(header *tar.Header, content []byte) error) error {
	unreadable := func(err error) error {
		return failed(facts.SourceUnreadable, "a downloaded archive cannot be read: %v", err)
	}
	unpacked, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		return unreadable(err)
	}
	limited := &io.LimitedReader{R: unpacked, N: maxArchiveBytes}
	reader := tar.NewReader(limited)
	for range maxArchiveFiles {
		header, err := reader.Next()
		if errors.Is(err, io.EOF) && limited.N > 0 {
			return nil
		}
		if limited.N <= 0 {
			break
		}
		if err != nil {
			return unreadable(err)
		}
		content, err := io.ReadAll(reader)
		if limited.N <= 0 {
			break
		}
		if err != nil {
			return unreadable(err)
		}
		if err := keep(header, content); err != nil {
			return err
		}
	}
	return failed(facts.RenderTooLarge, "a downloaded archive is too large")
}

func (s *fileSet) write(directory string) error {
	root, err := os.OpenRoot(directory)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	for name, content := range s.files {
		if err := root.MkdirAll(path.Dir(name), directoryMode); err != nil {
			return err
		}
		if err := root.WriteFile(name, content, fileMode); err != nil {
			return err
		}
	}
	return nil
}
