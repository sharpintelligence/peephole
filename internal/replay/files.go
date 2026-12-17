package replay

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/sharpintelligence/peephole/internal/github"
)

const (
	archivePrefix    = "repository/"
	archiveFileMode  = 0o644
	executable       = 0o100
	commitRecord     = "comment"
	maxUnpackedBytes = 1 << 30
)

var (
	// ErrFiles means the recorded repository is missing, unreadable or from another commit.
	ErrFiles = errors.New("the files of the repository")

	passedToGit = []string{"PATH", "HOME"}
)

// tree is the repository at the head commit.
type tree struct {
	archive []byte
	entries []github.TreeEntry
	files   map[string]string
}

func (f Files) read(ctx context.Context, directory, head string, wanted func(path string) bool) (tree, error) {
	var packed []byte
	var err error
	switch f {
	case Files{Directory: f.Directory}:
		packed, err = packDirectory(filepath.Join(directory, f.Directory))
	case Files{Archive: f.Archive}:
		packed, err = os.ReadFile(filepath.Join(directory, f.Archive)) //nolint:gosec // validated to stay inside the case
	default:
		path := f.Clone
		if !filepath.IsAbs(path) {
			path = filepath.Join(directory, path)
		}
		packed, err = packCommit(ctx, path, head)
	}
	if err != nil {
		return tree{}, fmt.Errorf("%w: %w", ErrFiles, err)
	}
	found, entries, err := unpack(packed, head, wanted)
	if err != nil {
		return tree{}, fmt.Errorf("%w: %w", ErrFiles, err)
	}
	return tree{archive: packed, entries: entries, files: found}, nil
}

func packDirectory(directory string) ([]byte, error) {
	root, err := os.OpenRoot(directory)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	return pack(func(files *tar.Writer) error {
		return fs.WalkDir(root.FS(), ".", func(path string, entry fs.DirEntry, err error) error {
			if err != nil || entry.IsDir() {
				return err
			}
			if !entry.Type().IsRegular() {
				return fmt.Errorf("%s is not a regular file", path)
			}
			content, err := root.ReadFile(path)
			if err != nil {
				return err
			}
			header := &tar.Header{Name: archivePrefix + path, Mode: archiveFileMode, Size: int64(len(content)), Typeflag: tar.TypeReg, ModTime: time.Unix(0, 0)}
			if err := files.WriteHeader(header); err != nil {
				return err
			}
			_, err = files.Write(content)
			return err
		})
	})
}

func pack(fill func(*tar.Writer) error) ([]byte, error) {
	var packed bytes.Buffer
	compressed := gzip.NewWriter(&packed)
	files := tar.NewWriter(compressed)
	if err := errors.Join(fill(files), files.Close(), compressed.Close()); err != nil {
		return nil, err
	}
	return packed.Bytes(), nil
}

// packCommit reads only the named commit, so nothing of the clone's history,
// other branches or working tree is included.
func packCommit(ctx context.Context, clone, commit string) ([]byte, error) {
	command := exec.CommandContext(ctx, "git", "-C", clone, "archive", "--format=tar", "--prefix="+archivePrefix, commit) //nolint:gosec // the commit is a validated hash
	command.Env = []string{"GIT_NO_LAZY_FETCH=1", "GIT_TERMINAL_PROMPT=0"}
	for _, name := range passedToGit {
		command.Env = append(command.Env, name+"="+os.Getenv(name))
	}
	var problem bytes.Buffer
	command.Stderr = &problem
	plain, err := command.Output()
	if err != nil {
		return nil, fmt.Errorf("git archive in %s: %w: %s", clone, err, strings.TrimSpace(problem.String()))
	}
	var packed bytes.Buffer
	compressed := gzip.NewWriter(&packed)
	_, err = compressed.Write(plain)
	if err := errors.Join(err, compressed.Close()); err != nil {
		return nil, err
	}
	return packed.Bytes(), nil
}

func unpack(packed []byte, head string, wanted func(path string) bool) (found map[string]string, entries []github.TreeEntry, err error) {
	compressed, err := gzip.NewReader(bytes.NewReader(packed))
	if err != nil {
		return nil, nil, err
	}
	files := tar.NewReader(io.LimitReader(compressed, maxUnpackedBytes))
	found = map[string]string{}
	for {
		header, err := files.Next()
		if errors.Is(err, io.EOF) {
			return found, entries, nil
		}
		if err != nil {
			return nil, nil, err
		}
		if commit := header.PAXRecords[commitRecord]; header.Typeflag == tar.TypeXGlobalHeader && commit != "" && commit != head {
			return nil, nil, fmt.Errorf("the archive is of commit %s", commit)
		}
		_, path, _ := strings.Cut(header.Name, "/")
		if header.Typeflag != tar.TypeReg {
			continue
		}
		content, err := io.ReadAll(files)
		if err != nil {
			return nil, nil, err
		}
		mode := github.ModeFile
		if header.Mode&executable != 0 {
			mode = github.ModeExecutable
		}
		entries = append(entries, entryOf(path, mode, string(content)))
		if wanted(path) {
			found[path] = string(content)
		}
	}
}
