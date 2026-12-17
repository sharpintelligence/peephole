package material

import (
	"bytes"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/review"
	"github.com/sharpintelligence/peephole/internal/usage"
)

const (
	maxMountedBytes = 40 << 10

	mountedTooLong = "a file that a container of an updated image mounts is too long to show"

	notInRepository  = "it is not in the repository"
	notText          = "it is not text"
	notRegular       = "it is a link or a submodule"
	directoryTooLong = "it is a directory whose files are too long to show together"
	encrypted        = "it is encrypted"
	behindLink       = "a directory on the way to it is a link or a submodule, which is not followed"
)

// Marks of encrypted files: anywhere in a text, or at the start of a file.
var (
	marksOfEncryption  = []string{"ENC[AES256_GCM,", "-----BEGIN AGE ENCRYPTED FILE-----", "$ANSIBLE_VAULT;"}
	startsOfEncryption = []string{"age-encryption.org/v1\n", "\x00GITCRYPT\x00"}
)

func isEncrypted(content []byte) bool {
	return slices.ContainsFunc(marksOfEncryption, func(mark string) bool { return bytes.Contains(content, []byte(mark)) }) ||
		slices.ContainsFunc(startsOfEncryption, func(start string) bool { return bytes.HasPrefix(content, []byte(start)) })
}

// mountsOf lists what the containers of the updated images are given.
func mountsOf(manifests *usage.Manifests, updates []facts.Update) []usage.Mount {
	var found []usage.Mount
	for _, update := range updates {
		if update.Datasource != facts.Container {
			continue
		}
		for _, file := range update.Files {
			for _, mount := range manifests.Mounts(file, update) {
				if !slices.Contains(found, mount) {
					found = append(found, mount)
				}
			}
		}
	}
	return found
}

// addMounted shows the files that the containers of the updated images mount,
// each as a whole or not at all. What is not shown is listed with the reason.
// Only a file that is named itself and too long is a gap: a directory can hold
// anything, and an encrypted file can never be shown.
func addMounted(material *review.Material, repository *kept, files []github.TreeEntry, mounts []usage.Mount, secrets []string) error {
	material.Mounted = []review.MountedFile{}
	objects := map[string]bool{}
	for _, mount := range mounts {
		entries := below(files, mount)
		for _, entry := range entries {
			if searchable(entry) && (entry.Path == mount.Path || bytesIn(entries) <= maxMountedBytes) {
				objects[entry.SHA] = true
			}
		}
	}
	contents := map[string][]byte{}
	if len(objects) > 0 {
		if err := repository.contents(objects, func(object string, content []byte) { contents[object] = content }); err != nil {
			return err
		}
	}
	shelf := shelf{material: material, contents: contents, secrets: secrets, left: maxMountedBytes}
	var directories []usage.Mount
	for _, mount := range mounts {
		entries := below(files, mount)
		switch {
		case mount.Reason != "":
			shelf.withhold(mount.Path, mount.Reason)
		case len(entries) == 0:
			shelf.withhold(mount.Path, whyAbsent(files, mount.Path))
		case entries[0].Path == mount.Path:
			shelf.file(entries[0])
		default:
			directories = append(directories, mount)
		}
	}
	for _, directory := range directories {
		shelf.directory(directory.Path, below(files, directory))
	}
	return nil
}

// below returns the file that is mounted, or the files of the directory.
func below(files []github.TreeEntry, mount usage.Mount) []github.TreeEntry {
	var found []github.TreeEntry
	for _, entry := range files {
		if mount.Reason == "" && (mount.Path == "." || entry.Path == mount.Path || strings.HasPrefix(entry.Path, mount.Path+"/")) {
			found = append(found, entry)
		}
	}
	return found
}

func whyAbsent(files []github.TreeEntry, name string) string {
	if slices.ContainsFunc(files, func(entry github.TreeEntry) bool { return !entry.Regular() && strings.HasPrefix(name, entry.Path+"/") }) {
		return behindLink
	}
	return notInRepository
}

func bytesIn(entries []github.TreeEntry) int64 {
	var total int64
	for _, entry := range entries {
		total += entry.Size
	}
	return total
}

// shelf holds what is shown, and how many bytes of it there can still be.
type shelf struct {
	material *review.Material
	contents map[string][]byte
	secrets  []string
	left     int
}

func (s *shelf) withhold(name, reason string) {
	s.material.Mounted = append(s.material.Mounted, review.MountedFile{Path: review.Visible(name), Withheld: reason})
}

func (s *shelf) has(name string) bool {
	return slices.ContainsFunc(s.material.Mounted, func(known review.MountedFile) bool { return known.Path == review.Visible(name) })
}

// read returns a file as it would be shown, or why it cannot be.
func (s *shelf) read(entry github.TreeEntry) (shown review.MountedFile, reason string) {
	content := s.contents[entry.SHA]
	isDeclared := slices.ContainsFunc(s.secrets, func(secret string) bool {
		return secret == "." || entry.Path == secret || strings.HasPrefix(entry.Path, secret+"/")
	})
	switch {
	case isDeclared:
		return shown, usage.DeclaredPrivate
	case !entry.Regular():
		return shown, notRegular
	case isEncrypted(content):
		return shown, encrypted
	case bytes.IndexByte(content, 0) >= 0, !utf8.Valid(content):
		return shown, notText
	}
	return review.MountedFile{Path: review.Visible(entry.Path), Text: review.Visible(string(content))}, ""
}

func (s *shelf) file(entry github.TreeEntry) {
	shown, reason := s.read(entry)
	size := len(shown.Lines())
	switch {
	case s.has(entry.Path):
	case reason != "":
		s.withhold(entry.Path, reason)
	case !searchable(entry), size > s.left:
		s.material.Miss(review.MountedSection, mountedTooLong, entry.Path)
	default:
		s.left -= size
		s.material.Mounted = append(s.material.Mounted, shown)
	}
}

func (s *shelf) directory(name string, entries []github.TreeEntry) {
	if bytesIn(entries) > maxMountedBytes {
		s.withhold(name, directoryTooLong)
		return
	}
	var all []review.MountedFile
	size := 0
	for _, entry := range entries {
		if s.has(entry.Path) {
			continue
		}
		shown, reason := s.read(entry)
		if reason != "" {
			shown = review.MountedFile{Path: review.Visible(entry.Path), Withheld: reason}
		}
		if size += len(shown.Lines()); size > s.left {
			s.withhold(name, directoryTooLong)
			return
		}
		all = append(all, shown)
	}
	s.left -= size
	s.material.Mounted = append(s.material.Mounted, all...)
}
