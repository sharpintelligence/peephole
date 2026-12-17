package material

import (
	"bytes"
	"path"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/render"
	"github.com/sharpintelligence/peephole/internal/review"
	"github.com/sharpintelligence/peephole/internal/usage"
)

const (
	maxMountedBytes = 40 << 10

	mountedTooLong = "a file that a container of an updated image mounts is too long to show"

	notInRepository   = "it is not in the repository"
	notText           = "it is not text"
	notRegular        = "it is a link or a submodule"
	directoryTooLong  = "it is a directory whose files are too long to show together"
	directoryWithhold = "it is a directory with files that may hold secrets, are links or are not text"
)

var (
	secretName = regexp.MustCompile(`(?i)secret|credential|passw|token|private|\.env$|\.(?:p12|pfx|jks|keystore|kdbx)$|(?:^|/)(?:\.netrc|\.pgpass|id_[a-z0-9]+|kubeconfig)$`)

	// secretContent finds encrypted text, private keys, and settings with
	// such a name that have a value of their own and not one from elsewhere.
	secretContent = regexp.MustCompile(`(?im)ENC\[AES256_GCM|-----BEGIN [A-Z ]*(?:PRIVATE KEY|MESSAGE|ENCRYPTED FILE)|\$ANSIBLE_VAULT` +
		`|(?:passw(?:or)?d|secret|token|api[-_]?key|private[-_]?key)["']?\s*[:=][ \t]*(?:\n[ \t]+)?["']?[^\s"'$#{<]` +
		`|^\s*\S*(?:passw(?:or)?d|secret|token|requirepass|masterauth)[ \t]+[^\s#$]` +
		`|://[^\s/:@]*:[^\s/:@${]+@|(?:bearer|basic)\s+[a-z0-9+/_.=-]{16}`)
)

// manifests collects the files that say what the containers of the updated
// images are given: those with a new image, and the kustomizations beside them.
type manifests struct {
	updates []facts.Update
	texts   map[string][]byte
}

func (m *manifests) keep(name string, content []byte) {
	for _, update := range m.updates {
		for _, file := range update.Files {
			if name == file || path.Dir(name) == path.Dir(file) && slices.Contains(render.KustomizationNames, path.Base(name)) {
				m.texts[name] = content
			}
		}
	}
}

func (m *manifests) mounts() []usage.Mount {
	var found []usage.Mount
	for _, update := range m.updates {
		if update.Datasource != facts.Container {
			continue
		}
		for _, file := range update.Files {
			var kustomization []byte
			for _, name := range render.KustomizationNames {
				if text, present := m.texts[path.Join(path.Dir(file), name)]; present {
					kustomization = text
					break
				}
			}
			for _, mount := range usage.Mounts(file, m.texts[file], kustomization, update) {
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
// anything, and a file that may hold secrets can never be shown.
func addMounted(material *review.Material, repository *kept, files []github.TreeEntry, found manifests) error {
	material.Mounted = []review.MountedFile{}
	mounts := found.mounts()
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
	shelf := shelf{material: material, contents: contents, left: maxMountedBytes}
	var directories []usage.Mount
	for _, mount := range mounts {
		entries := below(files, mount)
		switch {
		case mount.Reason != "":
			shelf.withhold(mount.Path, mount.Reason)
		case len(entries) == 0:
			shelf.withhold(mount.Path, notInRepository)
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
	switch {
	case !entry.Regular():
		return shown, notRegular
	case policy.HoldsSecrets(entry.Path), secretName.MatchString(entry.Path), secretContent.Match(content):
		return shown, usage.Confidential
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
			s.withhold(name, directoryWithhold)
			return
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
