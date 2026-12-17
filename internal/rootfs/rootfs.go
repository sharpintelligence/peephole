// Package rootfs answers which programs an image has and how its files differ
// from those of another one, from the list of its files.
package rootfs

import (
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"
)

const (
	maxLinks      = 40
	pathVariable  = "PATH="
	listSeparator = ":"
)

var (
	usualDirectories = []string{"/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"}
	sharedLibrary    = regexp.MustCompile(`\.so(?:\.[0-9.]+)?$`)
)

// Config is what an image says about how it is started.
type Config struct {
	Entrypoint       []string `json:"Entrypoint"`
	Command          []string `json:"Cmd"`
	Environment      []string `json:"Env"`
	WorkingDirectory string   `json:"WorkingDir"`
}

// Image is the file tree and configuration of one image.
type Image struct {
	Config      Config
	executables map[string]bool
	links       map[string]string
	entries     map[string]Entry
	listed      map[string]claims
	places      map[string]map[string]bool
	unclear     bool
}

// New returns an image without files.
func New(config Config) *Image {
	return &Image{Config: config, executables: map[string]bool{}, links: map[string]string{}, entries: map[string]Entry{}, listed: map[string]claims{}, places: map[string]map[string]bool{}}
}

// AddFile records a regular file.
func (i *Image) AddFile(name string, executable bool) {
	if executable && !sharedLibrary.MatchString(name) {
		i.executables[path.Clean(name)] = true
	}
}

// AddLink records a symbolic link.
func (i *Image) AddLink(name, target string) {
	i.links[path.Clean(name)] = target
}

// has follows links in every part of an absolute path to an executable file.
func (i *Image) has(name string) bool {
	name = path.Clean(name)
	for range maxLinks {
		if i.executables[name] {
			return true
		}
		next, linked := i.follow(name)
		if !linked {
			return false
		}
		name = next
	}
	return false
}

func (i *Image) follow(name string) (string, bool) {
	for end := 1; end <= len(name); end++ {
		if end < len(name) && name[end] != '/' {
			continue
		}
		if target, linked := i.links[name[:end]]; linked {
			if !path.IsAbs(target) {
				target = path.Join(path.Dir(name[:end]), target)
			}
			return path.Join(target, name[end:]), true
		}
	}
	return "", false
}

func (i *Image) searchPath() []string {
	for _, variable := range i.Config.Environment {
		if list, found := strings.CutPrefix(variable, pathVariable); found {
			return strings.Split(list, listSeparator)
		}
	}
	return usualDirectories
}

// runs reports whether the image can start a program given by name or path.
func (i *Image) runs(program string) bool {
	if strings.Contains(program, "/") {
		if !path.IsAbs(program) {
			program = path.Join("/", i.Config.WorkingDirectory, program)
		}
		return i.has(program)
	}
	return slices.ContainsFunc(i.searchPath(), func(directory string) bool { return i.has(path.Join("/", directory, program)) })
}

// programs returns everything the image can start: names found through PATH,
// and paths, also those through a linked directory such as /bin and those
// relative to the working directory. In the root directory only its own files
// are named that way. Links outside of these directories are named below
// DocumentationDirectory, where a text can take their place.
func (i *Image) programs() []string {
	found := map[string]bool{}
	names := map[string]bool{}
	directory := path.Join("/", i.Config.WorkingDirectory)
	for name := range i.executables {
		found[name] = true
		if below, inside := strings.CutPrefix(name, strings.TrimSuffix(directory, "/")+"/"); inside && (directory != "/" || !strings.Contains(below, "/")) {
			found["./"+below] = true
		}
		names[path.Base(name)] = true
	}
	for name := range i.links {
		names[path.Base(name)] = true
		if strings.HasPrefix(name, DocumentationDirectory) && i.has(name) {
			found[name] = true
		}
	}
	directories := append(slices.Clone(usualDirectories), i.searchPath()...)
	for name := range names {
		if i.runs(name) {
			found[name] = true
		}
		for _, directory := range directories {
			if full := path.Join("/", directory, name); i.has(full) {
				found[full] = true
			}
		}
	}
	return slices.Sorted(maps.Keys(found))
}

// Gone returns the programs the old image can start and the new one cannot.
func Gone(before, after *Image) []string {
	return slices.DeleteFunc(before.programs(), after.runs)
}

// MissingAtStart returns the program that keeps the new image from starting
// with its own entrypoint and command, or nothing. A start the old image's
// files did not explain either is left out.
func MissingAtStart(before, after *Image) string {
	gone := map[string]bool{}
	for _, program := range Gone(before, after) {
		gone[program] = true
	}
	start := slices.Concat(after.Config.Entrypoint, after.Config.Command)
	for _, program := range Started(start) {
		if gone[program] {
			return program
		}
	}
	if len(start) == 0 || after.runs(start[0]) {
		return ""
	}
	previous := slices.Concat(before.Config.Entrypoint, before.Config.Command)
	if len(previous) == 0 || !before.runs(previous[0]) {
		return ""
	}
	return start[0]
}
