package usage

import (
	"bytes"
	"errors"
	"io"
	"path"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/render"
)

// Reasons why what a container is given cannot be shown.
const (
	NoContainerFound  = "no container of the image was found in this file, so what it mounts is not known"
	PathHasVariable   = "its path depends on a variable"
	OutsideRepository = "it is outside the repository"
	DeclaredPrivate   = "a Compose file or a kustomization declares it as a secret"
	RemoteAddress     = "it is an address outside the repository"
	NoFileNamed       = "no file is named for it"
	NotGenerated      = "the kustomization next to the workload does not generate it, or does not list the workload"
	HasLiterals       = "the kustomization sets some of its values itself"
	TakesFromService  = "not followed: it takes settings or volumes from another service"
	IncludesOthers    = "not followed: the Compose file includes other files"
	KeyNotFollowed    = "not followed: this key is not on the list of those known to leave alone what is mounted"
	CannotBeRead      = "not followed: it cannot be read"
	IsOverlay         = "not followed: this kustomization builds on the file with the image and can add, replace or remove what is shown"
	OtherCompose      = "not followed: this Compose file can be used together with the one that has the image, and can add, replace or remove what is shown"
)

const (
	bindMount       = "bind"
	mountSeparator  = ":"
	variableSign    = "$"
	homeDirectory   = "~"
	assignment      = "="
	configMapPrefix = "ConfigMap "
	configPrefix    = "config "
	secretPrefix    = "secret "
	servicePrefix   = "service "
	addressSign     = "://"
)

// Mount is something of the repository that a container is given. Path is a
// file or a directory of the repository. With a Reason it cannot be shown, and
// Path is how the container names it.
type Mount struct {
	Path   string
	Reason string
}

// fields is a mapping whose aliases and merge keys are resolved.
type fields = map[string]any

func decodeAll(content []byte) ([]any, error) {
	var documents []any
	for decoder := yaml.NewDecoder(bytes.NewReader(content)); ; {
		var document any
		err := decoder.Decode(&document)
		if errors.Is(err, io.EOF) {
			return documents, nil
		}
		if err != nil {
			return nil, err
		}
		documents = append(documents, document)
	}
}

type mounts struct {
	file       string
	directory  string
	image      string
	known      bool
	services   []string
	isWorkload bool
	configured []string
	list       []Mount
}

func (m *mounts) add(mount Mount) {
	if !slices.Contains(m.list, mount) {
		m.list = append(m.list, mount)
	}
}

func (m *mounts) leaveOut(name, reason string) {
	m.add(Mount{Path: name, Reason: reason})
}

// local adds a path as it is written in a file of the directory.
func (m *mounts) local(written string) {
	if written == "" {
		return
	}
	if strings.Contains(written, variableSign) {
		m.leaveOut(written, PathHasVariable)
		return
	}
	if strings.Contains(written, addressSign) {
		m.leaveOut(written, RemoteAddress)
		return
	}
	inside, err := render.Within(m.directory, written)
	if err != nil || path.IsAbs(written) || strings.HasPrefix(written, homeDirectory) {
		m.leaveOut(written, OutsideRepository)
		return
	}
	m.add(Mount{Path: inside})
}

func (m *mounts) runsImage(container fields) bool {
	return facts.Container.Canonical(withoutVersion(word(container, imageKey))) == m.image
}

func (m *mounts) composeProject(document any) {
	project, _ := document.(fields)
	services, _ := project["services"].(fields)
	for _, name := range sortedKeys(services) {
		service, _ := services[name].(fields)
		if !m.runsImage(service) {
			continue
		}
		m.known = true
		m.services = append(m.services, name)
		m.serviceKeysOf(name, service)
		for _, volume := range listOf(service["volumes"]) {
			m.composeVolume(name, volume, project)
		}
		configs, _ := project["configs"].(fields)
		for _, used := range listOf(service["configs"]) {
			name := nameIn(used, "source")
			config, _ := configs[name].(fields)
			if file := word(config, "file"); file != "" {
				m.local(file)
			} else {
				m.leaveOut(configPrefix+name, NoFileNamed)
			}
		}
		for _, used := range listOf(service["env_file"]) {
			m.local(nameIn(used, "path"))
		}
		for _, used := range listOf(service["secrets"]) {
			m.leaveOut(secretPrefix+nameIn(used, "source"), DeclaredPrivate)
		}
	}
	for _, name := range connected(services, m.services) {
		m.leaveOut(servicePrefix+name, TakesFromService)
	}
	if len(m.services) == 0 {
		return
	}
	if project["include"] != nil {
		m.leaveOut("include", IncludesOthers)
	}
	m.composeKeysOf(project)
}

// composeVolume tells a path from the name of a volume as Compose does: a path
// begins with a dot, a slash or a tilde.
func (m *mounts) composeVolume(service string, volume any, project fields) {
	source := nameIn(volume, "source")
	if long, isLong := volume.(fields); isLong {
		switch kind := word(long, "type"); {
		case slices.Contains(volumeKindsWithoutFiles, kind):
			m.namedVolume(source, project)
			return
		case kind != bindMount:
			m.notFollowed(servicePrefix + service + ", volume " + source)
			return
		}
	} else {
		before, _, hasTarget := strings.Cut(source, mountSeparator)
		if strings.Contains(before, variableSign) {
			m.leaveOut(source, PathHasVariable)
			return
		}
		source = before
		if !hasTarget || !strings.ContainsAny(source[:min(1, len(source))], "./~") {
			m.namedVolume(source, project)
			return
		}
	}
	m.local(source)
}

// namedVolume only looks whether options of a driver can make it a directory of
// the repository.
func (m *mounts) namedVolume(name string, project fields) {
	volumes, _ := project["volumes"].(fields)
	volume, _ := volumes[name].(fields)
	if volume["driver_opts"] != nil {
		m.notFollowed("volume " + name + ", key driver_opts")
	}
}

// workload looks for pods wherever they stand in a document.
func (m *mounts) workload(node any) {
	switch typed := node.(type) {
	case []any:
		for _, child := range typed {
			m.workload(child)
		}
	case fields:
		for _, key := range []string{"containers", "initContainers"} {
			for _, entry := range listOf(typed[key]) {
				if container, _ := entry.(fields); m.runsImage(container) {
					m.known, m.isWorkload = true, true
					m.podContainer(container, listOf(typed["volumes"]))
				}
			}
		}
		for _, key := range sortedKeys(typed) {
			m.workload(typed[key])
		}
	}
}

func (m *mounts) podContainer(container fields, volumes []any) {
	var mounted []string
	for _, mount := range listOf(container["volumeMounts"]) {
		mounted = append(mounted, nameIn(mount, "name"))
	}
	for _, volume := range volumes {
		if slices.Contains(mounted, nameIn(volume, "name")) {
			m.configMapsIn(volume)
		}
	}
	m.configMapsIn(container["envFrom"])
	m.configMapsIn(container["env"])
}

func (m *mounts) configMapsIn(node any) {
	switch typed := node.(type) {
	case []any:
		for _, child := range typed {
			m.configMapsIn(child)
		}
	case fields:
		for _, key := range sortedKeys(typed) {
			reference, _ := typed[key].(fields)
			if name := word(reference, "name"); strings.HasPrefix(key, "configMap") && name != "" && !slices.Contains(m.configured, name) {
				m.configured = append(m.configured, name)
			}
			m.configMapsIn(typed[key])
		}
	}
}

func (m *mounts) configMaps(content fields) {
	listed := slices.ContainsFunc(listOf(content["resources"]), func(entry any) bool {
		written, _ := entry.(string)
		inside, err := render.Within(m.directory, written)
		return err == nil && inside == m.file
	})
	for _, name := range m.configured {
		generated := false
		for _, entry := range listOf(content["configMapGenerator"]) {
			if generator, _ := entry.(fields); listed && word(generator, "name") == name {
				generated = true
				m.generator(name, generator)
			}
		}
		if !generated {
			m.leaveOut(configMapPrefix+name, NotGenerated)
		}
	}
}

func (m *mounts) generator(name string, generator fields) {
	for _, written := range filesOf(generator) {
		m.local(written)
	}
	if len(listOf(generator["literals"])) > 0 {
		m.leaveOut(configMapPrefix+name, HasLiterals)
	}
}

// filesOf returns the paths a generator reads, as they are written.
func filesOf(generator fields) []string {
	var found []string
	for _, key := range []string{"files", "envs", "env"} {
		for _, entry := range listOf(generator[key]) {
			written, _ := entry.(string)
			if _, file, renamed := strings.Cut(written, assignment); renamed {
				written = file
			}
			found = append(found, written)
		}
	}
	return found
}

// listOf returns the entries of a list, or a single value as a list.
func listOf(value any) []any {
	switch typed := value.(type) {
	case nil:
		return nil
	case []any:
		return typed
	default:
		return []any{typed}
	}
}

// nameIn reads an entry that is either a word or a mapping with the word
// under a key.
func nameIn(entry any, key string) string {
	if mapping, isMapping := entry.(fields); isMapping {
		return word(mapping, key)
	}
	written, _ := entry.(string)
	return written
}

func word(mapping fields, key string) string {
	written, _ := mapping[key].(string)
	return written
}

func sortedKeys[Value any](mapping map[string]Value) []string {
	keys := make([]string, 0, len(mapping))
	for key := range mapping {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	return keys
}
