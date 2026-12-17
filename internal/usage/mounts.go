package usage

import (
	"bytes"
	"errors"
	"io"
	"path"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/sharpintelligence/peephole/internal/change"
	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/render"
)

// Reasons why what a container is given cannot be shown.
const (
	NoContainerFound  = "no container of the image was found in this file, so what it mounts is not known"
	PathHasVariable   = "its path depends on a variable"
	OutsideRepository = "it is outside the repository"
	Confidential      = "it may hold secrets"
	NoFileNamed       = "no file is named for it"
	NotGenerated      = "the kustomization next to the workload does not generate it, or does not list the workload"
	HasLiterals       = "the kustomization sets some of its values itself"
)

const (
	bindMount       = "bind"
	composeSecrets  = "/run/secrets"
	mountSeparator  = ":"
	variableSign    = "$"
	homeDirectory   = "~"
	assignment      = "="
	configMapPrefix = "ConfigMap "
	configPrefix    = "config "
	secretPrefix    = "secret "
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

// Mounts lists what the containers of an updated image are given by the files
// of the repository: bind mounts, configs, environment files and secrets of a
// Compose service, and the ConfigMaps of a workload that the kustomization in
// its directory generates from files. Other ways are not known here. The
// kustomization may be nil.
func Mounts(file string, content, kustomization []byte, update facts.Update) []Mount {
	found := &mounts{file: file, directory: path.Dir(file), image: facts.Container.Canonical(update.Package)}
	if documents, err := decodeAll(content); change.IsYAML(file) && err == nil {
		for _, document := range documents {
			found.composeProject(document)
			found.workload(document)
		}
		found.configMaps(kustomization)
	}
	if !found.known {
		found.leaveOut(file, NoContainerFound)
	}
	return found.list
}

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
		for _, volume := range listOf(service["volumes"]) {
			m.composeVolume(volume)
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
			m.leaveOut(nameIn(used, "path"), Confidential)
		}
		for _, used := range listOf(service["secrets"]) {
			m.leaveOut(secretPrefix+nameIn(used, "source"), Confidential)
		}
	}
}

// composeVolume tells a path from the name of a volume as Compose does: a path
// begins with a dot, a slash or a tilde.
func (m *mounts) composeVolume(volume any) {
	source, target := nameIn(volume, "source"), ""
	if long, isLong := volume.(fields); isLong {
		if kind := word(long, "type"); kind != bindMount {
			return
		}
		target = word(long, "target")
	} else {
		if strings.Contains(source, variableSign) {
			m.leaveOut(source, PathHasVariable)
			return
		}
		source, target, _ = strings.Cut(source, mountSeparator)
		if target == "" || !strings.ContainsAny(source[:min(1, len(source))], "./~") {
			return
		}
	}
	if strings.HasPrefix(target, composeSecrets) {
		m.leaveOut(source, Confidential)
		return
	}
	m.local(source)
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
					m.known = true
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

func (m *mounts) configMaps(kustomization []byte) {
	documents, err := decodeAll(kustomization)
	var content fields
	if err == nil && len(documents) == 1 {
		content, _ = documents[0].(fields)
	}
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
	for _, key := range []string{"files", "envs", "env"} {
		for _, entry := range listOf(generator[key]) {
			written, _ := entry.(string)
			if _, file, renamed := strings.Cut(written, assignment); renamed {
				written = file
			}
			m.local(written)
		}
	}
	if len(listOf(generator["literals"])) > 0 {
		m.leaveOut(configMapPrefix+name, HasLiterals)
	}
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

func sortedKeys(mapping fields) []string {
	keys := make([]string, 0, len(mapping))
	for key := range mapping {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	return keys
}
