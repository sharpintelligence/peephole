package usage

import (
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/sharpintelligence/peephole/internal/change"
	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/render"
)

// maxManifestBytes is far more than anybody writes into one manifest.
const maxManifestBytes = 1 << 20

var composeWords = regexp.MustCompile(`\b(?:services|include|secrets)\b`)

// Manifests are the files of a repository that can say what a container is
// given. The zero value is ready to use.
type Manifests struct {
	documents map[string][]any
}

// Add keeps a file if it is one with an updated image, a kustomization or can
// be a Compose file. One that cannot be read counts as empty, but a
// kustomization is remembered as such.
func (m *Manifests) Add(file string, content []byte, updated bool) {
	isKustomization := slices.Contains(render.KustomizationNames, path.Base(file))
	if !isKustomization && !change.IsYAML(file) || !updated && (len(content) > maxManifestBytes || !isKustomization && !composeWords.Match(content)) {
		return
	}
	documents, err := decodeAll(content)
	if err != nil && !isKustomization {
		return
	}
	if err != nil {
		documents = nil
	}
	if m.documents == nil {
		m.documents = map[string][]any{}
	}
	m.documents[file] = documents
}

func (m *Manifests) files() []string {
	return sortedKeys(m.documents)
}

// kustomizationIn returns the one kustomize would read in a directory, and
// its path. The path is empty if there is none, and the content is nil if it
// cannot be read.
func (m *Manifests) kustomizationIn(directory string) (file string, content fields) {
	for _, name := range render.KustomizationNames {
		file := path.Join(directory, name)
		if documents, present := m.documents[file]; present {
			if len(documents) != 1 {
				return file, nil
			}
			content, _ := documents[0].(fields)
			return file, content
		}
	}
	return "", nil
}

// namedBy returns what a kustomization in a directory builds on.
func namedBy(directory string, kustomization fields) []string {
	var named []string
	for _, field := range []string{"resources", "bases", "components"} {
		for _, entry := range listOf(kustomization[field]) {
			written, _ := entry.(string)
			if inside, err := render.Within(directory, written); err == nil && written != "" {
				named = append(named, inside)
			}
		}
	}
	return named
}

// overlays lists the kustomizations in other directories that build on a file
// or on its directory, also through others.
func (m *Manifests) overlays(file string) []string {
	reached := []string{file, path.Dir(file)}
	var found []string
	for grown := true; grown; {
		grown = false
		for _, name := range m.files() {
			directory := path.Dir(name)
			if directory == path.Dir(file) || slices.Contains(found, name) || !slices.Contains(render.KustomizationNames, path.Base(name)) {
				continue
			}
			_, content := m.kustomizationIn(directory)
			named := namedBy(directory, content)
			if slices.ContainsFunc(named, func(target string) bool { return slices.Contains(reached, target) }) {
				found, reached, grown = append(found, name), append(reached, directory), true
			}
		}
	}
	return found
}

// otherCompose lists the Compose files that can be used together with a file:
// those that name it, and those above, beside or below it with one of the
// same services.
func (m *Manifests) otherCompose(file string, services []string) []string {
	var found []string
	for _, name := range m.files() {
		if name == file {
			continue
		}
		for _, document := range m.documents[name] {
			project, _ := document.(fields)
			others, _ := project["services"].(fields)
			shared := related(path.Dir(file), path.Dir(name)) && slices.ContainsFunc(services, func(service string) bool { return others[service] != nil })
			if (shared || composeNames(path.Dir(name), project, file)) && !slices.Contains(found, name) {
				found = append(found, name)
			}
		}
	}
	return found
}

// composeDirectories lists the directories that have a Compose file.
func (m *Manifests) composeDirectories() []string {
	var found []string
	for _, name := range m.files() {
		isCompose := slices.ContainsFunc(m.documents[name], func(document any) bool {
			project, _ := document.(fields)
			_, hasServices := project["services"].(fields)
			_, hasSecrets := project["secrets"].(fields)
			return hasServices || hasSecrets || project["include"] != nil
		})
		if directory := path.Dir(name); isCompose && !slices.Contains(found, directory) {
			found = append(found, directory)
		}
	}
	return found
}

func within(inner, outer string) bool {
	return outer == "." || inner == outer || strings.HasPrefix(inner, outer+"/")
}

func related(first, second string) bool {
	return within(first, second) || within(second, first)
}

func composeNames(directory string, project fields, file string) bool {
	var named []any
	for _, entry := range listOf(project["include"]) {
		if long, isLong := entry.(fields); isLong {
			named = append(named, listOf(long["path"])...)
		} else {
			named = append(named, entry)
		}
	}
	services, _ := project["services"].(fields)
	for _, service := range services {
		content, _ := service.(fields)
		extended, _ := content["extends"].(fields)
		named = append(named, extended["file"])
	}
	return slices.ContainsFunc(named, func(entry any) bool {
		written, _ := entry.(string)
		inside, err := render.Within(directory, written)
		return err == nil && written != "" && inside == file
	})
}

// takesFrom lists the services of the same file whose settings or volumes a service takes over.
func takesFrom(service fields) []string {
	var found []string
	if service["extends"] != nil {
		found = append(found, nameIn(service["extends"], "service"))
	}
	for _, entry := range listOf(service["volumes_from"]) {
		written, _ := entry.(string)
		name, _, _ := strings.Cut(written, mountSeparator)
		found = append(found, name)
	}
	return found
}

// connected lists the services that take something over, if they have the image
// or take it from one that has, also through others.
func connected(services fields, withImage []string) []string {
	reached := slices.Clone(withImage)
	var found []string
	for grown := true; grown; {
		grown = false
		for _, name := range sortedKeys(services) {
			service, _ := services[name].(fields)
			sources := takesFrom(service)
			isReached := slices.Contains(reached, name) || slices.ContainsFunc(sources, func(source string) bool { return slices.Contains(reached, source) })
			if len(sources) > 0 && isReached && !slices.Contains(found, name) {
				found, reached, grown = append(found, name), append(reached, name), true
			}
		}
	}
	return found
}

// Mounts lists what the containers of an updated image are given by the files
// of the repository: bind mounts, configs, environment files and secrets of a
// Compose service, and the ConfigMaps of a workload that the kustomization in
// its directory generates from files. What can change that and is not
// followed is listed as well.
func (m *Manifests) Mounts(file string, update facts.Update) []Mount {
	found := &mounts{file: file, directory: path.Dir(file), image: facts.Container.Canonical(update.Package)}
	for _, document := range m.documents[file] {
		found.composeProject(document)
		found.workload(document)
	}
	beside, content := m.kustomizationIn(found.directory)
	found.configMaps(content)
	switch {
	case !found.isWorkload || beside == "":
	case content == nil:
		found.leaveOut(beside, CannotBeRead)
	default:
		found.kustomizationKeysOf(beside, content)
	}
	if !found.known {
		found.leaveOut(file, NoContainerFound)
	}
	for _, name := range m.overlays(file) {
		found.leaveOut(name, IsOverlay)
	}
	for _, name := range m.otherCompose(file, found.services) {
		found.leaveOut(name, OtherCompose)
	}
	return found.list
}
