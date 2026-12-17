// Package usage finds where a repository's files start a program that an
// image no longer has.
package usage

import (
	"encoding/json"
	"path"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/sharpintelligence/peephole/internal/change"
	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/rootfs"
)

const (
	imageKey    = "image"
	scriptStart = "#!"
	scriptPlace = "a script"
	here        = "./"

	changeDirectory  = "cd"
	workingDirectory = "WORKDIR"
	continuation     = "\\\n"
)

// Use is a program and the place that names it.
type Use struct {
	Program string
	Place   string
}

// Result lists the uses that were found. Known is false if the file does not
// show how the image is started. Unclear lists programs that a Dockerfile
// starts but may also install.
type Result struct {
	Uses    []Use
	Unclear []Use
	// NotUnderstood lists starts whose program depends on a variable or on
	// another directory.
	NotUnderstood []Use
	Known         bool
}

var (
	startKeys = []string{
		"command", "args", "entrypoint", "livenessProbe", "readinessProbe", "startupProbe", "lifecycle", "healthcheck", "post_start", "pre_stop",
	}
	directoryKeys     = []string{"workingDir", "working_dir"}
	instruction       = regexp.MustCompile(`(?im)^\s*([a-z]+)\s+(.*)$`)
	startInstructions = []string{"CMD", "ENTRYPOINT", "HEALTHCHECK", "SHELL"}
	buildInstructions = []string{"RUN", "COPY", "ADD"}
)

// Find looks for the programs in gone in a YAML file or a Dockerfile that refers to the image.
func Find(file string, content []byte, image string, gone []string) Result {
	wanted := map[string]bool{}
	for _, program := range gone {
		wanted[program] = true
	}
	if extension := path.Ext(file); extension == ".yaml" || extension == ".yml" {
		return findInYAML(file, content, image, wanted)
	}
	return findInDockerfile(string(content), wanted)
}

type search struct {
	image     string
	directory string
	gone      map[string]bool
	result    Result
}

func findInYAML(file string, content []byte, image string, gone map[string]bool) Result {
	documents, readable := change.Documents(file, content)
	if !readable {
		return Result{}
	}
	found := &search{image: facts.Container.Canonical(image), gone: gone}
	for _, document := range documents {
		found.walk(document.Root, document.Deploys)
	}
	return found.result
}

func (s *search) walk(node *yaml.Node, deploys bool) {
	if node.Kind == yaml.ScalarNode && strings.HasPrefix(node.Value, scriptStart) {
		s.match(scriptPlace, []string{strings.TrimPrefix(node.Value, scriptStart) + "\n"})
	}
	if deploys && node.Kind == yaml.MappingNode && s.startsImage(node) {
		s.result.Known = true
		s.directory = directoryOf(node)
		for key, value := range pairs(node) {
			if slices.Contains(startKeys, key) {
				s.collect(key, value)
			}
		}
	}
	for _, child := range node.Content {
		s.walk(child, deploys)
	}
}

func (s *search) collect(place string, node *yaml.Node) {
	var arguments []string
	if node.Kind == yaml.ScalarNode {
		arguments = []string{node.Value}
	}
	for _, child := range node.Content {
		if node.Kind == yaml.SequenceNode && child.Kind == yaml.ScalarNode {
			arguments = append(arguments, child.Value)
			continue
		}
		s.collect(place, child)
	}
	s.match(place, arguments)
}

func (s *search) match(place string, arguments []string) {
	programs := rootfs.Started(arguments)
	moves := slices.Contains(programs, changeDirectory)
	for _, program := range programs {
		inDirectory := strings.HasPrefix(program, here)
		elsewhere := moves || strings.HasPrefix(program, here+"..") || s.directory != "" && (!path.IsAbs(s.directory) || strings.Contains(s.directory, "$"))
		if strings.Contains(program, "$") || inDirectory && elsewhere {
			s.result.NotUnderstood = add(s.result.NotUnderstood, Use{Program: program, Place: place})
			continue
		}
		if inDirectory && s.directory != "" {
			program = path.Join(s.directory, program)
		}
		if s.gone[program] {
			s.result.Uses = add(s.result.Uses, Use{Program: program, Place: place})
		}
	}
}

func add(uses []Use, use Use) []Use {
	if slices.Contains(uses, use) {
		return uses
	}
	return append(uses, use)
}

// directoryOf returns the working directory a container sets itself.
func directoryOf(container *yaml.Node) string {
	for key, value := range pairs(container) {
		if slices.Contains(directoryKeys, key) {
			return value.Value
		}
	}
	return ""
}

func pairs(node *yaml.Node) func(yield func(string, *yaml.Node) bool) {
	return func(yield func(string, *yaml.Node) bool) {
		for index := 0; index+1 < len(node.Content); index += 2 {
			if !yield(node.Content[index].Value, node.Content[index+1]) {
				return
			}
		}
	}
}

func (s *search) startsImage(container *yaml.Node) bool {
	for key, value := range pairs(container) {
		if key != imageKey {
			continue
		}
		name := value.Value
		if value.Kind == yaml.MappingNode {
			fields := map[string]string{}
			for field, part := range pairs(value) {
				fields[field] = part.Value
			}
			name = strings.TrimPrefix(fields["registry"]+"/"+fields["repository"], "/")
		}
		return name != "" && facts.Container.Canonical(withoutVersion(name)) == s.image
	}
	return false
}

func withoutVersion(reference string) string {
	name, _, _ := strings.Cut(reference, "@")
	if colon := strings.LastIndex(name, ":"); colon > strings.LastIndex(name, "/") {
		name = name[:colon]
	}
	return name
}

func findInDockerfile(content string, gone map[string]bool) Result {
	found := &search{gone: gone}
	var built strings.Builder
	for _, match := range instruction.FindAllStringSubmatch(strings.ReplaceAll(content, continuation, " "), -1) {
		switch name := strings.ToUpper(match[1]); {
		case name == workingDirectory:
			found.directory = path.Join(found.directory, match[2])
		case slices.Contains(startInstructions, name):
			found.match(name, dockerArguments(match[2]))
		case slices.Contains(buildInstructions, name):
			built.WriteString(match[2] + "\n")
		}
	}
	result := Result{Known: true, NotUnderstood: found.result.NotUnderstood}
	for _, use := range found.result.Uses {
		if strings.Contains(built.String(), path.Base(use.Program)) {
			result.Unclear = append(result.Unclear, use)
		} else {
			result.Uses = append(result.Uses, use)
		}
	}
	return result
}

func dockerArguments(text string) []string {
	var arguments []string
	if json.Unmarshal([]byte(text), &arguments) == nil {
		return arguments
	}
	return []string{text + "\n"}
}
