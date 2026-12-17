// Package usage finds where a repository's files start a program that an
// image no longer has.
package usage

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"path"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/rootfs"
)

const (
	maxNodes     = 200_000
	imageKey     = "image"
	scriptStart  = "#!"
	scriptPlace  = "a script"
	continuation = "\\\n"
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
	Known   bool
}

var (
	startKeys = []string{
		"command", "args", "entrypoint", "livenessProbe", "readinessProbe", "startupProbe", "lifecycle", "healthcheck", "post_start", "pre_stop",
	}
	instruction       = regexp.MustCompile(`(?im)^\s*([a-z]+)\s+(.*)$`)
	startInstructions = []string{"CMD", "ENTRYPOINT", "HEALTHCHECK", "SHELL"}
	buildInstructions = []string{"RUN", "COPY", "ADD"}
	errTooComplex     = errors.New("too many nodes")
)

// Find looks for the programs in gone in a YAML file or a Dockerfile that refers to the image.
func Find(file string, content []byte, image string, gone []string) Result {
	wanted := map[string]bool{}
	for _, program := range gone {
		wanted[program] = true
	}
	if extension := path.Ext(file); extension == ".yaml" || extension == ".yml" {
		return findInYAML(content, image, wanted)
	}
	return findInDockerfile(string(content), wanted)
}

type search struct {
	image   string
	gone    map[string]bool
	result  Result
	visited int
}

func findInYAML(content []byte, image string, gone map[string]bool) Result {
	found := &search{image: facts.Container.Canonical(image), gone: gone}
	decoder := yaml.NewDecoder(bytes.NewReader(content))
	for {
		var document yaml.Node
		err := decoder.Decode(&document)
		if errors.Is(err, io.EOF) {
			return found.result
		}
		if err == nil {
			err = found.walk(&document)
		}
		if err != nil {
			return Result{}
		}
	}
}

func (s *search) walk(node *yaml.Node) error {
	if s.visited++; s.visited > maxNodes {
		return errTooComplex
	}
	switch node.Kind {
	case yaml.ScalarNode:
		if strings.HasPrefix(node.Value, scriptStart) {
			s.match(scriptPlace, []string{strings.TrimPrefix(node.Value, scriptStart) + "\n"})
		}
	case yaml.AliasNode:
		return s.walk(node.Alias)
	case yaml.MappingNode:
		if s.startsImage(node) {
			s.result.Known = true
			for key, value := range pairs(node) {
				if slices.Contains(startKeys, key) {
					if err := s.collect(key, value); err != nil {
						return err
					}
				}
			}
		}
	case yaml.DocumentNode, yaml.SequenceNode:
	}
	for _, child := range node.Content {
		if err := s.walk(child); err != nil {
			return err
		}
	}
	return nil
}

func (s *search) collect(place string, node *yaml.Node) error {
	if s.visited++; s.visited > maxNodes {
		return errTooComplex
	}
	if node.Kind == yaml.AliasNode {
		return s.collect(place, node.Alias)
	}
	var arguments []string
	for _, child := range node.Content {
		if node.Kind == yaml.SequenceNode && child.Kind == yaml.ScalarNode {
			arguments = append(arguments, child.Value)
			continue
		}
		if err := s.collect(place, child); err != nil {
			return err
		}
	}
	if node.Kind == yaml.ScalarNode {
		arguments = []string{node.Value}
	}
	s.match(place, arguments)
	return nil
}

func (s *search) match(place string, arguments []string) {
	for _, program := range rootfs.Started(arguments) {
		if use := (Use{Program: program, Place: place}); s.gone[program] && !slices.Contains(s.result.Uses, use) {
			s.result.Uses = append(s.result.Uses, use)
		}
	}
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
		case slices.Contains(startInstructions, name):
			found.match(name, dockerArguments(match[2]))
		case slices.Contains(buildInstructions, name):
			built.WriteString(match[2] + "\n")
		}
	}
	result := Result{Known: true}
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
