package action

import (
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

const (
	workflowRuntime  = "reusable workflow"
	localPrefix      = "./"
	imagePrefix      = "docker://"
	dockerfilePrefix = "image built from "
	descriptionKey   = "description"
	requiredValue    = "true"
)

var (
	pinnedLoad = regexp.MustCompile(`@(?:[0-9a-f]{40}|sha256:[0-9a-f]{64})$`)
	fromImage  = regexp.MustCompile(`(?im)^\s*FROM\s+(?:--\S+\s+)*(\S+)(?:\s+AS\s+(\S+))?`)

	// readsToken finds where a definition takes the token or secrets of the
	// workflow by itself. A whole context holds them as well.
	readsToken = regexp.MustCompile(`(?i)github\s*(?:\.\s*token\b|\[)|secrets\s*[.\[]|tojson\(\s*(?:github|secrets)\b`)

	// namedPermission finds a permission of a workflow's token in any text.
	namedPermission = regexp.MustCompile(`\b(actions|artifact-metadata|attestations|checks|contents|deployments|discussions|id-token|issues|models|packages|pages|pull-requests|repository-projects|security-events|statuses)\s*:\s*(read|write)\b`)
	everyPermission = regexp.MustCompile(`\bpermissions\s*:\s*(write-all)\b`)
)

// input is one input of an action or a reusable workflow.
type input struct {
	fallback string
	required bool
}

// definition is what an action.yml or a reusable workflow says about itself.
type definition struct {
	inputs      map[string]input
	outputs     map[string]bool
	runtime     string
	scripts     map[string]string
	loads       []string
	builds      string
	readsToken  bool
	secrets     []string
	permissions []string
}

type declaredInput struct {
	Default  yaml.Node `yaml:"default"`
	Required yaml.Node `yaml:"required"`
}

type step struct {
	Uses string `yaml:"uses"`
}

type actionFile struct {
	Inputs  map[string]declaredInput `yaml:"inputs"`
	Outputs map[string]yaml.Node     `yaml:"outputs"`
	Runs    struct {
		Using string               `yaml:"using"`
		Image string               `yaml:"image"`
		Steps []yaml.Node          `yaml:"steps"`
		Other map[string]yaml.Node `yaml:",inline"`
	} `yaml:"runs"`
}

type workflowFile struct {
	On struct {
		Call *struct {
			Inputs  map[string]declaredInput `yaml:"inputs"`
			Outputs map[string]yaml.Node     `yaml:"outputs"`
			Secrets map[string]yaml.Node     `yaml:"secrets"`
		} `yaml:"workflow_call"`
	} `yaml:"on"`
	Permissions yaml.Node            `yaml:"permissions"`
	Jobs        map[string]yaml.Node `yaml:"jobs"`
}

type job struct {
	Uses        string               `yaml:"uses"`
	Permissions yaml.Node            `yaml:"permissions"`
	Container   yaml.Node            `yaml:"container"`
	Services    map[string]yaml.Node `yaml:"services"`
	Steps       []yaml.Node          `yaml:"steps"`
}

// readAction reads an action.yml. If it builds its own image, the caller has
// to add the Dockerfile that builds names.
func readAction(content []byte) (definition, error) {
	var file actionFile
	if err := yaml.Unmarshal(content, &file); err != nil {
		return definition{}, fmt.Errorf("the definition is not valid: %w", err)
	}
	if file.Runs.Using == "" {
		return definition{}, errNoRuntime
	}
	found := definition{inputs: inputsOf(file.Inputs), outputs: namesOf(file.Outputs), runtime: strings.ToLower(file.Runs.Using), scripts: map[string]string{}, readsToken: takesToken(content)}
	loads, err := loadsOf(file.Runs.Steps)
	if err != nil {
		return definition{}, err
	}
	found.loads = loads
	if strings.HasPrefix(file.Runs.Image, imagePrefix) {
		found.loads = append(found.loads, file.Runs.Image)
	} else {
		found.builds = file.Runs.Image
	}
	for index, step := range file.Runs.Steps {
		found.scripts[fmt.Sprintf("step %d", index+1)] = encoded(step)
	}
	for key, value := range file.Runs.Other {
		found.scripts[key] = encoded(value)
	}
	return found, nil
}

func readWorkflow(content []byte) (definition, error) {
	var file workflowFile
	if err := yaml.Unmarshal(content, &file); err != nil {
		return definition{}, fmt.Errorf("the definition is not valid: %w", err)
	}
	call := file.On.Call
	if len(file.Jobs) == 0 {
		return definition{}, errNoRuntime
	}
	found := definition{inputs: map[string]input{}, outputs: map[string]bool{}, runtime: workflowRuntime, scripts: map[string]string{}, readsToken: takesToken(content)}
	if call != nil {
		found.inputs, found.outputs = inputsOf(call.Inputs), namesOf(call.Outputs)
		for name, value := range call.Secrets {
			found.secrets = append(found.secrets, name+" "+encoded(value))
		}
	}
	if !file.Permissions.IsZero() {
		found.permissions = append(found.permissions, encoded(file.Permissions))
	}
	for name, node := range file.Jobs {
		var job job
		if err := node.Decode(&job); err != nil {
			return definition{}, fmt.Errorf("the definition is not valid: %w", err)
		}
		loads, err := loadsOf(job.Steps)
		if err != nil {
			return definition{}, err
		}
		found.loads = append(found.loads, loads...)
		if job.Uses != "" {
			found.loads = append(found.loads, job.Uses)
		}
		for _, image := range append(slices.Collect(maps.Values(job.Services)), job.Container) {
			if text := imageOf(image); text != "" {
				found.loads = append(found.loads, imagePrefix+text)
			}
		}
		if !job.Permissions.IsZero() {
			found.permissions = append(found.permissions, name+" "+encoded(job.Permissions))
		}
		found.scripts["job "+name] = encoded(node)
	}
	slices.Sort(found.permissions)
	slices.Sort(found.secrets)
	return found, nil
}

func inputsOf(declared map[string]declaredInput) map[string]input {
	inputs := map[string]input{}
	for name, value := range declared {
		inputs[strings.ToLower(name)] = input{fallback: encoded(value.Default), required: strings.EqualFold(value.Required.Value, requiredValue)}
	}
	return inputs
}

func namesOf(declared map[string]yaml.Node) map[string]bool {
	names := map[string]bool{}
	for name := range declared {
		names[strings.ToLower(name)] = true
	}
	return names
}

func loadsOf(steps []yaml.Node) ([]string, error) {
	var loads []string
	for _, node := range steps {
		var step step
		if err := node.Decode(&step); err != nil {
			return nil, fmt.Errorf("a step of the definition is not valid: %w", err)
		}
		if step.Uses != "" {
			loads = append(loads, step.Uses)
		}
	}
	return loads, nil
}

func imageOf(node yaml.Node) string {
	if node.Kind == yaml.ScalarNode {
		return node.Value
	}
	var container struct {
		Image string `yaml:"image"`
	}
	if node.Decode(&container) != nil {
		return encoded(node)
	}
	return container.Image
}

// encoded writes a value without its comments and layout.
func encoded(node yaml.Node) string {
	if node.IsZero() {
		return ""
	}
	if node.Kind == yaml.ScalarNode {
		return node.Value
	}
	var value any
	if node.Decode(&value) != nil {
		return node.Value
	}
	text, _ := yaml.Marshal(value)
	return strings.TrimSpace(string(text))
}

// takesToken looks at everything but descriptions.
func takesToken(content []byte) bool {
	var document yaml.Node
	return yaml.Unmarshal(content, &document) == nil && anyValue(&document, readsToken.MatchString)
}

func anyValue(node *yaml.Node, matches func(string) bool) bool {
	if node.Kind == yaml.ScalarNode {
		return matches(node.Value)
	}
	for index, child := range node.Content {
		if node.Kind == yaml.MappingNode && index%2 == 1 && node.Content[index-1].Value == descriptionKey {
			continue
		}
		if anyValue(child, matches) {
			return true
		}
	}
	return false
}

// baseImages lists the images a Dockerfile starts from, without its own stages.
func baseImages(dockerfile []byte) []string {
	var images, stages []string
	for _, match := range fromImage.FindAllStringSubmatch(string(dockerfile), -1) {
		if !slices.Contains(stages, match[1]) {
			images = append(images, imagePrefix+match[1])
		}
		stages = append(stages, match[2])
	}
	return images
}

// isMovable reports whether what a name loads can change without the name.
func isMovable(load string) bool {
	return !pinnedLoad.MatchString(load) && !strings.HasPrefix(load, localPrefix) && !strings.HasPrefix(load, dockerfilePrefix)
}

func permissionsIn(text string) map[string]bool {
	named := map[string]bool{}
	for _, match := range namedPermission.FindAllStringSubmatch(text, -1) {
		named[match[1]+": "+match[2]] = true
	}
	for _, match := range everyPermission.FindAllStringSubmatch(text, -1) {
		named[match[1]] = true
	}
	return named
}
