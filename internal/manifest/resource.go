// Package manifest compares two sets of rendered Kubernetes resources and
// finds the changes that going back to the previous version does not undo.
package manifest

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

const (
	maxResources  = 10000
	hookKey       = "helm.sh/hook"
	hookPolicyKey = "helm.sh/hook-delete-policy"
	argoHookKey   = "argocd.argoproj.io/hook"
	recreatedHook = "before-hook-creation"
	testHook      = "test"
	listKind      = "List"
	sopsField     = "sops"
)

// ErrUnreadable means the rendered text is not a set of resources.
var ErrUnreadable = errors.New("the rendered text cannot be read")

// ErrAmbiguous means two resources have the same kind, namespace and name.
var ErrAmbiguous = errors.New("rendered twice")

var generatedSuffix = regexp.MustCompile(`-[bcdfghkmt2456789]{10}$`)

type object = map[string]any

type identity struct {
	group     string
	kind      string
	namespace string
	name      string
}

func (i identity) String() string {
	if i.namespace == "" {
		return i.kind + " " + i.name
	}
	return i.kind + " " + i.namespace + "/" + i.name
}

func (i identity) qualifiedKind() string {
	return i.group + "/" + i.kind
}

// Resource is one rendered resource.
type Resource struct {
	identity
	content object
}

// Parse reads the output of helm or kustomize. Resources in defaultNamespace
// are treated like those that name no namespace. Helm tests are skipped.
func Parse(rendered []byte, defaultNamespace string) ([]Resource, error) {
	var resources []Resource
	seen := map[identity]bool{}
	decoder := yaml.NewDecoder(bytes.NewReader(rendered))
	for {
		var document any
		err := decoder.Decode(&document)
		if errors.Is(err, io.EOF) {
			return resources, nil
		}
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrUnreadable, err)
		}
		if document == nil {
			continue
		}
		content, valid := normalise(document).(object)
		if !valid {
			return nil, fmt.Errorf("%w: a document is not a resource", ErrUnreadable)
		}
		for _, item := range unwrap(content) {
			resource, err := describe(item, defaultNamespace)
			if err != nil {
				return nil, err
			}
			if resource.isTest() {
				continue
			}
			if seen[resource.identity] {
				return nil, fmt.Errorf("%w: %s", ErrAmbiguous, resource.identity)
			}
			seen[resource.identity] = true
			resources = append(resources, resource)
			if len(resources) > maxResources {
				return nil, fmt.Errorf("%w: more than %d resources", ErrUnreadable, maxResources)
			}
		}
	}
}

func unwrap(content object) []object {
	items, isList := content["items"].([]any)
	if !isList || !strings.HasSuffix(text(content["kind"]), listKind) {
		return []object{content}
	}
	var unwrapped []object
	for _, item := range items {
		child, _ := item.(object)
		unwrapped = append(unwrapped, unwrap(child)...)
	}
	return unwrapped
}

func describe(content object, defaultNamespace string) (Resource, error) {
	group, _, grouped := strings.Cut(text(content["apiVersion"]), "/")
	if !grouped {
		group = ""
	}
	resource := Resource{content: content, identity: identity{
		group: group, kind: text(content["kind"]), namespace: text(at(content, "metadata", "namespace")), name: text(at(content, "metadata", "name")),
	}}
	if resource.kind == "" || resource.name == "" {
		return Resource{}, fmt.Errorf("%w: a resource has no kind or name", ErrUnreadable)
	}
	if resource.namespace == defaultNamespace {
		resource.namespace = ""
	}
	return resource, nil
}

func (r Resource) annotation(name string) string {
	return text(at(r.content, "metadata", "annotations", name))
}

func (r Resource) isTest() bool {
	hooks := strings.Split(r.annotation(hookKey), ",")
	return slices.ContainsFunc(hooks, func(hook string) bool { return strings.HasPrefix(strings.TrimSpace(hook), testHook) })
}

func (r Resource) recreated() bool {
	policy := r.annotation(hookPolicyKey)
	isHook := r.annotation(hookKey) != "" || r.annotation(argoHookKey) != ""
	return isHook && (policy == "" || strings.Contains(policy, recreatedHook))
}

func normalise(value any) any {
	switch typed := value.(type) {
	case map[string]any:
		for key, child := range typed {
			if child == nil {
				delete(typed, key)
				continue
			}
			typed[key] = normalise(child)
		}
		return typed
	case map[any]any:
		converted := make(object, len(typed))
		for key, child := range typed {
			converted[fmt.Sprint(key)] = child
		}
		return normalise(converted)
	case []any:
		for index, child := range typed {
			typed[index] = normalise(child)
		}
		return typed
	case time.Time:
		return typed.Format(time.RFC3339Nano)
	default:
		return value
	}
}

func at(content any, path ...string) any {
	for _, segment := range path {
		fields, _ := content.(object)
		content = fields[segment]
	}
	return content
}

func text(value any) string {
	written, _ := value.(string)
	return written
}

func list(value any) []any {
	items, _ := value.([]any)
	return items
}

func texts(value any) []string {
	var found []string
	for _, item := range list(value) {
		found = append(found, fmt.Sprint(item))
	}
	return found
}
