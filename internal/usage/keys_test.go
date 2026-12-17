package usage_test

import (
	"bytes"
	"errors"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/sharpintelligence/peephole/internal/usage"
)

const (
	keyReason = "not followed: this key is not on the list of those known to leave alone what is mounted"

	basePod  = "apiVersion: v1\nkind: Pod\nmetadata: {name: web}\nspec:\n  containers: [{name: web, image: 'nginx:1.2', volumeMounts: [{name: c, mountPath: /c}]}]\n  volumes: [{name: c, configMap: {name: conf}}]\n"
	baseText = "resources: [pod.yaml]\nconfigMapGenerator: [{name: conf, files: [x.conf]}]\n"
)

func keys(file string, names ...string) []usage.Mount {
	var found []usage.Mount
	for _, name := range names {
		found = append(found, usage.Mount{Path: file + ", " + name, Reason: keyReason})
	}
	return found
}

func TestOnlyKnownKeysOfAComposeFileAreTakenAsTheyRead(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		text string
		want []usage.Mount
	}{
		"known":                {"name: shop\nversion: '3'\nx-a: {b: 1}\nnetworks: {n: {}}\nvolumes: {data: {}}\nservices: {web: {image: nginx, command: x, environment: {A: b}, ports: ['80'], healthcheck: {test: x}, deploy: {replicas: 1}, x-note: y, tmpfs: /tmp, volumes: ['data:/d']}}", nil},
		"known to change":      {"services: {web: {image: nginx, develop: {watch: [{action: sync, path: ./a, target: /a}]}}}", keys("compose.yaml", "service web, key develop")},
		"unknown":              {"later: {}\nservices: {web: {image: nginx, later: 1, build: .}}", keys("compose.yaml", "service web, key build", "service web, key later", "key later")},
		"of another service":   {"services: {web: {image: nginx}, side: {image: busybox, later: 1}}", nil},
		"unknown kind":         {"services: {web: {image: nginx, volumes: [{type: image, source: other, target: /a}, {source: ./a, target: /a}]}}", keys("compose.yaml", "service web, volume other", "service web, volume ./a")},
		"volume with a device": {"volumes: {data: {driver_opts: {type: none, o: bind, device: ./conf}}, side: {driver_opts: {o: bind}}}\nservices: {web: {image: nginx, volumes: ['data:/d']}, two: {image: nginx, volumes: [{type: volume, source: data, target: /d}]}}", keys("compose.yaml", "volume data, key driver_opts")},
	} {
		if got := mounts("compose.yaml", test.text, "nginx", nil); !slices.Equal(got, test.want) {
			t.Errorf("%s: %+v, want %+v", name, got, test.want)
		}
	}
}

func TestOnlyKnownKeysOfAKustomizationAreTakenAsTheyRead(t *testing.T) {
	t.Parallel()

	shownFile := shown("base/x.conf")
	for name, test := range map[string]struct {
		text string
		want []usage.Mount
	}{
		"unknown key":        {baseText + "later: 1\n", append(shownFile, keys("base/kustomization.yaml", "key later")...)},
		"case matters":       {baseText + "Namespace: a\n", append(shownFile, keys("base/kustomization.yaml", "key Namespace")...)},
		"merge":              {"resources: [pod.yaml]\nconfigMapGenerator: [{name: conf, behavior: merge, files: [x.conf]}]", append(shownFile, keys("base/kustomization.yaml", "configMapGenerator conf, key behavior")...)},
		"replace of another": {baseText[:len(baseText)-2] + ", {name: other, behavior: replace}]", append(shownFile, keys("base/kustomization.yaml", "configMapGenerator other, key behavior")...)},
		"create":             {"resources: [pod.yaml]\nconfigMapGenerator: [{name: conf, behavior: create, files: [x.conf]}]", shownFile},
		"labels with fields": {baseText + "labels: [{pairs: {a: b}, includeSelectors: true}, {pairs: {name: two}, fields: [{path: spec/volumes/configMap}]}]\n", append(shownFile, keys("base/kustomization.yaml", "labels, key fields")...)},
		"unknown in a map":   {"resources: [pod.yaml]\nconfigMapGenerator: [{name: conf, later: 1, files: [x.conf]}]", append(shownFile, keys("base/kustomization.yaml", "configMapGenerator conf, key later")...)},
		"cannot be read":     {"resources: [", []usage.Mount{{Path: "ConfigMap conf", Reason: usage.NotGenerated}, {Path: "base/kustomization.yaml", Reason: "not followed: it cannot be read"}}},
		"two documents":      {baseText + "---\na: 1", []usage.Mount{{Path: "ConfigMap conf", Reason: usage.NotGenerated}, {Path: "base/kustomization.yaml", Reason: "not followed: it cannot be read"}}},
	} {
		if got := mounts("base/pod.yaml", basePod, "nginx", map[string]string{"base/kustomization.yaml": test.text}); !slices.Equal(got, test.want) {
			t.Errorf("%s: %+v, want %+v", name, got, test.want)
		}
	}
	if got := mounts("base/compose.yaml", "services: {web: {image: nginx}}", "nginx", map[string]string{"base/kustomization.yaml": "patches: []"}); len(got) != 0 {
		t.Errorf("a Compose file beside a kustomization: %+v", got)
	}
}

// TestKustomizeItselfAgreesWithTheKnownKeys builds each example with the real
// program and looks whether the pod still gets base/x.conf at its place.
func TestKustomizeItselfAgreesWithTheKnownKeys(t *testing.T) {
	t.Parallel()

	program := os.Getenv("PEEPHOLE_KUSTOMIZE")
	if program == "" {
		if os.Getenv("PEEPHOLE_TEST_REQUIRE_SANDBOX") != "" {
			t.Fatal("PEEPHOLE_KUSTOMIZE has to be set")
		}
		t.Skip("set PEEPHOLE_KUSTOMIZE to run this test")
	}
	others := map[string]string{
		"base/x.conf": "from base", "base/y.conf": "from elsewhere", "base/second.yaml": "apiVersion: v1\nkind: Service\nmetadata: {name: second}\nspec: {ports: [{port: 80}]}\n",
		"base/scaled.yaml":         "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: scaled}\nspec: {template: {spec: {containers: [{name: a, image: busybox}]}}}\n",
		"extra/kustomization.yaml": "apiVersion: kustomize.config.k8s.io/v1alpha1\nkind: Component\nconfigMapGenerator: [{name: conf, behavior: replace, files: [x.conf]}]\n", "extra/x.conf": "from elsewhere",
		"base/move.yaml": "apiVersion: builtin\nkind: PatchTransformer\nmetadata: {name: move}\ntarget: {kind: Pod}\npatch: '- {op: replace, path: /spec/containers/0/volumeMounts/0/mountPath, value: /elsewhere}'\n",
	}
	for text, harmless := range map[string]bool{
		"": true,
		"apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\nmetadata: {name: a}\n": true,
		"namespace: shop\n":                true,
		"namePrefix: a-\nnameSuffix: -b\n": true,
		"labels: [{pairs: {a: b}, includeSelectors: true, includeTemplates: true}]\n":                             true,
		"commonLabels: {a: b}\ncommonAnnotations: {c: d}\n":                                                       true,
		"images: [{name: nginx, newName: other.example/nginx, newTag: '2'}]\n":                                    true,
		"secretGenerator: [{name: conf, literals: [a=b]}]\n":                                                      true,
		"generatorOptions: {disableNameSuffixHash: true, immutable: true, labels: {a: b}, annotations: {c: d}}\n": true,
		"sortOptions: {order: fifo}\nbuildMetadata: [originAnnotations]\n":                                        true,
		"resources: [pod.yaml, second.yaml, scaled.yaml]\nreplicas: [{name: scaled, count: 3}]\n":                 true,
		"labels: [{pairs: {name: two}, fields: [{path: spec/volumes/configMap, kind: Pod}]}]\n":                   false,
		"components: [../extra]\n":    false,
		"transformers: [move.yaml]\n": false,
		"patches: [{target: {kind: Pod}, patch: '- {op: replace, path: /spec/containers/0/volumeMounts/0/mountPath, value: /elsewhere}'}]\n":                                       false,
		"patchesJson6902: [{target: {version: v1, kind: Pod, name: web}, patch: '- {op: replace, path: /spec/containers/0/volumeMounts/0/mountPath, value: /elsewhere}'}]\n":       false,
		"patchesStrategicMerge: ['{apiVersion: v1, kind: Pod, metadata: {name: web}, spec: {volumes: [{name: c, configMap: null, emptyDir: {}}]}}']\n":                             false,
		"replacements: [{source: {kind: Pod, name: web, fieldPath: metadata.name}, targets: [{select: {kind: Pod}, fieldPaths: [spec.containers.0.volumeMounts.0.mountPath]}]}]\n": false,
	} {
		t.Run(strings.TrimSpace(text), func(t *testing.T) {
			t.Parallel()

			files := maps.Clone(others)
			files["base/pod.yaml"], files["base/kustomization.yaml"] = basePod, baseText+text
			if strings.HasPrefix(text, "resources") {
				files["base/kustomization.yaml"] = strings.Replace(baseText, "resources: [pod.yaml]\n", text, 1)
			}
			root := t.TempDir()
			for name, content := range files {
				target := filepath.Join(root, filepath.FromSlash(name))
				if err := errors.Join(os.MkdirAll(filepath.Dir(target), 0o700), os.WriteFile(target, []byte(content), 0o600)); err != nil {
					t.Fatal(err)
				}
			}
			built, err := exec.CommandContext(t.Context(), program, "build", filepath.Join(root, "base")).Output() //nolint:gosec // the tool the project pins
			if err != nil {
				t.Fatal(err)
			}
			unlisted := mounts("base/pod.yaml", basePod, "nginx", map[string]string{"base/kustomization.yaml": files["base/kustomization.yaml"]})
			if gets := podGets(t, built, "/c", "from base"); gets != harmless || slices.Equal(unlisted, shown("base/x.conf")) != harmless {
				t.Errorf("the pod gets the file = %t, want %t; mounts %+v\n%s", gets, harmless, unlisted, built)
			}
		})
	}
}

type object struct {
	Kind     string
	Metadata struct{ Name string }
	Data     map[string]string
	Spec     struct {
		Containers []struct {
			VolumeMounts []struct {
				MountPath string `yaml:"mountPath"`
			} `yaml:"volumeMounts"`
		}
		Volumes []struct {
			ConfigMap struct{ Name string } `yaml:"configMap"`
		}
	}
}

func podGets(t *testing.T, built []byte, place, content string) bool {
	t.Helper()
	var pod object
	texts := map[string]string{}
	for decoder := yaml.NewDecoder(bytes.NewReader(built)); ; {
		var found object
		err := decoder.Decode(&found)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		switch found.Kind {
		case "Pod":
			pod = found
		case "ConfigMap":
			texts[found.Metadata.Name] = found.Data["x.conf"]
		}
	}
	return pod.Spec.Containers[0].VolumeMounts[0].MountPath == place && texts[pod.Spec.Volumes[0].ConfigMap.Name] == content
}

// TestKeysLookAtEveryLineOnlyAFewTimes counts instead of measuring time.
func TestKeysLookAtEveryLineOnlyAFewTimes(t *testing.T) {
	t.Parallel()

	const count, timesPerLine = 3000, 12
	for name, text := range map[string]string{
		"steps": strings.Repeat("      - run: make # 1\n", count), "a list in brackets": "      - with: [\n" + strings.Repeat("          1.2,\n", count) + "          ]\n",
		"dashes on their own line": strings.Repeat("      -\n        run: make\n", count),
	} {
		content := "jobs:\n  a:\n    steps:\n" + text
		lines := make([]int, strings.Count(content, "\n"))
		for index := range lines {
			lines[index] = index + 1
		}
		keys, steps := usage.KeysWithSteps([]byte(content), lines)
		if len(keys) < count || steps > timesPerLine*len(lines) {
			t.Errorf("%s: %d keys, looked %d times at %d lines", name, len(keys), steps, len(lines))
		}
	}
}
