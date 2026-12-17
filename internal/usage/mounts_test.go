package usage_test

import (
	"slices"
	"testing"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/usage"
)

func shown(paths ...string) []usage.Mount {
	mounts := make([]usage.Mount, len(paths))
	for index, path := range paths {
		mounts[index] = usage.Mount{Path: path}
	}
	return mounts
}

// mounts adds the file with the update and the others to one repository.
func mounts(file, text, name string, others map[string]string) []usage.Mount {
	var manifests usage.Manifests
	manifests.Add(file, []byte(text), true)
	for other, content := range others {
		manifests.Add(other, []byte(content), false)
	}
	return manifests.Mounts(file, facts.Update{Package: name})
}

func TestWhatAComposeServiceIsGiven(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		text string
		want []usage.Mount
	}{
		"short":                  {"services: {web: {image: nginx:1.2, volumes: ['./nginx.conf:/etc/nginx/nginx.conf:ro', ../shared/mime.types:/m]}}", shown("apps/web/nginx.conf", "apps/shared/mime.types")},
		"long":                   {"services: {web: {image: nginx:1.2, volumes: [{type: bind, source: ./conf.d, target: /etc/nginx/conf.d}]}}", shown("apps/web/conf.d")},
		"full name":              {"services: {web: {image: 'docker.io/library/nginx:1.2@sha256:aa', volumes: ['./a:/a']}}", shown("apps/web/a")},
		"config":                 {"services: {web: {image: nginx, configs: [main, {source: side, target: /s}]}}\nconfigs: {main: {file: ./main.conf}, side: {file: side.conf}, other: {file: ./other}}", shown("apps/web/main.conf", "apps/web/side.conf")},
		"merge":                  {"x-base: &base {volumes: ['./a:/a']}\nservices: {web: {<<: *base, image: nginx}}", shown("apps/web/a")},
		"alias":                  {"x-image: &image nginx:1.2\nservices: {web: {image: *image, volumes: ['./a:/a']}}", shown("apps/web/a")},
		"same file twice":        {"services: {web: {image: nginx, volumes: ['./a:/a']}, two: {image: nginx, volumes: ['./a:/b', './b:/c']}}", shown("apps/web/a", "apps/web/b")},
		"another service":        {"services: {web: {image: nginx}, database: {image: postgres, volumes: ['./a:/a']}}", nil},
		"named volumes":          {"services: {web: {image: nginx, volumes: ['data:/data', /cache, {type: volume, source: data, target: /d}, {type: tmpfs, target: /t}]}}", nil},
		"outside":                {"services: {web: {image: nginx, volumes: ['/etc/ssl:/ssl', '~/x:/x', '../../../up:/up']}}", []usage.Mount{{Path: "/etc/ssl", Reason: usage.OutsideRepository}, {Path: "~/x", Reason: usage.OutsideRepository}, {Path: "../../../up", Reason: usage.OutsideRepository}}},
		"variables":              {"services: {web: {image: nginx, volumes: ['${DIR:-./conf}:/a', {type: bind, source: './$X', target: /x}]}}", []usage.Mount{{Path: "${DIR:-./conf}:/a", Reason: usage.PathHasVariable}, {Path: "./$X", Reason: usage.PathHasVariable}}},
		"environment, secrets":   {"services: {web: {image: nginx, env_file: [web.env, {path: b.env}], secrets: [key, {source: two}], volumes: ['./plain:/run/secrets/k']}}", append(shown("apps/web/plain", "apps/web/web.env", "apps/web/b.env"), usage.Mount{Path: "secret key", Reason: usage.DeclaredPrivate}, usage.Mount{Path: "secret two", Reason: usage.DeclaredPrivate})},
		"variable in the target": {"services: {web: {image: nginx, volumes: ['./a:${T}/a', 'data:${T}/b']}}", shown("apps/web/a")},
		"one environment file":   {"services: {web: {image: nginx, env_file: web.env}}", shown("apps/web/web.env")},
		"config without file":    {"services: {web: {image: nginx, configs: [main, gone]}}\nconfigs: {main: {content: x}}", []usage.Mount{{Path: "config main", Reason: usage.NoFileNamed}, {Path: "config gone", Reason: usage.NoFileNamed}}},
		"no such image":          {"services: {web: {image: '${IMAGE:-nginx:1.2}', volumes: ['./a:/a']}}", []usage.Mount{{Path: "apps/web/compose.yaml", Reason: usage.NoContainerFound}}},
		"not YAML":               {"services: {", []usage.Mount{{Path: "apps/web/compose.yaml", Reason: usage.NoContainerFound}}},
		"nonsense":               {"services: {web: {image: nginx, volumes: [1, {type: bind}, ''], configs: 3}}", []usage.Mount{{Path: "config ", Reason: usage.NoFileNamed}}},
	} {
		if got := mounts("apps/web/compose.yaml", test.text, "nginx", nil); !slices.Equal(got, test.want) {
			t.Errorf("%s: %+v, want %+v", name, got, test.want)
		}
	}
}

const workload = `apiVersion: batch/v1
kind: CronJob
spec:
  jobTemplate:
    spec:
      template:
        spec:
          containers:
            - name: side
              image: busybox
              volumeMounts: [{name: other, mountPath: /o}]
            - name: web
              image: nginx:1.2
              envFrom: [{configMapRef: {name: environment}}, {secretRef: {name: hidden}}]
              env: [{name: A, valueFrom: {configMapKeyRef: {name: single, key: a}}}]
              volumeMounts: [{name: conf, mountPath: /c}, {name: both, mountPath: /b}]
          volumes:
            - {name: conf, configMap: {name: conf}}
            - {name: both, projected: {sources: [{configMap: {name: joined}}, {secret: {name: hidden}}]}}
            - {name: other, configMap: {name: not-ours}}
            - {name: unused, configMap: {name: not-mounted}}
`

func TestWhatAKustomizationGeneratesForAWorkload(t *testing.T) {
	t.Parallel()

	missing := func(names ...string) []usage.Mount {
		mounts := make([]usage.Mount, len(names))
		for index, name := range names {
			mounts[index] = usage.Mount{Path: "ConfigMap " + name, Reason: usage.NotGenerated}
		}
		return mounts
	}
	for name, test := range map[string]struct {
		kustomization string
		want          []usage.Mount
	}{
		"generated": {
			"resources: [job.yaml]\nconfigMapGenerator:\n- {name: conf, files: [nginx.conf, mime=../shared/mime.types]}\n- {name: joined, files: [b.conf]}\n- {name: environment, envs: [web.properties]}\n- {name: single, literals: [a=1], env: one.properties}\n- {name: not-ours, files: [no]}\n- {name: not-mounted, files: [no]}",
			slices.Concat(shown("jobs/nginx.conf", "shared/mime.types", "jobs/b.conf", "jobs/web.properties", "jobs/one.properties"), []usage.Mount{{Path: "ConfigMap single", Reason: usage.HasLiterals}}),
		},
		"address":               {"resources: [job.yaml]\nconfigMapGenerator: [{name: conf, files: ['x=https://h.example/x']}]", append([]usage.Mount{{Path: "https://h.example/x", Reason: usage.RemoteAddress}}, missing("joined", "environment", "single")...)},
		"partly":                {"resources: [./job.yaml]\nconfigMapGenerator: [{name: conf, files: [nginx.conf]}, {name: conf, files: [second.conf]}]", append(shown("jobs/nginx.conf", "jobs/second.conf"), missing("joined", "environment", "single")...)},
		"workload not listed":   {"resources: [other.yaml]\nconfigMapGenerator: [{name: conf, files: [nginx.conf]}]", missing("conf", "joined", "environment", "single")},
		"no kustomization":      {"", missing("conf", "joined", "environment", "single")},
		"broken kustomization":  {"resources: [", append(missing("conf", "joined", "environment", "single"), usage.Mount{Path: "jobs/kustomization.yml", Reason: usage.CannotBeRead})},
		"several kustomization": {"resources: [job.yaml]\n---\nresources: [job.yaml]", append(missing("conf", "joined", "environment", "single"), usage.Mount{Path: "jobs/kustomization.yml", Reason: usage.CannotBeRead})},
	} {
		others := map[string]string{}
		if test.kustomization != "" {
			others["jobs/kustomization.yml"] = test.kustomization
		}
		if got := mounts("jobs/job.yaml", workload, "docker.io/nginx", others); !slices.Equal(got, test.want) {
			t.Errorf("%s: %+v, want %+v", name, got, test.want)
		}
	}
	if got := mounts("jobs/Dockerfile", "FROM nginx:1.2", "nginx", nil); !slices.Equal(got, []usage.Mount{{Path: "jobs/Dockerfile", Reason: usage.NoContainerFound}}) {
		t.Errorf("Dockerfile: %+v", got)
	}
}

func notFollowed(reason string, names ...string) []usage.Mount {
	var found []usage.Mount
	for _, name := range names {
		found = append(found, usage.Mount{Path: name, Reason: reason})
	}
	return found
}

func TestServicesThatTakeFromAnotherAreNotFollowed(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		text string
		want []usage.Mount
	}{
		"extends":              {"services: {base: {volumes: ['./a:/a']}, web: {image: nginx, extends: {service: base}}}", notFollowed(usage.TakesFromService, "service web")},
		"extends by name":      {"services: {base: {}, web: {image: nginx, extends: base}}", notFollowed(usage.TakesFromService, "service web")},
		"extends another file": {"services: {web: {image: nginx, extends: {file: ../base.yaml, service: base}}}", notFollowed(usage.TakesFromService, "service web")},
		"is extended":          {"services: {base: {image: nginx}, web: {extends: {service: base}, volumes: ['./a:/a']}}", notFollowed(usage.TakesFromService, "service web")},
		"is extended twice":    {"services: {base: {image: nginx}, a: {extends: b}, b: {extends: base}}", notFollowed(usage.TakesFromService, "service b", "service a")},
		"volumes from":         {"services: {cfg: {volumes: ['./a:/a']}, web: {image: nginx, volumes_from: ['cfg:ro']}}", notFollowed(usage.TakesFromService, "service web")},
		"gives volumes":        {"services: {web: {image: nginx}, side: {image: busybox, volumes_from: [web]}}", notFollowed(usage.TakesFromService, "service side")},
		"others do":            {"services: {web: {image: nginx}, a: {image: busybox, extends: b}, b: {image: busybox}}", nil},
		"includes":             {"include: [other.yaml]\nservices: {web: {image: nginx}}", notFollowed(usage.IncludesOthers, "include")},
	} {
		if got := mounts("compose.yaml", test.text, "nginx", nil); !slices.Equal(got, test.want) {
			t.Errorf("%s: %+v, want %+v", name, got, test.want)
		}
	}
}

func TestOtherFilesThatCanChangeWhatIsGivenAreNamed(t *testing.T) {
	t.Parallel()

	const compose, pod = "services: {web: {image: nginx}}", "kind: Pod\nspec: {containers: [{image: nginx}]}"
	for name, test := range map[string]struct {
		file, text string
		others     map[string]string
		want       []usage.Mount
	}{
		"overlay":                     {"base/pod.yaml", pod, map[string]string{"base/kustomization.yaml": "resources: [pod.yaml]", "prod/kustomization.yaml": "resources: [../base]\nconfigMapGenerator: [{name: conf, behavior: replace, files: [x.conf]}]"}, notFollowed(usage.IsOverlay, "prod/kustomization.yaml")},
		"overlay of an overlay":       {"base/pod.yaml", pod, map[string]string{"a/kustomization.yaml": "bases: [../b]", "b/Kustomization": "components: [../base]"}, notFollowed(usage.IsOverlay, "b/Kustomization", "a/kustomization.yaml")},
		"names the file":              {"base/pod.yaml", pod, map[string]string{"kustomization.yaml": "resources: [base/pod.yaml]"}, notFollowed(usage.IsOverlay, "kustomization.yaml")},
		"another base":                {"base/pod.yaml", pod, map[string]string{"prod/kustomization.yaml": "resources: [../other, '', 'https://h.example/base']", "broken/kustomization.yaml": "resources: [", "two/kustomization.yaml": "a: 1\n---\nb: 1"}, nil},
		"override beside it":          {"web/compose.yaml", compose, map[string]string{"web/compose.override.yaml": "services: {web: {volumes: ['./b:/a']}}"}, notFollowed(usage.OtherCompose, "web/compose.override.yaml")},
		"override below it":           {"web/compose.yaml", compose, map[string]string{"web/env/prod.yaml": "services: {web: {}, x: {}}", "web/env/test.yaml": "services: {web: {volumes: ['./a:/a']}}"}, notFollowed(usage.OtherCompose, "web/env/prod.yaml", "web/env/test.yaml")},
		"file above it":               {"web/compose.yaml", compose, map[string]string{"compose.yaml": "services: {web: {ports: ['80']}}"}, notFollowed(usage.OtherCompose, "compose.yaml")},
		"another service":             {"web/compose.yaml", compose, map[string]string{"web/compose.db.yaml": "services: {database: {image: postgres}}"}, nil},
		"same name in another place":  {"web/compose.yaml", compose, map[string]string{"webshop/compose.yaml": "services: {web: {image: caddy}}"}, nil},
		"included from another place": {"web/compose.yaml", compose, map[string]string{"a/all.yaml": "include: [../web/compose.yaml]", "b/all.yaml": "include: [{path: [x.yaml, ../web/compose.yaml]}]", "c/all.yaml": "services: {shop: {extends: {file: ../web/compose.yaml, service: web}}}"}, notFollowed(usage.OtherCompose, "a/all.yaml", "b/all.yaml", "c/all.yaml")},
	} {
		if got := mounts(test.file, test.text, "nginx", test.others); !slices.Equal(got, test.want) {
			t.Errorf("%s: %+v, want %+v", name, got, test.want)
		}
	}
}
