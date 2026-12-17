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

func TestWhatAComposeServiceIsGiven(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		text string
		want []usage.Mount
	}{
		"short":                {"services: {web: {image: nginx:1.2, volumes: ['./nginx.conf:/etc/nginx/nginx.conf:ro', ../shared/mime.types:/m]}}", shown("apps/web/nginx.conf", "apps/shared/mime.types")},
		"long":                 {"services: {web: {image: nginx:1.2, volumes: [{type: bind, source: ./conf.d, target: /etc/nginx/conf.d}]}}", shown("apps/web/conf.d")},
		"full name":            {"services: {web: {image: 'docker.io/library/nginx:1.2@sha256:aa', volumes: ['./a:/a']}}", shown("apps/web/a")},
		"config":               {"services: {web: {image: nginx, configs: [main, {source: side, target: /s}]}}\nconfigs: {main: {file: ./main.conf}, side: {file: side.conf}, other: {file: ./other}}", shown("apps/web/main.conf", "apps/web/side.conf")},
		"merge":                {"x-base: &base {volumes: ['./a:/a']}\nservices: {web: {<<: *base, image: nginx}}", shown("apps/web/a")},
		"alias":                {"x-image: &image nginx:1.2\nservices: {web: {image: *image, volumes: ['./a:/a']}}", shown("apps/web/a")},
		"same file twice":      {"services: {web: {image: nginx, volumes: ['./a:/a']}, two: {image: nginx, volumes: ['./a:/b', './b:/c']}}", shown("apps/web/a", "apps/web/b")},
		"another service":      {"services: {web: {image: nginx}, database: {image: postgres, volumes: ['./a:/a']}}", nil},
		"named volumes":        {"services: {web: {image: nginx, volumes: ['data:/data', /cache, {type: volume, source: data, target: /d}, {type: tmpfs, target: /t}]}}", nil},
		"outside":              {"services: {web: {image: nginx, volumes: ['/etc/ssl:/ssl', '~/x:/x', '../../../up:/up']}}", []usage.Mount{{Path: "/etc/ssl", Reason: usage.OutsideRepository}, {Path: "~/x", Reason: usage.OutsideRepository}, {Path: "../../../up", Reason: usage.OutsideRepository}}},
		"variables":            {"services: {web: {image: nginx, volumes: ['${DIR:-./conf}:/a', {type: bind, source: './$X', target: /x}]}}", []usage.Mount{{Path: "${DIR:-./conf}:/a", Reason: usage.PathHasVariable}, {Path: "./$X", Reason: usage.PathHasVariable}}},
		"environment, secrets": {"services: {web: {image: nginx, env_file: [web.env, {path: b.env}], secrets: [key, {source: two}], volumes: ['./plain:/run/secrets/k']}}", []usage.Mount{{Path: "./plain", Reason: usage.Confidential}, {Path: "web.env", Reason: usage.Confidential}, {Path: "b.env", Reason: usage.Confidential}, {Path: "secret key", Reason: usage.Confidential}, {Path: "secret two", Reason: usage.Confidential}}},
		"one environment file": {"services: {web: {image: nginx, env_file: web.env}}", []usage.Mount{{Path: "web.env", Reason: usage.Confidential}}},
		"config without file":  {"services: {web: {image: nginx, configs: [main, gone]}}\nconfigs: {main: {content: x}}", []usage.Mount{{Path: "config main", Reason: usage.NoFileNamed}, {Path: "config gone", Reason: usage.NoFileNamed}}},
		"no such image":        {"services: {web: {image: '${IMAGE:-nginx:1.2}', volumes: ['./a:/a']}}", []usage.Mount{{Path: "apps/web/compose.yaml", Reason: usage.NoContainerFound}}},
		"not YAML":             {"services: {", []usage.Mount{{Path: "apps/web/compose.yaml", Reason: usage.NoContainerFound}}},
		"nonsense":             {"services: {web: {image: nginx, volumes: [1, {type: bind}, ''], configs: 3}}", []usage.Mount{{Path: "config ", Reason: usage.NoFileNamed}}},
	} {
		if got := usage.Mounts("apps/web/compose.yaml", []byte(test.text), nil, facts.Update{Package: "nginx"}); !slices.Equal(got, test.want) {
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
		"partly":                {"resources: [./job.yaml]\nconfigMapGenerator: [{name: conf, files: [nginx.conf]}, {name: conf, files: [second.conf]}]", append(shown("jobs/nginx.conf", "jobs/second.conf"), missing("joined", "environment", "single")...)},
		"workload not listed":   {"resources: [other.yaml]\nconfigMapGenerator: [{name: conf, files: [nginx.conf]}]", missing("conf", "joined", "environment", "single")},
		"no kustomization":      {"", missing("conf", "joined", "environment", "single")},
		"broken kustomization":  {"resources: [", missing("conf", "joined", "environment", "single")},
		"several kustomization": {"resources: [job.yaml]\n---\nresources: [job.yaml]", missing("conf", "joined", "environment", "single")},
	} {
		if got := usage.Mounts("jobs/job.yaml", []byte(workload), []byte(test.kustomization), facts.Update{Package: "docker.io/nginx"}); !slices.Equal(got, test.want) {
			t.Errorf("%s: %+v, want %+v", name, got, test.want)
		}
	}
	if got := usage.Mounts("jobs/Dockerfile", []byte("FROM nginx:1.2"), nil, facts.Update{Package: "nginx"}); !slices.Equal(got, []usage.Mount{{Path: "jobs/Dockerfile", Reason: usage.NoContainerFound}}) {
		t.Errorf("Dockerfile: %+v", got)
	}
}
