package renderworker_test

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/render"
	"github.com/sharpintelligence/peephole/internal/renderworker"
	"github.com/sharpintelligence/peephole/internal/sandbox"
)

const (
	unreadFile  = "k/extra.yaml"
	unreadBase  = "k/other/kustomization.yaml"
	readFile    = "k/web.yaml"
	missingText = "lstat {here}/k/extra.yaml: no such file or directory"
	missingBase = "unable to find one of 'kustomization.yaml', 'kustomization.yml' or 'Kustomization' in directory '{here}/k/other'"
)

var (
	probedUnit = render.Unit{Kind: render.Kustomization, Directory: "k"}
	probed     = files{
		"k/kustomization.yaml": "resources: [web.yaml]\n",
		readFile:               "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: web}\nspec: {template: {spec: {containers: [{name: web, image: 'web:1.0.0'}]}}}\n",
		unreadFile:             "image: 'web:1.0.0'\n",
		unreadBase:             "images: [{name: web, newTag: 1.0.0}]\n",
	}
	toolText = []string{"exit status", "signal:", "lstat"}
)

type runner = func(context.Context, sandbox.Program, sandbox.Limits) ([]byte, error)

func newImage(file string) files {
	return files{file: strings.Replace(probed[file], "1.0.0", "1.0.1", 1)}
}

func takenAway(t *testing.T, directory string) string {
	t.Helper()
	found := ""
	err := filepath.WalkDir(directory, func(name string, _ fs.DirEntry, err error) error {
		if strings.HasSuffix(name, renderworker.AsideSuffix) {
			found, err = filepath.Rel(directory, strings.TrimSuffix(name, renderworker.AsideSuffix))
		}
		return err
	})
	if err != nil {
		t.Error(err)
	}
	return found
}

func failingWithout(t *testing.T, file, version string, fail runner) runner {
	t.Helper()
	return func(ctx context.Context, program sandbox.Program, limits sandbox.Limits) ([]byte, error) {
		if takenAway(t, program.Directory) != file || version != "" && filepath.Base(program.Directory) != version {
			return sandbox.Run(ctx, program, limits)
		}
		return fail(ctx, program, limits)
	}
}

func answerOverHTTP(t *testing.T, worker *renderworker.Worker, request render.Request) string {
	t.Helper()
	body, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	recorder := httptest.NewRecorder()
	worker.Handler().ServeHTTP(recorder, httptest.NewRequestWithContext(t.Context(), http.MethodPost, render.Path, bytes.NewReader(body)))
	if recorder.Code != http.StatusOK {
		t.Fatalf("status %d: %s", recorder.Code, recorder.Body)
	}
	return recorder.Body.String()
}

func incomplete(response render.Response) []string {
	var details []string
	for _, reason := range response.Reasons {
		if reason.Code == facts.RenderIncomplete {
			details = append(details, reason.Detail)
		}
	}
	return details
}

func judgeDoubt(t *testing.T, worker *renderworker.Worker, change files, file string, versions []string, want error) {
	t.Helper()
	request := render.Request{Unit: probedUnit, Before: probed.source(), After: probed.with(change).source()}
	response, failures, err := worker.CompareAndTell(t.Context(), request)
	if err != nil {
		t.Fatal(err)
	}
	if got := codes(response); !slices.Equal(got, []facts.RollbackCode{facts.RenderIncomplete}) || response.Complete || len(response.Unused) > 0 {
		t.Errorf("codes = %v, complete = %t, unused = %v\n%+v", got, response.Complete, response.Unused, response)
	}
	details := incomplete(response)
	if len(details) != len(versions) {
		t.Errorf("reasons = %q, want one for each of %v", details, versions)
	}
	encoded, err := json.Marshal(response)
	if err != nil {
		t.Fatal(err)
	}
	answers := []string{string(encoded), answerOverHTTP(t, worker, request)}
	if !strings.Contains(answers[1], string(facts.RenderIncomplete)) {
		t.Errorf("the answer over HTTP has no reason: %s", answers[1])
	}
	for index, version := range versions {
		failure := failures[version+" without "+file]
		t.Logf("%s the update, without %s: %v", version, file, failure)
		if failure == nil || want != nil && !errors.Is(failure, want) {
			t.Errorf("%s the update: error = %v, want %v", version, failure, want)
			continue
		}
		if index < len(details) && (!strings.HasPrefix(details[index], version+" the update: ") || !strings.Contains(details[index], "without "+file+" ")) {
			t.Errorf("detail = %q", details[index])
		}
		for _, answer := range answers {
			if strings.Contains(answer, failure.Error()) || slices.ContainsFunc(toolText, func(text string) bool { return strings.Contains(answer, text) }) {
				t.Errorf("the answer holds what the program wrote: %s", answer)
			}
		}
	}
}

func TestAProbeThatFailsForAnotherReasonNeedsAPerson(t *testing.T) {
	t.Parallel()

	both := []string{"before", "after"}
	limited := func(limit func(*sandbox.Limits)) runner {
		return func(ctx context.Context, program sandbox.Program, limits sandbox.Limits) ([]byte, error) {
			limit(&limits)
			return sandbox.Run(ctx, program, limits)
		}
	}
	tooLong := limited(func(limits *sandbox.Limits) { limits.Time = time.Nanosecond })
	for name, test := range map[string]struct {
		file     string
		versions []string
		fail     runner
		want     error
	}{
		"nothing fails without a file that is not read": {file: unreadFile},
		"nothing fails but the file is missed":          {file: readFile},
		"it takes too long":                             {unreadFile, both, tooLong, sandbox.ErrTimedOut},
		"it takes too long before the update":           {unreadFile, both[:1], tooLong, sandbox.ErrTimedOut},
		"it takes too long after the update":            {unreadFile, both[1:], tooLong, sandbox.ErrTimedOut},
		"it takes too long without a file that is read": {readFile, both, tooLong, sandbox.ErrTimedOut},
		"it writes too much":                            {unreadFile, both, limited(func(limits *sandbox.Limits) { limits.Output = 1 }), sandbox.ErrOutputLimit},
		"it has too little memory":                      {unreadFile, both, limited(func(limits *sandbox.Limits) { limits.Memory = 1 << 20 }), nil},
		"it fails because something else is missing": {unreadFile, both, func(ctx context.Context, program sandbox.Program, limits sandbox.Limits) ([]byte, error) {
			program.Arguments = []string{"build", "./none"}
			return sandbox.Run(ctx, program, limits)
		}, sandbox.ErrFailed},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			worker := newWorker(t)
			if test.fail == nil {
				response := compare(t, worker, probedUnit, probed, probed.with(newImage(test.file)))
				wantUnused := test.file == unreadFile
				if len(response.Reasons) > 0 || !response.Complete || slices.Contains(response.Unused, test.file) != wantUnused {
					t.Errorf("response = %+v, want no reasons and unused %t", response, wantUnused)
				}
				return
			}
			version := ""
			if len(test.versions) == 1 {
				version = test.versions[0]
			}
			worker.RunWith(failingWithout(t, test.file, version, test.fail))
			judgeDoubt(t, worker, newImage(test.file), test.file, test.versions, test.want)
		})
	}
}

func TestAProbePutsTheFileBack(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		end  func(context.CancelFunc) error
		want error
	}{
		"kustomize succeeds": {func(context.CancelFunc) error { return nil }, nil},
		"kustomize fails":    {func(context.CancelFunc) error { return sandbox.ErrFailed }, nil},
		"the request is cancelled": {func(cancel context.CancelFunc) error {
			cancel()
			return sandbox.ErrFailed
		}, context.Canceled},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			directory := filepath.Join(t.TempDir(), "after")
			worker := renderworker.New("", "")
			worker.RunWith(func(context.Context, sandbox.Program, sandbox.Limits) ([]byte, error) {
				if file := takenAway(t, directory); file != unreadFile {
					t.Errorf("kustomize runs without %q, want %q", file, unreadFile)
				}
				return nil, test.end(cancel)
			})
			if _, err := worker.ReadsIn(ctx, directory, probedUnit, probed.source(), unreadFile); !errors.Is(err, test.want) {
				t.Errorf("error = %v, want %v", err, test.want)
			}
			if file := takenAway(t, directory); file != "" {
				t.Errorf("%s was not put back", file)
			}
			content, err := os.ReadFile(filepath.Join(directory, unreadFile))
			if err != nil || string(content) != probed[unreadFile] {
				t.Errorf("content = %q, error = %v", content, err)
			}
		})
	}
}

func TestOnlyAMessageAboutTheMissingFileShowsThatItIsRead(t *testing.T) {
	t.Parallel()

	var (
		exitOne = func(ctx context.Context) error { return exec.CommandContext(ctx, "/bin/sh", "-c", "exit 1").Run() }
		exitTwo = func(ctx context.Context) error { return exec.CommandContext(ctx, "/bin/sh", "-c", "exit 2").Run() }
		killed  = func(ctx context.Context) error { return exec.CommandContext(ctx, "/bin/sh", "-c", "kill -9 $$").Run() }
	)
	for name, test := range map[string]struct {
		end     func(context.Context) error
		message string
		file    string
		isDoubt bool
	}{
		"the file is missing":                  {exitOne, missingText, unreadFile, false},
		"another exit status":                  {exitTwo, missingText, unreadFile, true},
		"killed":                               {killed, missingText, unreadFile, true},
		"the path inside the repository":       {exitOne, "lstat k/extra.yaml: no such file or directory", unreadFile, true},
		"the path of the other version":        {exitOne, strings.Replace(missingText, "{here}", "{there}", 1), unreadFile, true},
		"another file":                         {exitOne, strings.Replace(missingText, "extra", "other", 1), unreadFile, true},
		"a message cut before the path ends":   {exitOne, "lstat {here}/k/ext", unreadFile, true},
		"a message cut inside the path":        {exitOne, "lstat {here}/k/\n[...]\nextra.yaml: no such file or directory", unreadFile, true},
		"other letters":                        {exitOne, strings.ToUpper(missingText), unreadFile, true},
		"no kustomization, but another file":   {exitOne, strings.TrimSuffix(missingBase, "/other'") + "'", unreadFile, true},
		"no message":                           {exitOne, "", unreadFile, true},
		"what the repository can write itself": {exitOne, "lstat /tmp/peephole-render-1/after/k/extra.yaml: no such file or directory", unreadFile, true},
		"the kustomization is missing":         {exitOne, missingBase, unreadBase, false},
		"no kustomization one directory up":    {exitOne, strings.TrimSuffix(missingBase, "/other'") + "'", unreadBase, true},
		"no kustomization one directory down":  {exitOne, strings.TrimSuffix(missingBase, "'") + "/more'", unreadBase, true},
		"no kustomization beside it":           {exitOne, strings.TrimSuffix(missingBase, "'") + "2'", unreadBase, true},
		"no kustomization, the other version":  {exitOne, strings.Replace(missingBase, "{here}", "{there}", 1), unreadBase, true},
		"no kustomization, another status":     {exitTwo, missingBase, unreadBase, true},
		"the kustomization as a missing file":  {exitOne, strings.Replace(missingText, "extra.yaml", "other/kustomization.yaml", 1), unreadBase, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			worker := newWorker(t)
			worker.RunWith(failingWithout(t, test.file, "", func(ctx context.Context, program sandbox.Program, _ sandbox.Limits) ([]byte, error) {
				here, err := filepath.EvalSymlinks(program.Directory)
				if err != nil {
					return nil, err
				}
				there := filepath.Join(filepath.Dir(here), "before")
				if filepath.Base(here) == "before" {
					there = filepath.Join(filepath.Dir(here), "after")
				}
				var exit *exec.ExitError
				if err := test.end(ctx); !errors.As(err, &exit) {
					return nil, fmt.Errorf("the script did not fail: %w", err)
				}
				return nil, fmt.Errorf("%w: %w: %s", sandbox.ErrFailed, exit, strings.NewReplacer("{here}", here, "{there}", there).Replace(test.message))
			}))
			if test.isDoubt {
				judgeDoubt(t, worker, newImage(test.file), test.file, []string{"before", "after"}, sandbox.ErrFailed)
				return
			}
			response := compare(t, worker, probedUnit, probed, probed.with(newImage(test.file)))
			if len(response.Reasons) > 0 || !response.Complete || len(response.Unused) > 0 {
				t.Errorf("response = %+v, want no reasons and nothing unused", response)
			}
		})
	}
}

func TestKustomizeSaysWhichFileItMisses(t *testing.T) {
	t.Parallel()

	object := func(kind, name string) string {
		return "apiVersion: v1\nkind: " + kind + "\nmetadata: {name: " + name + "}\n"
	}
	before := files{
		"apps/web/kustomization.yaml": strings.Join([]string{
			"resources: [web.yaml, ../base]",
			"components: [../part]",
			"patches: [{path: patch.yaml}]",
			"patchesStrategicMerge: [merge.yaml]",
			"patchesJson6902: [{target: {group: apps, version: v1, kind: Deployment, name: web}, path: steps.yaml}]",
			"configMapGenerator: [{name: settings, files: [settings.txt], envs: [settings.env]}]",
			"secretGenerator: [{name: keys, files: [key.txt]}]",
			"replacements: [{path: replacement.yaml}]",
			"crds: [types.yaml]",
			"configurations: [fields.yaml]",
			"openapi: {path: schema.yaml}",
			"transformers: [labels.yaml, patching.yaml, merging.yaml, stepping.yaml, replacing.yaml]",
			"generators: [more.yaml]",
		}, "\n") + "\n",
		"apps/web/web.yaml":            probed[readFile],
		"apps/web/patch.yaml":          "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: web, labels: {part: shop}}\n",
		"apps/web/merge.yaml":          "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: web, labels: {merged: shop}}\n",
		"apps/web/steps.yaml":          "- {op: add, path: /metadata/annotations, value: {step: one}}\n",
		"apps/web/settings.txt":        "a",
		"apps/web/settings.env":        "A=b\n",
		"apps/web/key.txt":             "a",
		"apps/web/replacement.yaml":    "source: {kind: Deployment, name: web, fieldPath: metadata.name}\ntargets: [{select: {kind: Service, name: web}, fieldPaths: [metadata.labels.owner], options: {create: true}}]\n",
		"apps/web/types.yaml":          "shop.example/v1.Thing:\n  Schema: {type: object}\n",
		"apps/web/fields.yaml":         "images: [{path: spec/image, kind: Thing}]\n",
		"apps/web/schema.yaml":         "definitions: {}\n",
		"apps/web/labels.yaml":         "apiVersion: builtin\nkind: LabelTransformer\nmetadata: {name: labels}\nlabels: {team: shop}\nfieldSpecs: [{path: metadata/labels, create: true}]\n",
		"apps/web/more.yaml":           "apiVersion: builtin\nkind: ConfigMapGenerator\nmetadata: {name: more}\nliterals: [a=b]\nfiles: [more.txt]\nenvs: [more.env]\n",
		"apps/web/more.txt":            "a",
		"apps/web/more.env":            "C=d\n",
		"apps/web/patching.yaml":       "apiVersion: builtin\nkind: PatchTransformer\nmetadata: {name: patching}\npath: patched.yaml\n",
		"apps/web/patched.yaml":        "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: web, labels: {patched: shop}}\n",
		"apps/web/merging.yaml":        "apiVersion: builtin\nkind: PatchStrategicMergeTransformer\nmetadata: {name: merging}\npaths: [merged.yaml]\n",
		"apps/web/merged.yaml":         "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: web, labels: {joined: shop}}\n",
		"apps/web/stepping.yaml":       "apiVersion: builtin\nkind: PatchJson6902Transformer\nmetadata: {name: stepping}\ntarget: {group: apps, version: v1, kind: Deployment, name: web}\npath: stepped.yaml\n",
		"apps/web/stepped.yaml":        "- {op: add, path: /metadata/labels/stepped, value: shop}\n",
		"apps/web/replacing.yaml":      "apiVersion: builtin\nkind: ReplacementTransformer\nmetadata: {name: replacing}\nreplacements: [{path: replaced.yaml}]\n",
		"apps/web/replaced.yaml":       "source: {kind: Deployment, name: web, fieldPath: metadata.name}\ntargets: [{select: {kind: Service, name: web}, fieldPaths: [metadata.labels.replaced], options: {create: true}}]\n",
		"apps/base/kustomization.yml":  "resources: [service.yaml]\n",
		"apps/base/service.yaml":       object("Service", "web"),
		"apps/part/kustomization.yaml": "apiVersion: kustomize.config.k8s.io/v1alpha1\nkind: Component\nresources: [account.yaml]\n",
		"apps/part/account.yaml":       object("ServiceAccount", "web"),
	}
	for name, file := range map[string]string{
		"resource":                            "apps/web/web.yaml",
		"kustomization":                       "apps/web/kustomization.yaml",
		"patch":                               "apps/web/patch.yaml",
		"strategic merge patch":               "apps/web/merge.yaml",
		"JSON patch":                          "apps/web/steps.yaml",
		"file of a generator":                 "apps/web/settings.txt",
		"variables of a generator":            "apps/web/settings.env",
		"file of a second generator":          "apps/web/key.txt",
		"replacement":                         "apps/web/replacement.yaml",
		"definitions of resources":            "apps/web/types.yaml",
		"configuration":                       "apps/web/fields.yaml",
		"schema":                              "apps/web/schema.yaml",
		"transformer":                         "apps/web/labels.yaml",
		"generator":                           "apps/web/more.yaml",
		"file named in a generator file":      "apps/web/more.txt",
		"variables named in a generator file": "apps/web/more.env",
		"patch named in a transformer file":   "apps/web/patched.yaml",
		"strategic merge patch named in a transformer file": "apps/web/merged.yaml",
		"JSON patch named in a transformer file":            "apps/web/stepped.yaml",
		"replacement named in a transformer file":           "apps/web/replaced.yaml",
		"kustomization of a base":                           "apps/base/kustomization.yml",
		"resource of a base":                                "apps/base/service.yaml",
		"kustomization of a part":                           "apps/part/kustomization.yaml",
		"resource of a component":                           "apps/part/account.yaml",
		"file that nothing names":                           "apps/web/notes.yaml",
		"file beside a base":                                "apps/base/notes.yaml",
		"file beside a component":                           "apps/part/notes.yaml",
		"file outside all of them":                          "apps/notes.yaml",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			_, isRead := before[file]
			start := before.with(files{file: cmp.Or(before[file], "a: b\n")})
			response := compare(t, newWorker(t), kustomizeUnit, start, start.with(files{file: start[file] + "\n# new\n"}))
			if details := incomplete(response); len(details) > 0 {
				t.Errorf("reasons = %q, want none about a file that was taken away", details)
			}
			if slices.Contains(response.Unused, file) == isRead {
				t.Errorf("unused = %v, read = %t", response.Unused, isRead)
			}
		})
	}
}

func TestALongMessageStillSaysWhichFileItMisses(t *testing.T) {
	t.Parallel()

	for name, count := range map[string]int{
		"longer than its first part that is kept": 150,
		"longer than all that is kept":            600,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var patches []string
			start := files{readFile: probed[readFile]}
			for index := range count {
				patch := fmt.Sprintf("strategic-merge-patch-%03d.yaml", index)
				patches = append(patches, patch)
				start["k/"+patch] = probed[readFile]
			}
			start["k/kustomization.yaml"] = "resources: [web.yaml]\npatchesStrategicMerge: [" + strings.Join(patches, ", ") + "]\n"
			file := "k/" + patches[count-1]
			response := compare(t, newWorker(t), probedUnit, start, start.with(files{file: strings.Replace(start[file], "1.0.0", "1.0.1", 1)}))
			if len(response.Reasons) > 0 || !response.Complete || len(response.Unused) > 0 {
				t.Errorf("response = %+v, want no reasons and nothing unused", response)
			}
		})
	}
}
