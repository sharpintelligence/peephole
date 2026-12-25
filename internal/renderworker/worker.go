// Package renderworker renders charts and kustomizations that nobody vouches
// for and reports what differs. It needs no credential and no network, and
// runs helm and kustomize in a sandbox.
package renderworker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/manifest"
	"github.com/sharpintelligence/peephole/internal/render"
	"github.com/sharpintelligence/peephole/internal/sandbox"
)

const (
	memoryLimit    = 1 << 30
	timeLimit      = 30 * time.Second
	outputLimit    = 16 << 20
	receiveTime    = time.Minute
	sopsField      = "sops"
	valuesFile     = "values.yaml"
	sideBefore     = "before"
	sideAfter      = "after"
	asideSuffix    = ".peephole-aside"
	maxProbedFiles = 50
	shownFiles     = 5
	healthPath     = "/healthz"
	outOfMemory    = "out of memory"
	noAllocation   = "cannot allocate memory"
	missingFile    = "lstat %s: no such file or directory"
	missingBase    = "in directory '%s'"
	missingExit    = 1
)

var (
	installName   = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]{0,61}[a-z0-9])?$`)
	chartActions  = [][]string{nil, {"--is-upgrade"}}
	chartPosition = regexp.MustCompile(`\(([A-Za-z0-9_./-]+:[0-9]+:[0-9]+)\)`)
	renderedFrom  = regexp.MustCompile(`^\s*# Source: [^/\n]+/([^\n]+)\n`)
	documentStart = regexp.MustCompile(`(?m)^---\s*$`)
)

// Worker answers render requests one at a time.
type Worker struct {
	Helm      string
	Kustomize string
	Limits    sandbox.Limits
	turn      chan struct{}
	versions  map[render.Kind]string
	run       func(context.Context, sandbox.Program, sandbox.Limits) ([]byte, error)
}

// New returns a Worker that uses the programs at the given paths.
func New(helm, kustomize string) *Worker {
	return &Worker{Helm: helm, Kustomize: kustomize, Limits: sandbox.Limits{Memory: memoryLimit, Time: timeLimit, Output: outputLimit}, turn: make(chan struct{}, 1), versions: map[render.Kind]string{}}
}

// Check runs both programs in the sandbox and returns their versions.
// It has to be called before the first request.
func (w *Worker) Check(ctx context.Context) ([]string, error) {
	directory, err := os.MkdirTemp("", "peephole-check-")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(directory) }()
	for kind, program := range map[render.Kind]sandbox.Program{
		render.Chart:         {Path: w.Helm, Arguments: []string{"version", "--template", "{{.Version}}"}},
		render.Kustomization: {Path: w.Kustomize, Arguments: []string{"version"}},
	} {
		program.Directory, program.Environment = directory, environment(directory)
		output, err := sandbox.Run(ctx, program, w.Limits)
		if err != nil {
			return nil, fmt.Errorf("start %s: %w", path.Base(program.Path), err)
		}
		w.versions[kind] = path.Base(program.Path) + " " + strings.TrimSpace(string(output))
	}
	return slices.Sorted(maps.Values(w.versions)), nil
}

func (w *Worker) start(ctx context.Context, program sandbox.Program) ([]byte, error) {
	if w.run != nil {
		return w.run(ctx, program, w.Limits)
	}
	return sandbox.Run(ctx, program, w.Limits)
}

func environment(directory string) []string {
	variables := []string{"PATH=", "HOME=" + directory, "KUBECONFIG=" + directory + "/none"}
	for _, name := range []string{"HELM_CACHE_HOME", "HELM_CONFIG_HOME", "HELM_DATA_HOME", "HELM_PLUGINS", "XDG_CONFIG_HOME", "XDG_CACHE_HOME"} {
		variables = append(variables, name+"="+directory+"/none")
	}
	return variables
}

// Handler serves the render contract and a health check.
func (w *Worker) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+healthPath, func(writer http.ResponseWriter, _ *http.Request) { writer.WriteHeader(http.StatusOK) })
	mux.HandleFunc("POST "+render.Path, w.serve)
	return mux
}

func (w *Worker) serve(writer http.ResponseWriter, request *http.Request) {
	select {
	case w.turn <- struct{}{}:
		defer func() { <-w.turn }()
	case <-request.Context().Done():
		return
	}
	_ = http.NewResponseController(writer).SetReadDeadline(time.Now().Add(receiveTime))
	var wanted render.Request
	body, err := io.ReadAll(http.MaxBytesReader(writer, request.Body, render.MaxRequestBytes))
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := errors.Join(err, decoder.Decode(&wanted)); err != nil {
		http.Error(writer, "malformed request", http.StatusBadRequest)
		return
	}
	response, err := w.Compare(request.Context(), wanted)
	if err != nil {
		http.Error(writer, "the worker cannot render", http.StatusInternalServerError)
		return
	}
	response.Request = render.Digest(body)
	writer.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(writer).Encode(response)
}

// Compare renders both versions and compares them. The error is a problem of
// the worker itself; everything wrong with the content is a reason in the response.
func (w *Worker) Compare(ctx context.Context, request render.Request) (render.Response, error) {
	response, _, err := w.compare(ctx, request)
	return response, err
}

func (w *Worker) compare(ctx context.Context, request render.Request) (render.Response, map[string]error, error) {
	response := render.Response{Reasons: []facts.RollbackReason{}, LeftOut: []string{}, Files: []string{}, Unused: []string{}, Tool: w.versions[request.Unit.Kind]}
	directory, err := os.MkdirTemp("", "peephole-render-")
	if err != nil {
		return response, nil, err
	}
	defer func() { _ = os.RemoveAll(directory) }()
	if !validUnit(request.Unit) {
		response.Reasons = append(response.Reasons, facts.RollbackReason{Code: facts.LayoutUnsupported, Detail: "the unit is not valid"})
		return response, nil, nil
	}
	before, after := w.newSide(request.Unit, path.Join(directory, sideBefore)), w.newSide(request.Unit, path.Join(directory, sideAfter))
	failures := map[string]error{sideBefore: before.prepare(request.Before), sideAfter: after.prepare(request.After)}
	if failures[sideBefore] == nil && failures[sideAfter] == nil {
		failures[sideBefore] = before.render(ctx)
		failures[sideAfter] = after.render(ctx)
	}
	if ctx.Err() != nil {
		return response, failures, ctx.Err()
	}
	for _, name := range []string{sideBefore, sideAfter} {
		if failures[name] == nil {
			continue
		}
		reason, isContent := explain(name, failures[name])
		if !isContent {
			return response, failures, failures[name]
		}
		response.Reasons = append(response.Reasons, reason)
	}
	if len(response.Reasons) == 0 {
		if err := conclude(ctx, request, before, after, &response); err != nil {
			return response, failures, err
		}
		for _, probed := range []*side{before, after} {
			for name, doubt := range probed.doubts {
				failures[probed.name+" without "+name] = doubt
			}
		}
	}
	slices.SortStableFunc(response.Reasons, func(first, second facts.RollbackReason) int {
		return strings.Compare(string(first.Code), string(second.Code))
	})
	if extra := len(response.Reasons) - render.MaxReasons; extra > 0 {
		response.Reasons = append(response.Reasons[:render.MaxReasons], facts.RollbackReason{Code: facts.RenderTooLarge, Detail: fmt.Sprintf("%d more reasons", extra)})
	}
	return response, failures, nil
}

func validUnit(unit render.Unit) bool {
	if directory, err := render.Within(".", unit.Directory); err != nil || directory != unit.Directory {
		return false
	}
	if unit.Kind == render.Kustomization {
		return true
	}
	valuesValid := !slices.ContainsFunc(unit.Values, func(file string) bool {
		inside, err := render.Within(".", file)
		return err != nil || inside != file || strings.Contains(file, ",")
	})
	return unit.Kind == render.Chart && installName.MatchString(unit.Release) && installName.MatchString(unit.Namespace) && valuesValid
}

func explain(name string, err error) (facts.RollbackReason, bool) {
	reason := func(code facts.RollbackCode, detail string) (facts.RollbackReason, bool) {
		return facts.RollbackReason{Code: code, Detail: name + " the update: " + detail}, true
	}
	var content failure
	switch {
	case errors.As(err, &content):
		return reason(content.code, content.detail)
	case errors.Is(err, sandbox.ErrTimedOut):
		return reason(facts.RenderTimedOut, err.Error())
	case errors.Is(err, sandbox.ErrOutputLimit):
		return reason(facts.RenderTooLarge, err.Error())
	case errors.Is(err, sandbox.ErrToolMissing):
		return reason(facts.ToolMissing, err.Error())
	case errors.Is(err, sandbox.ErrFailed) && (strings.Contains(err.Error(), outOfMemory) || strings.Contains(err.Error(), noAllocation)):
		return reason(facts.RenderTooLarge, "it needs too much memory")
	case errors.Is(err, sandbox.ErrFailed):
		position := ""
		if match := chartPosition.FindStringSubmatch(err.Error()); match != nil {
			position = " at " + match[1]
		}
		return reason(facts.RenderFailed, "the tool failed"+position+"; run it yourself to see its message")
	case errors.Is(err, manifest.ErrUnreadable):
		return reason(facts.RenderFailed, manifest.ErrUnreadable.Error())
	case errors.Is(err, manifest.ErrAmbiguous):
		return reason(facts.RenderAmbiguous, "a resource was rendered twice")
	default:
		return facts.RollbackReason{}, false
	}
}

type side struct {
	worker     *Worker
	unit       render.Unit
	directory  string
	inspected  *inspection
	program    sandbox.Program
	renderings [][]manifest.Resource
	encrypted  []string
	tree       *chartTree
	unpacked   int
	output     []byte
	rendered   map[string]bool
	name       string
	doubts     map[string]error
}

func (w *Worker) newSide(unit render.Unit, directory string) *side {
	return &side{worker: w, unit: unit, directory: directory, program: sandbox.Program{Directory: directory, Environment: environment(directory)}, name: path.Base(directory), doubts: map[string]error{}}
}

func (s *side) prepare(source render.Source) error {
	files, err := newFileSet(source)
	if err != nil {
		return err
	}
	s.inspected = newInspection(files)
	if s.unit.Kind == render.Chart {
		err = s.inspectChart()
	} else {
		err = s.inspected.kustomization(s.unit.Directory)
	}
	if err != nil {
		return err
	}
	if err := os.Mkdir(s.directory, directoryMode); err != nil {
		return err
	}
	return files.write(s.directory)
}

func (s *side) render(ctx context.Context) error {
	s.program.Path, s.rendered = s.worker.Helm, map[string]bool{}
	actions := chartActions
	if s.unit.Kind == render.Kustomization {
		s.program.Path, s.program.Arguments = s.worker.Kustomize, []string{"build", "./" + s.unit.Directory}
		actions = [][]string{nil}
	}
	for _, action := range actions {
		if s.unit.Kind == render.Chart {
			s.program.Arguments = append(s.helmArguments(), action...)
		}
		output, err := s.worker.start(ctx, s.program)
		if err != nil {
			return err
		}
		resources, err := manifest.Parse(output, manifest.Origin{Namespace: s.unit.Namespace, Chart: s.unit.Kind == render.Chart})
		if err != nil {
			return err
		}
		for _, name := range templatesWithResources(string(output)) {
			s.rendered[name] = true
		}
		s.output, s.renderings = output, append(s.renderings, resources)
	}
	return nil
}

func (s *side) reads(ctx context.Context, name string) (bool, error) {
	file := path.Join(s.directory, name)
	if !s.inspected.files.has(name) {
		return false, nil
	}
	if err := os.Rename(file, file+asideSuffix); err != nil {
		return false, err
	}
	without, err := s.worker.start(ctx, s.program)
	restoreErr := os.Rename(file+asideSuffix, file)
	if ctx.Err() != nil {
		return false, errors.Join(ctx.Err(), restoreErr)
	}
	if err != nil && !s.missed(name, err) {
		s.doubts[name] = err
	}
	return err != nil || !bytes.Equal(s.output, without), restoreErr
}

func (s *side) missed(name string, err error) bool {
	var exit *exec.ExitError
	directory, resolveErr := filepath.EvalSymlinks(s.directory)
	if resolveErr != nil || !errors.Is(err, sandbox.ErrFailed) || !errors.As(err, &exit) || exit.ExitCode() != missingExit {
		return false
	}
	file := filepath.Join(directory, name)
	isKustomization := slices.Contains(render.KustomizationNames, filepath.Base(file))
	return strings.Contains(err.Error(), fmt.Sprintf(missingFile, file)) || isKustomization && strings.Contains(err.Error(), fmt.Sprintf(missingBase, filepath.Dir(file)))
}

func (s *side) helmArguments() []string {
	arguments := []string{"template", s.unit.Release, "./" + s.unit.Directory, "--namespace", s.unit.Namespace, "--skip-schema-validation"}
	if !s.unit.SkipCRDs {
		arguments = append(arguments, "--include-crds")
	}
	for _, file := range s.unit.Values {
		arguments = append(arguments, "--values", path.Join(s.directory, file))
	}
	return arguments
}

func conclude(ctx context.Context, request render.Request, before, after *side, response *render.Response) error {
	raise := func(code facts.RollbackCode, detail string) {
		response.Reasons = append(response.Reasons, facts.RollbackReason{Code: code, Detail: detail})
	}
	for index := range before.renderings {
		result := manifest.Compare(before.renderings[index], after.renderings[index], render.MaxDiffBytes/len(before.renderings))
		for _, reason := range result.Reasons {
			if !slices.Contains(response.Reasons, reason) {
				response.Reasons = append(response.Reasons, reason)
			}
		}
		response.Added, response.Changed, response.Removed = max(response.Added, result.Added), max(response.Changed, result.Changed), max(response.Removed, result.Removed)
		response.DiffTruncated = response.DiffTruncated || result.DiffTruncated
		if !strings.Contains(response.Diff, result.Diff) {
			response.Diff += result.Diff
		}
		if len(before.renderings[index])+len(after.renderings[index]) == 0 {
			raise(facts.RenderEmpty, "nothing was rendered")
		}
	}
	if encrypted := slices.Concat(before.encrypted, after.encrypted); len(encrypted) > 0 {
		raise(facts.SecretLeftOut, "the values in "+encrypted[0]+" are encrypted, so the rendering is not what would be installed")
	}
	judgeLeftOut(before.inspected, after.inspected, response, raise)
	var changed []string
	var err error
	if request.Unit.Kind == render.Chart {
		changed = compareCharts(request, before, after, response, raise)
	} else {
		changed, err = compareKustomizations(ctx, request, before, after, response, raise)
	}
	if len(changed) > 0 {
		raise(facts.FilesChanged, "more than versions and images changed: "+nameSome(changed))
		response.Files = changed[:min(len(changed), render.MaxNamedFiles)]
	}
	response.Complete = err == nil && len(response.Reasons) == 0
	return err
}

func nameSome(files []string) string {
	named := strings.Join(files[:min(len(files), shownFiles)], ", ")
	if len(files) > shownFiles {
		named += fmt.Sprintf(" and %d more", len(files)-shownFiles)
	}
	return named
}

func judgeLeftOut(before, after *inspection, response *render.Response, raise func(facts.RollbackCode, string)) {
	omitted := maps.Clone(before.leftOut)
	maps.Copy(omitted, after.leftOut)
	response.LeftOut = append(response.LeftOut, slices.Sorted(maps.Keys(omitted))...)
	if len(omitted) > 0 && !maps.Equal(before.leftOut, after.leftOut) {
		raise(facts.SecretLeftOut, "a generator that cannot run here, or a file it reads, changed")
	} else if len(omitted) > 0 && !maps.Equal(before.settings, after.settings) {
		raise(facts.SecretLeftOut, "settings that apply to the output of a generator that cannot run here changed")
	}
}

func changedFiles(before, after render.Source) []string {
	previous, current := map[string]string{}, map[string]string{}
	for _, file := range before.Files {
		previous[file.Path] = string(file.Content)
	}
	for _, file := range after.Files {
		current[file.Path] = string(file.Content)
	}
	all := maps.Clone(previous)
	maps.Copy(all, current)
	var changed []string
	for _, name := range slices.Sorted(maps.Keys(all)) {
		old, existed := previous[name]
		updated, exists := current[name]
		if existed != exists || old != updated {
			changed = append(changed, name)
		}
	}
	return changed
}
