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
	"path"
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
	healthPath     = "/healthz"
	outOfMemory    = "out of memory"
	noAllocation   = "cannot allocate memory"
)

var (
	chartActions = [][]string{nil, {"--is-upgrade"}}
	installName  = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]{0,61}[a-z0-9])?$`)
	apiName      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9./+-]*$`)
)

// Worker answers render requests one at a time.
type Worker struct {
	Helm      string
	Kustomize string
	Limits    sandbox.Limits
	turn      chan struct{}
	versions  map[render.Kind]string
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
	response := render.Response{Reasons: []facts.RollbackReason{}, LeftOut: []string{}, Unused: []string{}, Tool: w.versions[request.Unit.Kind]}
	directory, err := os.MkdirTemp("", "peephole-render-")
	if err != nil {
		return response, err
	}
	defer func() { _ = os.RemoveAll(directory) }()
	if !validUnit(request.Unit) {
		response.Reasons = append(response.Reasons, facts.RollbackReason{Code: facts.LayoutUnsupported, Detail: "the unit is not valid"})
		return response, nil
	}
	sides := map[string]*side{}
	for _, name := range []string{sideBefore, sideAfter} {
		source := request.Before
		if name == sideAfter {
			source = request.After
		}
		current := &side{worker: w, unit: request.Unit, directory: path.Join(directory, name)}
		err := current.render(ctx, source)
		if ctx.Err() != nil {
			return response, ctx.Err()
		}
		if err != nil {
			reason, isContent := explain(name, err)
			if !isContent {
				return response, err
			}
			response.Reasons = append(response.Reasons, reason)
			continue
		}
		sides[name] = current
	}
	if sides[sideBefore] != nil && sides[sideAfter] != nil {
		if err := conclude(ctx, request, sides[sideBefore], sides[sideAfter], &response); err != nil {
			return response, err
		}
	}
	slices.SortStableFunc(response.Reasons, func(first, second facts.RollbackReason) int {
		return strings.Compare(string(first.Code), string(second.Code))
	})
	if extra := len(response.Reasons) - render.MaxReasons; extra > 0 {
		response.Reasons = append(response.Reasons[:render.MaxReasons], facts.RollbackReason{Code: facts.RenderTooLarge, Detail: fmt.Sprintf("%d more reasons", extra)})
	}
	return response, nil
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
	return unit.Kind == render.Chart && installName.MatchString(unit.Release) && installName.MatchString(unit.Namespace) && valuesValid &&
		(unit.KubeVersion == "" || apiName.MatchString(unit.KubeVersion)) &&
		!slices.ContainsFunc(unit.APIVersions, func(name string) bool { return !apiName.MatchString(name) })
}

func explain(name string, err error) (facts.RollbackReason, bool) {
	reason := func(code facts.RollbackCode, detail string) (facts.RollbackReason, bool) {
		return facts.RollbackReason{Code: code, Detail: name + " the update: " + detail}, true
	}
	var content failure
	switch {
	case errors.As(err, &content):
		return reason(content.code, manifest.SafeMessage(content.detail))
	case errors.Is(err, sandbox.ErrTimedOut):
		return reason(facts.RenderTimedOut, err.Error())
	case errors.Is(err, sandbox.ErrOutputLimit):
		return reason(facts.RenderTooLarge, err.Error())
	case errors.Is(err, sandbox.ErrToolMissing):
		return reason(facts.ToolMissing, err.Error())
	case errors.Is(err, sandbox.ErrFailed) && (strings.Contains(err.Error(), outOfMemory) || strings.Contains(err.Error(), noAllocation)):
		return reason(facts.RenderTooLarge, "it needs too much memory")
	case errors.Is(err, sandbox.ErrFailed), errors.Is(err, manifest.ErrUnreadable):
		return reason(facts.RenderFailed, manifest.SafeMessage(err.Error()))
	case errors.Is(err, manifest.ErrAmbiguous):
		return reason(facts.RenderAmbiguous, manifest.SafeMessage(err.Error()))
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
	renderings []manifest.Rendering
	encrypted  []string
	templates  map[string]string
	unpacked   int
	output     []byte
}

func (s *side) render(ctx context.Context, source render.Source) error {
	files, err := newFileSet(source)
	if err != nil {
		return err
	}
	s.inspected = newInspection(files)
	s.program = sandbox.Program{Directory: s.directory, Environment: environment(s.directory)}
	if s.unit.Kind == render.Chart {
		if err := s.inspectChart(); err != nil {
			return err
		}
	} else if err := s.inspected.kustomization(s.unit.Directory); err != nil {
		return err
	}
	if err := os.Mkdir(s.directory, directoryMode); err != nil {
		return err
	}
	if err := files.write(s.directory); err != nil {
		return err
	}
	if s.unit.Kind == render.Kustomization {
		s.program.Path, s.program.Arguments = s.worker.Kustomize, []string{"build", "./" + s.unit.Directory}
		output, err := sandbox.Run(ctx, s.program, s.worker.Limits)
		if err != nil {
			return err
		}
		resources, err := manifest.Parse(output, manifest.Origin{Namespace: s.unit.Namespace})
		s.output, s.renderings = output, []manifest.Rendering{{First: resources}}
		return err
	}
	s.program.Path = s.worker.Helm
	for _, action := range chartActions {
		s.program.Arguments = append(s.helmArguments(), action...)
		first, err := s.runChart(ctx)
		if err != nil {
			return err
		}
		second, err := s.runChart(ctx)
		if err != nil {
			return err
		}
		s.renderings = append(s.renderings, manifest.Rendering{First: first, Second: second})
	}
	return nil
}

func (s *side) runChart(ctx context.Context) ([]manifest.Resource, error) {
	output, err := sandbox.Run(ctx, s.program, s.worker.Limits)
	if err != nil {
		return nil, err
	}
	return manifest.Parse(output, manifest.Origin{Namespace: s.unit.Namespace, Chart: true})
}

func (s *side) reads(ctx context.Context, name string) (bool, error) {
	file := path.Join(s.directory, name)
	if !s.inspected.files.has(name) {
		return false, nil
	}
	if err := os.Rename(file, file+asideSuffix); err != nil {
		return false, err
	}
	without, err := sandbox.Run(ctx, s.program, s.worker.Limits)
	if ctx.Err() != nil {
		return false, ctx.Err()
	}
	return err != nil || !bytes.Equal(s.output, without), os.Rename(file+asideSuffix, file)
}

func (s *side) helmArguments() []string {
	arguments := []string{"template", s.unit.Release, "./" + s.unit.Directory, "--namespace", s.unit.Namespace, "--skip-tests", "--skip-schema-validation"}
	if !s.unit.SkipCRDs {
		arguments = append(arguments, "--include-crds")
	}
	if s.unit.KubeVersion != "" {
		arguments = append(arguments, "--kube-version", s.unit.KubeVersion)
	}
	for _, name := range s.unit.APIVersions {
		arguments = append(arguments, "--api-versions", name)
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
		response.Added, response.Changed = max(response.Added, result.Added), max(response.Changed, result.Changed)
		response.Removed, response.Visible = max(response.Removed, result.Removed), max(response.Visible, result.Visible)
		response.DiffTruncated = response.DiffTruncated || result.DiffTruncated
		if result.Diff != response.Diff {
			response.Diff += result.Diff
		}
		if len(before.renderings[index].First)+len(after.renderings[index].First) == 0 {
			raise(facts.RenderEmpty, "nothing was rendered")
		}
	}
	if encrypted := slices.Concat(before.encrypted, after.encrypted); len(encrypted) > 0 {
		raise(facts.SecretLeftOut, "the values in "+encrypted[0]+" are encrypted, so the rendering is not what would be installed")
	}
	judgeLeftOut(before.inspected, after.inspected, response, raise)
	for _, template := range dependsOnCluster(request.Unit, before.templates, after.templates) {
		raise(facts.ClusterDependent, template+" changed, and what it renders depends on the cluster")
	}
	effective, err := findUnused(ctx, request, before, after, response)
	if err == nil && effective && len(response.Reasons) == 0 && response.Visible == 0 {
		raise(facts.RenderUnchanged, "its files changed but the rendered resources did not, so the effect of the update is not visible")
	}
	return err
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

func findUnused(ctx context.Context, request render.Request, before, after *side, response *render.Response) (effective bool, err error) {
	changed := changedFiles(request.Before, request.After)
	if request.Unit.Kind == render.Kustomization && len(changed) > maxProbedFiles {
		response.Reasons = append(response.Reasons, facts.RollbackReason{Code: facts.RenderTooLarge, Detail: fmt.Sprintf("more than %d files changed", maxProbedFiles)})
		return true, nil
	}
	for _, name := range changed {
		isUsed := before.usesInChart(name) || after.usesInChart(name)
		if request.Unit.Kind == render.Kustomization {
			_, leftOutBefore := before.inspected.leftOut[name]
			_, leftOutAfter := after.inspected.leftOut[name]
			readBefore, beforeErr := before.reads(ctx, name)
			readAfter, afterErr := after.reads(ctx, name)
			if err := errors.Join(beforeErr, afterErr); err != nil {
				return false, err
			}
			isUsed = leftOutBefore || leftOutAfter || readBefore || readAfter
		}
		if !isUsed {
			response.Unused = append(response.Unused, name)
		}
		effective = effective || isUsed
	}
	return effective, nil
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
