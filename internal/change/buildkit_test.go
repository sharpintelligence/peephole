package change_test

import (
	"archive/tar"
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/sharpintelligence/peephole/internal/change"
	"github.com/sharpintelligence/peephole/internal/policy"
)

const (
	dockerVariable        = "PEEPHOLE_DOCKER"
	requireDockerVariable = "PEEPHOLE_TEST_REQUIRE_DOCKER"
	onlyReadable          = 0o600
	secure                = "https://"
	oldFile, newFile      = toolBase + "v1.2.3/tool_1.2.3_linux_amd64", toolBase + "v1.2.4/tool_1.2.4_linux_amd64"
)

var (
	namedStage     = regexp.MustCompile(`(?m)^FROM scratch AS (\S+)$`)
	statedChecksum = regexp.MustCompile(`\{bare\|([^{}\s]+)\}`)
)

func needsDocker(t *testing.T) {
	t.Helper()
	if os.Getenv(dockerVariable) != "" {
		return
	}
	if os.Getenv(requireDockerVariable) != "" {
		t.Fatalf("%s is not set, and %s requires it", dockerVariable, requireDockerVariable)
	}
	t.Skipf("%s is not set", dockerVariable)
}

// builds are builds by the real BuildKit. Every address in a Dockerfile leads
// to a local server, on which each address has a content of its own that no
// other server has. BuildKit does not ask again for a content whose checksum it
// has, so two builds that are compared need a server each.
type builds struct {
	server   *httptest.Server
	mark     string
	mutex    sync.Mutex
	asked    []string
	replaced map[string]bool
}

func newBuilds(t *testing.T) *builds {
	t.Helper()
	b := &builds{mark: rand.Text(), replaced: map[string]bool{}}
	b.server = httptest.NewServer(http.HandlerFunc(func(answer http.ResponseWriter, request *http.Request) {
		address := secure + strings.TrimPrefix(request.URL.EscapedPath(), "/")
		b.mutex.Lock()
		defer b.mutex.Unlock()
		if !slices.Contains(b.asked, address) {
			b.asked = append(b.asked, address)
		}
		content := b.content(address)
		if b.replaced[address] {
			content = "something else"
		}
		_, _ = answer.Write([]byte(content)) //nolint:gosec // only a build of this test reads the answer
	}))
	t.Cleanup(func() {
		b.server.Close()
		b.forget(t)
	})
	return b
}

func (b *builds) content(address string) string {
	return b.mark + " has " + address
}

// forget removes from the cache what these builds put there, by the address of
// the server, which nothing else has.
func (b *builds) forget(t *testing.T) {
	t.Helper()
	server, err := url.Parse(b.server.URL)
	if err != nil {
		t.Fatal(err)
	}
	command := exec.Command(os.Getenv(dockerVariable), "buildx", "prune", "--force", "--filter", "description~="+regexp.QuoteMeta(server.Host)) //nolint:gosec,noctx // the program is the one under test, and the context of the test has ended
	if output, err := command.CombinedOutput(); err != nil {
		t.Logf("the cache of the builds stays: %v\n%s", err, output)
	}
}

// build builds one stage of a Dockerfile, or the last one, and returns the
// addresses that were asked for it. Checksums stand in the text as the address
// of the content that they are of.
func (b *builds) build(t *testing.T, text, stage string, more ...string) ([]string, error) {
	t.Helper()
	text = statedChecksum.ReplaceAllStringFunc(strings.TrimPrefix(text, "\n"), func(found string) string {
		sum := sha256.Sum256([]byte(b.content(statedChecksum.FindStringSubmatch(found)[1])))
		return hex.EncodeToString(sum[:])
	})
	directory := t.TempDir()
	file := filepath.Join(directory, "Dockerfile")
	if err := os.WriteFile(file, []byte(strings.ReplaceAll(text, secure, b.server.URL+"/")), onlyReadable); err != nil {
		t.Fatal(err)
	}
	b.mutex.Lock()
	b.asked = nil
	b.mutex.Unlock()
	args := []string{"build", "--progress=plain", "--output", "type=local,dest=" + filepath.Join(directory, "out"), "--file", file}
	if stage != "" {
		args = append(args, "--target", stage)
	}
	command := exec.CommandContext(t.Context(), os.Getenv(dockerVariable), append(append(args, more...), directory)...) //nolint:gosec // the program is the one under test
	command.Env = append(os.Environ(), "DOCKER_BUILDKIT=1")
	var output bytes.Buffer
	command.Stdout, command.Stderr = &output, &output
	err := command.Run()
	if err != nil {
		err = fmt.Errorf("%w: %s", err, output.String())
	}
	b.mutex.Lock()
	defer b.mutex.Unlock()
	return slices.Sorted(slices.Values(b.asked)), err
}

// TestBuildKitAsksForWhatIsRecorded builds every stage with a name of every
// accepted file before and after. The addresses that BuildKit asks for are the
// recorded ones with the old and with the new version, and all others stay.
func TestBuildKitAsksForWhatIsRecorded(t *testing.T) {
	t.Parallel()
	needsDocker(t)

	for name, text := range comparedDockerfiles() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			source := bumped(dockerfilePath, text)
			decision, result := judge(t, []change.File{source.file()})
			if decision.CodeOutcome != policy.Merge || len(result.Updates) != 1 {
				t.Fatalf("reasons = %+v\n%s", decision.Reasons, explain(result))
			}
			var before, after []string
			for _, stage := range namedStage.FindAllStringSubmatch(text, -1) {
				old, err := newBuilds(t).build(t, source.before, stage[1])
				if err != nil {
					t.Fatal(err)
				}
				next, err := newBuilds(t).build(t, source.after, stage[1])
				if err != nil {
					t.Fatal(err)
				}
				before, after = append(before, old...), append(after, next...)
			}
			var recordedOld, recordedNew []string
			for _, artifact := range result.Updates[0].LockedArtifacts {
				recordedNew = append(recordedNew, artifact.URL)
				recordedOld = append(recordedOld, strings.ReplaceAll(artifact.URL, "1.2.4", "1.2.3"))
			}
			without := func(asked, others []string) []string {
				return slices.Sorted(slices.Values(slices.DeleteFunc(slices.Clone(asked), func(address string) bool { return slices.Contains(others, address) })))
			}
			slices.Sort(recordedOld)
			slices.Sort(recordedNew)
			if gone, came := without(before, after), without(after, before); !slices.Equal(gone, recordedOld) || !slices.Equal(came, recordedNew) {
				t.Errorf("no longer asked: %q\nrecorded: %q\nasked now: %q\nrecorded: %q", gone, recordedOld, came, recordedNew)
			}
		})
	}
}

func TestBuildKitRefusesAnotherContent(t *testing.T) {
	t.Parallel()
	needsDocker(t)

	b := newBuilds(t)
	b.replaced[newFile] = true
	asked, err := b.build(t, bumped(dockerfilePath, comparedDockerfiles()["one line"]).after, "tools-amd64")
	if err == nil || !strings.Contains(err.Error(), "digest mismatch") || !slices.Equal(asked, []string{newFile}) {
		t.Errorf("asked for %q, %v", asked, err)
	}
}

// imageWithEnvironment makes an image of nothing but one small file and one
// environment variable, which no line of a Dockerfile built on it shows.
func imageWithEnvironment(t *testing.T, variable string) string {
	t.Helper()
	var archive bytes.Buffer
	writer := tar.NewWriter(&archive)
	if err := errors.Join(writer.WriteHeader(&tar.Header{Name: "note", Mode: onlyReadable}), writer.Close()); err != nil {
		t.Fatal(err)
	}
	name := "peephole-test-" + strings.ToLower(rand.Text()) + ":base"
	command := exec.CommandContext(t.Context(), os.Getenv(dockerVariable), "import", "--change", "ENV "+variable, "-", name) //nolint:gosec // the program is the one under test
	command.Stdin = &archive
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, output)
	}
	t.Cleanup(func() {
		remove := exec.Command(os.Getenv(dockerVariable), "image", "rm", "--force", name) //nolint:gosec,noctx // the program is the one under test, and the context of the test has ended
		if output, err := remove.CombinedOutput(); err != nil {
			t.Logf("the image stays: %v\n%s", err, output)
		}
	})
	return name
}

// TestAnArgumentWinsOverTheEnvironmentOfABaseImage has a base image that sets a
// variable of the argument's name, which the comparison cannot know. The
// argument that the stage has to declare gives the version all the same. The
// build without it shows that the image does set the variable.
func TestAnArgumentWinsOverTheEnvironmentOfABaseImage(t *testing.T) {
	t.Parallel()
	needsDocker(t)

	const stage = "tools-amd64"
	from, add := "FROM "+imageWithEnvironment(t, "TOOL_VERSION=9.9.9")+" AS "+stage, addTool("linux_amd64")
	source := bumped(dockerfilePath, lines(valueLine, from, bareLine, add))
	if _, result := judge(t, []change.File{source.file()}); len(result.Updates) != 1 || len(result.Unexpected) != 0 {
		t.Fatalf("the file is not compared\n%s", explain(result))
	}
	if asked, err := newBuilds(t).build(t, source.after, stage); err != nil || !slices.Equal(asked, []string{newFile}) {
		t.Errorf("asked for %q, want %q: %v", asked, newFile, err)
	}
	other := toolBase + "v9.9.9/tool_9.9.9_linux_amd64"
	if asked, err := newBuilds(t).build(t, bumped(dockerfilePath, lines(valueLine, from, add)).after, stage); err == nil || !slices.Equal(asked, []string{other}) {
		t.Errorf("without the argument: asked for %q, want %q: %v", asked, other, err)
	}
}

// TestWhatBuildKitDoesWithFilesThatAreNotCompared says for forms that need a
// person what they do in a build. A build that asks for other addresses than
// the plain form, for none or that fails is why the form is not on the list.
func TestWhatBuildKitDoesWithFilesThatAreNotCompared(t *testing.T) {
	t.Parallel()
	needsDocker(t)

	const (
		other  = "https://github.com/acme/tool/releases/download/v9.9.9/tool_9.9.9_linux_amd64"
		vacant = "https://github.com/acme/tool/releases/download/v/tool__linux_amd64"
		stage  = "tools-amd64"
	)
	add := addTool("linux_amd64")
	for name, test := range map[string]struct {
		text  string
		args  []string
		asked []string
		fails bool
	}{
		"an environment variable of the name": {text: lines(valueLine, stageLine, bareLine, "ENV TOOL_VERSION=9.9.9", add), asked: []string{other}, fails: true},
		"a default in the stage":              {text: lines(valueLine, stageLine, bareLine+"=9.9.9", add), asked: []string{other}, fails: true},
		"no declaration in the stage":         {text: lines(valueLine, stageLine, add), asked: []string{vacant}, fails: true},
		"declared below the download":         {text: lines(valueLine, stageLine, add, bareLine), asked: []string{vacant}, fails: true},
		"a value from the command line":       {text: lines(valueLine, stageLine, bareLine, add), args: []string{"--build-arg", "TOOL_VERSION=9.9.9"}, asked: []string{other}, fails: true},
		"no braces": {
			text:  lines(valueLine, stageLine, bareLine, "ADD --checksum=sha256:{bare|"+toolBase+"v1.2.3/tool} "+toolBase+"v$TOOL_VERSION/tool /tool"),
			asked: []string{toolBase + "v1.2.4/tool"},
		},
		"another argument that takes the value": {
			text:  lines(valueLine, "ARG TAKEN=${TOOL_VERSION}", stageLine, "ARG TAKEN", strings.ReplaceAll(add, "${TOOL_VERSION}", "${TAKEN}")),
			asked: []string{newFile},
		},
		"the value goes on from the line above":     {text: lines(`ARG NOTE="\`, valueLine, stageLine, bareLine, add), fails: true},
		"the download goes on from the line above":  {text: lines(valueLine, stageLine, bareLine, `CMD echo \`, add)},
		"the download below a comment that goes on": {text: lines(valueLine, stageLine, bareLine, `CMD echo \`, "# note", add)},
		"the stage goes on from the line above":     {text: lines(valueLine, "FROM scratch", `CMD echo \`, "# note", "", stageLine, bareLine, add), fails: true},
		"the download in a text of several lines":   {text: lines(valueLine, stageLine, bareLine, "COPY <<EOF /note", add, "EOF")},
		"the stage in a text of several lines":      {text: lines(valueLine, "FROM scratch", "COPY <<EOF /note", stageLine, bareLine, add, "EOF"), fails: true},
		"a backtick continues after the directive":  {text: lines("# escape=`", valueLine, stageLine, bareLine, "CMD echo `", add)},
		"a backslash is text after the directive":   {text: lines("# escape=`", valueLine, stageLine, bareLine, `CMD echo \`, add), asked: []string{newFile}},
		"a stage built on it has the value too":     {text: lines(valueLine, "FROM scratch AS first", bareLine, "FROM first AS tools-amd64", add), asked: []string{newFile}},
		"another stage does not have the value":     {text: lines(valueLine, "FROM scratch AS first", bareLine, stageLine, add), asked: []string{vacant}, fails: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			source := bumped(dockerfilePath, test.text)
			if len(test.args) == 0 {
				if decision, result := judge(t, []change.File{source.file()}); decision.CodeOutcome != policy.NeedsPerson {
					t.Errorf("a person is not asked\n%s", explain(result))
				}
			}
			asked, err := newBuilds(t).build(t, source.after, stage, test.args...)
			if !slices.Equal(asked, test.asked) || (err != nil) != test.fails {
				t.Errorf("asked for %q, want %q, fails = %t: %v", asked, test.asked, test.fails, err)
			}
		})
	}
}
