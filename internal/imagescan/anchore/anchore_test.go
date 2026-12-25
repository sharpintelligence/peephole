package anchore_test

import (
	"bytes"
	"encoding/base64"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/advisory"
	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/imagescan"
	"github.com/sharpintelligence/peephole/internal/imagescan/anchore"
	"github.com/sharpintelligence/peephole/internal/programtest"
	"github.com/sharpintelligence/peephole/internal/rootfs"
)

const (
	updateProblem = "unable to update vulnerability database: no space left on device"
	statusProblem = "database does not exist"
	syftProblem   = "could not determine source: unexpected EOF"
	grypeProblem  = "failed to load vulnerability db"

	debianInventory = `{"artifacts": [{"id": "1", "name": "openssl", "version": "3.0", "type": "deb", "foundBy": "dpkg"}], "distro": {"id": "debian"}, "source": {}, "descriptor": {}, "schema": {}}`
	cleanDebian     = `{"descriptor": {"db": {"providers": {"kev": {}}}}, "matches": [], "distro": {"name": "debian"}}`
	debianMatch     = `{"descriptor": {"db": {"providers": {"kev": {}}}}, "matches": [
		{"vulnerability": {"id": "CVE-1", "severity": "Unknown", "fix": {"state": "wont-fix"}, "namespace": "debian:distro:debian:12", "dataSource": "https://security.example/CVE-1"},
		 "relatedVulnerabilities": [{"id": "CVE-1", "severity": "High"}, {"id": "GHSA-1", "severity": "Low"}], "artifact": {"name": "openssl", "type": "deb"}},
		{"vulnerability": {"id": "CVE-2", "severity": "Negligible", "fix": {"state": "fixed"}, "dataSource": "http://plain.example"}, "artifact": {"name": "openssl", "type": "deb"}},
		{"vulnerability": {"id": "CVE-3", "severity": ""}, "artifact": {"name": "Py_YAML", "type": "python"}}
	], "distro": {"name": "debian", "version": "12"}}`
)

type tools struct {
	directory, syft, grype string
}

func newTools(t *testing.T, files map[string]string) tools {
	t.Helper()
	made := tools{directory: t.TempDir()}
	for name, text := range files {
		if err := os.WriteFile(filepath.Join(made.directory, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	made.syft = made.script(t, "syft", `
case "$1" in
version) cat "$ANSWERS/syft-version" ;;
scan) env > "$ANSWERS/syft-environment"; test -f "$ANSWERS/inventory" || { echo "`+syftProblem+`" >&2; exit 1; }; cp "$ANSWERS/inventory" "${last#syft-json=}" ;;
esac`)
	made.grype = made.script(t, "grype", `
case "$1 $2" in
"version --output") cat "$ANSWERS/grype-version" ;;
"db update") test -f "$ANSWERS/update" || { echo "`+updateProblem+`" >&2; exit 1; } ;;
"db status") test -f "$ANSWERS/status" || { echo "`+statusProblem+`" >&2; exit 1; }; cat "$ANSWERS/status" ;;
*)
	env > "$ANSWERS/environment"
	case "$1" in *probe.json) answer=probe; cp "${1#sbom:}" "$ANSWERS/probed" ;; *) answer=matches ;; esac
	test -f "$ANSWERS/$answer" || { echo "`+grypeProblem+`" >&2; exit 1; }
	cp "$ANSWERS/$answer" "$last" ;;
esac`)
	return made
}

// script writes a tool that prints no error with --quiet, like Syft and Grype.
func (m tools) script(t *testing.T, name, text string) string {
	t.Helper()
	path := filepath.Join(m.directory, name)
	content := "#!/bin/sh\nset -e\nANSWERS='" + m.directory + "'\nfor last in \"$@\"; do test \"$last\" != --quiet || exec 2>/dev/null; done\n" + text + "\n"
	programtest.Write(t, path, content)
	return path
}

func (m tools) scanner() *anchore.Scanner {
	return &anchore.Scanner{Syft: m.syft, Grype: m.grype, DatabaseDirectory: m.directory, Logger: slog.New(slog.DiscardHandler)}
}

func TestNewNamesTheVersions(t *testing.T) {
	t.Parallel()

	made := newTools(t, map[string]string{"syft-version": `{"version": "1.2.3"}`, "grype-version": `{"version": "4.5.6"}`})
	scanner, err := anchore.New(t.Context(), made.syft, made.grype, made.directory, slog.New(slog.DiscardHandler))
	if err != nil || scanner.Name() != "syft 1.2.3, grype 4.5.6" {
		t.Errorf("scanner = %+v, error = %v", scanner, err)
	}
	silent := newTools(t, map[string]string{"syft-version": `{}`})
	if _, err := anchore.New(t.Context(), silent.syft, silent.grype, silent.directory, slog.New(slog.DiscardHandler)); err == nil {
		t.Error("a tool without a version was accepted")
	}
	if _, err := anchore.New(t.Context(), filepath.Join(made.directory, "missing"), made.grype, made.directory, slog.New(slog.DiscardHandler)); err == nil {
		t.Error("a missing tool was accepted")
	}
}

func TestPrepare(t *testing.T) {
	t.Parallel()

	notBefore := time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC)
	for name, test := range map[string]struct {
		files map[string]string
		want  error
	}{
		"updated":               {map[string]string{"update": "", "status": `{"built": "2026-05-02T00:00:00Z", "valid": true}`}, nil},
		"update fails, recent":  {map[string]string{"status": `{"built": "2026-05-02T00:00:00Z", "valid": true}`}, nil},
		"update fails, too old": {map[string]string{"status": `{"built": "2026-04-30T00:00:00Z", "valid": true}`}, imagescan.ErrDatabaseOutdated},
		"damaged":               {map[string]string{"update": "", "status": `{"built": "2026-05-02T00:00:00Z", "valid": false}`}, imagescan.ErrDatabaseOutdated},
		"no date":               {map[string]string{"update": "", "status": `{"valid": true}`}, imagescan.ErrDatabaseOutdated},
		"no answer":             {map[string]string{"update": "", "status": ""}, imagescan.ErrDatabaseOutdated},
		"no database":           {map[string]string{}, imagescan.ErrDatabaseOutdated},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			built, err := newTools(t, test.files).scanner().Prepare(t.Context(), notBefore)
			if !errors.Is(err, test.want) || (err == nil) == built.IsZero() {
				t.Errorf("built %v, error %v, want %v", built, err, test.want)
			}
		})
	}
}

func TestPrepareSaysWhyTheUpdateFailed(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		files map[string]string
		want  []string
	}{
		"no database": {nil, []string{updateProblem, statusProblem}},
		"too old":     {map[string]string{"status": `{"built": "2026-04-30T00:00:00Z", "valid": true}`}, []string{updateProblem}},
		"damaged":     {map[string]string{"status": `{"valid": false}`}, []string{updateProblem}},
		"no answer":   {map[string]string{"status": ""}, []string{updateProblem}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			_, err := newTools(t, test.files).scanner().Prepare(t.Context(), time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC))
			if !errors.Is(err, imagescan.ErrDatabaseOutdated) {
				t.Fatalf("error = %v, want %v", err, imagescan.ErrDatabaseOutdated)
			}
			rest := err.Error()
			for _, reason := range test.want {
				_, after, found := strings.Cut(rest, reason)
				if !found {
					t.Fatalf("error = %q, want %q in this order", err, test.want)
				}
				rest = after
			}
		})
	}
}

func TestPrepareWarnsOfAFailedUpdate(t *testing.T) {
	t.Parallel()

	built := time.Date(2026, 5, 2, 0, 0, 0, 0, time.UTC)
	status := `{"built": "2026-05-02T00:00:00Z", "valid": true}`
	for name, test := range map[string]struct {
		files map[string]string
		want  []string
	}{
		"updated":      {map[string]string{"update": "", "status": status}, nil},
		"update fails": {map[string]string{"status": status}, []string{`"level":"WARN"`, `"built":"2026-05-02T00:00:00Z"`, updateProblem}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var logs bytes.Buffer
			scanner := newTools(t, test.files).scanner()
			scanner.Logger = slog.New(slog.NewJSONHandler(&logs, nil))
			if got, err := scanner.Prepare(t.Context(), built); err != nil || !got.Equal(built) {
				t.Fatalf("built %v, error %v, want %v", got, err, built)
			}
			if test.want == nil && logs.Len() > 0 {
				t.Errorf("log = %s, want nothing", logs.String())
			}
			for _, part := range test.want {
				if !strings.Contains(logs.String(), part) {
					t.Errorf("log = %s, want %s", logs.String(), part)
				}
			}
		})
	}
}

func TestScanSaysWhyAToolFailed(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		files map[string]string
		want  string
	}{
		"syft":           {nil, "syft: exit status 1: " + syftProblem},
		"grype":          {map[string]string{"inventory": debianInventory}, "grype: exit status 1: " + grypeProblem},
		"grype, probing": {map[string]string{"inventory": debianInventory, "matches": cleanDebian}, "grype: exit status 1: " + grypeProblem},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if _, err := newTools(t, test.files).scanner().Scan(t.Context(), "layout", t.TempDir()); err == nil || err.Error() != test.want {
				t.Errorf("error = %v, want %s", err, test.want)
			}
		})
	}
}

func TestScanKeepsTheStartAndTheEndOfWhatAToolPrints(t *testing.T) {
	t.Parallel()

	const filler = "0123456789abcde"
	for name, test := range map[string]struct {
		lines int
		cut   bool
	}{
		"short":        {1, false},
		"just fits":    {190, false},
		"does not fit": {200, true},
		"endless":      {20000, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			made := newTools(t, nil)
			made.syft = made.script(t, "noisy", `
echo "first line" >&2
yes `+filler+` | head -n `+strconv.Itoa(test.lines)+` >&2
echo "last line" >&2
exit 1`)
			_, err := made.scanner().Scan(t.Context(), "layout", t.TempDir())
			if err == nil {
				t.Fatal("no error")
			}
			message := err.Error()
			if !strings.HasPrefix(message, "noisy: exit status 1: first line\n"+filler) || !strings.HasSuffix(message, filler+"\nlast line") {
				t.Errorf("error = %s", message)
			}
			if strings.Contains(message, " [...] ") != test.cut || len(message) > 3200 {
				t.Errorf("%d bytes, want cut %t", len(message), test.cut)
			}
			if !test.cut && strings.Count(message, filler) != test.lines {
				t.Errorf("%d lines, want %d", strings.Count(message, filler), test.lines)
			}
		})
	}
}

func TestScan(t *testing.T) {
	t.Setenv("PEEPHOLE_SECRET", "hunter2")
	made := newTools(t, map[string]string{"inventory": debianInventory, "matches": debianMatch})
	contents, err := made.scanner().Scan(t.Context(), "layout", t.TempDir())
	findings := contents.Findings
	if err != nil || len(findings) != 3 || contents.System != "debian 12" {
		t.Fatalf("findings = %+v in %q, error = %v", findings, contents.System, err)
	}
	first := findings[0]
	if first.ID != "CVE-1" || first.Severity != facts.High || first.Package != "deb:openssl" || !slices.Equal(first.Aliases, []string{"GHSA-1"}) || first.URL == "" {
		t.Errorf("first = %+v", first)
	}
	if findings[1].Severity != facts.Low || findings[1].URL != "" || findings[2].Severity != facts.Unrated || findings[2].Package != "python:py-yaml" {
		t.Errorf("others = %+v", findings[1:])
	}
	if first.Fix != facts.WillNotFix || findings[1].Fix != facts.FixAvailable || findings[2].Fix != facts.FixUnknown || first.Exploited {
		t.Errorf("fix states = %+v", findings)
	}
	environment, err := os.ReadFile(filepath.Join(made.directory, "environment"))
	if err != nil || strings.Contains(string(environment), "hunter2") {
		t.Errorf("the tools see the environment of the worker: %s, error %v", environment, err)
	}
}

func TestScanOfACleanImageProvesThatThereIsData(t *testing.T) {
	t.Parallel()

	made := newTools(t, map[string]string{"inventory": debianInventory, "matches": cleanDebian, "probe": debianMatch})
	contents, err := made.scanner().Scan(t.Context(), "layout", t.TempDir())
	findings := contents.Findings
	if err != nil || findings == nil || len(findings) != 0 {
		t.Errorf("findings = %+v, error = %v", findings, err)
	}
	probed, err := os.ReadFile(filepath.Join(made.directory, "probed"))
	if err != nil || !strings.Contains(string(probed), `"version":"0"`) || !strings.Contains(string(probed), `"distro":{"id":"debian"}`) {
		t.Errorf("probe = %s, error %v", probed, err)
	}

	static := newTools(t, map[string]string{"inventory": `{"artifacts": [{"name": "example.org/app", "type": "go-module"}]}`, "matches": `{"descriptor": {"db": {"providers": {"kev": {}}}}, "matches": []}`})
	if contents, err := static.scanner().Scan(t.Context(), "layout", t.TempDir()); err != nil || len(contents.Findings) != 0 || contents.Packages[0].Origin != "" {
		t.Errorf("an image without a distribution: %+v, error %v", contents, err)
	}
}

func TestScanRefusesWhatItCannotJudge(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		files map[string]string
		want  error
	}{
		"no packages":                {map[string]string{"inventory": `{"artifacts": []}`}, imagescan.ErrNoPackages},
		"probe fails":                {map[string]string{"inventory": debianInventory, "matches": cleanDebian}, nil},
		"package without a name":     {map[string]string{"inventory": `{"artifacts": [{"type": "deb"}]}`}, nil},
		"syft fails":                 {nil, nil},
		"inventory is not JSON":      {map[string]string{"inventory": "hello"}, nil},
		"inventory has no packages":  {map[string]string{"inventory": "{}"}, nil},
		"grype fails":                {map[string]string{"inventory": debianInventory}, nil},
		"matches are not JSON":       {map[string]string{"inventory": debianInventory, "matches": "hello"}, nil},
		"no data about exploitation": {map[string]string{"inventory": debianInventory, "matches": `{"matches": [], "distro": {"name": "debian"}}`}, nil},
		"no list of matches":         {map[string]string{"inventory": debianInventory, "matches": "{}"}, nil},
		"match without a name":       {map[string]string{"inventory": debianInventory, "matches": `{"descriptor": {"db": {"providers": {"kev": {}}}}, "matches": [{"vulnerability": {"namespace": "a:distro:b"}}], "distro": {"name": "debian"}}`}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			contents, err := newTools(t, test.files).scanner().Scan(t.Context(), "layout", t.TempDir())
			if err == nil || contents.Findings != nil || contents.Packages != nil || test.want != nil && !errors.Is(err, test.want) {
				t.Errorf("contents = %+v, error = %v, want %v", contents, err, test.want)
			}
		})
	}
}

func TestScanListsPackages(t *testing.T) {
	t.Parallel()

	made := newTools(t, map[string]string{"matches": debianMatch, "inventory": `{"distro": {}, "artifacts": [
		{"name": "libssl3", "version": "3.0", "type": "deb", "metadata": {"source": "openssl"}},
		{"name": "bash", "version": "", "type": "deb", "metadata": {"source": ""}},
		{"name": "libcrypto3", "version": "3.0", "type": "apk", "metadata": {"originPackage": "openssl"}},
		{"name": "libcurl-minimal", "version": "8", "type": "rpm", "metadata": {"sourceRpm": "curl-8.0-1.el9.src.rpm"}},
		{"name": "Py_YAML", "version": "6\u0000", "type": "python", "metadata": {"source": "x"}}
	]}`})
	contents, err := made.scanner().Scan(t.Context(), "layout", t.TempDir())
	want := []advisory.Package{
		{Name: "deb:libssl3", Version: "3.0", Origin: "openssl"},
		{Name: "deb:bash", Origin: "bash"},
		{Name: "apk:libcrypto3", Version: "3.0", Origin: "openssl"},
		{Name: "rpm:libcurl-minimal", Version: "8", Origin: "curl"},
		{Name: "python:py-yaml"},
	}
	if err != nil || !slices.Equal(contents.Packages, want) {
		t.Errorf("packages = %+v, error = %v, want %+v", contents.Packages, err, want)
	}
}

func TestScanSaysWhenTheDataIsIncomplete(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		matches, probe string
		want           error
	}{
		"distribution not recognised":  {`{"descriptor": {"db": {"providers": {"kev": {}}}}, "matches": []}`, "", imagescan.ErrUnsupportedSystem},
		"distribution out of support":  {`{"descriptor": {"db": {"providers": {"kev": {}}}}, "matches": [], "distro": {"name": "alpine"}, "alertsByPackage": [{"alerts": [{"type": "other"}, {"type": "distro-eol"}]}]}`, "", imagescan.ErrExpiredSystem},
		"no data for the distribution": {cleanDebian, cleanDebian, imagescan.ErrUnsupportedSystem},
		"data":                         {debianMatch, "", nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			made := newTools(t, map[string]string{"inventory": debianInventory, "matches": test.matches, "probe": test.probe})
			scanned, err := made.scanner().Scan(t.Context(), "layout", t.TempDir())
			if err != nil || !errors.Is(scanned.SystemProblem, test.want) || len(scanned.Packages) != 1 {
				t.Errorf("scanned = %+v, error = %v, want %v", scanned, err, test.want)
			}
		})
	}
}

func TestScanReadsTheFiles(t *testing.T) {
	t.Parallel()

	scan := func(source, files string) (*rootfs.Image, error) {
		made := newTools(t, map[string]string{"matches": `{"descriptor": {"db": {"providers": {"kev": {}}}}, "matches": []}`, "inventory": `{"artifacts": [{"name": "a", "type": "npm", "version": "1"}], "source": ` + source + `, "files": ` + files + `}`})
		scanned, err := made.scanner().Scan(t.Context(), "layout", t.TempDir())
		return scanned.Files, err
	}
	config := base64.StdEncoding.EncodeToString([]byte(`{"config": {"Entrypoint": ["/app"], "Env": ["PATH=/bin"]}}`))
	source := `{"metadata": {"config": "` + config + `"}}`
	image, err := scan(source, `[
		{"location": {"path": "/bin"}, "metadata": {"mode": 20000000755, "type": "Directory"}},
		{"location": {"path": "/bin/busybox"}, "metadata": {"mode": 755, "type": "RegularFile"}},
		{"location": {"path": "/bin/owner"}, "metadata": {"mode": 4110, "type": "HardLink"}},
		{"location": {"path": "/bin/readme"}, "metadata": {"mode": 644, "type": "RegularFile"}},
		{"location": {"path": "/bin/sh"}, "metadata": {"mode": 1000000777, "type": "SymbolicLink", "linkDestination": "busybox"}}
	]`)
	if err != nil || image.Config.Entrypoint[0] != "/app" {
		t.Fatalf("image = %+v, error = %v", image, err)
	}
	if gone := rootfs.Gone(image, rootfs.New(rootfs.Config{})); !slices.Equal(gone, []string{"/bin/busybox", "/bin/owner", "/bin/sh", "busybox", "owner", "sh"}) {
		t.Errorf("programs = %v", gone)
	}
	for _, missing := range [][2]string{{`{}`, `[{}]`}, {source, `[]`}} {
		if image, err := scan(missing[0], missing[1]); image != nil || err != nil {
			t.Errorf("without files or configuration: %v, %v", image, err)
		}
	}
	for _, broken := range [][2]string{{source, `"x"`}, {`{"metadata": {"config": "eA=="}}`, `[{}]`}} {
		if _, err := scan(broken[0], broken[1]); err == nil {
			t.Errorf("%v was accepted", broken)
		}
	}
}

func TestScanReadsWhatCanBeComparedLater(t *testing.T) {
	t.Parallel()

	scan := func(version, digest, date string) imagescan.Scanned {
		config := base64.StdEncoding.EncodeToString([]byte(`{"os": "linux", "config": {"User": "app"}}`))
		shadow := base64.StdEncoding.EncodeToString([]byte("root:*:" + date + ":0:99999:7:::\n"))
		list := base64.StdEncoding.EncodeToString([]byte("/.\n/bin\n/bin/bash\n/bin/rbash\n"))
		made := newTools(t, map[string]string{"matches": debianMatch, "inventory": `{"distro": {"id": "debian"}, "artifacts": [
			{"name": "bash", "version": "` + version + `", "type": "deb", "metadata": {"files": [{"path": "/bin/bash", "digest": {"algorithm": "md5", "value": "md5 ` + digest + `"}}, {"digest": {}}, 7]}},
			{"name": "tool", "version": "` + version + `", "type": "npm", "metadata": {"files": [{"path": "/srv/tool"}, {"path": "/srv/module"}]}}
		], "source": {"metadata": {"config": "` + config + `"}}, "files": [
			{"location": {"path": "/bin"}, "metadata": {"mode": 1000000777, "type": "SymbolicLink", "linkDestination": "usr/bin"}},
			{"location": {"path": "/usr/bin/bash"}, "metadata": {"mode": 755, "type": "RegularFile"}, "digests": [{"algorithm": "sha256", "value": "` + digest + `"}, {"algorithm": "md5", "value": "md5 ` + digest + `"}]},
			{"location": {"path": "/srv/module"}, "metadata": {"mode": 755, "type": "RegularFile"}, "digests": [{"algorithm": "sha256", "value": "` + digest + `"}]},
			{"location": {"path": "/srv/tool"}, "metadata": {"mode": 755, "type": "RegularFile", "userID": ` + digest + `, "groupID": 2}, "digests": [{"algorithm": "sha256", "value": "0"}]},
			{"location": {"path": "/usr/bin/rbash"}, "metadata": {"mode": 1000000777, "type": "SymbolicLink", "linkDestination": "bash` + version + `"}},
			{"location": {"path": "/usr/bin/other"}, "metadata": {"mode": 1000000777, "type": "SymbolicLink", "linkDestination": "bash` + version + `"}},
			{"location": {"path": "/var/lib/dpkg/info/bash:amd64.list"}, "metadata": {"mode": 644, "type": "RegularFile"}, "digests": [{"algorithm": "sha256", "value": "0"}], "contents": "` + list + `"},
			{"location": {"path": "/srv/unread"}, "metadata": {"mode": 755, "type": "RegularFile"}},
			{"location": {"path": "/etc/shadow"}, "metadata": {"mode": 640, "type": "RegularFile"}, "digests": [{"algorithm": "sha256", "value": "` + digest + `"}], "contents": "` + shadow + `"}
		]}`})
		scanned, err := made.scanner().Scan(t.Context(), "layout", t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		environment, err := os.ReadFile(filepath.Join(made.directory, "syft-environment"))
		if err != nil || !strings.Contains(string(environment), "SYFT_FILE_METADATA_DIGESTS=sha256,md5,sha1\n") || !strings.Contains(string(environment), "SYFT_FILE_CONTENT_GLOBS=/etc/apt/sources.list.d/debian.sources,") {
			t.Errorf("Syft was not asked for digests and content: %s, error %v", environment, err)
		}
		return scanned
	}
	old, current := scan("1", "10", "20000"), scan("2", "11", "20400")
	if len(old.Settings) != 2 || old.Settings[0].Value != `"app"` || !slices.Equal(old.Settings[1].Path, []string{"os"}) {
		t.Errorf("settings = %v", old.Settings)
	}
	changed, replaced := rootfs.CompareFiles(old.Files, current.Files, advisory.Moved(old.Packages, current.Packages))
	want := []rootfs.FileChange{{Path: "/etc/shadow", How: rootfs.OtherDates}, {Path: "/srv/module", How: rootfs.OtherContent}, {Path: "/srv/tool", How: rootfs.OtherProperties}, {Path: "/srv/unread", How: rootfs.OtherContent}, {Path: "/usr/bin/other", How: rootfs.OtherContent}, {Path: "/usr/bin/rbash", How: rootfs.Redirected}}
	if !slices.Equal(changed, want) || replaced != 1 {
		t.Errorf("changed = %+v and %d replaced, want %+v", changed, replaced, want)
	}
}

func TestScanKnowsTheChecksumsOfAlpine(t *testing.T) {
	t.Parallel()

	scan := func(version, sum, listed string) imagescan.Scanned {
		made := newTools(t, map[string]string{"matches": debianMatch, "inventory": `{"distro": {"id": "alpine"}, "artifacts": [
			{"name": "zlib", "version": "` + version + `", "type": "apk", "metadata": {"files": [{"path": "/usr/lib/libz.so.1", "digest": {"value": "` + listed + `"}}]}}
		], "source": {"metadata": {"config": "e30="}}, "files": [
			{"location": {"path": "/usr/lib/libz.so.1"}, "metadata": {"mode": 755, "type": "RegularFile"}, "digests": [{"algorithm": "sha256", "value": "` + sum + `"}, {"algorithm": "sha1", "value": "` + sum + `"}]}
		]}`})
		scanned, err := made.scanner().Scan(t.Context(), "layout", t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		return scanned
	}
	old := scan("1.3.2-r0", "00", "Q1AA==")
	for listed, want := range map[string]int{"Q1/w==": 1, "Q1AA==": 0, "": 0} {
		if _, replaced := rootfs.CompareFiles(old.Files, scan("1.3.2-r1", "ff", listed).Files, map[string]bool{"apk:zlib": true}); replaced != want {
			t.Errorf("%q: %d explained, want %d", listed, replaced, want)
		}
	}
}

// TestScanRecognisesExploitedVulnerabilities uses what Grype 0.122.1 wrote
// without a network for a program with Log4Shell, which is on CISA's list.
func TestScanRecognisesExploitedVulnerabilities(t *testing.T) {
	t.Parallel()

	recorded, err := os.ReadFile("testdata/log4shell.json")
	if err != nil {
		t.Fatal(err)
	}
	made := newTools(t, map[string]string{"inventory": `{"artifacts": [{"name": "log4j-core", "version": "2.14.1", "type": "java-archive"}]}`, "matches": string(recorded)})
	scanned, err := made.scanner().Scan(t.Context(), "layout", t.TempDir())
	if err != nil || len(scanned.Findings) != 1 {
		t.Fatalf("findings = %+v, error = %v", scanned.Findings, err)
	}
	if found := scanned.Findings[0]; !found.Exploited || found.Severity != facts.Critical || found.Fix != facts.FixAvailable || !slices.Equal(found.Aliases, []string{"CVE-2021-44228"}) {
		t.Errorf("finding = %+v", found)
	}
}
