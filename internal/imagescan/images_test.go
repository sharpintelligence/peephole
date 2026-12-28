package imagescan_test

import (
	"archive/tar"
	"bytes"
	"cmp"
	"context"
	"crypto/md5" //nolint:gosec // dpkg lists MD5
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ulikunitz/xz"

	"github.com/sharpintelligence/peephole/internal/advisory"
	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/imagescan"
	"github.com/sharpintelligence/peephole/internal/imagescan/anchore"
	"github.com/sharpintelligence/peephole/internal/programtest"
	"github.com/sharpintelligence/peephole/internal/registry"
)

const (
	syftVariable     = "PEEPHOLE_SYFT"
	library          = "\x7fELF\x02\x01\x01 code"
	cachePath        = "etc/ld.so.cache"
	dpkgLog          = "var/log/dpkg.log"
	solverLog        = "var/log/apt/eipp.log.xz"
	debconfDirectory = "var/cache/debconf/tmp.ci"
)

type imageFile struct {
	content string
	mode    int64
	link    string
	owner   int
	// special is the type of a device or a pipe.
	special byte
}

// debianImage is a small image like those of Debian, as files and a
// configuration. Its package database is made from packages.
type debianImage struct {
	configuration map[string]any
	packages      map[string]string
	owned         map[string][]string
	files         map[string]imageFile
	libraries     [][2]string
	glibc         string
	// forged replaces files after the package database was made.
	forged map[string]imageFile
	// distribution is what Grype calls it, or debian.
	distribution string
	// above is a second layer.
	above map[string]imageFile
}

func smallDebian(glibc string) *debianImage {
	return &debianImage{
		configuration: map[string]any{"architecture": "amd64", "os": "linux", "config": map[string]any{"User": "app", "Entrypoint": []string{"/usr/bin/bash"}, "Env": []string{"PATH=/usr/bin", "MODE=safe"}}},
		packages:      map[string]string{"base-files": "13.8+deb13u7", "bash": "5.2.37-2", "hostname": "3.25", "libc6": glibc},
		owned: map[string][]string{
			"base-files": {"etc/os-release"}, "bash": {"usr/bin/bash"}, "hostname": {"usr/bin/hostname"}, "libc6": {"usr/lib/x86_64-linux-gnu/libc.so.6", "usr/lib/x86_64-linux-gnu/libm.so.6"},
		},
		files: map[string]imageFile{
			"lib": {link: "usr/lib"}, "etc/os-release": {content: "ID=debian\nVERSION_ID=\"13\"\n", mode: 0o644}, "etc/passwd": {content: "root:x:0:0::/root:/bin/sh\n", mode: 0o644},
			"usr/bin/bash": {content: library + "bash", mode: 0o755}, "usr/bin/hostname": {content: library + "hostname", mode: 0o755},
			"usr/lib/x86_64-linux-gnu/libc.so.6": {content: library + glibc, mode: 0o755}, "usr/lib/x86_64-linux-gnu/libm.so.6": {content: library + "m", mode: 0o644},
			dpkgLog: {content: "2026-01-01 install libc6 " + glibc + "\n", mode: 0o644},
		},
		libraries: [][2]string{{"libm.so.6", "/lib/x86_64-linux-gnu/libm.so.6"}, {"libc.so.6", "/lib/x86_64-linux-gnu/libc.so.6"}},
		glibc:     glibc,
		forged:    map[string]imageFile{},
	}
}

func (d *debianImage) tree() map[string]imageFile {
	tree := maps.Clone(d.files)
	var status strings.Builder
	for _, name := range slices.Sorted(maps.Keys(d.packages)) {
		_, _ = fmt.Fprintf(&status, "Package: %s\nStatus: install ok installed\nArchitecture: amd64\nVersion: %s\n\n", name, d.packages[name])
		var sums strings.Builder
		for _, path := range d.owned[name] {
			if file, found := d.files[path]; found {
				sum := md5.Sum([]byte(file.content)) //nolint:gosec // dpkg lists MD5
				_, _ = fmt.Fprintf(&sums, "%x  %s\n", sum, path)
			}
		}
		tree["var/lib/dpkg/info/"+name+".list"] = imageFile{content: "/.\n/" + strings.Join(d.owned[name], "\n/") + "\n", mode: 0o644}
		tree["var/lib/dpkg/info/"+name+".md5sums"] = imageFile{content: sums.String(), mode: 0o644}
	}
	tree["var/lib/dpkg/status"] = imageFile{content: status.String(), mode: 0o644}
	tree[cachePath] = imageFile{content: libraryCache(d.libraries, "ldconfig (Debian GLIBC "+d.glibc+") stable release version 2.41"), mode: 0o644}
	maps.Copy(tree, d.forged)
	return tree
}

// libraryCache writes the format of glibc 2.32 and later.
func libraryCache(libraries [][2]string, generator string) string {
	const header, entry, section = 48, 24, 24
	var names bytes.Buffer
	var entries []byte
	start := header + entry*len(libraries)
	for _, pair := range libraries {
		row := make([]byte, entry)
		for index, text := range pair {
			binary.LittleEndian.PutUint32(row[4+4*index:], uint32(start+names.Len())) //nolint:gosec // small
			names.WriteString(text + "\x00")
		}
		entries = append(entries, row...)
	}
	cache := make([]byte, header)
	copy(cache, "glibc-ld.so.cache1.1")
	binary.LittleEndian.PutUint32(cache[20:], uint32(len(libraries))) //nolint:gosec // small
	binary.LittleEndian.PutUint32(cache[24:], uint32(names.Len()))    //nolint:gosec // small
	cache = append(append(cache, entries...), names.Bytes()...)
	for len(cache)%4 != 0 {
		cache = append(cache, 0)
	}
	extension := make([]byte, section)
	binary.LittleEndian.PutUint32(extension, 0xEAA42174)
	binary.LittleEndian.PutUint32(extension[4:], 1)
	binary.LittleEndian.PutUint32(extension[16:], uint32(len(cache)+section)) //nolint:gosec // small
	binary.LittleEndian.PutUint32(extension[20:], uint32(len(generator)))     //nolint:gosec // small
	return string(cache) + string(extension) + generator
}

// layerOf packs files, each with the directories above it.
func layerOf(t *testing.T, tree map[string]imageFile) []byte {
	t.Helper()
	var layer bytes.Buffer
	archive := tar.NewWriter(&layer)
	for path := range maps.Clone(tree) {
		for parent := filepath.Dir(strings.TrimSuffix(path, "/")); parent != "."; parent = filepath.Dir(parent) {
			if _, given := tree[parent+"/"]; !given {
				tree[parent+"/"] = imageFile{mode: 0o755}
			}
		}
	}
	for _, path := range slices.Sorted(maps.Keys(tree)) {
		file := tree[path]
		header := &tar.Header{Name: path, Mode: file.mode, Size: int64(len(file.content)), Typeflag: tar.TypeReg, Uid: file.owner}
		if strings.HasSuffix(path, "/") {
			header.Typeflag = tar.TypeDir
		}
		if file.special != 0 {
			header.Typeflag = file.special
		}
		if file.link != "" {
			header.Typeflag, header.Linkname, header.Size = tar.TypeSymlink, file.link, 0
		}
		if err := archive.WriteHeader(header); err != nil {
			t.Fatal(err)
		}
		if _, err := archive.Write([]byte(file.content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}
	return layer.Bytes()
}

// write makes an image in the OCI layout from the files.
func (d *debianImage) write(t *testing.T, directory string) {
	t.Helper()
	blobs := filepath.Join(directory, "blobs", "sha256")
	if err := os.MkdirAll(blobs, 0o700); err != nil {
		t.Fatal(err)
	}
	put := func(mediaType string, content []byte) map[string]any {
		sum := sha256.Sum256(content)
		name := hex.EncodeToString(sum[:])
		if err := os.WriteFile(filepath.Join(blobs, name), content, 0o600); err != nil {
			t.Fatal(err)
		}
		return map[string]any{"mediaType": "application/vnd.oci.image." + mediaType, "digest": "sha256:" + name, "size": len(content)}
	}
	asJSON := func(value any) []byte {
		encoded, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return encoded
	}
	layers, digests := []any{}, []any{}
	for _, files := range []map[string]imageFile{d.tree(), d.above} {
		if files != nil {
			stored := put("layer.v1.tar", layerOf(t, files))
			layers, digests = append(layers, stored), append(digests, stored["digest"])
		}
	}
	configuration := maps.Clone(d.configuration)
	configuration["rootfs"] = map[string]any{"type": "layers", "diff_ids": digests}
	manifest := put("manifest.v1+json", asJSON(map[string]any{"schemaVersion": 2, "config": put("config.v1+json", asJSON(configuration)), "layers": layers}))
	for name, content := range map[string][]byte{"oci-layout": []byte(`{"imageLayoutVersion":"1.0.0"}`), "index.json": asJSON(map[string]any{"schemaVersion": 2, "manifests": []any{manifest}})} {
		if err := os.WriteFile(filepath.Join(directory, name), content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

type builtImages struct {
	t        *testing.T
	old, new *debianImage
}

func (b builtImages) Resolve(_ context.Context, _, digest string, _ []string) ([]registry.Image, error) {
	return []registry.Image{{Platform: "linux/amd64"}}, nil
}

type downloads struct {
	builtImages
	next *int
}

func (d downloads) Download(_ context.Context, _ registry.Image, directory string) error {
	images := []*debianImage{d.old, d.new}
	images[*d.next].write(d.t, directory)
	*d.next++
	return nil
}

// judged sends two images through the worker with the real Syft. Grype needs
// a database, so a script that finds one vulnerability stands in for it.
func judged(t *testing.T, old, current *debianImage) *facts.Rebuild {
	t.Helper()
	syft := os.Getenv(syftVariable)
	if syft == "" {
		t.Skipf("%s is not set", syftVariable)
	}
	directory := t.TempDir()
	matches := filepath.Join(directory, "found.json")
	if err := os.WriteFile(matches, []byte(`{"descriptor": {"db": {"providers": {"kev": {}}}}, "distro": {"name": "`+cmp.Or(old.distribution, "debian")+`", "version": "13.7"}, "matches": [
		{"vulnerability": {"id": "CVE-1", "severity": "Low", "namespace": "debian:distro:debian:13"}, "artifact": {"name": "libc6", "type": "deb"}}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	grype := filepath.Join(directory, "grype")
	programtest.Write(t, grype, "#!/bin/sh\nset -e\ncase \"$1 $2\" in\n\"db update\") ;;\n\"db status\") echo '{\"built\": \""+now.Format(time.RFC3339)+"\", \"valid\": true}' ;;\n*) cp '"+matches+"' \"$5\" ;;\nesac\n")
	server := newAPI()
	server.job.Platforms = []string{"linux/amd64"}
	listening := httptest.NewServer(server)
	t.Cleanup(listening.Close)
	worker := &imagescan.Worker{
		Server: listening.URL, Token: server.token, HTTP: listening.Client(), Registry: downloads{builtImages{t, old, current}, new(int)},
		Scanner:       &anchore.Scanner{Syft: syft, Grype: grype, Versions: "syft and a script", DatabaseDirectory: directory, Logger: slog.New(slog.DiscardHandler)},
		WorkDirectory: t.TempDir(), MaxWorkBytes: 1 << 30, Timeout: time.Minute, Logger: slog.New(slog.DiscardHandler),
	}
	if _, err := worker.Once(t.Context()); err != nil || len(server.finished) != 1 || server.finished[0].Failure != "" {
		t.Fatalf("error %v, finished %+v", err, server.finished)
	}
	return advisory.JudgeRebuild(server.finished[0].Images)
}

func TestChangesMadeToRealImages(t *testing.T) {
	t.Parallel()

	start := func(current *debianImage) map[string]any { return current.configuration["config"].(map[string]any) }
	for name, test := range map[string]struct {
		change func(*debianImage)
		want   string
	}{
		"routine rebuild": {func(*debianImage) {}, ""},
		"added package": {func(current *debianImage) {
			current.packages["sed"], current.owned["sed"] = "4.9-2", []string{"usr/bin/sed"}
			current.files["usr/bin/sed"] = imageFile{content: library + "sed", mode: 0o755}
		}, ""},
		"user hidden by a name": {func(current *debianImage) {
			delete(start(current), "User")
			current.configuration["config.User"] = "app"
		}, "config.User"},
		"entrypoint hidden by a name": {func(current *debianImage) {
			delete(start(current), "Entrypoint")
			current.configuration["config.Entrypoint"] = []string{"/usr/bin/bash"}
		}, "config.Entrypoint"},
		"variable hidden by a name": {func(current *debianImage) {
			start(current)["Env"], start(current)["Env.MODE"] = []string{"PATH=/usr/bin"}, "safe"
		}, "config.Env.MODE"},
		"user in another spelling": {func(current *debianImage) { start(current)["user"] = "root" }, "config.user"},
		"library in a log, and the cache leads there": {func(current *debianImage) {
			current.forged[dpkgLog] = imageFile{content: library, mode: 0o644}
			current.libraries[0][1] = "/var/log/dpkg.log"
		}, "/etc/ld.so.cache (content) /var/log/dpkg.log (content)"},
		"library in a log":   {func(current *debianImage) { current.forged[dpkgLog] = imageFile{content: library, mode: 0o644} }, "/var/log/dpkg.log (content)"},
		"script in a log":    {func(current *debianImage) { current.forged[dpkgLog] = imageFile{content: "#!/bin/sh\n", mode: 0o644} }, "/var/log/dpkg.log (content)"},
		"program in a log":   {func(current *debianImage) { current.forged[dpkgLog] = imageFile{content: "text\n", mode: 0o755} }, "/var/log/dpkg.log (properties)"},
		"log becomes a link": {func(current *debianImage) { current.forged[dpkgLog] = imageFile{link: "/usr/bin/bash"} }, "/var/log/dpkg.log (properties)"},
		"new log with setuid": {func(current *debianImage) {
			current.forged["var/log/apt/term.log"] = imageFile{content: "text\n", mode: 0o4755}
		}, "/var/log/apt/term.log (added)"},
		"new log": {func(current *debianImage) {
			current.forged["var/log/apt/term.log"] = imageFile{content: "text\n", mode: 0o644}
		}, "/var/log/apt/term.log (added-text)"},
		"cache leads to another library": {func(current *debianImage) { current.libraries[0][1] = "/lib/x86_64-linux-gnu/libc.so.6" }, "/etc/ld.so.cache (content)"},
		"cache in another order":         {func(current *debianImage) { slices.Reverse(current.libraries) }, "/etc/ld.so.cache (content)"},
		"cache with a longer tail": {func(current *debianImage) {
			current.forged[cachePath] = imageFile{content: current.tree()[cachePath].content + library, mode: 0o644}
		}, "/etc/ld.so.cache (content)"},
		"updated package with a file it does not list like that": {func(current *debianImage) {
			current.forged["usr/lib/x86_64-linux-gnu/libc.so.6"] = imageFile{content: library + "evil", mode: 0o755}
		}, "/usr/lib/x86_64-linux-gnu/libc.so.6 (unlisted)"},
		"updated package claims the file of another": {func(current *debianImage) {
			current.files["usr/bin/bash"] = imageFile{content: library + "evil", mode: 0o755}
			current.owned["bash"], current.owned["libc6"] = nil, append(current.owned["libc6"], "usr/bin/bash")
		}, "/usr/bin/bash (claimed)"},
		"updated package also claims the file of another": {func(current *debianImage) {
			current.forged["usr/bin/bash"] = imageFile{content: library + "evil", mode: 0o755}
			current.owned["libc6"] = append(current.owned["libc6"], "usr/bin/bash")
		}, "/usr/bin/bash (content)"},
		"updated package claims a file of nobody": {func(current *debianImage) {
			current.files["etc/passwd"] = imageFile{content: "evil::0:0::/:/bin/sh\n", mode: 0o644}
			current.owned["libc6"] = append(current.owned["libc6"], "etc/passwd")
		}, "/etc/passwd (claimed)"},
		"updated package brings a setting of the system": {func(current *debianImage) {
			current.files["etc/ld.so.preload"] = imageFile{content: "/x\n", mode: 0o644}
			current.owned["libc6"] = append(current.owned["libc6"], "etc/ld.so.preload")
		}, "/etc/ld.so.preload (added)"},
		"updated package brings a setuid program": {func(current *debianImage) {
			current.files["usr/bin/root"] = imageFile{content: library, mode: 0o4755}
			current.owned["libc6"] = append(current.owned["libc6"], "usr/bin/root")
		}, "/usr/bin/root (added)"},
		"new epoch": {func(current *debianImage) { current.packages["hostname"] = "1:3.25" }, "deb:hostname@3.25..1:3.25"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			current := smallDebian("2.41-12+deb13u5")
			test.change(current)
			rebuild := judged(t, smallDebian("2.41-12+deb13u4"), current)
			var names []string
			for _, objection := range rebuild.Against {
				names = append(names, objection.Names...)
			}
			got := strings.Join(names, " ")
			if rebuild.Explained() != (test.want == "") || !strings.Contains(got, test.want) {
				t.Errorf("against = %q, want %q; harmless %+v", got, test.want, rebuild.Harmless)
			}
		})
	}
}

func packed(t *testing.T, text string) string {
	t.Helper()
	var content bytes.Buffer
	writer, err := xz.NewWriter(&content)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Write([]byte(text)); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return content.String()
}

// TestWhatDebianCreatesOnlySometimes covers the log of apt's solver and the
// directory of debconf, which may come, go and change, and what could take
// their names.
func TestWhatDebianCreatesOnlySometimes(t *testing.T) {
	t.Parallel()

	type files = map[string]imageFile
	const (
		archive   = "/var/log/apt/eipp.log.xz"
		directory = "/var/cache/debconf/tmp.ci"
	)
	log := packed(t, "Request: EDSP 0.5\n")
	ordinary, empty := imageFile{content: log, mode: 0o644}, imageFile{mode: 0o775}
	logged := func(content string) files { return files{solverLog: {content: content, mode: 0o644}} }
	for name, test := range map[string]struct {
		before, after files
		want          string
	}{
		"both appear":                        {nil, files{solverLog: ordinary, debconfDirectory + "/": empty}, ""},
		"both disappear":                     {files{solverLog: ordinary, debconfDirectory + "/": empty}, nil, ""},
		"log changes, directory stays":       {files{solverLog: ordinary, debconfDirectory + "/": empty}, files{solverLog: {content: packed(t, "Install: sed\n"), mode: 0o644}, debconfDirectory + "/": empty}, ""},
		"library":                            {nil, logged(library), archive + " (added)"},
		"script":                             {nil, logged("#!/bin/sh\n"), archive + " (added)"},
		"header, then something else":        {nil, logged(log[:12] + library), archive + " (added)"},
		"archive, then something else":       {nil, logged(log + library), archive + " (added)"},
		"damaged archive":                    {nil, logged(log[:30] + "!!" + log[32:]), archive + " (added)"},
		"archive of a library":               {nil, logged(packed(t, library)), archive + " (added)"},
		"archive that can be executed":       {nil, files{solverLog: {content: log, mode: 0o755}}, archive + " (added)"},
		"archive of another user":            {nil, files{solverLog: {content: log, mode: 0o644, owner: 1000}}, archive + " (added)"},
		"link as the log":                    {nil, files{solverLog: {link: "/usr/bin/bash"}}, archive + " (added)"},
		"archive with another name":          {nil, files{"var/log/apt/other.log.xz": ordinary}, "/var/log/apt/other.log.xz (added)"},
		"log becomes a library":              {logged(log), logged(library), archive + " (content)"},
		"log becomes a link":                 {logged(log), files{solverLog: {link: "/usr/bin/bash"}}, archive + " (properties)"},
		"log of another user changes":        {files{solverLog: {content: log, mode: 0o644, owner: 1}}, files{solverLog: {content: packed(t, "x\n"), mode: 0o644, owner: 1}}, archive + " (content)"},
		"library that was there disappears":  {logged(library), nil, archive + " (gone)"},
		"file in the new directory":          {nil, files{debconfDirectory + "/": empty, debconfDirectory + "/x": {content: library, mode: 0o644}}, directory + " (added) " + directory + "/x (added)"},
		"file in the old directory":          {files{debconfDirectory + "/": empty}, files{debconfDirectory + "/": empty, debconfDirectory + "/x": {content: "x", mode: 0o644}}, directory + "/x (added)"},
		"directory disappears with its file": {files{debconfDirectory + "/": empty, debconfDirectory + "/x": {content: "x", mode: 0o644}}, nil, directory + " (gone) " + directory + "/x (gone)"},
		"link as the directory":              {nil, files{debconfDirectory: {link: "/usr/bin"}}, directory + " (added)"},
		"library as the directory":           {nil, files{debconfDirectory: {content: library, mode: 0o644}}, directory + " (added)"},
		"directory becomes a link":           {files{debconfDirectory + "/": empty}, files{debconfDirectory: {link: "/usr/bin"}}, directory + " (properties)"},
		"directory with another mode":        {nil, files{debconfDirectory + "/": {mode: 0o777}}, directory + " (added)"},
		"directory gets another mode":        {files{debconfDirectory + "/": empty}, files{debconfDirectory + "/": {mode: 0o777}}, directory + " (properties)"},
		"directory of another user":          {nil, files{debconfDirectory + "/": {mode: 0o775, owner: 1000}}, directory + " (added)"},
		"another empty directory":            {nil, files{"var/cache/debconf/tmp.cj/": empty}, "/var/cache/debconf/tmp.cj (added)"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			old, current := smallDebian("2.41-12+deb13u4"), smallDebian("2.41-12+deb13u5")
			for image, special := range map[*debianImage]files{old: test.before, current: test.after} {
				image.files["var/log/apt/history.log"] = imageFile{content: "Start-Date\n", mode: 0o644}
				image.files["var/cache/debconf/config.dat"] = imageFile{content: "Name: x\n", mode: 0o644}
				maps.Copy(image.forged, special)
			}
			var names []string
			for _, objection := range judged(t, old, current).Against {
				names = append(names, objection.Names...)
			}
			if got := strings.Join(names, " "); got != test.want {
				t.Errorf("against = %q, want %q", got, test.want)
			}
		})
	}
}

// TestLinksAndFilesOfAnUpdatedPackage needs no forged package database: libc6
// is updated in every case, and lists what Debian would list.
func TestLinksAndFilesOfAnUpdatedPackage(t *testing.T) {
	t.Parallel()

	const (
		libraries = "usr/lib/x86_64-linux-gnu/"
		first     = libraries + "libfoo.so.1.2.3"
		second    = libraries + "libfoo.so.1.2.4"
		link      = libraries + "libfoo.so.1"
		checker   = "usr/bin/verify"
		added     = libraries + "libfoo.so"
	)
	program := func(content string) imageFile { return imageFile{content: library + content, mode: 0o755} }
	at := func(path string, file imageFile) func(*debianImage) {
		return func(current *debianImage) { current.forged[path] = file }
	}
	for name, test := range map[string]struct {
		change func(*debianImage)
		want   string
	}{
		"library of the next version":                  {func(*debianImage) {}, ""},
		"link leads to a program":                      {at(link, imageFile{link: "/usr/bin/true"}), "/" + link + " (redirected)"},
		"link leads to another package":                {at(link, imageFile{link: "../../bin/bash"}), "/" + link + " (redirected)"},
		"link leads to another program of its package": {at(link, imageFile{link: "libm.so.6"}), "/" + link + " (redirected)"},
		"checker leads to another program of its package": {func(current *debianImage) {
			current.owned["libc6"] = append(current.owned["libc6"], "usr/bin/yes")
			current.files["usr/bin/yes"], current.forged["usr/bin/check"] = program("yes"), imageFile{link: "yes"}
		}, "/usr/bin/check (redirected)"},
		"update brings a file that is not there": {func(current *debianImage) {
			current.owned["libc6"] = append(current.owned["libc6"], libraries+"libnew.so.1")
		}, "/" + libraries + "libnew.so.1 (missing)"},
		"file of the update is taken away in a layer": {func(current *debianImage) {
			current.owned["libc6"] = append(current.owned["libc6"], "usr/bin/audit")
			current.files["usr/bin/audit"] = program("audit")
			current.above = map[string]imageFile{"usr/bin/.wh.audit": {mode: 0o644}}
		}, "/usr/bin/audit (missing)"},
		"next library is taken away in a layer": {func(current *debianImage) {
			current.above = map[string]imageFile{libraries + ".wh.libfoo.so.1.2.4": {mode: 0o644}}
		}, "/" + second + " (missing)"},
		"documentation is left out": {func(current *debianImage) {
			current.owned["libc6"] = append(current.owned["libc6"], "usr/share/doc/libc6/NEWS.gz", "usr/share/man/man1/verify.1.gz")
		}, ""},
		"link leads to a file as if it were a directory": {at(link, imageFile{link: "libfoo.so.1.2.4/"}), "/" + link + " (redirected)"},
		"link leads through another link": {func(current *debianImage) {
			current.forged[link] = imageFile{link: "side/../libfoo.so.1.2.4"}
			current.forged[libraries+"side"] = imageFile{link: "/srv/elsewhere"}
		}, "/" + link + " (redirected)"},
		"link leads through a link that was there": {at(link, imageFile{link: "usual/../libfoo.so.1.2.4"}), "/" + link + " (redirected)"},
		"link names its whole directory":           {at(link, imageFile{link: "/" + second}), ""},
		"new link through another link": {func(current *debianImage) {
			current.files[added], current.owned["libc6"] = imageFile{link: "usual/../libfoo.so.1.2.4"}, append(current.owned["libc6"], added)
		}, "/" + added + " (redirected)"},
		"link leads to nothing":  {at(link, imageFile{link: "libfoo.so.1.2.3"}), "/" + link + " (redirected)"},
		"checker becomes a link": {at(checker, imageFile{link: "true"}), "/" + checker + " (properties)"},
		"link becomes a file":    {at(link, program("evil")), "/" + link + " (properties)"},
		"checker becomes a directory": {func(current *debianImage) {
			delete(current.files, checker)
			current.forged[checker+"/"] = imageFile{mode: 0o755}
		}, "/" + checker + " (properties)"},
		"checker becomes a pipe":           {at(checker, imageFile{special: tar.TypeFifo, mode: 0o755}), "/" + checker + " (properties)"},
		"checker becomes a device":         {at(checker, imageFile{special: tar.TypeChar, mode: 0o755}), "/" + checker + " (properties)"},
		"checker becomes a block device":   {at(checker, imageFile{special: tar.TypeBlock, mode: 0o755}), "/" + checker + " (properties)"},
		"checker is taken away in a layer": {func(current *debianImage) { current.above = map[string]imageFile{"usr/bin/.wh.verify": {mode: 0o644}} }, "/" + checker + " (gone)"},
		"link is taken away in a layer": {func(current *debianImage) {
			current.above = map[string]imageFile{libraries + ".wh.libfoo.so.1": {mode: 0o644}}
		}, "/" + link + " (gone)"},
		"directory is emptied in a layer": {func(current *debianImage) {
			current.above = map[string]imageFile{"usr/bin/.wh..wh..opq": {mode: 0o644}}
		}, "/" + checker + " (gone)"},
		"new link to its own library": {func(current *debianImage) {
			current.files[added], current.owned["libc6"] = imageFile{link: "libfoo.so.1.2.4"}, append(current.owned["libc6"], added)
		}, ""},
		"new link to a program": {func(current *debianImage) {
			current.files[added], current.owned["libc6"] = imageFile{link: "/usr/bin/true"}, append(current.owned["libc6"], added)
		}, "/" + added + " (redirected)"},
		"new pipe": {func(current *debianImage) {
			current.owned["libc6"] = append(current.owned["libc6"], added)
			current.forged[added] = imageFile{special: tar.TypeFifo, mode: 0o644}
		}, "/" + added + " (added)"},
		"new device": {func(current *debianImage) {
			current.owned["libc6"] = append(current.owned["libc6"], added)
			current.forged[added] = imageFile{special: tar.TypeChar, mode: 0o644}
		}, "/" + added + " (added)"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			images := []*debianImage{smallDebian("2.41-12+deb13u4"), smallDebian("2.41-12+deb13u5")}
			for index, version := range []string{first, second} {
				image := images[index]
				image.owned["libc6"] = append(image.owned["libc6"], version, link, checker, "usr/bin/check", "usr/share/left/out")
				image.files["usr/bin/check-1"], image.files["usr/bin/check"] = program("check"), imageFile{link: "check-1"}
				image.owned["libc6"] = append(image.owned["libc6"], "usr/bin/check-1")
				image.files["srv/usual/x"], image.files[libraries+"usual"] = imageFile{content: "x", mode: 0o644}, imageFile{link: "/srv/usual"}
				image.files[version], image.files[link], image.files[checker] = program(version), imageFile{link: filepath.Base(version)}, program(fmt.Sprint("verify", index))
				image.packages["coreutils"], image.owned["coreutils"] = "9.7-3", []string{"usr/bin/true"}
				image.files["usr/bin/true"] = program("true")
			}
			test.change(images[1])
			var names []string
			for _, objection := range judged(t, images[0], images[1]).Against {
				if objection.Kind == facts.FilesDiffer {
					names = append(names, objection.Names...)
				}
			}
			if got := strings.Join(names, " "); !strings.Contains(got, test.want) || (got == "") != (test.want == "") {
				t.Errorf("against = %q, want %q", got, test.want)
			}
		})
	}
}

// TestTheSameImageAgain has a distribution nobody knows, so only an image in
// which nothing differs is explained.
func TestTheSameImageAgain(t *testing.T) {
	t.Parallel()

	start := func(current *debianImage) map[string]any { return current.configuration["config"].(map[string]any) }
	for name, test := range map[string]struct {
		change func(*debianImage)
		want   bool
	}{
		"same": {func(*debianImage) {}, true},
		"one byte of a file": {func(current *debianImage) {
			current.files["etc/passwd"] = imageFile{content: "root:x:0:0::/root:/bin/sh ", mode: 0o644}
		}, false},
		"mode of a file": {func(current *debianImage) {
			current.forged["etc/passwd"] = imageFile{content: "root:x:0:0::/root:/bin/sh\n", mode: 0o646}
		}, false},
		"owner of a file": {func(current *debianImage) {
			current.forged["etc/passwd"] = imageFile{content: "root:x:0:0::/root:/bin/sh\n", mode: 0o644, owner: 1}
		}, false},
		"empty file":           {func(current *debianImage) { current.forged["srv/x"] = imageFile{mode: 0o644} }, false},
		"file taken away":      {func(current *debianImage) { current.above = map[string]imageFile{"etc/.wh.passwd": {mode: 0o644}} }, false},
		"harmless log":         {func(current *debianImage) { current.forged[dpkgLog] = imageFile{content: "other\n", mode: 0o644} }, false},
		"device":               {func(current *debianImage) { current.forged["srv/x"] = imageFile{special: tar.TypeChar, mode: 0o644} }, false},
		"user":                 {func(current *debianImage) { start(current)["User"] = "root" }, false},
		"user, hidden":         {func(current *debianImage) { start(current)["user"] = "root" }, false},
		"date of the build":    {func(current *debianImage) { current.configuration["created"] = "2026-01-01T00:00:00Z" }, false},
		"order of a command":   {func(current *debianImage) { start(current)["Entrypoint"] = []string{"/usr/bin/bash", ""} }, false},
		"version of a package": {func(current *debianImage) { current.packages["hostname"] = "3.26" }, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			old, current := smallDebian("2.41-12+deb13u4"), smallDebian("2.41-12+deb13u4")
			old.distribution = "tiny"
			test.change(current)
			if got := judged(t, old, current); got.Explained() != test.want || got.Identical != test.want {
				t.Errorf("rebuild = %+v", got)
			}
		})
	}
	device := smallDebian("2.41-12+deb13u4")
	device.forged["srv/x"] = imageFile{special: tar.TypeChar, mode: 0o644}
	if judged(t, device, device).Explained() {
		t.Error("a device in both images was taken as the same")
	}
}

// goProgram builds a program that Syft finds without a usable version, like
// the tools in an image of Go.
func goProgram(t *testing.T, text string) string {
	t.Helper()
	directory := t.TempDir()
	for name, content := range map[string]string{"go.mod": "module cmd/tool\n\ngo 1.27\n", "main.go": "package main\n\nfunc main() { println(\"" + text + "\") }\n"} {
		if err := os.WriteFile(filepath.Join(directory, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	command := exec.CommandContext(t.Context(), "go", "build", "-trimpath", "-buildvcs=false", "-o", "tool", ".")
	command.Dir = directory
	command.Env = append(os.Environ(), "GOOS=linux", "GOARCH=amd64", "CGO_ENABLED=0", "GOFLAGS=", "GOWORK=off")
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, output)
	}
	built, err := os.ReadFile(filepath.Join(directory, "tool")) //nolint:gosec // built above
	if err != nil {
		t.Fatal(err)
	}
	return string(built)
}

func TestToolsWithoutAVersion(t *testing.T) {
	t.Parallel()

	if os.Getenv(syftVariable) == "" {
		t.Skipf("%s is not set", syftVariable)
	}
	first, second := goProgram(t, "first"), goProgram(t, "second")
	const at = "usr/local/go/bin/tool"
	place := func(path, content string, mode int64) map[string]imageFile {
		return map[string]imageFile{path: {content: content, mode: mode}}
	}
	for name, test := range map[string]struct {
		after map[string]imageFile
		want  string
	}{
		"same":         {place(at, first, 0o755), ""},
		"another tool": {place(at, second, 0o755), "go-module:cmd/tool@"},
		"other mode":   {place(at, first, 0o775), "go-module:cmd/tool@"},
		"other place":  {place("usr/bin/tool", first, 0o755), "go-module:cmd/tool@"},
		"one more":     {map[string]imageFile{at: {content: first, mode: 0o755}, "usr/bin/tool": {content: second, mode: 0o755}}, "go-module:cmd/tool@"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			old, current := smallDebian("2.41-12+deb13u4"), smallDebian("2.41-12+deb13u5")
			maps.Copy(old.forged, place(at, first, 0o755))
			maps.Copy(current.forged, test.after)
			rebuild := judged(t, old, current)
			var names []string
			for _, objection := range rebuild.Against {
				if objection.Kind == facts.PackagesNotOrdered {
					names = append(names, objection.Names...)
				}
			}
			if got := strings.Join(names, " "); rebuild.Explained() != (test.want == "") || (got == "") != (test.want == "") || !strings.Contains(got, test.want) {
				t.Errorf("against = %+v", rebuild.Against)
			}
		})
	}
}

// TestDocumentationOfAnUpdatedPackage has what apt did in Ubuntu: a changelog
// that was a link is a file, and the news are left out.
func TestDocumentationOfAnUpdatedPackage(t *testing.T) {
	t.Parallel()

	const (
		changelog = "usr/share/doc/libc6/changelog.gz"
		news      = "usr/share/doc/libc6/NEWS.gz"
		checker   = "usr/share/docs/verify"
	)
	written := imageFile{content: "changes\n", mode: 0o644}
	for name, test := range map[string]struct {
		change func(*debianImage)
		want   string
	}{
		"as in Ubuntu":                   {func(*debianImage) {}, ""},
		"the news stay":                  {func(current *debianImage) { current.files[news] = imageFile{link: "../shared/NEWS.gz"} }, ""},
		"changelog that can be executed": {func(current *debianImage) { current.files[changelog] = imageFile{content: "changes\n", mode: 0o755} }, "/" + changelog + " (properties)"},
		"changelog with setuid":          {func(current *debianImage) { current.files[changelog] = imageFile{content: "changes\n", mode: 0o4644} }, "/" + changelog + " (properties)"},
		"changelog of another user": {func(current *debianImage) {
			current.files[changelog] = imageFile{content: "changes\n", mode: 0o644, owner: 1000}
		}, "/" + changelog + " (properties)"},
		"changelog the package does not list": {func(current *debianImage) { current.forged[changelog] = imageFile{content: "other\n", mode: 0o644} }, "/" + changelog + " (properties)"},
		"changelog leads elsewhere":           {func(current *debianImage) { current.files[changelog] = imageFile{link: "/etc/passwd"} }, "/" + changelog + " (redirected)"},
		"changelog becomes a pipe":            {func(current *debianImage) { current.forged[changelog] = imageFile{special: tar.TypeFifo, mode: 0o644} }, "/" + changelog + " (properties)"},
		"news become a directory":             {func(current *debianImage) { current.forged[news+"/"] = imageFile{mode: 0o755} }, "/" + news + " (properties)"},
		"another package lists the changelog": {func(current *debianImage) {
			current.owned["libc6"] = slices.DeleteFunc(current.owned["libc6"], func(path string) bool { return path == changelog })
			current.owned["hostname"], current.packages["hostname"] = append(current.owned["hostname"], changelog), "3.25-1"
		}, "/" + changelog + " (properties)"},
		"package was not updated":           {func(current *debianImage) { current.packages["libc6"] = "2.41-12+deb13u4" }, "/" + news + " (gone) /" + changelog + " (properties)"},
		"changelog led to a program":        {func(*debianImage) {}, "/" + changelog + " (properties)"},
		"news led to a program":             {func(*debianImage) {}, "/" + news + " (gone)"},
		"news led to a program by links":    {func(*debianImage) {}, "/" + news + " (gone)"},
		"changelog led to a directory":      {func(*debianImage) {}, "/" + changelog + " (properties)"},
		"program in the documentation":      {func(*debianImage) {}, "/" + news + " (gone)"},
		"something used the news":           {func(*debianImage) {}, "/usr/bin/reader (redirected)"},
		"link outside of it becomes a file": {func(current *debianImage) { current.files[checker] = written }, "/" + checker + " (properties)"},
		"file outside of it is left out":    {func(current *debianImage) { delete(current.files, checker) }, "/" + checker + " (gone)"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			images := []*debianImage{smallDebian("2.41-12+deb13u4"), smallDebian("2.41-12+deb13u5")}
			for _, image := range images {
				image.owned["libc6"] = append(image.owned["libc6"], changelog, news, news+".real", checker)
				image.files[checker] = imageFile{link: "../doc/verify"}
				image.files["usr/bin/reader"] = imageFile{link: "/" + news + ".real"}
				image.files["usr/share/doc/shared/x"] = written
			}
			images[0].files[changelog], images[0].files[news] = imageFile{link: "../shared/changelog.gz"}, imageFile{link: "../shared/NEWS.gz"}
			images[1].files[changelog] = written
			switch name {
			case "changelog led to a program":
				images[0].files[changelog] = imageFile{link: "/usr/bin/hostname"}
			case "news led to a program":
				images[0].files[news] = imageFile{link: "../../../bin/hostname"}
			case "news led to a program by links":
				images[0].files[news], images[0].files["usr/share/doc/shared/y"] = imageFile{link: "../shared/y"}, imageFile{link: "/usr/bin/hostname"}
				images[1].files["usr/share/doc/shared/y"] = imageFile{link: "/usr/bin/hostname"}
			case "changelog led to a directory":
				images[0].files[changelog] = imageFile{link: "/usr/bin"}
			}
			if name == "program in the documentation" {
				images[0].files[news] = imageFile{content: library, mode: 0o755}
			}
			if name == "something used the news" {
				images[0].files[news+".real"] = written
			}
			test.change(images[1])
			var names, programs []string
			for _, objection := range judged(t, images[0], images[1]).Against {
				if objection.Kind == facts.FilesDiffer {
					names = append(names, objection.Names...)
				}
				if objection.Kind == facts.ProgramsGone {
					programs = append(programs, objection.Names...)
				}
			}
			if path, _, _ := strings.Cut(test.want, " "); strings.Contains(name, "led to a program") && !slices.Contains(programs, path) {
				t.Errorf("programs that are gone = %q, want %s", programs, path)
			}
			if got := strings.Join(names, " "); !strings.Contains(got, test.want) || (got == "") != (test.want == "") {
				t.Errorf("against = %q, want %q", got, test.want)
			}
		})
	}
}

func TestReleaseInformationLosesItsMode(t *testing.T) {
	t.Parallel()

	const (
		at       = "usr/lib/os-release"
		text     = "ID=debian\nVERSION_ID=\"13\"\n"
		property = "/" + at + " (properties)"
	)
	file := func(content string, mode int64, owner int) imageFile {
		return imageFile{content: content, mode: mode, owner: owner}
	}
	for name, test := range map[string]struct {
		path          string
		before, after imageFile
		want          string
	}{
		"as in distroless":          {at, file(text, 0o555, 0), file(text, 0o644, 0), ""},
		"from 0755":                 {at, file(text, 0o755, 0), file(text, 0o644, 0), ""},
		"it becomes executable":     {at, file(text, 0o644, 0), file(text, 0o555, 0), property},
		"it stays executable":       {at, file(text, 0o555, 0), file(text, 0o755, 0), property},
		"somebody can write to it":  {at, file(text, 0o555, 0), file(text, 0o646, 0), property},
		"it was setuid":             {at, file(text, 0o4555, 0), file(text, 0o644, 0), property},
		"it was readable before":    {at, file(text, 0o600, 0), file(text, 0o644, 0), property},
		"other content":             {at, file(text, 0o555, 0), file(text+"X=1\n", 0o644, 0), property},
		"another owner":             {at, file(text, 0o555, 0), file(text, 0o644, 1000), property},
		"it belonged to a user":     {at, file(text, 0o555, 1000), file(text, 0o644, 1000), property},
		"a program loses its mode":  {"usr/bin/verify", file(text, 0o555, 0), file(text, 0o644, 0), "/usr/bin/verify (properties)"},
		"a script with its name":    {at, file("#!/bin/sh\n", 0o555, 0), file("#!/bin/sh\n", 0o644, 0), property},
		"a library with its name":   {at, file(library, 0o555, 0), file(library, 0o644, 0), property},
		"it becomes a link":         {at, file(text, 0o555, 0), imageFile{link: "/etc/passwd"}, property},
		"a file with a longer name": {at + ".d", file(text, 0o555, 0), file(text, 0o644, 0), "/" + at + ".d (properties)"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			old, current := smallDebian("2.41-12+deb13u4"), smallDebian("2.41-12+deb13u5")
			old.forged[test.path], current.forged[test.path] = test.before, test.after
			rebuild := judged(t, old, current)
			var names []string
			for _, objection := range rebuild.Against {
				if objection.Kind == facts.FilesDiffer {
					names = append(names, objection.Names...)
				}
			}
			if got := strings.Join(names, " "); got != test.want || rebuild.Explained() != (test.want == "") {
				t.Errorf("against = %+v, want %q", rebuild.Against, test.want)
			}
		})
	}
}

func TestNamesThatAreNotValidText(t *testing.T) {
	t.Parallel()

	file := func(content string) imageFile { return imageFile{content: content, mode: 0o644} }
	for name, test := range map[string]struct{ before, after map[string]imageFile }{
		"one more":              {map[string]imageFile{"srv/a\xff": file("a")}, map[string]imageFile{"srv/a\xff": file("a"), "srv/a\xfe": file("a")}},
		"another one":           {map[string]imageFile{"srv/a\xff": file("a")}, map[string]imageFile{"srv/a\xfe": file("a")}},
		"the same":              {map[string]imageFile{"srv/a\xff": file("a")}, map[string]imageFile{"srv/a\xff": file("a")}},
		"target of a link":      {map[string]imageFile{"srv/a": {link: "b\xff"}}, map[string]imageFile{"srv/a": {link: "b\xfe"}}},
		"only in the old image": {map[string]imageFile{"srv/a\xff": file("a")}, nil},
		"only in the new image": {nil, map[string]imageFile{"srv/a\xff": file("a")}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			old, current := smallDebian("2.41-12+deb13u4"), smallDebian("2.41-12+deb13u4")
			maps.Copy(old.forged, test.before)
			maps.Copy(current.forged, test.after)
			rebuild := judged(t, old, current)
			unknown := slices.ContainsFunc(rebuild.Against, func(objection facts.ImageChange) bool { return objection.Kind == facts.FilesUnknown })
			if rebuild.Explained() || rebuild.Identical || !unknown {
				t.Errorf("rebuild = %+v", rebuild)
			}
		})
	}
}
