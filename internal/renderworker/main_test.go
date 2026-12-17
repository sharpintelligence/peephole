package renderworker_test

import (
	"archive/tar"
	"bytes"
	"cmp"
	"compress/gzip"
	"maps"
	"os"
	"slices"
	"testing"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/render"
	"github.com/sharpintelligence/peephole/internal/renderworker"
	"github.com/sharpintelligence/peephole/internal/sandbox"
)

func TestMain(m *testing.M) {
	if len(os.Args) > 2 && os.Args[1] == sandbox.EnterCommand {
		os.Exit(sandbox.Enter(os.Args[2], os.Stderr))
	}
	os.Exit(m.Run())
}

func newWorker(t *testing.T) *renderworker.Worker {
	t.Helper()
	helm, kustomize := os.Getenv("PEEPHOLE_HELM"), os.Getenv("PEEPHOLE_KUSTOMIZE")
	if helm == "" || kustomize == "" {
		if os.Getenv("PEEPHOLE_TEST_REQUIRE_SANDBOX") != "" {
			t.Fatal("PEEPHOLE_HELM and PEEPHOLE_KUSTOMIZE have to be set")
		}
		t.Skip("set PEEPHOLE_HELM and PEEPHOLE_KUSTOMIZE on Linux to run this test")
	}
	return renderworker.New(helm, kustomize)
}

type files map[string]string

func (f files) with(changes files) files {
	merged := maps.Clone(f)
	maps.Copy(merged, changes)
	return merged
}

func (f files) source() render.Source {
	var source render.Source
	for _, name := range slices.Sorted(maps.Keys(f)) {
		source.Files = append(source.Files, render.File{Path: name, Content: []byte(f[name])})
	}
	return source
}

func archive(t *testing.T, content files) []byte {
	t.Helper()
	var packed bytes.Buffer
	compressed := gzip.NewWriter(&packed)
	writer := tar.NewWriter(compressed)
	for _, name := range slices.Sorted(maps.Keys(content)) {
		header := &tar.Header{Name: name, Mode: 0o644, Size: int64(len(content[name])), Typeflag: tar.TypeReg}
		if err := writer.WriteHeader(header); err != nil {
			t.Fatal(err)
		}
		if _, err := writer.Write([]byte(content[name])); err != nil {
			t.Fatal(err)
		}
	}
	link := &tar.Header{Name: "root/link", Linkname: "/etc/passwd", Typeflag: tar.TypeSymlink}
	if err := cmp.Or(writer.WriteHeader(link), writer.Close(), compressed.Close()); err != nil {
		t.Fatal(err)
	}
	return packed.Bytes()
}

func codes(response render.Response) []facts.RollbackCode {
	var found []facts.RollbackCode
	for _, reason := range response.Reasons {
		found = append(found, reason.Code)
	}
	slices.Sort(found)
	return slices.Compact(found)
}
