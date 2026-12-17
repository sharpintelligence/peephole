package chartimage_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/chartimage"
)

const about = "version: 1.0.0\nappVersion: 1.0.0\n"

// sparse packs a values.yaml that claims a size and stores almost nothing.
func sparse(t *testing.T, size int64) []byte {
	t.Helper()
	var packed bytes.Buffer
	compressed := gzip.NewWriter(&packed)
	archive := tar.NewWriter(compressed)
	block := func(header *tar.Header, content string) {
		header.Size, header.Mode = int64(len(content)), 0o600
		if err := archive.WriteHeader(header); err != nil {
			t.Fatal(err)
		}
		if _, err := archive.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	block(&tar.Header{Name: "web/Chart.yaml", Typeflag: tar.TypeReg}, about)
	if err := archive.Flush(); err != nil {
		t.Fatal(err)
	}
	var all strings.Builder
	for _, record := range [][2]string{{"GNU.sparse.major", "0"}, {"GNU.sparse.minor", "1"}, {"GNU.sparse.name", "web/values.yaml"}, {"GNU.sparse.size", strconv.FormatInt(size, 10)}, {"GNU.sparse.numblocks", "1"}, {"GNU.sparse.map", fmt.Sprintf("%d,0", size)}} {
		text := " " + record[0] + "=" + record[1] + "\n"
		length := len(text)
		for length != len(strconv.Itoa(length))+len(text) {
			length = len(strconv.Itoa(length)) + len(text)
		}
		all.WriteString(strconv.Itoa(length) + text)
	}
	records := all.String()
	raw := rawHeader("PaxHeaders/values.yaml", 'x', len(records)) + records + strings.Repeat("\x00", (512-len(records)%512)%512) + rawHeader("web/values.yaml", '0', 0)
	if _, err := compressed.Write([]byte(raw)); err != nil {
		t.Fatal(err)
	}
	if _, err := compressed.Write(make([]byte, 1024)); err != nil {
		t.Fatal(err)
	}
	if err := compressed.Close(); err != nil {
		t.Fatal(err)
	}
	return packed.Bytes()
}

func rawHeader(name string, kind byte, size int) string {
	header := make([]byte, 512)
	copy(header, name)
	copy(header[100:], "0000600\x00")
	copy(header[108:], "0000000\x00")
	copy(header[116:], "0000000\x00")
	copy(header[124:], fmt.Sprintf("%011o\x00", size))
	copy(header[136:], "00000000000\x00")
	copy(header[148:], "        ")
	header[156] = kind
	copy(header[257:], "ustar\x0000")
	sum := 0
	for _, value := range header {
		sum += int(value)
	}
	copy(header[148:], fmt.Sprintf("%06o\x00 ", sum))
	return string(header)
}

func nested(depth int) string {
	var text strings.Builder
	for level := range depth {
		text.WriteString(strings.Repeat(" ", level) + "a:\n")
	}
	return text.String()
}

func textInText(depth int) string {
	text := "image: {repository: a/b, tag: 1.0.0}\n"
	for range depth {
		text = "a: |\n " + strings.ReplaceAll(strings.TrimSuffix(text, "\n"), "\n", "\n ") + "\n"
	}
	return text
}

// This test measures what the whole process allocates, so no other may run beside it.
func TestHostileChartsStayCheap(t *testing.T) { //nolint:paralleltest // it measures the process
	const allowed = 400 << 20
	const own = "image: {repository: a/b, tag: \"\"}\n"
	flow := strings.Repeat("{a: ", 3000) + "[" + strings.Repeat("{tag: 1},", 20_000) + "]" + strings.Repeat("}", 3000)
	for name, archive := range map[string][]byte{
		"a sparse file of 2 GB":           sparse(t, 2000<<20),
		"3,000 mappings deep":             pack(t, entry{"web/Chart.yaml", about}, entry{"web/values.yaml", "a: " + flow}),
		"text in text, 1,500 deep":        pack(t, entry{"web/Chart.yaml", about}, entry{"web/values.yaml", textInText(1500)}),
		"text in text within the size":    pack(t, entry{"web/Chart.yaml", about}, entry{"web/values.yaml", own + textInText(900)}),
		"deep within the size":            pack(t, entry{"web/Chart.yaml", about}, entry{"web/values.yaml", own + nested(600)}),
		"80,000 images":                   pack(t, entry{"web/Chart.yaml", about}, entry{"web/values.yaml", strings.Repeat("- {tag: 1.0.0}\n", 80_000)}),
		"too many images within the size": pack(t, entry{"web/Chart.yaml", about}, entry{"web/values.yaml", strings.Repeat("- {tag: 1}\n", 40_000)}),
		"a list of 16 MB":                 pack(t, entry{"web/Chart.yaml", about}, entry{"web/values.yaml", strings.Repeat("- a\n", 4<<20)}),
		"a large file nobody needs":       pack(t, entry{"web/crds/a.yaml", strings.Repeat("x", 50<<20)}, entry{"web/Chart.yaml", about}, entry{"web/values.yaml", own}),
	} {
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		chart, err := chartimage.Read(archive)
		if err == nil {
			result := chartimage.Compare("web", chart, chart, []chartimage.File{{Path: "values.yaml", Content: chart.Values}})
			if len(result.NotCompared) > 0 {
				err = errors.New(result.NotCompared[0])
			}
		}
		runtime.ReadMemStats(&after)
		if used := after.TotalAlloc - before.TotalAlloc; used > allowed {
			t.Errorf("%s: %d MB were allocated for %d bytes", name, used>>20, len(archive))
		}
		if harmless := name == "a large file nobody needs" || name == "text in text within the size"; (err == nil) != harmless {
			t.Errorf("%s: error = %v", name, err)
		}
	}
}
