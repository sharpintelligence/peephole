package rootfs_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"slices"
	"strings"
	"testing"

	"github.com/ulikunitz/xz"

	"github.com/sharpintelligence/peephole/internal/rootfs"
)

const (
	shadow   = "/etc/shadow"
	sources  = "/etc/apt/sources.list.d/debian.sources"
	log      = "/var/log/dpkg.log"
	archive  = "/var/log/apt/eipp.log.xz"
	scan     = "/var/cache/ldconfig/aux-cache"
	cache    = "/etc/ld.so.cache"
	scanText = "glibc-ld.so.auxcache-1.0\x00\x01"
)

// emptyCache is a cache of glibc without libraries. The size of the generator
// stands in its own section.
func emptyCache(generator string) []byte {
	content := make([]byte, 72)
	copy(content, "glibc-ld.so.cache1.1")
	binary.LittleEndian.PutUint32(content[48:], 0xEAA42174)
	binary.LittleEndian.PutUint32(content[52:], 1)
	binary.LittleEndian.PutUint32(content[64:], 72)
	binary.LittleEndian.PutUint32(content[68:], uint32(len(generator))) //nolint:gosec // small
	return append(content, generator...)
}

func packed(t *testing.T, text string) string {
	t.Helper()
	return packedWith(t, xz.WriterConfig{}, text)
}

func packedWith(t *testing.T, config xz.WriterConfig, text string) string {
	t.Helper()
	var content bytes.Buffer
	writer, err := config.NewWriter(&content)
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

// noise is text that hardly gets smaller when it is packed.
func noise(length int) string {
	var text strings.Builder
	for sum := sha256.Sum256(nil); text.Len() < 2*length; sum = sha256.Sum256(sum[:]) {
		text.WriteString(base64.StdEncoding.EncodeToString(sum[:]))
	}
	return text.String()
}

func TestAnArchiveMayNotAskForMuchMemory(t *testing.T) {
	t.Parallel()

	file := func(text string) *rootfs.Image {
		return tree(map[string]rootfs.Entry{archive: {Type: rootfs.Regular, Mode: plain, Digest: text, Content: []byte(text)}})
	}
	demanding := packedWith(t, xz.WriterConfig{DictCap: 16 << 20}, "a\n")
	if changed, _ := rootfs.CompareFiles(file(packed(t, "a\n")), file(demanding), nil); len(changed) != 1 || changed[0].How != rootfs.OtherContent {
		t.Errorf("changed = %+v", changed)
	}
}

func TestOnlyTwoPathsMayComeAndGo(t *testing.T) {
	t.Parallel()

	const directoryMode = 20000000775
	text := rootfs.Entry{Type: rootfs.Regular, Mode: plain, Digest: "a", Content: []byte(packed(t, "a\n"))}
	empty := rootfs.Entry{Type: rootfs.Directory, Mode: directoryMode}
	of := func(entry rootfs.Entry, user, group int) rootfs.Entry {
		entry.User, entry.Group = user, group
		return entry
	}
	for name, test := range map[string]struct {
		path        string
		entry       rootfs.Entry
		added, gone rootfs.ChangeKind
	}{
		"log":                    {archive, text, rootfs.AddedArchive, rootfs.GoneArchive},
		"log of a user":          {archive, of(text, 1, 0), rootfs.Added, rootfs.Removed},
		"log of a group":         {archive, of(text, 0, 1), rootfs.Added, rootfs.Removed},
		"log elsewhere":          {"/var/log/eipp.log.xz", text, rootfs.Added, rootfs.Removed},
		"directory":              {"/var/cache/debconf/tmp.ci", empty, rootfs.AddedEmpty, rootfs.GoneEmpty},
		"directory of a group":   {"/var/cache/debconf/tmp.ci", of(empty, 0, 1), rootfs.Added, rootfs.Removed},
		"directory elsewhere":    {"/var/cache/tmp.ci", empty, rootfs.Added, rootfs.Removed},
		"directory as the log":   {archive, empty, rootfs.Added, rootfs.Removed},
		"log as the directory":   {"/var/cache/debconf/tmp.ci", text, rootfs.Added, rootfs.Removed},
		"directory, other mode":  {"/var/cache/debconf/tmp.ci", rootfs.Entry{Type: rootfs.Directory, Mode: 20000000755}, rootfs.Added, rootfs.Removed},
		"directory, sticky mode": {"/var/cache/debconf/tmp.ci", rootfs.Entry{Type: rootfs.Directory, Mode: 20004000775}, rootfs.Added, rootfs.Removed},
	} {
		present := tree(map[string]rootfs.Entry{test.path: test.entry})
		if changed, _ := rootfs.CompareFiles(tree(nil), present, nil); len(changed) != 1 || changed[0].How != test.added {
			t.Errorf("%s appears: %+v, want %s", name, changed, test.added)
		}
		if changed, _ := rootfs.CompareFiles(present, tree(nil), nil); len(changed) != 1 || changed[0].How != test.gone {
			t.Errorf("%s disappears: %+v, want %s", name, changed, test.gone)
		}
	}
}

func TestFilesThatAreRead(t *testing.T) {
	t.Parallel()

	const (
		account = "root:*:20000:0:99999:7:::\n"
		first   = "ldconfig (Debian GLIBC 2.41-12+deb13u4) stable release version 2.41"
		second  = "ldconfig (Debian GLIBC 2.41-12+deb13u10) stable release version 2.41"
	)
	changedAt := func(position int, value byte) string {
		content := emptyCache(second)
		content[position] = value
		return string(content)
	}
	for name, test := range map[string]struct {
		path, before, after string
		want                rootfs.ChangeKind
	}{
		"date of a password":       {shadow, account, "root:*:20400:0:99999:7:::\n", rootfs.OtherDates},
		"date in the backup":       {shadow + "-", account, "root:*:20400:0:99999:7:::\n", rootfs.OtherDates},
		"password":                 {shadow, account, "root::20400:0:99999:7:::\n", rootfs.OtherContent},
		"expiry":                   {shadow, account, "root:*:20400:0:9:7:::\n", rootfs.OtherContent},
		"password must change":     {shadow, account, "root:*:0:0:99999:7:::\n", rootfs.OtherContent},
		"date is taken away":       {shadow, account, "root:*::0:99999:7:::\n", rootfs.OtherContent},
		"new account":              {shadow, account, account + "eve:*:20400:0:99999:7:::\n", rootfs.OtherContent},
		"line is not an account":   {shadow, "root:*:20000\n", "root:*:20400\n", rootfs.OtherContent},
		"comment":                  {sources, "Types: deb\n# snapshot 1\n", "Types: deb\n# snapshot 2\n", rootfs.OtherComments},
		"setting":                  {sources, "Types: deb\n# snapshot 1\n", "Types: deb-src\n# snapshot 2\n", rootfs.OtherContent},
		"comment after a setting":  {sources, "Types: deb # 1\n", "Types: deb # 2\n", rootfs.OtherContent},
		"comment in another file":  {"/etc/motd", "# 1\n", "# 2\n", rootfs.OtherContent},
		"control in a comment":     {sources, "# 1\n", "# \x00\n", rootfs.OtherContent},
		"text":                     {log, "a\r\n", "b\tc\n", rootfs.OtherText},
		"text becomes empty":       {log, "a\n", "", rootfs.OtherContent},
		"text becomes a library":   {log, "a\n", "\x7fELF", rootfs.OtherContent},
		"text was a library":       {log, "\x7fELF", "a\n", rootfs.OtherContent},
		"text becomes a script":    {log, "a\n", "#!/bin/sh\n", rootfs.OtherContent},
		"text is not UTF-8":        {log, "a\n", "\xff\n", rootfs.OtherContent},
		"record of a package":      {"/var/lib/dpkg/info/a.list", "a\n", "b\n", rootfs.OtherText},
		"record in distroless":     {"/var/lib/dpkg/status.d/a", "a\n", "b\n", rootfs.OtherText},
		"script of a package":      {"/var/lib/dpkg/info/a.postinst", "a\n", "b\n", rootfs.OtherContent},
		"archive":                  {archive, packed(t, "a\n"), packed(t, "b\n"), rootfs.OtherArchive},
		"archive without an end":   {archive, packed(t, "a\n"), strings.TrimSuffix(packed(t, "b\n"), "YZ"), rootfs.OtherContent},
		"archive becomes text":     {archive, packed(t, "a\n"), "b\n", rootfs.OtherContent},
		"archive of no text":       {archive, packed(t, "a\n"), packed(t, "\x7fELF"), rootfs.OtherContent},
		"two archives in one":      {archive, packed(t, "a\n"), packed(t, "b\n") + packed(t, "c\n"), rootfs.OtherContent},
		"archive, too large":       {archive, packed(t, "a\n"), packed(t, noise(1<<20)), rootfs.OtherContent},
		"archive, a lot in it":     {archive, packed(t, "a\n"), packed(t, strings.Repeat("a", 16<<20)), rootfs.OtherArchive},
		"archive, too much in it":  {archive, packed(t, "a\n"), packed(t, strings.Repeat("a", 16<<20+1)), rootfs.OtherContent},
		"scan of libraries":        {scan, scanText, scanText + "x", rootfs.OtherLibraryScan},
		"scan becomes a library":   {scan, scanText, "\x7fELF" + scanText, rootfs.OtherContent},
		"cache":                    {cache, string(emptyCache(first)), string(emptyCache(second)), rootfs.OtherGenerator},
		"cache, another generator": {cache, string(emptyCache(first)), string(emptyCache("/x")), rootfs.OtherContent},
		"cache of an old glibc":    {cache, "ld.so-1.7.0", "ld.so-1.7.0 ", rootfs.OtherContent},
		"cache, other flags":       {cache, string(emptyCache(first)), changedAt(28, 1), rootfs.OtherContent},
		"cache, too many entries":  {cache, string(emptyCache(first)), changedAt(23, 255), rootfs.OtherContent},
		"cache, too many parts":    {cache, string(emptyCache(first)), changedAt(55, 255), rootfs.OtherContent},
		"cache, another part":      {cache, string(emptyCache(first)), changedAt(56, 1), rootfs.OtherContent},
		"cache, too many others":   {cache, string(emptyCache(first)), changedAt(55, 255)[:56] + "\x01" + string(emptyCache(second))[57:], rootfs.OtherContent},
		"cache, wrong size":        {cache, string(emptyCache(first)), changedAt(68, 1), rootfs.OtherContent},
		"cache, wrong place":       {cache, string(emptyCache(first)), changedAt(64, 71), rootfs.OtherContent},
		"cache, wrong mark":        {cache, string(emptyCache(first)), changedAt(48, 0), rootfs.OtherContent},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			file := func(digest, content string) *rootfs.Image {
				entry := regular(digest)
				entry.Content = []byte(content)
				return tree(map[string]rootfs.Entry{test.path: entry})
			}
			changed, _ := rootfs.CompareFiles(file("a", test.before), file("b", test.after), nil)
			if len(changed) != 1 || changed[0].How != test.want {
				t.Errorf("changed = %+v, want %s", changed, test.want)
			}
		})
	}
}

func TestOnlyOrdinaryFilesAreRead(t *testing.T) {
	t.Parallel()

	text := func(mode int, content string) *rootfs.Image {
		return tree(map[string]rootfs.Entry{log: {Type: rootfs.Regular, Mode: mode, Digest: content, Content: []byte(content)}})
	}
	for _, mode := range []int{program, 654, 645, 744, 40000644, 20000644} {
		if changed, _ := rootfs.CompareFiles(text(mode, "a"), text(mode, "b"), nil); len(changed) != 1 || changed[0].How != rootfs.OtherContent {
			t.Errorf("mode %d: %+v", mode, changed)
		}
		if changed, _ := rootfs.CompareFiles(tree(nil), text(mode, "b"), nil); len(changed) != 1 || changed[0].How != rootfs.Added {
			t.Errorf("new with mode %d: %+v", mode, changed)
		}
	}
	binaryLog := regular("a")
	binaryLog.Content = []byte("\x7fELF")
	if changed, _ := rootfs.CompareFiles(tree(nil), tree(map[string]rootfs.Entry{log: binaryLog}), nil); len(changed) != 1 || changed[0].How != rootfs.Added {
		t.Errorf("a new library in a log: %+v", changed)
	}
	for path, want := range map[string]rootfs.ChangeKind{log: rootfs.AddedText, cache: rootfs.Added, "/srv/x": rootfs.Added} {
		entry := regular("a")
		entry.Content = []byte("text")
		if changed, _ := rootfs.CompareFiles(tree(nil), tree(map[string]rootfs.Entry{path: entry}), nil); len(changed) != 1 || changed[0].How != want {
			t.Errorf("new %s: %+v, want %s", path, changed, want)
		}
	}
}

func TestReadPatterns(t *testing.T) {
	t.Parallel()

	patterns := rootfs.ReadPatterns()
	for _, want := range []string{cache, shadow, shadow + "-", sources, log, archive, scan, "/var/lib/dpkg/info/*", "/var/lib/dpkg/status.d/*"} {
		if !slices.Contains(patterns, want) {
			t.Errorf("%s is not read", want)
		}
	}
	if !slices.IsSorted(patterns) || strings.Contains(strings.Join(patterns, ""), ",") {
		t.Errorf("patterns = %v", patterns)
	}
}

func TestOnlyTheReleaseInformationMayStopBeingAProgram(t *testing.T) {
	t.Parallel()

	for path, want := range map[string]rootfs.ChangeKind{rootfs.ReleaseInformation: rootfs.NoProgram, log: rootfs.OtherProperties} {
		file := func(mode int) *rootfs.Image {
			return tree(map[string]rootfs.Entry{path: {Type: rootfs.Regular, Mode: mode, Digest: "a", Content: []byte("text")}})
		}
		if changed, _ := rootfs.CompareFiles(file(program), file(plain), nil); len(changed) != 1 || changed[0].How != want {
			t.Errorf("%s: %+v, want %s", path, changed, want)
		}
	}
}
