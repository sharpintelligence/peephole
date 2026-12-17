package rootfs

import (
	"bytes"
	"encoding/binary"
	"io"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/ulikunitz/xz"
)

const (
	cacheHeaderSize    = 48
	cacheEntrySize     = 24
	cacheCounts        = 20
	cacheStringsLength = 24
	cacheAlignment     = 4
	cacheExtension     = 0xEAA42174
	sectionSize        = 16
	sectionStart       = 8
	generatorTag       = 0
	accountFields      = 9
	passwordChanged    = 2
	accountSplit       = ":"
	commentStart       = "#"
	scriptStart        = "#!"
	maxArchive         = 1 << 20
	maxUnpacked        = 16 << 20
	maxDictionary      = 8 << 20
)

var (
	cacheMagic     = []byte("glibc-ld.so.cache1.1")
	scanMagic      = regexp.MustCompile(`^glibc-ld\.so\.auxcache-[12]\.0`)
	passwordDate   = regexp.MustCompile(`^[1-9][0-9]*$`)
	generatorText  = regexp.MustCompile(`^ldconfig \([^()\x00]*\) (?:stable|development) release version [0-9.]+$`)
	recordOfDebian = regexp.MustCompile(`^/var/lib/dpkg/(?:info/[^/]+\.(?:conffiles|list|md5sums|shlibs|symbols|templates|triggers)|status\.d/[^/]+)$`)
)

// contentCheck says what else is known when a file has other content. fits
// compares the old and the new content.
type contentCheck struct {
	how  ChangeKind
	fits func(before, after []byte) bool
}

var (
	plainText    = contentCheck{OtherText, both(isText)}
	contentOf    = checksByPath()
	checksByKind = []checkedFiles{
		{plainText, []string{
			"/etc/cloud/build.info", "/etc/debian_version", "/lib/apk/db/installed", "/var/cache/debconf/config.dat-old", "/var/cache/debconf/templates.dat-old",
			"/var/lib/dpkg/available", "/var/lib/dpkg/status", "/var/lib/dpkg/status-old",
			"/var/log/alternatives.log", "/var/log/apk.log", "/var/log/apt/history.log", "/var/log/apt/term.log", "/var/log/bootstrap.log", "/var/log/dpkg.log",
		}},
		{contentCheck{OtherArchive, both(isArchive)}, []string{solverLog}},
		{contentCheck{OtherLibraryScan, both(scanMagic.Match)}, []string{"/var/cache/ldconfig/aux-cache"}},
		{contentCheck{OtherGenerator, sameWithout(withoutGenerator)}, []string{"/etc/ld.so.cache"}},
		{contentCheck{OtherDates, sameWithout(withoutPasswordDates)}, []string{"/etc/shadow", "/etc/shadow-"}},
		{contentCheck{OtherComments, sameWithout(withoutComments)}, []string{"/etc/apt/sources.list.d/debian.sources"}},
	}
)

type checkedFiles struct {
	check contentCheck
	paths []string
}

func checksByPath() map[string]contentCheck {
	checks := map[string]contentCheck{}
	for _, files := range checksByKind {
		for _, path := range files.paths {
			checks[path] = files.check
		}
	}
	return checks
}

// ReadPatterns lists the files whose content CompareFiles looks into, as globs.
func ReadPatterns() []string {
	patterns := []string{ReleaseInformation, "/var/lib/dpkg/info/*", "/var/lib/dpkg/status.d/*"}
	for path := range contentOf {
		patterns = append(patterns, path)
	}
	slices.Sort(patterns)
	return patterns
}

func checkOf(path string) (contentCheck, bool) {
	if recordOfDebian.MatchString(path) {
		return plainText, true
	}
	check, listed := contentOf[path]
	return check, listed
}

func both(is func([]byte) bool) func(before, after []byte) bool {
	return func(before, after []byte) bool { return is(before) && is(after) }
}

func sameWithout(rest func([]byte) ([]byte, bool)) func(before, after []byte) bool {
	return func(before, after []byte) bool {
		old, oldKnown := rest(before)
		current, currentKnown := rest(after)
		return oldKnown && currentKnown && bytes.Equal(old, current)
	}
}

// isText accepts what people read. A program, a library and a script are none.
func isText(content []byte) bool {
	return len(content) > 0 && utf8.Valid(content) && !bytes.HasPrefix(content, []byte(scriptStart)) &&
		!bytes.ContainsFunc(content, func(character rune) bool {
			return unicode.IsControl(character) && !strings.ContainsRune("\t\n\r", character)
		})
}

// isArchive unpacks an xz archive to its end. It holds one stream of text,
// and nothing follows it.
func isArchive(content []byte) bool {
	if len(content) > maxArchive {
		return false
	}
	archive, err := xz.ReaderConfig{DictCap: maxDictionary, SingleStream: true}.NewReader(bytes.NewReader(content))
	if err != nil {
		return false
	}
	text, err := io.ReadAll(io.LimitReader(archive, maxUnpacked+1))
	return err == nil && len(text) <= maxUnpacked && isText(text)
}

// withoutGenerator leaves out which version of ldconfig wrote a cache. All
// libraries and paths, and everything else in it, stay byte by byte.
func withoutGenerator(content []byte) ([]byte, bool) {
	if len(content) < cacheHeaderSize || !bytes.HasPrefix(content, cacheMagic) {
		return nil, false
	}
	size := uint64(len(content))
	names := cacheHeaderSize + cacheEntrySize*uint64(binary.LittleEndian.Uint32(content[cacheCounts:])) + uint64(binary.LittleEndian.Uint32(content[cacheStringsLength:]))
	start := (names + cacheAlignment - 1) / cacheAlignment * cacheAlignment
	if start+sectionStart > size || binary.LittleEndian.Uint32(content[start:]) != cacheExtension {
		return nil, false
	}
	sections := start + sectionStart + sectionSize*uint64(binary.LittleEndian.Uint32(content[start+4:]))
	if sections > size {
		return nil, false
	}
	for section := start + sectionStart; section < sections; section += sectionSize {
		if binary.LittleEndian.Uint32(content[section:]) != generatorTag {
			continue
		}
		offset, length := uint64(binary.LittleEndian.Uint32(content[section+8:])), uint64(binary.LittleEndian.Uint32(content[section+12:]))
		if offset < sections || offset+length != size || !generatorText.Match(content[offset:]) {
			return nil, false
		}
		rest := slices.Clone(content[:offset])
		clear(rest[section+12 : section+sectionSize])
		return rest, true
	}
	return nil, false
}

// withoutPasswordDates leaves out the day of the last password change. No day
// and day zero have a meaning of their own, so they stay.
func withoutPasswordDates(content []byte) ([]byte, bool) {
	lines := strings.Split(strings.TrimSuffix(string(content), "\n"), "\n")
	for index, line := range lines {
		fields := strings.Split(line, accountSplit)
		if len(fields) != accountFields {
			return nil, false
		}
		if passwordDate.MatchString(fields[passwordChanged]) {
			fields[passwordChanged] = "date"
		}
		lines[index] = strings.Join(fields, accountSplit)
	}
	return []byte(strings.Join(lines, "\n")), true
}

func withoutComments(content []byte) ([]byte, bool) {
	lines := slices.DeleteFunc(strings.Split(string(content), "\n"), func(line string) bool { return strings.HasPrefix(line, commentStart) })
	return []byte(strings.Join(lines, "\n")), isText(content)
}
