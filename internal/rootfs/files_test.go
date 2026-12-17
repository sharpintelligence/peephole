package rootfs_test

import (
	"cmp"
	"slices"
	"testing"

	"github.com/sharpintelligence/peephole/internal/rootfs"
)

const (
	plain    = 644
	program  = 755
	writable = 666
)

func regular(digest string) rootfs.Entry {
	return rootfs.Entry{Type: rootfs.Regular, Mode: plain, Digest: digest, Checksums: []string{"sum of " + digest}}
}

func tree(entries map[string]rootfs.Entry) *rootfs.Image {
	image := rootfs.New(rootfs.Config{})
	for path, entry := range entries {
		image.Add(path, entry)
	}
	return image
}

func TestCompareFiles(t *testing.T) {
	t.Parallel()

	directory := rootfs.Entry{Type: rootfs.Directory, Mode: plain}
	open := rootfs.Entry{Type: rootfs.Directory, Mode: writable}
	link := func(target string) rootfs.Entry { return rootfs.Entry{Type: rootfs.Link, Target: target} }
	setuid := rootfs.Entry{Type: rootfs.Regular, Mode: 40000755, Digest: "b"}
	foreign := rootfs.Entry{Type: rootfs.Regular, Mode: plain, User: 1, Digest: "b"}
	group := rootfs.Entry{Type: rootfs.Regular, Mode: plain, Group: 1, Digest: "b"}
	for name, test := range map[string]struct {
		before, after map[string]rootfs.Entry
		owner         string
		sum           string
		want          []rootfs.FileChange
		replaced      int
	}{
		"same":                         {map[string]rootfs.Entry{"/usr/a": regular("a")}, map[string]rootfs.Entry{"/usr/a": regular("a")}, "", "", nil, 0},
		"content":                      {map[string]rootfs.Entry{"/usr/a": regular("a")}, map[string]rootfs.Entry{"/usr/a": regular("b")}, "", "", []rootfs.FileChange{{Path: "/usr/a", How: rootfs.OtherContent}}, 0},
		"content of a kept package":    {map[string]rootfs.Entry{"/usr/a": regular("a")}, map[string]rootfs.Entry{"/usr/a": regular("b")}, "deb:kept", "", []rootfs.FileChange{{Path: "/usr/a", How: rootfs.OtherContent}}, 0},
		"content of a moved package":   {map[string]rootfs.Entry{"/usr/a": regular("a")}, map[string]rootfs.Entry{"/usr/a": regular("b")}, "deb:moved", "", nil, 1},
		"added":                        {nil, map[string]rootfs.Entry{"/usr/a": regular("a")}, "", "", []rootfs.FileChange{{Path: "/usr/a", How: rootfs.Added}}, 0},
		"added by a moved package":     {nil, map[string]rootfs.Entry{"/usr/a": regular("a")}, "deb:moved", "sum of a", nil, 1},
		"gone":                         {map[string]rootfs.Entry{"/usr/a": regular("a")}, nil, "", "", []rootfs.FileChange{{Path: "/usr/a", How: rootfs.Removed}}, 0},
		"gone from a moved package":    {map[string]rootfs.Entry{"/usr/a": regular("a")}, nil, "deb:moved", "", nil, 1},
		"link":                         {map[string]rootfs.Entry{"/usr/a": link("b")}, map[string]rootfs.Entry{"/usr/a": link("c")}, "", "", []rootfs.FileChange{{Path: "/usr/a", How: rootfs.OtherContent}}, 0},
		"link becomes a file":          {map[string]rootfs.Entry{"/usr/a": link("b")}, map[string]rootfs.Entry{"/usr/a": regular("b")}, "", "", []rootfs.FileChange{{Path: "/usr/a", How: rootfs.OtherProperties}}, 0},
		"link becomes a file, moved":   {map[string]rootfs.Entry{"/usr/a": link("b")}, map[string]rootfs.Entry{"/usr/a": regular("b")}, "deb:moved", "", []rootfs.FileChange{{Path: "/usr/a", How: rootfs.OtherProperties}}, 0},
		"mode":                         {map[string]rootfs.Entry{"/usr/a": regular("b")}, map[string]rootfs.Entry{"/usr/a": setuid}, "", "", []rootfs.FileChange{{Path: "/usr/a", How: rootfs.OtherProperties}}, 0},
		"mode in a moved package":      {map[string]rootfs.Entry{"/usr/a": regular("a")}, map[string]rootfs.Entry{"/usr/a": setuid}, "deb:moved", "", []rootfs.FileChange{{Path: "/usr/a", How: rootfs.OtherProperties}}, 0},
		"owner in a moved package":     {map[string]rootfs.Entry{"/usr/a": regular("a")}, map[string]rootfs.Entry{"/usr/a": foreign}, "deb:moved", "", []rootfs.FileChange{{Path: "/usr/a", How: rootfs.OtherProperties}}, 0},
		"group in a moved package":     {map[string]rootfs.Entry{"/usr/a": regular("a")}, map[string]rootfs.Entry{"/usr/a": group}, "deb:moved", "", []rootfs.FileChange{{Path: "/usr/a", How: rootfs.OtherProperties}}, 0},
		"directory in a moved one":     {map[string]rootfs.Entry{"/usr/a": directory}, map[string]rootfs.Entry{"/usr/a": open}, "deb:moved", "", []rootfs.FileChange{{Path: "/usr/a", How: rootfs.OtherProperties}}, 0},
		"directory becomes a link":     {map[string]rootfs.Entry{"/usr/a": directory}, map[string]rootfs.Entry{"/usr/a": link("b")}, "deb:moved", "", []rootfs.FileChange{{Path: "/usr/a", How: rootfs.OtherProperties}}, 0},
		"file that cannot be read":     {map[string]rootfs.Entry{"/usr/a": regular("")}, map[string]rootfs.Entry{"/usr/a": regular("")}, "", "", []rootfs.FileChange{{Path: "/usr/a", How: rootfs.OtherContent}}, 0},
		"device that stays":            {map[string]rootfs.Entry{"/usr/a": {Type: "CharacterDevice"}}, map[string]rootfs.Entry{"/usr/a": {Type: "CharacterDevice"}}, "", "", []rootfs.FileChange{{Path: "/usr/a", How: rootfs.OtherContent}}, 0},
		"other than its package says":  {map[string]rootfs.Entry{"/usr/a": regular("a")}, map[string]rootfs.Entry{"/usr/a": regular("c")}, "deb:moved", "", []rootfs.FileChange{{Path: "/usr/a", How: rootfs.Unlisted}}, 0},
		"new, other than it says":      {nil, map[string]rootfs.Entry{"/usr/a": regular("c")}, "deb:moved", "", []rootfs.FileChange{{Path: "/usr/a", How: rootfs.Unlisted}}, 0},
		"new device of a moved one":    {nil, map[string]rootfs.Entry{"/usr/a": {Type: "CharacterDevice"}}, "deb:moved", "", []rootfs.FileChange{{Path: "/usr/a", How: rootfs.Added}}, 0},
		"new directory of a moved one": {nil, map[string]rootfs.Entry{"/usr/a": directory}, "deb:moved", "", nil, 1},
		"several are in fixed order":   {nil, map[string]rootfs.Entry{"/usr/b": regular("a"), "/usr/a": regular("a")}, "", "", []rootfs.FileChange{{Path: "/usr/a", How: rootfs.Added}, {Path: "/usr/b", How: rootfs.Added}}, 0},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			before, after := tree(test.before), tree(test.after)
			if test.owner != "" {
				before.Own("/usr/a", test.owner, "sum of a")
				if test.after != nil {
					after.Own("/usr/a", test.owner, cmp.Or(test.sum, "sum of b"))
				}
			}
			changed, replaced := rootfs.CompareFiles(before, after, map[string]bool{"deb:moved": true})
			if !slices.Equal(changed, test.want) || replaced != test.replaced {
				t.Errorf("changed = %+v and %d replaced, want %+v and %d", changed, replaced, test.want, test.replaced)
			}
		})
	}
}

func TestOwnersAreFoundThroughLinks(t *testing.T) {
	t.Parallel()

	before := tree(map[string]rootfs.Entry{"/usr/bin/ls": regular("a"), "/usr/lib/libz.so.1": {Type: rootfs.Link, Target: "libz.so.1.2"}, "/usr/lib/libz.so.1.2": regular("b")})
	after := tree(map[string]rootfs.Entry{"/usr/bin/ls": regular("b"), "/usr/lib/libz.so.1": {Type: rootfs.Link, Target: "libz.so.1.3"}, "/usr/lib/libz.so.1.3": regular("b")})
	for _, image := range []*rootfs.Image{before, after} {
		image.AddLink("/bin", "usr/bin")
		image.Own("/bin/ls", "deb:coreutils", "sum of b")
		image.AddLink("/lib", "usr/lib")
		image.Own("/lib/libz.so.1", "deb:zlib", "")
	}
	before.Own("/lib/libz.so.1.2", "deb:zlib", "sum of b")
	after.Own("/lib/libz.so.1.3", "deb:zlib", "sum of b")
	changed, replaced := rootfs.CompareFiles(before, after, map[string]bool{"deb:coreutils": true, "deb:zlib": true})
	if len(changed) != 0 || replaced != 4 {
		t.Errorf("changed = %+v, %d replaced", changed, replaced)
	}
}

func TestAFileLeftBehindByAPackageHasNoOwner(t *testing.T) {
	t.Parallel()

	before, after := tree(map[string]rootfs.Entry{"/usr/a": regular("a")}), tree(map[string]rootfs.Entry{"/usr/a": regular("b")})
	before.Own("/usr/a", "deb:moved", "sum of a")
	if changed, replaced := rootfs.CompareFiles(before, after, map[string]bool{"deb:moved": true}); len(changed) != 1 || replaced != 0 {
		t.Errorf("changed = %+v, %d replaced", changed, replaced)
	}
}

func TestWhoOwnedAPathBeforeMatters(t *testing.T) {
	t.Parallel()

	moved := map[string]bool{"deb:first": true, "deb:second": true}
	for name, test := range map[string]struct {
		before, after []string
		want          rootfs.ChangeKind
	}{
		"same owner":               {[]string{"deb:first"}, []string{"deb:first"}, ""},
		"same owners":              {[]string{"deb:first", "deb:second"}, []string{"deb:second", "deb:first"}, ""},
		"nobody":                   {nil, []string{"deb:first"}, rootfs.Claimed},
		"another one that moved":   {[]string{"deb:second"}, []string{"deb:first"}, rootfs.Claimed},
		"one more that moved":      {[]string{"deb:first"}, []string{"deb:first", "deb:second"}, rootfs.Claimed},
		"one that did not move":    {[]string{"deb:kept"}, []string{"deb:first"}, rootfs.Claimed},
		"still one that did not":   {[]string{"deb:kept"}, []string{"deb:kept", "deb:first"}, rootfs.OtherContent},
		"one that did not is gone": {[]string{"deb:kept", "deb:first"}, []string{"deb:first"}, rootfs.Claimed},
	} {
		before, after := tree(map[string]rootfs.Entry{"/usr/a": regular("a")}), tree(map[string]rootfs.Entry{"/usr/a": regular("b")})
		for _, owner := range test.before {
			before.Own("/usr/a", owner, "sum of a")
		}
		for _, owner := range test.after {
			after.Own("/usr/a", owner, "sum of b")
			after.Own("/usr/a", owner, "")
		}
		changed, replaced := rootfs.CompareFiles(before, after, moved)
		if test.want == "" && (len(changed) != 0 || replaced != 1) || test.want != "" && (len(changed) != 1 || changed[0].How != test.want) {
			t.Errorf("%s: changed = %+v, %d replaced, want %q", name, changed, replaced, test.want)
		}
	}
}

func TestNewFilesOfAnUpdatedPackageBelongWherePackagesPutThem(t *testing.T) {
	t.Parallel()

	for path, want := range map[string]int{"/usr/share/x": 1, "/lib/x": 1, "/sbin/x": 1, "/etc/ld.so.preload": 0, "/etc/cron.d/x": 0, "/root/x": 0, "/usrx/x": 0, "/var/lib/x": 0} {
		before, after := tree(nil), tree(map[string]rootfs.Entry{path: regular("a")})
		after.Own(path, "deb:moved", "sum of a")
		if _, replaced := rootfs.CompareFiles(before, after, map[string]bool{"deb:moved": true}); replaced != want {
			t.Errorf("%s: %d explained, want %d", path, replaced, want)
		}
	}
}

func TestWhereALinkOfAnUpdatedPackageMayLead(t *testing.T) {
	t.Parallel()

	const link = "/usr/lib/libz.so.1"
	image := func(target string) *rootfs.Image {
		made := tree(map[string]rootfs.Entry{
			"/usr/lib/libz.so.1.2": regular("2"), "/usr/lib/libz.so.1.3": regular("3"), "/usr/lib/z/libz.so.1.3": regular("3"), "/usr/lib/libother.so.1": regular("o"),
			"/usr/lib/libz.so.1.unlisted": regular("u"), "/usr/lib/libz.so.1.changed": regular("c"), "/usr/lib/verify": regular("v"), "/usr/lib/libz.so": regular("s"), "/usr/lib/libz.so.1.link": {Type: rootfs.Link, Target: "libz.so.1.2", Checksums: []string{"sum of link"}},
			"/usr/lib/libz.so.1.device": {Type: "CharacterDevice"}, "/usr/lib/libz.so.1.d": {Type: rootfs.Directory}, "/usr/lib/z": {Type: rootfs.Directory}, "/usr/lib/libz.so.1.other": regular("o"),
		})
		for path, sum := range map[string]string{
			link: "", "/usr/lib/libz.so.1.2": "sum of 2", "/usr/lib/libz.so.1.3": "sum of 3", "/usr/lib/z/libz.so.1.3": "sum of 3", "/usr/lib/libz.so.1.unlisted": "", "/usr/lib/libz.so.1.changed": "sum of x", "/usr/lib/verify": "sum of v", "/usr/lib/libz.so": "sum of s",
			"/usr/lib/libz.so.1.link": "sum of link", "/usr/lib/libz.so.1.device": "", "/usr/lib/libz.so.1.d": "", "/usr/lib/z": "",
		} {
			made.Own(path, "deb:zlib", sum)
		}
		made.Own("/usr/lib/libother.so.1", "deb:other", "sum of o")
		made.Own("/usr/lib/libz.so.1.other", "deb:other", "sum of o")
		if target != "" {
			made.Add(link, rootfs.Entry{Type: rootfs.Link, Target: target})
		}
		return made
	}
	for name, test := range map[string]struct {
		before, after string
		want          rootfs.ChangeKind
	}{
		"next version":                     {"libz.so.1.2", "libz.so.1.3", ""},
		"next version, whole path":         {"/usr/lib/libz.so.1.2", "/usr/lib/libz.so.1.3", ""},
		"through the directory above":      {"libz.so.1.2", "../lib/libz.so.1.3", rootfs.Redirected},
		"through another directory":        {"libz.so.1.2", "z/../libz.so.1.3", rootfs.Redirected},
		"from this directory":              {"libz.so.1.2", "./libz.so.1.3", rootfs.Redirected},
		"with a slash behind it":           {"libz.so.1.2", "libz.so.1.3/", rootfs.Redirected},
		"with two slashes":                 {"libz.so.1.2", "/usr/lib//libz.so.1.3", rootfs.Redirected},
		"whole path through a link":        {"libz.so.1.2", "/lib/libz.so.1.3", rootfs.Redirected},
		"whole path and a detour":          {"libz.so.1.2", "/usr/lib/../lib/libz.so.1.3", rootfs.Redirected},
		"the old one took a detour":        {"z/../libz.so.1.2", "libz.so.1.3", rootfs.Redirected},
		"its own directory":                {"libz.so.1.2", ".", rootfs.Redirected},
		"new, through another directory":   {"", "z/../libz.so.1.3", rootfs.Redirected},
		"new, with a slash behind it":      {"", "libz.so.1.3/", rootfs.Redirected},
		"another directory":                {"libz.so.1.2", "z/libz.so.1.3", rootfs.Redirected},
		"file of another package":          {"libz.so.1.2", "libz.so.1.other", rootfs.Redirected},
		"file that has no checksum":        {"libz.so.1.2", "libz.so.1.unlisted", rootfs.Redirected},
		"file with another checksum":       {"libz.so.1.2", "libz.so.1.changed", rootfs.Redirected},
		"another link":                     {"libz.so.1.2", "libz.so.1.link", rootfs.Redirected},
		"device":                           {"libz.so.1.2", "libz.so.1.device", rootfs.Redirected},
		"directory":                        {"libz.so.1.2", "libz.so.1.d", rootfs.Redirected},
		"nothing":                          {"libz.so.1.2", "libz.so.1.gone", rootfs.Redirected},
		"another file of the package":      {"libz.so.1.2", "verify", rootfs.Redirected},
		"file with a shorter name":         {"libz.so.1.2", "libz.so", rootfs.Redirected},
		"new, another file of the package": {"", "verify", rootfs.Redirected},
		"itself":                           {"libz.so.1.2", "libz.so.1", rootfs.Redirected},
		"it led to another package before": {"libother.so.1", "libz.so.1.3", rootfs.Redirected},
		"it led to nothing before":         {"gone.so", "libz.so.1.3", rootfs.Redirected},
		"new":                              {"", "libz.so.1.3", ""},
		"new, to another directory":        {"", "z/libz.so.1.3", rootfs.Redirected},
		"new, to another package":          {"", "libz.so.1.other", rootfs.Redirected},
	} {
		changed, _ := rootfs.CompareFiles(image(test.before), image(test.after), map[string]bool{"deb:zlib": true, "deb:other": true})
		changed = slices.DeleteFunc(changed, func(change rootfs.FileChange) bool { return change.Path != link })
		if test.want == "" && len(changed) != 0 || test.want != "" && (len(changed) != 1 || changed[0].How != test.want) {
			t.Errorf("%s: changed = %+v, want %q", name, changed, test.want)
		}
	}
}

func TestALinkThatLosesItsTarget(t *testing.T) {
	t.Parallel()

	image := func(targets ...string) *rootfs.Image {
		made := tree(map[string]rootfs.Entry{
			"/usr/lib/a.so": {Type: rootfs.Link, Target: "b.so"}, "/usr/lib/b.so": {Type: rootfs.Link, Target: "/lib/c.so"}, "/lib": {Type: rootfs.Link, Target: "usr/lib"},
			"/usr/lib/loop": {Type: rootfs.Link, Target: "loop"}, "/usr/lib/broken": {Type: rootfs.Link, Target: "nowhere"},
		})
		for _, target := range targets {
			made.Add(target, regular("c"))
		}
		return made
	}
	changed, _ := rootfs.CompareFiles(image("/usr/lib/c.so"), image(), nil)
	want := []rootfs.FileChange{{Path: "/usr/lib/a.so", How: rootfs.Redirected}, {Path: "/usr/lib/b.so", How: rootfs.Redirected}, {Path: "/usr/lib/c.so", How: rootfs.Removed}}
	if !slices.Equal(changed, want) {
		t.Errorf("changed = %+v, want %+v", changed, want)
	}
	if changed, _ := rootfs.CompareFiles(image("/usr/lib/c.so"), image("/usr/lib/c.so"), nil); len(changed) != 0 {
		t.Errorf("the same image: %+v", changed)
	}
}

func TestAFileTakenAwayFromAnUpdatedPackage(t *testing.T) {
	t.Parallel()

	moved := map[string]bool{"deb:moved": true}
	for name, test := range map[string]struct {
		entry       rootfs.Entry
		stillListed bool
		want        int
	}{
		"not listed any more":         {regular("a"), false, 1},
		"still listed":                {regular("a"), true, 0},
		"device, not listed any more": {rootfs.Entry{Type: "BlockDevice"}, false, 0},
	} {
		before, after := tree(map[string]rootfs.Entry{"/usr/a": test.entry}), tree(nil)
		before.Own("/usr/a", "deb:moved", "sum of a")
		if test.stillListed {
			after.Own("/usr/a", "deb:moved", "sum of a")
		}
		if changed, replaced := rootfs.CompareFiles(before, after, moved); replaced != test.want || test.want == 0 && changed[0].How != rootfs.Removed {
			t.Errorf("%s: changed = %+v, %d replaced", name, changed, replaced)
		}
	}
}

func TestAFileThatAnUpdatedPackageListsAndTheImageLacks(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		path          string
		before, after string
		missing       bool
	}{
		"new in the list":                     {"/usr/lib/x", "", "deb:moved", true},
		"setting":                             {"/etc/x", "", "deb:moved", true},
		"listed and missing before":           {"/usr/lib/x", "deb:moved", "deb:moved", false},
		"another package listed it before":    {"/usr/lib/x", "deb:kept", "deb:moved", true},
		"package that was not updated":        {"/usr/lib/x", "", "deb:kept", false},
		"documentation":                       {"/usr/share/doc/a/x", "", "deb:moved", false},
		"manual":                              {"/usr/share/man/x", "", "deb:moved", false},
		"info":                                {"/usr/share/info/x", "", "deb:moved", false},
		"translation":                         {"/usr/share/locale/x", "", "deb:moved", false},
		"exceptions of lintian":               {"/usr/share/lintian/x", "", "deb:moved", false},
		"something that only looks like that": {"/usr/share/docker/x", "", "deb:moved", true},
		"documentation elsewhere":             {"/opt/usr/share/doc/x", "", "deb:moved", true},
		"the root directory":                  {"/", "", "deb:moved", false},
	} {
		before, after := tree(nil), tree(nil)
		if test.before != "" {
			before.Own(test.path, test.before, "sum of x")
		}
		after.Own(test.path, test.after, "sum of x")
		var want []rootfs.FileChange
		if test.missing {
			want = []rootfs.FileChange{{Path: test.path, How: rootfs.Missing}}
		}
		if changed, _ := rootfs.CompareFiles(before, after, map[string]bool{"deb:moved": true}); !slices.Equal(changed, want) {
			t.Errorf("%s: changed = %+v, want %+v", name, changed, want)
		}
	}
}

func TestSameFiles(t *testing.T) {
	t.Parallel()

	image := func(entries map[string]rootfs.Entry, places ...string) *rootfs.Image {
		made := tree(entries)
		for _, place := range places {
			made.Found("go:tool", place)
		}
		return made
	}
	tool, executable := map[string]rootfs.Entry{"/bin/tool": regular("a"), "/bin/copy": regular("a")}, regular("a")
	executable.Mode = program
	for name, test := range map[string]struct {
		before, after *rootfs.Image
		want          bool
	}{
		"same":            {image(tool, "/bin/tool", "/bin/copy"), image(tool, "/bin/copy", "/bin/./tool"), true},
		"nowhere":         {image(tool), image(tool), false},
		"new":             {image(tool), image(tool, "/bin/tool"), false},
		"one place less":  {image(tool, "/bin/tool", "/bin/copy"), image(tool, "/bin/tool"), false},
		"another place":   {image(tool, "/bin/copy"), image(tool, "/bin/tool"), false},
		"other content":   {image(tool, "/bin/tool"), image(map[string]rootfs.Entry{"/bin/tool": regular("b")}, "/bin/tool"), false},
		"other mode":      {image(tool, "/bin/tool"), image(map[string]rootfs.Entry{"/bin/tool": executable}, "/bin/tool"), false},
		"content unknown": {image(map[string]rootfs.Entry{"/bin/tool": regular("")}, "/bin/tool"), image(map[string]rootfs.Entry{"/bin/tool": regular("")}, "/bin/tool"), false},
		"file not listed": {image(nil, "/bin/tool"), image(nil, "/bin/tool"), false},
		"found in a link": {image(map[string]rootfs.Entry{"/bin/tool": {Type: rootfs.Link, Target: "x"}}, "/bin/tool"), image(map[string]rootfs.Entry{"/bin/tool": {Type: rootfs.Link, Target: "x"}}, "/bin/tool"), false},
	} {
		if got := rootfs.SameFiles(test.before, test.after, "go:tool"); got != test.want {
			t.Errorf("%s: %t", name, got)
		}
	}
}

func TestNamesThatAreNotClear(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		paths  []string
		target string
		want   bool
	}{
		"ordinary":                 {[]string{"/a", "/b"}, "a", true},
		"other alphabets":          {[]string{"/ä", "/日本"}, "ä", true},
		"replacement character":    {[]string{"/a\uFFFD"}, "a", false},
		"invalid byte":             {[]string{"/a\xff"}, "a", false},
		"replacement in a target":  {[]string{"/a"}, "b\uFFFD", false},
		"listed twice":             {[]string{"/a", "/a"}, "a", false},
		"listed twice in two ways": {[]string{"/a", "//a/"}, "a", false},
	} {
		image := rootfs.New(rootfs.Config{})
		for _, path := range test.paths {
			image.Add(path, regular("a"))
		}
		image.Add("/link", rootfs.Entry{Type: rootfs.Link, Target: test.target})
		if image.IsClear() != test.want {
			t.Errorf("%s: clear = %t", name, image.IsClear())
		}
	}
}
