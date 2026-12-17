package rootfs_test

import (
	"slices"
	"testing"

	"github.com/sharpintelligence/peephole/internal/rootfs"
)

const (
	plain    = 644
	writable = 666
	shadow   = "/etc/shadow"
	sources  = "/etc/apt/sources.list.d/debian.sources"
)

func regular(digest string) rootfs.Entry {
	return rootfs.Entry{Type: rootfs.Regular, Mode: plain, Digest: digest}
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
		want          []rootfs.FileChange
		replaced      int
	}{
		"same":                       {map[string]rootfs.Entry{"/a": regular("a")}, map[string]rootfs.Entry{"/a": regular("a")}, "", nil, 0},
		"content":                    {map[string]rootfs.Entry{"/a": regular("a")}, map[string]rootfs.Entry{"/a": regular("b")}, "", []rootfs.FileChange{{Path: "/a", How: rootfs.OtherContent}}, 0},
		"content of a kept package":  {map[string]rootfs.Entry{"/a": regular("a")}, map[string]rootfs.Entry{"/a": regular("b")}, "deb:kept", []rootfs.FileChange{{Path: "/a", How: rootfs.OtherContent}}, 0},
		"content of a moved package": {map[string]rootfs.Entry{"/a": regular("a")}, map[string]rootfs.Entry{"/a": regular("b")}, "deb:moved", nil, 1},
		"added":                      {nil, map[string]rootfs.Entry{"/a": regular("a")}, "", []rootfs.FileChange{{Path: "/a", How: rootfs.Added}}, 0},
		"added by a moved package":   {nil, map[string]rootfs.Entry{"/a": regular("a")}, "deb:moved", nil, 1},
		"gone":                       {map[string]rootfs.Entry{"/a": regular("a")}, nil, "", []rootfs.FileChange{{Path: "/a", How: rootfs.Removed}}, 0},
		"gone from a moved package":  {map[string]rootfs.Entry{"/a": regular("a")}, nil, "deb:moved", nil, 1},
		"link":                       {map[string]rootfs.Entry{"/a": link("b")}, map[string]rootfs.Entry{"/a": link("c")}, "", []rootfs.FileChange{{Path: "/a", How: rootfs.OtherContent}}, 0},
		"link becomes a file":        {map[string]rootfs.Entry{"/a": link("b")}, map[string]rootfs.Entry{"/a": regular("b")}, "", []rootfs.FileChange{{Path: "/a", How: rootfs.OtherProperties}}, 0},
		"link becomes a file, moved": {map[string]rootfs.Entry{"/a": link("b")}, map[string]rootfs.Entry{"/a": regular("b")}, "deb:moved", nil, 1},
		"mode":                       {map[string]rootfs.Entry{"/a": regular("b")}, map[string]rootfs.Entry{"/a": setuid}, "", []rootfs.FileChange{{Path: "/a", How: rootfs.OtherProperties}}, 0},
		"mode in a moved package":    {map[string]rootfs.Entry{"/a": regular("a")}, map[string]rootfs.Entry{"/a": setuid}, "deb:moved", []rootfs.FileChange{{Path: "/a", How: rootfs.OtherProperties}}, 0},
		"owner in a moved package":   {map[string]rootfs.Entry{"/a": regular("a")}, map[string]rootfs.Entry{"/a": foreign}, "deb:moved", []rootfs.FileChange{{Path: "/a", How: rootfs.OtherProperties}}, 0},
		"group in a moved package":   {map[string]rootfs.Entry{"/a": regular("a")}, map[string]rootfs.Entry{"/a": group}, "deb:moved", []rootfs.FileChange{{Path: "/a", How: rootfs.OtherProperties}}, 0},
		"directory in a moved one":   {map[string]rootfs.Entry{"/a": directory}, map[string]rootfs.Entry{"/a": open}, "deb:moved", []rootfs.FileChange{{Path: "/a", How: rootfs.OtherProperties}}, 0},
		"directory becomes a link":   {map[string]rootfs.Entry{"/a": directory}, map[string]rootfs.Entry{"/a": link("b")}, "deb:moved", []rootfs.FileChange{{Path: "/a", How: rootfs.OtherProperties}}, 0},
		"file that cannot be read":   {map[string]rootfs.Entry{"/a": regular("")}, map[string]rootfs.Entry{"/a": regular("")}, "", []rootfs.FileChange{{Path: "/a", How: rootfs.OtherContent}}, 0},
		"device that stays":          {map[string]rootfs.Entry{"/a": {Type: "CharacterDevice"}}, map[string]rootfs.Entry{"/a": {Type: "CharacterDevice"}}, "", nil, 0},
		"several are in fixed order": {nil, map[string]rootfs.Entry{"/b": regular("a"), "/a": regular("a")}, "", []rootfs.FileChange{{Path: "/a", How: rootfs.Added}, {Path: "/b", How: rootfs.Added}}, 0},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			before, after := tree(test.before), tree(test.after)
			if test.owner != "" {
				before.Own("/a", test.owner)
				after.Own("/a", test.owner)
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

	before := tree(map[string]rootfs.Entry{"/usr/bin/ls": regular("a"), "/usr/bin/sh": {Type: rootfs.Link, Target: "dash"}})
	after := tree(map[string]rootfs.Entry{"/usr/bin/ls": regular("b"), "/usr/bin/sh": {Type: rootfs.Link, Target: "bash"}})
	for _, image := range []*rootfs.Image{before, after} {
		image.AddLink("/bin", "usr/bin")
		image.Own("/bin/ls", "deb:coreutils")
		image.Own("/bin/sh", "deb:dash")
	}
	changed, replaced := rootfs.CompareFiles(before, after, map[string]bool{"deb:coreutils": true, "deb:dash": true})
	if len(changed) != 0 || replaced != 2 {
		t.Errorf("changed = %+v, %d replaced", changed, replaced)
	}
}

func TestAFileLeftBehindByAPackageHasNoOwner(t *testing.T) {
	t.Parallel()

	before, after := tree(map[string]rootfs.Entry{"/a": regular("a")}), tree(map[string]rootfs.Entry{"/a": regular("b")})
	before.Own("/a", "deb:moved")
	if changed, replaced := rootfs.CompareFiles(before, after, map[string]bool{"deb:moved": true}); len(changed) != 1 || replaced != 0 {
		t.Errorf("changed = %+v, %d replaced", changed, replaced)
	}
}

func TestFilesThatAreComparedInPart(t *testing.T) {
	t.Parallel()

	const account = "root:*:20000:0:99999:7:::\n"
	for name, test := range map[string]struct {
		path, before, after string
		want                rootfs.ChangeKind
	}{
		"date of a password":      {shadow, account, "root:*:20400:0:99999:7:::\n", rootfs.OtherDates},
		"date in the backup":      {shadow + "-", account, "root:*:20400:0:99999:7:::\n", rootfs.OtherDates},
		"password":                {shadow, account, "root::20400:0:99999:7:::\n", rootfs.OtherContent},
		"expiry":                  {shadow, account, "root:*:20400:0:9:7:::\n", rootfs.OtherContent},
		"password must change":    {shadow, account, "root:*:0:0:99999:7:::\n", rootfs.OtherContent},
		"date is taken away":      {shadow, account, "root:*::0:99999:7:::\n", rootfs.OtherContent},
		"new account":             {shadow, account, account + "eve:*:20400:0:99999:7:::\n", rootfs.OtherContent},
		"line is not an account":  {shadow, "root:*:20000\n", "root:*:20400\n", rootfs.OtherContent},
		"comment":                 {sources, "Types: deb\n# snapshot 1\n", "Types: deb\n# snapshot 2\n", rootfs.OtherComments},
		"setting":                 {sources, "Types: deb\n# snapshot 1\n", "Types: deb-src\n# snapshot 2\n", rootfs.OtherContent},
		"comment after a setting": {sources, "Types: deb # 1\n", "Types: deb # 2\n", rootfs.OtherContent},
		"comment in another file": {"/etc/motd", "# 1\n", "# 2\n", rootfs.OtherContent},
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
	withoutContent := func(digest string) *rootfs.Image { return tree(map[string]rootfs.Entry{shadow: regular(digest)}) }
	if changed, _ := rootfs.CompareFiles(withoutContent("a"), withoutContent("b"), nil); changed[0].How != rootfs.OtherContent {
		t.Errorf("a file without its content: %+v", changed)
	}
	if paths := rootfs.ReadPaths(); !slices.Equal(paths, []string{sources, shadow, shadow + "-"}) {
		t.Errorf("paths = %v", paths)
	}
}
