package miselock_test

import (
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/miselock"
	"github.com/sharpintelligence/peephole/internal/miselock/miselocktest"
)

// TestLockFilesThatAreRefused changes a lock file in ways that are no update of
// a tool. mise says what the real mise installs then: the tool, another
// program, or nothing. Where it installs the tool all the same, the difference
// says something about a later installation or about nothing that mise reads.
func TestLockFilesThatAreRefused(t *testing.T) {
	t.Parallel()

	const (
		may       = "only the version, the addresses and the checksums of a tool that mise.toml moves may differ"
		form      = "the entry of quill is not one that is compared"
		address   = "is not the old one with the new version in it"
		twice     = "quill has more than one entry"
		platforms = "quill has other platforms than before"
	)
	next := quill.At("1.2.4")
	evil := miselocktest.Tool{Name: "quill", Repository: "mallory/quill", Version: "1.2.4", Attested: true}
	served := serving(next, evil)
	for _, platform := range miselocktest.Platforms() {
		served["files.example/"+evil.Asset(platform).Name] = evil.Archive(platform)
	}
	evilLock := strings.Replace(miselocktest.Lock(anvil, evil), "github:mallory", "github:acme-example", 1)
	elsewhere := strings.NewReplacer("https://github.com/mallory/quill/releases/download/v1.2.4", "https://files.example")
	replaced := func(pairs ...string) func(string) string { return strings.NewReplacer(pairs...).Replace }
	first := func(old, text string) func(string) string {
		return func(lock string) string { return strings.Replace(lock, old, text, 1) }
	}
	sums := "\nchecksum = \""
	entry := func(tool miselocktest.Tool) string {
		_, after, _ := strings.Cut(miselocktest.Lock(tool), "\n\n[[")
		return "\n[[" + after
	}
	own, others := quill.Repository+" 1.2.4 "+here(), evil.Repository+" 1.2.4 "+here()
	for name, test := range map[string]struct {
		both, next func(string) string
		problem    string
		mise       string
	}{
		"the attestations are gone":         {nil, replaced("provenance = \"github-attestations\"\n", ""), may, own},
		"the attestations are gone once":    {nil, first("provenance = \"github-attestations\"\n", ""), may, own},
		"other attestations":                {nil, replaced("github-attestations", "slsa"), form, own},
		"another backend":                   {nil, replaced("github:acme-example", "github:mallory"), may, own},
		"a release of somebody else":        {nil, func(string) string { return evilLock }, address, others},
		"another host":                      {nil, func(string) string { return elsewhere.Replace(evilLock) }, form, others},
		"an address without encryption":     {nil, replaced("url = \"https:", "url = \"http:"), form, own},
		"a host that begins like GitHub":    {nil, replaced("https://github.com/", "https://github.com.example/"), form, own},
		"an account before the host":        {nil, replaced("https://github.com/", "https://github.com@files.example/"), form, own},
		"the file of another version":       {nil, replaced("download/v1.2.4/quill-1.2.4", "download/v1.2.4/quill-1.2.3"), address, own},
		"the file of another platform":      {nil, func(lock string) string { return everywhere(lock, next, "windows-x64") }, address, quill.Repository + " 1.2.4 windows-x64"},
		"no checksum":                       {nil, dropLines("checksum = "), form, refused},
		"no address":                        {nil, dropLines("url = "), form, refused},
		"no address at the API":             {nil, dropLines("url_api = "), may, own},
		"an address at the API that is new": {dropLines("url_api = "), func(lock string) string { return miselocktest.Lock(anvil, next) }, may, own},
		"a checksum of another kind":        {nil, replaced(sums+"sha256:", sums+"sha512:"), form, refused},
		"a blake3 checksum":                 {nil, replaced(sums+"sha256:", sums+"blake3:"), form, refused},
		"a checksum in upper case":          {nil, func(lock string) string { return upperSums(lock) }, form, own},
		"other specifiers":                  {nil, replaced("specifiers = [\"1.2.4\"]", "specifiers = [\"1.2.4\", \"latest\"]"), form, own},
		"specifiers of the old version":     {nil, replaced("specifiers = [\"1.2.4\"]", "specifiers = [\"1.2.3\"]"), form, refused},
		"another version than mise.toml":    {nil, replaced("version = \"1.2.4\"", "version = \"1.2.5\""), form, refused},
		"an entry more":                     {nil, func(lock string) string { return lock + entry(evil) }, twice, refused},
		"an entry more in another spelling": {nil, func(lock string) string {
			return lock + strings.ReplaceAll(entry(evil), "tools.quill", "tools.\"quill\"")
		}, twice, refused},
		"an entry more with spaces": {nil, func(lock string) string {
			return lock + strings.ReplaceAll(entry(evil), "[[tools.quill]]", "[[ tools.quill ]]")
		}, "mise does not write a header like this", refused},
		"an entry more that is moved in": {nil, func(lock string) string { return lock + strings.ReplaceAll(entry(evil), "\n[", "\n  [") }, "mise does not write a header like this", refused},
		"an entry more with an escape": {nil, func(lock string) string {
			return lock + strings.ReplaceAll(entry(evil), "tools.quill", "tools.\"q\\u0075ill\"")
		}, "mise does not write a header like this", refused},
		"an entry more in both": {func(lock string) string { return lock + entry(next) }, nil, twice, refused},
		"the entry is gone":     {nil, func(string) string { return miselocktest.Lock(anvil) }, "the new file has no entry of quill", refused},
		"the entry stays":       {nil, func(string) string { return miselocktest.Lock(anvil, quill) }, form, refused},
		"only the header stays": {nil, func(lock string) string { return miselocktest.Lock(anvil) + "\n[[tools.quill]]" }, form, refused},
		"no platforms":          {nil, func(lock string) string { return strings.Split(lock, "\n[tools.quill.")[0] }, form, refused},
		"a platform is gone":    {nil, func(lock string) string { return lock[:strings.LastIndex(lock, "\n[")] }, platforms, own},
		"a platform more": {nil, func(lock string) string {
			return lock + strings.ReplaceAll(lock[strings.LastIndex(lock, "\n["):], "windows-x64", "windows-arm64")
		}, platforms, own},
		"a platform twice":                   {nil, func(lock string) string { return lock + lock[strings.LastIndex(lock, "\n["):] }, form, refused},
		"platforms in another order":         {nil, replaced("platforms.linux-arm64\"", "platforms.linux-arm64-musl\"", "platforms.linux-arm64-musl\"", "platforms.linux-arm64\""), platforms, own},
		"a platform of an unknown form":      {nil, replaced("platforms.windows-x64", "platforms.windows x64"), form, own},
		"a field that installs more":         {nil, replaced("\nurl = ", "\nadditional_artifacts = [\"x\"]\nurl = "), form, refused},
		"a field about installing":           {nil, replaced("backend = \"github:acme-example/quill\"", "backend = \"github:acme-example/quill\"\ninstall = \"x\""), form, own},
		"a field about installing in both":   {replaced("backend = \"github:acme-example/quill\"", "backend = \"github:acme-example/quill\"\ninstall = \"x\""), nil, form, own},
		"a tree in both":                     {replaced("\n\n[tools.quill", "\ntree = \"x\"\n\n[tools.quill"), nil, form, own},
		"a tree below an empty line in both": {func(lock string) string { return lock + "\ntree = \"x\"\n" }, nil, form, own},
		"a signer in both":                   {replaced("provenance = \"github-attestations\"", "provenance = \"github-attestations\"\nsigner = \"x\""), nil, form, own},
		"options in both":                    {replaced("\n\n[tools.quill.\"platforms.linux-arm64\"]", "\n\n[tools.quill.options]\nexe = \"x\"\n\n[tools.quill.\"platforms.linux-arm64\"]"), nil, form, refused},
		"a table below a platform in both": {func(lock string) string {
			return lock + "\n[tools.quill.\"platforms.windows-x64\".provenance]\nx = \"y\"\n"
		}, nil, form, refused},
		"a text over several lines":       {nil, func(lock string) string { return lock + "x = \"\"\"\n\"\"\"\n" }, "mise does not write a text over several lines", own},
		"a literal over several lines":    {func(lock string) string { return lock + "x = '''\n'''\n" }, nil, "mise does not write a text over several lines", own},
		"the checksum of another tool":    {nil, first(anvil.Asset("linux-arm64").Digest, evil.Asset("linux-arm64").Digest), may, own},
		"the address of another tool":     {nil, replaced("acme-example/anvil/releases", "mallory/anvil/releases"), may, own},
		"the version of the lock file":    {nil, replaced("lockfile_version = 3", "lockfile_version = 2"), may, own},
		"one more line at the end":        {nil, func(lock string) string { return lock + "\n[extra]\nx = \"y\"\n" }, may, own},
		"another line break":              {nil, replaced("\n", "\r\n"), "mise does not write a header like this", own},
		"the origin of one checksum":      {nil, first("\nurl = \"https://github.com/acme-example/quill", "\nchecksum_source = \"mise-versions\"\nurl = \"https://github.com/acme-example/quill"), may, own},
		"another origin of the checksums": {nil, replaced("\nurl = \"https://github.com/acme-example/quill", "\nchecksum_source = \"elsewhere\"\nurl = \"https://github.com/acme-example/quill"), form, own},
		"the origin behind the address":   {nil, replaced("\nurl_api = \"https://api.github.com/repos/acme-example/quill", "\nchecksum_source = \"mise-versions\"\nurl_api = \"https://api.github.com/repos/acme-example/quill"), form, own},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			before, after := filesOf(anvil, quill), filesOf(anvil, next)
			if test.both != nil {
				before.Lock, after.Lock = []byte(test.both(string(before.Lock))), []byte(test.both(string(after.Lock)))
			}
			if test.next != nil {
				after.Lock = []byte(test.next(string(after.Lock)))
			}
			result := miselock.Compare(before, after, listed)
			if problems := problemsOf(result); !strings.Contains(problems, test.problem) || problems == "" || len(result.Moved) > 0 {
				t.Errorf("moved %v, problems %q, want %q", result.Moved, problems, test.problem)
			}
			if program(t) == "" {
				return
			}
			if got := newMachine(t, after, served).installed(t, onlyLocked, "quill", "1.2.4"); got != test.mise {
				t.Errorf("mise installs %q, want %q", got, test.mise)
			}
		})
	}
}

// TestTheOriginOfAChecksumStays has mise lose the line that says that nobody
// downloaded the file for its checksum.
func TestTheOriginOfAChecksumStays(t *testing.T) {
	t.Parallel()

	result := miselock.Compare(filesOf(sourced(quill)), filesOf(quill.At("1.2.4")), listed)
	if problems := problemsOf(result); len(result.Moved) > 0 || !strings.Contains(problems, "only the version, the addresses and the checksums") {
		t.Errorf("moved %v, problems %q", result.Moved, problems)
	}
}

// everywhere has the lock file name the file for one platform for all of them.
func everywhere(lock string, tool miselocktest.Tool, platform string) string {
	named := tool.Asset(platform)
	for _, other := range miselocktest.Platforms() {
		asset := tool.Asset(other)
		lock = strings.NewReplacer(asset.URL, named.URL, asset.APIURL, named.APIURL, asset.Digest, named.Digest).Replace(lock)
	}
	return lock
}

func dropLines(start string) func(string) string {
	return func(text string) string {
		var kept []string
		for line := range strings.Lines(text) {
			if !strings.HasPrefix(line, start) {
				kept = append(kept, line)
			}
		}
		return strings.Join(kept, "")
	}
}

func upperSums(lock string) string {
	var lines []string
	for line := range strings.Lines(lock) {
		if before, sum, found := strings.Cut(line, "sha256:"); found {
			line = before + "sha256:" + strings.ToUpper(sum)
		}
		lines = append(lines, line)
	}
	return strings.Join(lines, "")
}
