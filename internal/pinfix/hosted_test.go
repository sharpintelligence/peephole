package pinfix

import (
	"bytes"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/packet"

	"github.com/sharpintelligence/peephole/internal/github"
)

const (
	helmHost     = "get.helm.sh"
	helmAMD64    = "https://get.helm.sh/helm-v4.3.3-linux-amd64.tar.gz"
	helmARM64    = "https://get.helm.sh/helm-v4.3.3-linux-arm64.tar.gz"
	helmOldAMD64 = "d1c0278d46beab79582d7e50f5b3dc206944ba8e577cde618513fd07daa53983"
	helmOldARM64 = "df31cb61680ef728f82c770e5280dd565617bee6b039d37e85c677288be4bbb0"
	helmNewAMD64 = "6cdf79e68da335e67f615c89c9ff090ff4733dbfef5ee8fd5f93ffbdd7460656"
	helmNewARM64 = "4df87b2eb63600185b960efb3eb16524e4cc50a0165555943639fae4ca462637"
	helmLine     = "- [Linux amd64](" + helmAMD64 + ") ([checksum](" + helmAMD64 + ".sha256sum) / " + helmNewAMD64 + ")"

	helmFingerprint = "BF888333D96A1C18E2682AAED79D67C9EC016739"
)

var helmVerifiedAt = time.Date(2026, time.December, 20, 0, 0, 0, 0, time.UTC)

func TestParseHosted(t *testing.T) {
	t.Parallel()
	for address, want := range map[string][2]string{
		helmAMD64: {helmHost, "helm-v4.3.3-linux-amd64.tar.gz"},
		"https://dl.example.org/tools/v1.2.3/tool_1.2.3+build~1.tgz": {"dl.example.org", "tool_1.2.3+build~1.tgz"},
	} {
		if host, file, err := ParseHosted(address); err != nil || host != want[0] || file != want[1] {
			t.Errorf("ParseHosted(%q) = %q, %q, %v", address, host, file, err)
		}
	}
	for name, address := range map[string]string{
		"plain http":           "http://get.helm.sh/helm.tgz",
		"a port":               "https://get.helm.sh:443/helm.tgz",
		"a user":               "https://user@get.helm.sh/helm.tgz",
		"a query":              "https://get.helm.sh/helm.tgz?x=1",
		"an empty query":       "https://get.helm.sh/helm.tgz?",
		"a fragment":           "https://get.helm.sh/helm.tgz#x",
		"an empty fragment":    "https://get.helm.sh/helm.tgz#",
		"an IPv4 address":      "https://192.0.2.1/helm.tgz",
		"an IPv6 address":      "https://[2001:db8::1]/helm.tgz",
		"a number as a name":   "https://example.0x7f/helm.tgz",
		"GitHub":               "https://github.com/o/r/releases/download/v1/a.tgz",
		"a name without a dot": "https://localhost/helm.tgz",
		"a dot at the end":     "https://get.helm.sh./helm.tgz",
		"capitals in the host": "https://Get.Helm.sh/helm.tgz",
		"capitals in https":    "HTTPS://get.helm.sh/helm.tgz",
		"a directory above":    "https://get.helm.sh/a/../helm.tgz",
		"the same directory":   "https://get.helm.sh/./helm.tgz",
		"an escaped slash":     "https://get.helm.sh/a%2Fhelm.tgz",
		"an escaped letter":    "https://get.helm.sh/%68elm.tgz",
		"an empty segment":     "https://get.helm.sh//helm.tgz",
		"no file":              "https://get.helm.sh/charts/",
		"no path":              "https://get.helm.sh",
		"a bracket":            "https://get.helm.sh/helm).tgz",
		"a space":              "https://get.helm.sh/helm .tgz",
		"not an address":       "::",
	} {
		if host, file, err := ParseHosted(address); err == nil {
			t.Errorf("%s: ParseHosted(%q) = %q, %q", name, address, host, file)
		}
	}
}

func TestValidateHosts(t *testing.T) {
	t.Parallel()
	for _, host := range []Host{{Repository: "helm/helm", Tag: "v{version}"}, {Repository: "o/r", Tag: "{version}"}, {Repository: "o/r", Tag: "tool-{version}+b_1.x"}} {
		if err := host.Validate(); err != nil {
			t.Errorf("%+v: %v", host, err)
		}
	}
	for name, host := range map[string]Host{
		"no repository":        {Tag: "v{version}"},
		"a repository address": {Repository: "https://github.com/helm/helm", Tag: "v{version}"},
		"no tag":               {Repository: "helm/helm"},
		"a fixed tag":          {Repository: "helm/helm", Tag: "v4.3.3"},
		"another variable":     {Repository: "helm/helm", Tag: "v{version}-{arch}"},
		"a shell variable":     {Repository: "helm/helm", Tag: "v{version}$ARCH"},
		"a slash":              {Repository: "helm/helm", Tag: "helm/v{version}"},
		"a space":              {Repository: "helm/helm", Tag: "v {version}"},
	} {
		if err := host.Validate(); !errors.Is(err, ErrHost) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestNotesSum(t *testing.T) {
	t.Parallel()
	other := strings.Repeat("ab", 32)
	for name, body := range map[string]string{
		"the line helm writes":      "## Installation\r\n\r\n" + helmLine + "\r\n- [Linux arm64](" + helmARM64 + ") ([checksum](" + helmARM64 + ".sha256sum) / " + helmNewARM64 + ")\r\n",
		"bare carriage returns":     "intro\r" + helmLine + "\rmore",
		"line feeds":                "intro\n" + helmLine + "\nmore",
		"the same sum on two lines": helmLine + "\n" + helmAMD64 + " " + helmNewAMD64,
		"the same sum twice":        helmLine + " " + helmNewAMD64,
		"in angle brackets":         "<" + helmAMD64 + "> " + helmNewAMD64,
		"in quotes":                 `<a href="` + helmAMD64 + `">amd64</a> ` + helmNewAMD64,
		"after a tab":               helmNewAMD64 + "\t" + helmAMD64,
		"beside an address that only begins the same": helmLine + "\n" + helmAMD64 + ".asc " + other,
		"beside a longer run of hex":                  helmLine + " " + other + other,
		"beside the address inside another":           helmLine + "\nhttps://evil.example/?u=" + helmAMD64 + "&x=1 " + other,
		"beside the address before more of a path":    helmLine + "\n" + helmAMD64 + "-extra " + other,
		"beside a sum inside a longer word":           helmLine + " x" + other + "y",
		"beside its own checksum files":               helmLine + " " + helmAMD64 + ".sha256",
	} {
		if sum, err := NotesSum(body, helmAMD64); err != nil || sum != helmNewAMD64 {
			t.Errorf("%s: NotesSum = %q, %v", name, sum, err)
		}
	}
	for name, body := range map[string]string{
		"no notes":                          "",
		"the address nowhere":               "- [Linux arm64](" + helmARM64 + ") / " + helmNewARM64,
		"only a longer file name":           "- [Linux amd64](" + helmAMD64 + ".sha256sum) / " + helmNewAMD64,
		"only inside another address":       "[amd64](https://evil.example/?u=" + helmAMD64 + ") / " + helmNewAMD64,
		"only after a path":                 "see mirror.example/" + helmAMD64 + " " + helmNewAMD64,
		"two sums on the line":              helmLine + " or " + other,
		"two lines that disagree":           helmLine + "\n- [mirror](" + helmAMD64 + ") " + other,
		"a line without a sum":              helmLine + "\nSee " + helmAMD64 + " for the file",
		"the sum on the next line":          "- [Linux amd64](" + helmAMD64 + ")\n  " + helmNewAMD64,
		"the sum on the next line of CRLF":  "- [Linux amd64](" + helmAMD64 + ")\r\n" + helmNewAMD64,
		"the sum after a carriage return":   "- [Linux amd64](" + helmAMD64 + ")\r" + helmNewAMD64,
		"capitals in the sum":               strings.Replace(helmLine, helmNewAMD64, strings.ToUpper(helmNewAMD64), 1),
		"a sum that is too long":            strings.Replace(helmLine, helmNewAMD64, helmNewAMD64+"0", 1),
		"a sum that is too short":           strings.Replace(helmLine, helmNewAMD64, helmNewAMD64[1:], 1),
		"a comma after the address":         helmAMD64 + ", " + helmNewAMD64,
		"a full stop after the address":     helmAMD64 + ". " + helmNewAMD64,
		"another file for the same version": strings.ReplaceAll(helmLine, "amd64", "arm64"),
		"another line in backticks":         helmLine + "\n`" + helmAMD64 + "` " + other,
		"another line in a table":           helmLine + "\n|" + helmAMD64 + "|" + other + "|",
		"another line with a comma":         helmLine + "\n" + helmAMD64 + ", " + other,
		"another line with a colon":         helmLine + "\n" + helmAMD64 + ": " + other,
		"another line after a colon":        helmLine + "\namd64:" + helmAMD64 + " " + other,
		"another line in square brackets":   helmLine + "\n[" + helmAMD64 + "] " + other,
		"another line with a full stop":     helmLine + "\n" + helmAMD64 + ". " + other,
		"another line with a dash":          helmLine + "\n" + helmAMD64 + "- " + other,
		"another line with a query":         helmLine + "\n" + helmAMD64 + "?x=1 " + other,
		"another line with a fragment":      helmLine + "\n" + helmAMD64 + "#x " + other,
		"a no-break space":                  helmLine + "\n" + helmAMD64 + "\u00a0" + other,
		"only a sum inside a longer word":   "(" + helmAMD64 + ")x" + helmNewAMD64 + "y",
		"the sum after a line separator":    "- [x](" + helmAMD64 + ")\u2028" + helmNewAMD64,
		"the sum after a next line":         "- [x](" + helmAMD64 + ")\u0085" + helmNewAMD64,
		"the sum after a form feed":         "- [x](" + helmAMD64 + ")\f" + helmNewAMD64,
		"the sum after a vertical tab":      "- [x](" + helmAMD64 + ")\v" + helmNewAMD64,
		"a letter that is not ASCII":        helmLine + " caf\u00e9",
		"two downloads with one sum":        "- " + helmAMD64 + " " + helmARM64 + " " + helmNewAMD64,
		"the address inside another too":    helmLine + " https://evil.example/?u=" + helmAMD64,
		"another address on the line":       helmLine + " [docs](HTTP://helm.sh/docs)",
		"a signature on the line":           helmLine + " " + helmAMD64 + ".asc",
	} {
		if sum, err := NotesSum(body, helmAMD64); !errors.Is(err, ErrNotes) {
			t.Errorf("%s: NotesSum = %q, %v", name, sum, err)
		}
	}
}

func helmReleases(t *testing.T) map[string]github.Release {
	t.Helper()
	return map[string]github.Release{
		"helm/helm@v4.3.3": recordedRelease(t, "helm-4.3.3/release-v4.3.3.json"),
		"helm/helm@v4.3.2": recordedRelease(t, "helm-4.3.3/release-v4.3.2.json"),
	}
}

func unsigned(release github.Release) github.Release {
	release.Assets = slices.DeleteFunc(slices.Clone(release.Assets), func(asset github.Asset) bool { return strings.HasSuffix(asset.Name, ".asc") })
	return release
}

func helmResolver(t *testing.T, releases map[string]github.Release) Resolver {
	t.Helper()
	downloads := recordedDownloads{files: map[string][]byte{}, digests: map[string]string{}, broken: map[string]bool{}}
	for _, address := range []string{helmAMD64, helmARM64} {
		for _, suffix := range ownSuffixes {
			downloads.files[address+suffix] = recorded(t, "helm-4.3.3/"+strings.TrimPrefix(address, "https://get.helm.sh/")+suffix)
		}
	}
	for line := range strings.Lines(string(recorded(t, "helm-4.3.3/downloads.txt"))) {
		sum, address, _ := strings.Cut(strings.TrimSpace(line), "  ")
		downloads.digests[address] = sum
	}
	return Resolver{
		Releases: recordedReleases{releases: releases}, Downloads: downloads, Signatures: Sigstore{},
		Hosts: map[string]Host{helmHost: {Repository: "helm/helm", Tag: "v{version}"}},
	}
}

func unsignedHelm(t *testing.T) Resolver {
	t.Helper()
	releases := helmReleases(t)
	for name, release := range releases {
		releases[name] = unsigned(release)
	}
	return helmResolver(t, releases)
}

// helmKeyring holds the key that signed helm 4.3.3. The recorded key is the bare
// public key without the user ID of the person it belongs to, so the identity
// that go-crypto needs is made up here.
func helmKeyring(t *testing.T) Keyring {
	t.Helper()
	key, isKey := must(packet.Read(bytes.NewReader(must(singleBlock(recorded(t, "helm-4.3.3/signing-key.asc"), openpgp.PublicKeyType))))).(*packet.PublicKey)
	if !isKey || fingerprintOf(key) != helmFingerprint {
		t.Fatal("the recorded key is not the one that signed helm 4.3.3")
	}
	identity := &openpgp.Identity{SelfSignature: &packet.Signature{CreationTime: key.CreationTime, FlagsValid: true, FlagSign: true}}
	return Keyring{entities: openpgp.EntityList{{PrimaryKey: key, Identities: map[string]*openpgp.Identity{"": identity}}}}
}

// signedHelm holds helm's own releases, checksum files and signatures of those.
// The signatures of the downloads are left out, because the downloads they sign
// are too large to record.
func signedHelm(t *testing.T) Resolver {
	t.Helper()
	releases := helmReleases(t)
	for tag, release := range releases {
		release.Assets = slices.DeleteFunc(slices.Clone(release.Assets), func(asset github.Asset) bool { return strings.HasSuffix(asset.Name, ".tar.gz.asc") })
		releases[tag] = release
	}
	resolver := helmResolver(t, releases)
	resolver.OpenPGP, resolver.Keys = OpenPGP{Now: clockAt(helmVerifiedAt)}, map[string]Keyring{"helm/helm": helmKeyring(t)}
	for _, asset := range releases["helm/helm@v4.3.3"].Assets {
		if strings.Contains(asset.Name, "-linux-amd64.") || strings.Contains(asset.Name, "-linux-arm64.") {
			resolver.Downloads.(recordedDownloads).files[asset.URL] = recorded(t, "helm-4.3.3/"+asset.Name)
		}
	}
	return resolver
}

// standInHelm is helm's release of the amd64 file with a small file in place of
// the download, so that its signature can be verified as well. The content of
// that file is its own name, and all three signatures are made by signer.
func standInHelm(t *testing.T, keys Keyring, signer func(content []byte) []byte) (Resolver, Stale) {
	t.Helper()
	const tag = "helm/helm@v4.3.3"
	resolver := helmResolver(t, helmReleases(t))
	resolver.OpenPGP, resolver.Keys = OpenPGP{Now: clockAt(verifiedAt)}, map[string]Keyring{"helm/helm": keys}
	name := strings.TrimPrefix(helmAMD64, "https://"+helmHost+"/")
	content := []byte(name)
	files := resolver.Downloads.(recordedDownloads).files
	files[helmAMD64], files[helmAMD64+".sha256"], files[helmAMD64+".sha256sum"] = content, []byte(sumOf(content)), []byte(sumOf(content)+"  "+name+"\n")
	resolver.Downloads.(recordedDownloads).digests[helmAMD64] = sumOf(content)
	releases := resolver.Releases.(recordedReleases).releases
	release := unsigned(releases[tag])
	release.Body = strings.ReplaceAll(release.Body, helmNewAMD64, sumOf(content))
	releases[tag] = release
	for _, suffix := range append([]string{""}, ownSuffixes...) {
		addAssets(resolver, tag, map[string][]byte{name + suffix + ".asc": signer(files[helmAMD64+suffix])})
	}
	stale := helmStale()
	stale.Pins = stale.Pins[:1]
	return resolver, stale
}

func verifiedNames(t *testing.T, signatures []KeySignature, fingerprint string) []string {
	t.Helper()
	var names []string
	for _, signature := range signatures {
		names = append(names, signature.Asset.Name)
		if signature.Fingerprint != fingerprint {
			t.Errorf("%s: fingerprint = %s", signature.Asset.Name, signature.Fingerprint)
		}
	}
	return names
}

func helmFiles(t *testing.T) recordedFiles {
	t.Helper()
	return recordedFiles{files: map[string][]byte{"base": recorded(t, "helm-4.3.3/base.txt"), "bot": recorded(t, "helm-4.3.3/bot.txt")}}
}

func helmStale() Stale {
	return Stale{Path: "Dockerfile", Variable: "HELM_VERSION", From: "4.3.2", To: "4.3.3", Pins: []Pin{
		{Line: 29, Sum: helmOldAMD64, URL: helmAMD64, Previous: strings.Replace(helmAMD64, "4.3.3", "4.3.2", 1)},
		{Line: 35, Sum: helmOldARM64, URL: helmARM64, Previous: strings.Replace(helmARM64, "4.3.3", "4.3.2", 1)},
	}}
}

func TestPlanTheFixThatWasMadeByHandForHelm(t *testing.T) {
	t.Parallel()
	resolver := signedHelm(t)
	proposal, planned, err := Planner{Files: helmFiles(t), Resolver: resolver, Prefix: "agent/peephole/"}.Plan(t.Context(), grypePull())
	if err != nil || planned != Fixable {
		t.Fatalf("planned %v, %v", planned, err)
	}
	if len(proposal.Changes) != 1 || string(proposal.Changes[0].After) != string(recorded(t, "helm-4.3.3/fixed.txt")) {
		t.Fatalf("the fix differs from the one made by hand:\n%s", proposal.Diff())
	}
	for index, file := range []string{"helm-v4.3.3-linux-amd64.tar.gz", "helm-v4.3.3-linux-arm64.tar.gz"} {
		if signed := verifiedNames(t, proposal.Resolutions[0].Evidence[index].Keys, helmFingerprint); !slices.Equal(signed, []string{file + ".sha256.asc", file + ".sha256sum.asc"}) {
			t.Errorf("%s: verified %v", file, signed)
		}
	}

	resolver.Keys = nil
	if proposal, _, err := (Planner{Files: helmFiles(t), Resolver: resolver}).Plan(t.Context(), grypePull()); !errors.Is(err, ErrHostedSignature) || !strings.Contains(err.Error(), "helm-v4.3.3-linux-amd64.tar.gz.sha256.asc, and fixes.keys lists no keys for helm/helm") {
		t.Fatalf("without keys: planned %+v, %v", proposal.Changes, err)
	}
}

func TestPlanTheFixThatWasMadeByHandForHelmWereItNotSigned(t *testing.T) {
	t.Parallel()
	planner := Planner{Files: helmFiles(t), Resolver: unsignedHelm(t), Prefix: "agent/peephole/"}
	proposal, planned, err := planner.Plan(t.Context(), grypePull())
	if err != nil || planned != Fixable {
		t.Fatalf("planned %v, %v", planned, err)
	}
	if len(proposal.Changes) != 1 || string(proposal.Changes[0].After) != string(recorded(t, "helm-4.3.3/fixed.txt")) {
		t.Fatalf("the fix differs from the one made by hand:\n%s", proposal.Diff())
	}
	if len(proposal.Resolutions) != 1 || !slices.EqualFunc(proposal.Resolutions[0].Stale.Pins, helmStale().Pins, func(found, want Pin) bool { return found == want }) {
		t.Fatalf("resolutions = %+v", proposal.Resolutions)
	}
	want := Evidence{
		Pin: helmStale().Pins[1], New: helmNewARM64, Host: helmHost, Notes: "https://github.com/helm/helm/releases/tag/v4.3.3",
		Download:  Download{Repository: "helm/helm", Tag: "v4.3.3", Asset: "helm-v4.3.3-linux-arm64.tar.gz"},
		Checksums: github.Asset{Name: "helm-v4.3.3-linux-arm64.tar.gz.sha256", URL: helmARM64 + ".sha256"},
	}
	if evidence := proposal.Resolutions[0].Evidence; len(evidence) != 2 || !reflect.DeepEqual(evidence[1], want) {
		t.Fatalf("evidence = %+v", evidence)
	}
}

func TestResolveHostedWithOneChecksumFile(t *testing.T) {
	t.Parallel()
	for _, absent := range ownSuffixes {
		resolver := unsignedHelm(t)
		delete(resolver.Downloads.(recordedDownloads).files, helmAMD64+absent)
		resolution, err := resolver.Resolve(t.Context(), "acme/shop", helmStale())
		if err != nil || resolution.Sums()[29] != helmNewAMD64 || strings.HasSuffix(resolution.Evidence[0].Checksums.Name, absent) {
			t.Errorf("without %s: %+v, %v", absent, resolution, err)
		}
	}
}

func TestResolveHostedRefuses(t *testing.T) {
	t.Parallel()
	const newTag, oldTag = "helm/helm@v4.3.3", "helm/helm@v4.3.2"
	other := strings.Repeat("ab", 32)
	rewrite := func(resolver *Resolver, tag string, change func(*github.Release)) {
		release := resolver.Releases.(recordedReleases).releases[tag]
		change(&release)
		resolver.Releases.(recordedReleases).releases[tag] = release
	}
	notes := func(tag, old, replacement string) func(*Resolver, *Stale) {
		return func(resolver *Resolver, _ *Stale) {
			rewrite(resolver, tag, func(release *github.Release) { release.Body = strings.ReplaceAll(release.Body, old, replacement) })
		}
	}
	attach := func(tag, name string) func(*Resolver, *Stale) {
		return func(resolver *Resolver, _ *Stale) {
			rewrite(resolver, tag, func(release *github.Release) { release.Assets = append(release.Assets, github.Asset{Name: name}) })
		}
	}
	files := func(resolver *Resolver) map[string][]byte { return resolver.Downloads.(recordedDownloads).files }
	for name, test := range map[string]struct {
		broken func(*Resolver, *Stale)
		want   error
		text   string
	}{
		"a host that is not listed": {func(resolver *Resolver, _ *Stale) { resolver.Hosts = nil }, nil, "is not a download from a GitHub release"},
		"only a longer host listed": {func(resolver *Resolver, _ *Stale) {
			resolver.Hosts = map[string]Host{"mirror.get.helm.sh": resolver.Hosts[helmHost], "helm.sh": resolver.Hosts[helmHost]}
		}, nil, "is not a download from a GitHub release"},
		"an old address on another host": {func(_ *Resolver, stale *Stale) {
			stale.Pins[0].Previous = strings.Replace(stale.Pins[0].Previous, helmHost, "mirror.example", 1)
		}, nil, "moved from mirror.example to get.helm.sh"},
		"an old address on GitHub": {func(_ *Resolver, stale *Stale) {
			stale.Pins[0].Previous = "https://github.com/helm/helm/releases/download/v4.3.2/helm-v4.3.2-linux-amd64.tar.gz"
		}, nil, "is not a plain https address"},
		"an address named by two moved variables": {func(_ *Resolver, stale *Stale) {
			stale.Pins[0].Previous = strings.Replace(stale.Pins[0].Previous, "amd64", "x86_64", 1)
		}, nil, "by more than HELM_VERSION"},
		"an address without the version": {func(_ *Resolver, stale *Stale) { stale.From, stale.To = "1.0", "2.0" }, nil, "by more than HELM_VERSION"},
		"a version that did not move":    {func(_ *Resolver, stale *Stale) { stale.From = stale.To }, nil, "by more than HELM_VERSION"},
		"a new version that is no tag": {func(_ *Resolver, stale *Stale) {
			stale.To, stale.Pins[0].URL = "4~3", "https://get.helm.sh/helm-v4~3.tgz"
			stale.From, stale.Pins[0].Previous = "4.2", "https://get.helm.sh/helm-v4.2.tgz"
		}, nil, `version "4~3" cannot name a release`},
		"an old version that is no tag": {func(_ *Resolver, stale *Stale) {
			stale.From, stale.Pins[0].Previous = "4~3~2", strings.Replace(stale.Pins[0].Previous, "4.3.2", "4~3~2", 1)
		}, nil, `version "4~3~2" cannot name a release`},
		"no new release": {func(resolver *Resolver, _ *Stale) { delete(resolver.Releases.(recordedReleases).releases, newTag) }, github.ErrNotFound, ""},
		"no old release": {func(resolver *Resolver, _ *Stale) { delete(resolver.Releases.(recordedReleases).releases, oldTag) }, github.ErrNotFound, "the release of the old version cannot be compared"},
		"a draft": {func(resolver *Resolver, _ *Stale) {
			rewrite(resolver, newTag, func(release *github.Release) { release.Draft = true })
		}, nil, "no published release v4.3.3"},
		"a pinned sum the old notes do not name": {func(_ *Resolver, stale *Stale) { stale.Pins[0].Sum = other }, ErrMismatch, "the pinned sum is not the one the notes of release v4.3.2"},
		"old notes without the address":          {notes(oldTag, "linux-amd64", "linux-x86_64"), ErrMismatch, "the pinned sum is not the one"},
		"new notes without the address":          {notes(newTag, "linux-amd64", "linux-x86_64"), ErrNotes, "no line names"},
		"new notes with another sum":             {notes(newTag, helmNewAMD64, other), ErrMismatch, "helm-v4.3.3-linux-amd64.tar.gz.sha256 has " + helmNewAMD64},
		"new notes with a second sum":            {notes(newTag, helmNewAMD64, helmNewAMD64+" "+other), ErrNotes, "with 2 sums"},
		"a checksum file with another sum": {func(resolver *Resolver, _ *Stale) {
			files(resolver)[helmAMD64+".sha256"] = []byte(other + "\n")
		}, ErrMismatch, "the release notes " + helmNewAMD64},
		"checksum files that disagree": {func(resolver *Resolver, _ *Stale) {
			files(resolver)[helmAMD64+".sha256sum"] = []byte(other + "  helm-v4.3.3-linux-amd64.tar.gz\n")
		}, ErrMismatch, ".sha256sum has"},
		"a checksum file for another download": {func(resolver *Resolver, _ *Stale) {
			files(resolver)[helmAMD64+".sha256sum"] = files(resolver)[helmARM64+".sha256sum"]
		}, nil, "has no sum for helm-v4.3.3-linux-amd64.tar.gz"},
		"a page in place of a checksum file": {func(resolver *Resolver, _ *Stale) {
			files(resolver)[helmAMD64+".sha256"] = []byte("<html>not found</html>\n")
		}, nil, "has no sum for"},
		"no checksum file": {func(resolver *Resolver, _ *Stale) {
			delete(files(resolver), helmAMD64+".sha256")
			delete(files(resolver), helmAMD64+".sha256sum")
		}, ErrNoChecksums, ""},
		"a checksum file the host fails to send": {func(resolver *Resolver, _ *Stale) {
			delete(files(resolver), helmAMD64+".sha256")
			resolver.Downloads.(recordedDownloads).broken[helmAMD64+".sha256sum"] = true
		}, nil, "download helm-v4.3.3-linux-amd64.tar.gz.sha256sum"},
		"a download that hashes to something else": {func(resolver *Resolver, _ *Stale) {
			resolver.Downloads.(recordedDownloads).digests[helmAMD64] = other
		}, ErrMismatch, "downloads as"},
		"no download": {func(resolver *Resolver, _ *Stale) { delete(resolver.Downloads.(recordedDownloads).digests, helmAMD64) }, nil, "download helm-v4.3.3-linux-amd64.tar.gz: "},
		"the old sum again": {func(resolver *Resolver, stale *Stale) {
			notes(newTag, helmNewAMD64, helmOldAMD64)(resolver, stale)
			files(resolver)[helmAMD64+".sha256"] = []byte(helmOldAMD64 + "\n")
			delete(files(resolver), helmAMD64+".sha256sum")
		}, ErrMismatch, "name the old sum"},
		"a GPG signature for the file":           {attach(newTag, "helm-v4.3.3-linux-amd64.tar.gz.asc"), ErrHostedSignature, ".tar.gz.asc"},
		"a GPG signature for a checksum file":    {attach(newTag, "helm-v4.3.3-linux-amd64.tar.gz.sha256sum.asc"), ErrHostedSignature, ""},
		"a signature named in capitals":          {attach(newTag, "HELM-v4.3.3-linux-amd64.tar.gz.SHA256.SIG"), ErrHostedSignature, ""},
		"a Sigstore bundle for the file":         {attach(newTag, "helm-v4.3.3-linux-amd64.tar.gz.sigstore.json"), ErrHostedSignature, ""},
		"a Sigstore bundle for a checksum file":  {attach(newTag, "helm-v4.3.3-linux-amd64.tar.gz.sha256.sigstore"), ErrHostedSignature, ""},
		"a signature that the new release lacks": {attach(oldTag, "helm-v4.3.2-linux-amd64.tar.gz.asc"), ErrSignature, "the release of the old version has helm-v4.3.2-linux-amd64.tar.gz.asc"},
		"a bundle that the new release lacks":    {attach(oldTag, "helm-v4.3.2-linux-amd64.tar.gz.sha256sum.sigstore.json"), ErrSignature, ""},
		"a GPG signature for all checksums":      {attach(newTag, "SHA256SUMS.asc"), ErrHostedSignature, "has SHA256SUMS.asc"},
		"a bundle for all checksums":             {attach(newTag, "helm_4.3.3_Checksums.txt.sigstore.json"), ErrHostedSignature, ""},
		"an old signature for all checksums":     {attach(oldTag, "checksums.txt.sig"), ErrSignature, "the release of the old version has checksums.txt.sig"},
		"a checksum file for all downloads":      {attach(newTag, "SHA256SUMS"), ErrCombined, "release v4.3.3 of helm/helm has SHA256SUMS"},
		"an old checksum file for all downloads": {attach(oldTag, "helm_4.3.2_checksums.txt"), ErrCombined, "release v4.3.2 of helm/helm has helm_4.3.2_checksums.txt"},
		"a signed checksum file for all downloads": {func(resolver *Resolver, stale *Stale) {
			attach(newTag, "sha256sums.txt")(resolver, stale)
			attach(newTag, "sha256sums.txt.asc")(resolver, stale)
		}, ErrCombined, ""},
		"a GPG signature beside the download": {func(resolver *Resolver, _ *Stale) {
			files(resolver)[helmAMD64+".asc"] = []byte("signature")
		}, ErrHostedSignature, "the host has " + helmAMD64 + ".asc"},
		"a GPG signature beside a checksum file": {func(resolver *Resolver, _ *Stale) {
			files(resolver)[helmARM64+".sha256sum.asc"] = []byte("signature")
		}, ErrHostedSignature, "line 35"},
		"a Sigstore bundle beside the download": {func(resolver *Resolver, _ *Stale) {
			files(resolver)[helmAMD64+".sigstore.json"] = []byte("{}")
		}, ErrHostedSignature, ".tar.gz.sigstore.json"},
		"a signature beside the old download only": {func(resolver *Resolver, stale *Stale) {
			files(resolver)[stale.Pins[0].Previous+".sha256.minisig"] = []byte("signature")
		}, ErrSignature, "has no signature beside it, and the old version has https://get.helm.sh/helm-v4.3.2-linux-amd64.tar.gz.sha256.minisig"},
		"a host that does not say whether a signature exists": {func(resolver *Resolver, _ *Stale) {
			resolver.Downloads.(recordedDownloads).broken[helmAMD64+".sig"] = true
		}, nil, "download " + helmAMD64 + ".sig: "},
		"a host that does not say whether an old signature exists": {func(resolver *Resolver, stale *Stale) {
			resolver.Downloads.(recordedDownloads).broken[stale.Pins[0].Previous+".sha256sum.pem"] = true
		}, nil, "helm-v4.3.2-linux-amd64.tar.gz.sha256sum.pem: "},
		"a signature for the other architecture":   {attach(newTag, "helm-v4.3.3-linux-arm64.tar.gz.asc"), ErrHostedSignature, "line 35"},
		"an old signature of another architecture": {attach(oldTag, "helm-v4.3.2-linux-arm64.tar.gz.asc"), ErrSignature, "line 35"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			resolver, stale := unsignedHelm(t), helmStale()
			test.broken(&resolver, &stale)
			resolution, err := resolver.Resolve(t.Context(), "acme/shop", stale)
			if err == nil || test.want != nil && !errors.Is(err, test.want) || !strings.Contains(err.Error(), test.text) {
				t.Fatalf("resolution = %+v, err = %v", resolution.Evidence, err)
			}
		})
	}
}

func TestResolveHostedVerifiesEverySignature(t *testing.T) {
	t.Parallel()
	good := func(content []byte) []byte { return armoredSignature(sign(sharedEd25519().PrivateKey, content, nil)) }
	stranger := func(content []byte) []byte { return sign(newKey(nil).PrivateKey, content, nil) }
	const newTag, oldTag, file, oldFile = "helm/helm@v4.3.3", "helm/helm@v4.3.2", "helm-v4.3.3-linux-amd64.tar.gz", "helm-v4.3.2-linux-amd64.tar.gz"
	remove := func(resolver Resolver, tag string, names ...string) {
		releases := resolver.Releases.(recordedReleases).releases
		release := releases[tag]
		release.Assets = slices.DeleteFunc(slices.Clone(release.Assets), func(asset github.Asset) bool { return slices.Contains(names, asset.Name) })
		releases[tag] = release
	}
	resign := func(resolver Resolver, name string, signature []byte) {
		asset, found := findAsset(resolver.Releases.(recordedReleases).releases[newTag].Assets, name)
		if !found {
			t.Errorf("no signature %s", name)
		}
		resolver.Downloads.(recordedDownloads).files[asset.URL] = signature
	}
	all := []string{file + ".sha256.asc", file + ".sha256sum.asc", file + ".asc"}
	for name, test := range map[string]struct {
		change   func(resolver Resolver)
		verified []string
		want     error
		text     string
	}{
		"every signature verifies": {change: func(Resolver) {}, verified: all},
		"two signatures of one checksum file": {change: func(resolver Resolver) {
			addAssets(resolver, newTag, map[string][]byte{file + ".sha256.gpg": good(resolver.Downloads.(recordedDownloads).files[helmAMD64+".sha256"])})
		}, verified: []string{file + ".sha256.asc", file + ".sha256.gpg", file + ".sha256sum.asc", file + ".asc"}},
		"no signature of the download in either release": {change: func(resolver Resolver) {
			remove(resolver, newTag, file+".asc")
			remove(resolver, oldTag, oldFile+".asc")
		}, verified: all[:2]},
		"an old release without signatures": {change: func(resolver Resolver) {
			releases := resolver.Releases.(recordedReleases).releases
			releases[oldTag] = unsigned(releases[oldTag])
		}, verified: all},
		"a checksum file that neither the host nor the releases have": {change: func(resolver Resolver) {
			remove(resolver, newTag, file+".sha256.asc")
			remove(resolver, oldTag, oldFile+".sha256.asc")
			delete(resolver.Downloads.(recordedDownloads).files, helmAMD64+".sha256")
		}, verified: []string{file + ".sha256sum.asc", file + ".asc"}},
		"only a signed sum that names no file": {change: func(resolver Resolver) {
			remove(resolver, newTag, file+".sha256sum.asc")
			remove(resolver, oldTag, oldFile+".sha256sum.asc")
			delete(resolver.Downloads.(recordedDownloads).files, helmAMD64+".sha256sum")
		}, want: ErrSignature, text: "no signed checksum file beside " + helmAMD64 + " names " + file},
		"signed files of an older release under the new names": {change: func(resolver Resolver) {
			files, older := resolver.Downloads.(recordedDownloads).files, []byte(oldFile)
			files[helmAMD64], files[helmAMD64+".sha256"] = older, []byte(sumOf(older))
			files[helmAMD64+".sha256sum"] = []byte(sumOf(older) + "  " + oldFile + "\n")
			resolver.Downloads.(recordedDownloads).digests[helmAMD64] = sumOf(older)
			for _, suffix := range append([]string{""}, ownSuffixes...) {
				resign(resolver, file+suffix+".asc", good(files[helmAMD64+suffix]))
			}
			releases := resolver.Releases.(recordedReleases).releases
			release := releases[newTag]
			release.Body = strings.ReplaceAll(release.Body, sumOf([]byte(file)), sumOf(older))
			releases[newTag] = release
		}, text: "the checksum file has no sum for " + file},
		"a stranger signed the download":                     {change: func(resolver Resolver) { resign(resolver, file+".asc", stranger([]byte(file))) }, want: ErrSignature, text: file + ".asc: "},
		"a stranger signed the first checksum file":          {change: func(resolver Resolver) { resign(resolver, file+".sha256.asc", stranger(nil)) }, want: ErrSignature, text: file + ".sha256.asc: "},
		"a stranger signed the second checksum file":         {change: func(resolver Resolver) { resign(resolver, file+".sha256sum.asc", stranger(nil)) }, want: ErrSignature, text: file + ".sha256sum.asc: "},
		"the signature of the download signs other bytes":    {change: func(resolver Resolver) { resign(resolver, file+".asc", good([]byte("other"))) }, want: ErrSignature, text: "verification failure"},
		"the signature of a checksum file signs other bytes": {change: func(resolver Resolver) { resign(resolver, file+".sha256sum.asc", good([]byte("other"))) }, want: ErrSignature, text: "verification failure"},
		"a second signature that does not verify": {change: func(resolver Resolver) {
			addAssets(resolver, newTag, map[string][]byte{file + ".sha256.sig": stranger(nil)})
		}, want: ErrSignature, text: file + ".sha256.sig: "},
		"a signature of cosign": {change: func(resolver Resolver) {
			addAssets(resolver, newTag, map[string][]byte{file + ".sig": cosignSignature(t)})
		}, want: ErrSignature, text: file + ".sig: "},
		"a signature of cosign with its certificate and a bundle": {change: func(resolver Resolver) {
			addAssets(resolver, newTag, map[string][]byte{file + ".sig": cosignSignature(t), file + ".pem": nil, file + ".sigstore.json": nil})
		}, want: ErrHostedSignature, text: "not named like an OpenPGP signature"},
		"a Sigstore bundle beside good signatures": {change: func(resolver Resolver) {
			addAssets(resolver, newTag, map[string][]byte{file + ".sha256.sigstore": nil})
		}, want: ErrHostedSignature, text: file + ".sha256.sigstore, which is not named like"},
		"a signature of minisign": {change: func(resolver Resolver) {
			addAssets(resolver, newTag, map[string][]byte{file + ".minisig": nil})
		}, want: ErrHostedSignature, text: file + ".minisig"},
		"an OpenPGP signature named in capitals": {change: func(resolver Resolver) {
			addAssets(resolver, newTag, map[string][]byte{file + ".ASC": good([]byte(file))})
		}, want: ErrHostedSignature, text: file + ".ASC"},
		"a signature for all checksums": {change: func(resolver Resolver) {
			addAssets(resolver, newTag, map[string][]byte{"SHA256SUMS.asc": nil})
		}, want: ErrHostedSignature, text: "SHA256SUMS.asc"},
		"a checksum file without a signature": {change: func(resolver Resolver) {
			remove(resolver, newTag, file+".sha256sum.asc")
			remove(resolver, oldTag, oldFile+".sha256sum.asc")
		}, want: ErrSignature, text: "release v4.3.3 has no OpenPGP signature for " + file + ".sha256sum"},
		"only the download signed": {change: func(resolver Resolver) {
			remove(resolver, newTag, all[:2]...)
			remove(resolver, oldTag, oldFile+".sha256.asc", oldFile+".sha256sum.asc")
		}, want: ErrSignature, text: "release v4.3.3 has no OpenPGP signature for " + file + ".sha256"},
		"a signature for a checksum file that the host lacks": {change: func(resolver Resolver) {
			delete(resolver.Downloads.(recordedDownloads).files, helmAMD64+".sha256sum")
		}, want: ErrHostedSignature, text: "the host has no " + file + ".sha256sum"},
		"a signature of the download that only the old release has": {change: func(resolver Resolver) {
			remove(resolver, newTag, file+".asc")
		}, want: ErrSignature, text: "the release of the old version has " + oldFile + ".asc"},
		"a bundle that only the old release has": {change: func(resolver Resolver) {
			addAssets(resolver, oldTag, map[string][]byte{oldFile + ".sigstore.json": nil})
		}, want: ErrSignature, text: "the release of the old version has " + oldFile + ".sigstore.json"},
		"an old signature named in capitals": {change: func(resolver Resolver) {
			addAssets(resolver, oldTag, map[string][]byte{strings.ToUpper(oldFile) + ".asc": nil})
		}, want: ErrSignature, text: "HELM-V4.3.2"},
		"a good signature on the host as well": {change: func(resolver Resolver) {
			resolver.Downloads.(recordedDownloads).files[helmAMD64+".asc"] = good([]byte(file))
		}, want: ErrHostedSignature, text: "the host has " + helmAMD64 + ".asc, and only signatures in the release are verified"},
		"a signature beside the old download": {change: func(resolver Resolver) {
			resolver.Downloads.(recordedDownloads).files[strings.ReplaceAll(helmAMD64, "4.3.3", "4.3.2")+".asc"] = nil
		}, want: ErrSignature, text: "has no signature beside it"},
		"a signature that cannot be fetched": {change: func(resolver Resolver) {
			delete(resolver.Downloads.(recordedDownloads).files, releaseFiles+file+".sha256.asc")
		}, want: ErrAbsent, text: "download " + file + ".sha256.asc: "},
		"another download under a good signature": {change: func(resolver Resolver) {
			resolver.Downloads.(recordedDownloads).files[helmAMD64] = []byte("other")
			resign(resolver, file+".asc", good([]byte("other")))
		}, want: ErrMismatch, text: "downloads as"},
		"keys for another project only": {change: func(resolver Resolver) {
			resolver.Keys["o/r"] = resolver.Keys["helm/helm"]
			delete(resolver.Keys, "helm/helm")
		}, want: ErrHostedSignature, text: "fixes.keys lists no keys for helm/helm"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			resolver, stale := standInHelm(t, keyringOf(sharedEd25519()), good)
			test.change(resolver)
			resolution, err := resolver.Resolve(t.Context(), "acme/shop", stale)
			if test.text != "" {
				if err == nil || test.want != nil && !errors.Is(err, test.want) || !strings.Contains(err.Error(), test.text) {
					t.Fatalf("resolution = %+v, %v", resolution, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			evidence := resolution.Evidence[0]
			verified := verifiedNames(t, slices.Concat(evidence.Keys, evidence.DownloadKeys), fingerprintOf(sharedEd25519().PrimaryKey))
			if evidence.New != sumOf([]byte(file)) || !slices.Equal(verified, test.verified) {
				t.Fatalf("new sum %s, verified %v", evidence.New, verified)
			}
		})
	}
}

func TestResolveHostedNeedsSignaturesOnceKeysAreListed(t *testing.T) {
	t.Parallel()
	resolver := unsignedHelm(t)
	resolver.OpenPGP, resolver.Keys = OpenPGP{Now: clockAt(verifiedAt)}, map[string]Keyring{"helm/helm": keyringOf(sharedEd25519())}
	if _, err := resolver.Resolve(t.Context(), "acme/shop", helmStale()); !errors.Is(err, ErrSignature) || !strings.Contains(err.Error(), "fixes.keys lists keys for helm/helm, and release v4.3.3 has no OpenPGP signature for") {
		t.Fatalf("err = %v", err)
	}
}

func TestSignaturesOfOtherFilesDoNotCount(t *testing.T) {
	t.Parallel()
	resolver := unsignedHelm(t)
	releases := resolver.Releases.(recordedReleases).releases
	for tag, release := range releases {
		release.Assets = append(release.Assets, github.Asset{Name: "helm-v4.3.3-windows-amd64.zip.asc"}, github.Asset{Name: "helm-v4.3.3-linux-amd64.tar.gz.sbom.json"}, github.Asset{Name: "notes.asc"})
		releases[tag] = release
	}
	if resolution, err := resolver.Resolve(t.Context(), "acme/shop", helmStale()); err != nil || len(resolution.Evidence) != 2 {
		t.Fatalf("resolution = %+v, %v", resolution, err)
	}
}

func TestHostedProposalText(t *testing.T) {
	t.Parallel()
	proposal, _, err := Planner{Files: helmFiles(t), Resolver: unsignedHelm(t), Prefix: "agent/peephole/"}.Plan(t.Context(), grypePull())
	if err != nil {
		t.Fatal(err)
	}
	body := proposal.Body()
	for _, want := range []string{
		"| `Dockerfile` | 29 | [`helm-v4.3.3-linux-amd64.tar.gz`](" + helmAMD64 + ") | `" + helmOldAMD64 + "` | `" + helmNewAMD64 + "` |",
		"- `helm-v4.3.3-linux-amd64.tar.gz` from `get.helm.sh`, the host that the configuration lists for `helm/helm`, matches\n",
		"  - the checksum file [`helm-v4.3.3-linux-amd64.tar.gz.sha256`](" + helmAMD64 + ".sha256) on that host, with no signature beside it\n",
		"  - the [`notes of release v4.3.3`](https://github.com/helm/helm/releases/tag/v4.3.3) of `helm/helm`, which name the address of the file with this sum\n",
		"  - the SHA-256 of the downloaded file\n",
		"\n**No signature covers a download from outside GitHub.** peephole found none in the project's releases or beside the file on its host, so the new checksum rests on two places agreeing: the host, where the checksum file and the download are both from, and the notes of the project's release on GitHub, which everyone who can edit the release can change and which can carry the titles of merged changes.\n",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("body lacks %q:\n%s", want, body)
		}
	}
	message := proposal.Message()
	if want := "Pin the checksums of HELM_VERSION 4.3.3\n\nThe update moved HELM_VERSION from 4.3.2 to 4.3.3 in Dockerfile and left its SHA-256 pins behind. The new ones are the ones that the notes of helm/helm v4.3.3 name for the files on get.helm.sh, which the configuration lists for that repository. No signature was found for them, in the project's releases or beside the files. They match the checksum files on that host and the downloaded files.\n"; message != want {
		t.Errorf("message = %q", message)
	}
	preview := proposal.Preview()
	if !strings.Contains(preview, body) || !strings.Contains(preview, message) || !strings.Contains(preview, "+ADD --checksum=sha256:"+helmNewARM64) {
		t.Errorf("preview = %s", preview)
	}
	for _, text := range []string{body, message} {
		for _, claim := range []string{"erif", "A checksum file is not signed", "GitHub's digest", "Sigstore"} {
			if strings.Contains(text, claim) {
				t.Errorf("hosted text says %q:\n%s", claim, text)
			}
		}
	}

	hostile := proposal
	hostile.Resolutions = []Resolution{{Stale: proposal.Resolutions[0].Stale, Evidence: []Evidence{proposal.Resolutions[0].Evidence[0]}}}
	evidence := &hostile.Resolutions[0].Evidence[0]
	evidence.Host, evidence.Notes, evidence.Download.Tag = "evil`](https://evil.example) @someone\n# heading", "javascript:alert(1)", "v1`](https://evil.example)"
	body = hostile.Body()
	if strings.Contains(body, "javascript:") || !strings.Contains(body, "from `evil'](https://evil.example) @someone # heading`, the host") || !strings.Contains(body, "the `notes of release v1'](https://evil.example)` of `helm/helm`") {
		t.Errorf("hostile body:\n%s", body)
	}
	if message := hostile.Message(); strings.Count(message, "\n") != 3 {
		t.Errorf("hostile message = %q", message)
	}
}

func TestSignedHostedProposalText(t *testing.T) {
	t.Parallel()
	good := func(content []byte) []byte { return sign(sharedEd25519().PrivateKey, content, nil) }
	resolver, stale := standInHelm(t, keyringOf(sharedEd25519()), good)
	resolution, err := resolver.Resolve(t.Context(), "acme/shop", stale)
	if err != nil {
		t.Fatal(err)
	}
	proposal, fingerprint := Proposal{Pull: grypePull(), Resolutions: []Resolution{resolution}}, fingerprintOf(sharedEd25519().PrimaryKey)
	const file = "helm-v4.3.3-linux-amd64.tar.gz"
	body := proposal.Body()
	for _, want := range []string{
		"  - the checksum file [`" + file + ".sha256`](" + helmAMD64 + ".sha256) on that host\n",
		"- release `v4.3.3` of `helm/helm` holds these signatures for `" + file + "` and its checksum files\n",
		"  - OpenPGP signature `" + file + ".sha256.asc` verifies against key `" + fingerprint + "`, which the configuration lists for `helm/helm`\n",
		"  - OpenPGP signature `" + file + ".sha256sum.asc` verifies against key `" + fingerprint + "`",
		"  - OpenPGP signature `" + file + ".asc` verifies against key `" + fingerprint + "`",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("body lacks %q:\n%s", want, body)
		}
	}
	if strings.Contains(body, "o signature") || strings.Contains(body, "not signed") {
		t.Errorf("signed body denies its signatures:\n%s", body)
	}
	if message := proposal.Message(); !strings.Contains(message, "Every OpenPGP signature that the release has for the files and their checksum files verifies against key "+fingerprint+", listed in the configuration too. They match") || strings.Contains(message, "No signature") {
		t.Errorf("message = %q", message)
	}

	second := resolution.Evidence[0]
	second.Keys = []KeySignature{{Fingerprint: "another"}}
	resolution.Evidence = append(resolution.Evidence, second, Evidence{Keys: []KeySignature{{Fingerprint: "on GitHub"}}})
	if fingerprints := hostedFingerprints(resolution); !slices.Equal(fingerprints, []string{"key " + fingerprint, "key another"}) {
		t.Errorf("fingerprints = %v", fingerprints)
	}
}
