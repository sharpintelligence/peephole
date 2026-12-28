package pinfix

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/github"
)

const releaseFiles = "https://x.example/"

var signedDownload = bytes.Repeat([]byte("the content of a download\n"), 10_000)

func sumOf(content []byte) string {
	sum := sha256.Sum256(content)
	return hex.EncodeToString(sum[:])
}

// cosignSignature is the signature of the recorded bundle as cosign writes it
// into a file of its own.
func cosignSignature(t *testing.T) []byte {
	t.Helper()
	var bundle struct {
		MessageSignature struct{ Signature string }
	}
	if err := json.Unmarshal(recorded(t, "grype-0.124.0/"+grypeChecksums+".sigstore.json"), &bundle); err != nil {
		t.Fatal(err)
	}
	return []byte(bundle.MessageSignature.Signature)
}

func addAssets(resolver Resolver, release string, files map[string][]byte) Resolver {
	releases := resolver.Releases.(recordedReleases).releases
	changed := releases[release]
	changed.Assets = slices.Clone(changed.Assets)
	for name, content := range files {
		changed.Assets = append(changed.Assets, github.Asset{Name: name, URL: releaseFiles + name})
		resolver.Downloads.(recordedDownloads).files[releaseFiles+name] = content
	}
	releases[release] = changed
	return resolver
}

// releaseWithDownload is a release whose checksum file is signed with the
// shared key and lists content as the download, with more files beside it.
func releaseWithDownload(content []byte, files map[string][]byte) Resolver {
	resolver := keyedRelease(sharedEd25519(), armoredAsset)
	sums := []byte(sumOf(content) + "  r.tgz\n")
	downloads := resolver.Downloads.(recordedDownloads)
	address := strings.Replace(syntheticDownload, "/v1/", "/v2/", 1)
	downloads.files[sumsAddress], downloads.files[armoredAsset.URL] = sums, armoredSignature(sign(sharedEd25519().PrivateKey, sums, nil))
	downloads.files[address], downloads.digests[address] = content, sumOf(content)
	return addAssets(resolver, "o/r@v2", files)
}

func TestMadeByCosign(t *testing.T) {
	t.Parallel()
	real := cosignSignature(t)
	decoded := must(base64.StdEncoding.DecodeString(string(real)))
	encoded := func(content []byte) []byte { return []byte(base64.StdEncoding.EncodeToString(content)) }
	openPGP := sign(sharedEd25519().PrivateKey, signedSums, nil)
	for name, test := range map[string]struct {
		content []byte
		want    bool
	}{
		"as cosign writes it":              {content: real, want: true},
		"with a line break":                {content: append(slices.Clone(real), '\n'), want: true},
		"nothing":                          {},
		"without base64":                   {content: decoded},
		"cut off":                          {content: encoded(decoded[:len(decoded)-1])},
		"with more behind it":              {content: encoded(append(slices.Clone(decoded), 0))},
		"numbers that are not positive":    {content: encoded([]byte{0x30, 6, 2, 1, 0, 2, 1, 0})},
		"text":                             {content: []byte("no signature")},
		"OpenPGP":                          {content: openPGP},
		"OpenPGP in ASCII armor":           {content: armoredSignature(openPGP)},
		"OpenPGP in base64 without armor":  {content: encoded(openPGP)},
		"OpenPGP that was damaged":         {content: openPGP[:len(openPGP)/2]},
		"OpenPGP armor that was damaged":   {content: armoredSignature(openPGP)[:60]},
		"cosign's behind an armor's start": {content: append([]byte("-----BEGIN PGP SIGNATURE-----\n\n"), real...)},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got := madeByCosign(test.content); got != test.want {
				t.Fatalf("madeByCosign = %v", got)
			}
		})
	}
}

func TestASignatureOfCosignBesideAnOpenPGPSignature(t *testing.T) {
	t.Parallel()
	const release = "anchore/grype@v0.124.0"
	const cosignFile, certificate = grypeChecksums + ".sig", grypeChecksums + ".pem"
	sums, cosigned := recorded(t, "grype-0.124.0/"+grypeChecksums), cosignSignature(t)
	good := func() Resolver { return signedGrype(t, sharedEd25519()) }
	for name, test := range map[string]struct {
		resolver func() Resolver
		files    map[string][]byte
		keys     int
		want     error
		text     string
	}{
		"with its certificate and a bundle that verifies": {resolver: good, files: map[string][]byte{cosignFile: cosigned, certificate: nil}, keys: 1},
		"an OpenPGP signature in its place":               {resolver: good, files: map[string][]byte{cosignFile: sign(sharedEd25519().PrivateKey, sums, nil), certificate: nil}, keys: 2},
		"an OpenPGP signature of another key in its place": {
			resolver: good, files: map[string][]byte{cosignFile: sign(newKey(nil).PrivateKey, sums, nil), certificate: nil}, want: ErrSignature, text: cosignFile + ": ",
		},
		"a damaged OpenPGP signature in its place": {
			resolver: good, files: map[string][]byte{cosignFile: sign(sharedEd25519().PrivateKey, sums, nil)[:40], certificate: nil}, want: ErrSignature, text: cosignFile + ": ",
		},
		"without its certificate": {resolver: good, files: map[string][]byte{cosignFile: cosigned}, want: ErrSignature, text: cosignFile + ": "},
		"under a name that cosign does not use": {
			resolver: good, files: map[string][]byte{grypeChecksums + ".gpg": cosigned, certificate: nil}, want: ErrSignature, text: grypeChecksums + ".gpg: ",
		},
		"a bundle that does not verify": {resolver: func() Resolver {
			resolver := good()
			resolver.Releases = recordedReleases{releases: resolver.Releases.(recordedReleases).releases, branch: "dev"}
			return resolver
		}, files: map[string][]byte{cosignFile: cosigned, certificate: nil}, want: ErrSignature, text: grypeChecksums + ".sigstore.json: "},
		"no bundle": {resolver: func() Resolver {
			resolver := good()
			releases := resolver.Releases.(recordedReleases).releases
			changed := releases[release]
			changed.Assets = slices.DeleteFunc(slices.Clone(changed.Assets), func(asset github.Asset) bool { return strings.HasSuffix(asset.Name, ".sigstore.json") })
			releases[release] = changed
			return resolver
		}, files: map[string][]byte{cosignFile: cosigned, certificate: nil}, want: ErrUnverifiable, text: certificate},
		"no OpenPGP signature": {resolver: func() Resolver {
			resolver := grypeResolver(t)
			resolver.OpenPGP, resolver.Keys = good().OpenPGP, good().Keys
			return resolver
		}, files: map[string][]byte{cosignFile: cosigned, certificate: nil}, want: ErrSignature, text: "has no OpenPGP signature for " + grypeChecksums},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			proposal, _, err := Planner{Files: grypeFiles(t), Resolver: addAssets(test.resolver(), release, test.files), Prefix: "agent/peephole/"}.Plan(t.Context(), grypePull())
			if test.want != nil {
				if !errors.Is(err, test.want) || !strings.Contains(err.Error(), test.text) {
					t.Fatalf("err = %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if evidence := proposal.Resolutions[0].Evidence[0]; evidence.Signer == nil || len(evidence.Keys) != test.keys {
				t.Fatalf("evidence = %+v", evidence)
			}
		})
	}
}

func TestResolveASignedDownload(t *testing.T) {
	t.Parallel()
	good := sign(sharedEd25519().PrivateKey, signedDownload, nil)
	stranger := sign(newKey(nil).PrivateKey, signedDownload, nil)
	for name, test := range map[string]struct {
		files    map[string][]byte
		unlisted bool
		verified []string
		text     string
	}{
		"no signature":                       {},
		"one signature":                      {files: map[string][]byte{"r.tgz.asc": armoredSignature(good)}, verified: []string{"r.tgz.asc"}},
		"three signatures":                   {files: map[string][]byte{"r.tgz.asc": armoredSignature(good), "r.tgz.sig": good, "r.tgz.gpg": good}, verified: []string{"r.tgz.sig", "r.tgz.asc", "r.tgz.gpg"}},
		"a signature of another file":        {files: map[string][]byte{"other.tgz.asc": stranger}},
		"a signature of another kind":        {files: map[string][]byte{"r.tgz.minisig": nil}},
		"a bundle that is not read":          {files: map[string][]byte{"r.tgz.sigstore.json": []byte("no bundle")}},
		"a key that is not listed":           {files: map[string][]byte{"r.tgz.asc": stranger}, text: "r.tgz.asc: "},
		"one that verifies and one that not": {files: map[string][]byte{"r.tgz.sig": good, "r.tgz.asc": stranger}, text: "r.tgz.asc: "},
		"a signature over other bytes":       {files: map[string][]byte{"r.tgz.asc": sign(sharedEd25519().PrivateKey, signedSums, nil)}, text: "verification failure"},
		"one over other bytes beside a good one": {
			files: map[string][]byte{"r.tgz.sig": good, "r.tgz.asc": sign(sharedEd25519().PrivateKey, signedSums, nil)}, text: "r.tgz.asc: ",
		},
		"a signature of cosign alone": {files: map[string][]byte{"r.tgz.sig": cosignSignature(t), "r.tgz.pem": nil}, text: "r.tgz.sig: "},
		"no keys for the project":     {files: map[string][]byte{"r.tgz.asc": stranger}, unlisted: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			resolver := releaseWithDownload(signedDownload, test.files)
			if test.unlisted {
				resolver.Keys = nil
				resolver.Releases.(recordedReleases).releases["o/r@v2"] = github.Release{Tag: "v2", Assets: []github.Asset{syntheticFile, syntheticSums, {Name: "r.tgz.asc", URL: releaseFiles + "r.tgz.asc"}}}
			}
			resolution, err := resolver.Resolve(t.Context(), "acme/shop", syntheticStale(syntheticDownload))
			if test.text != "" {
				if !errors.Is(err, ErrSignature) || Transient(err) || !strings.Contains(err.Error(), test.text) {
					t.Fatalf("resolution = %+v, %v", resolution, err)
				}
				return
			}
			if err != nil || resolution.Sums()[2] != sumOf(signedDownload) {
				t.Fatalf("resolution = %+v, %v", resolution, err)
			}
			var verified []string
			for _, key := range resolution.Evidence[0].DownloadKeys {
				verified = append(verified, key.Asset.Name)
				if key.Fingerprint != fingerprintOf(sharedEd25519().PrimaryKey) {
					t.Errorf("fingerprint = %s", key.Fingerprint)
				}
			}
			if !slices.Equal(verified, test.verified) {
				t.Errorf("verified %v", verified)
			}
		})
	}
}

func TestASignatureOfTheDownloadIsNotWaitedFor(t *testing.T) {
	t.Parallel()
	resolver := addAssets(releaseWithDownload(signedDownload, nil), "o/r@v1", map[string][]byte{"r.tgz.asc": nil})
	releases := resolver.Releases.(recordedReleases).releases
	young, published := releases["o/r@v2"], time.Now()
	young.PublishedAt = &published
	releases["o/r@v2"] = young
	resolver.Now = func() time.Time { return published.Add(time.Minute) }
	resolution, err := resolver.Resolve(t.Context(), "acme/shop", syntheticStale(syntheticDownload))
	if err != nil || len(resolution.Evidence[0].DownloadKeys) != 0 {
		t.Fatalf("resolution = %+v, %v", resolution, err)
	}
}

func TestASignedDownloadMustStillHaveTheSumOfTheChecksumFile(t *testing.T) {
	t.Parallel()
	resolver := releaseWithDownload(signedDownload, map[string][]byte{"r.tgz.asc": sign(sharedEd25519().PrivateKey, signedSums, nil)})
	resolver.Downloads.(recordedDownloads).files[strings.Replace(syntheticDownload, "/v1/", "/v2/", 1)] = signedSums
	if _, err := resolver.Resolve(t.Context(), "acme/shop", syntheticStale(syntheticDownload)); !errors.Is(err, ErrMismatch) {
		t.Fatalf("err = %v", err)
	}
}

// brokenStream ends every stream with err after the first bytes.
type brokenStream struct {
	Downloads
	err error
}

func (b brokenStream) Stream(_ context.Context, _ string, _ int64, to io.Writer) error {
	if _, err := to.Write(signedDownload[:100]); err != nil {
		return err
	}
	return b.err
}

func TestASignedDownloadThatBreaksOffIsNoRefusal(t *testing.T) {
	t.Parallel()
	resolver := releaseWithDownload(signedDownload, map[string][]byte{"r.tgz.asc": sign(sharedEd25519().PrivateKey, signedDownload, nil)})
	for name, failure := range map[string]error{"cut off": io.ErrUnexpectedEOF, "answered 502": &DownloadStatusError{Status: http.StatusBadGateway}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			broken := resolver
			broken.Downloads = brokenStream{Downloads: resolver.Downloads, err: failure}
			if _, err := broken.Resolve(t.Context(), "acme/shop", syntheticStale(syntheticDownload)); !Transient(err) || errors.Is(err, ErrSignature) {
				t.Fatalf("err = %v", err)
			}
		})
	}
	missing := releaseWithDownload(signedDownload, map[string][]byte{"r.tgz.asc": nil})
	delete(missing.Downloads.(recordedDownloads).files, releaseFiles+"r.tgz.asc")
	if _, err := missing.Resolve(t.Context(), "acme/shop", syntheticStale(syntheticDownload)); !errors.Is(err, ErrAbsent) {
		t.Fatalf("a signature that is not there: %v", err)
	}
}

// TestADownloadSignedWithCosignAndOpenPGP takes the checksum file of grype for
// a download, because its bundle is recorded.
func TestADownloadSignedWithCosignAndOpenPGP(t *testing.T) {
	t.Parallel()
	content := recorded(t, "grype-0.124.0/"+grypeChecksums)
	files := func() map[string][]byte {
		return map[string][]byte{
			"r.tgz.asc": sign(sharedEd25519().PrivateKey, content, nil), "r.tgz.sig": cosignSignature(t), "r.tgz.pem": nil,
			"r.tgz.sigstore.json": recorded(t, "grype-0.124.0/"+grypeChecksums+".sigstore.json"),
		}
	}
	for name, test := range map[string]struct {
		content []byte
		change  func(files map[string][]byte)
		branch  string
		want    error
		text    string
	}{
		"the bundle verifies":        {content: content, branch: "main"},
		"the bundle does not verify": {content: content, branch: "dev", want: ErrSignature, text: "r.tgz.sigstore.json: "},
		"the bundle is not there":    {content: content, branch: "main", change: func(files map[string][]byte) { delete(files, "r.tgz.sigstore.json") }, want: ErrSignature, text: "r.tgz.sig: "},
		"there is no certificate":    {content: content, branch: "main", change: func(files map[string][]byte) { delete(files, "r.tgz.pem") }, want: ErrSignature, text: "r.tgz.sig: "},
		"the bundle signs other bytes": {
			content: signedSums, branch: "main", change: func(files map[string][]byte) { delete(files, "r.tgz.asc") }, want: ErrSignature, text: "r.tgz.sigstore.json: ",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			beside := files()
			if test.change != nil {
				test.change(beside)
			}
			resolver := releaseWithDownload(test.content, beside)
			releases := resolver.Releases.(recordedReleases).releases
			releases["anchore/grype@v0.124.0"] = github.Release{Tag: "v0.124.0", Assets: releases["o/r@v2"].Assets}
			releases["anchore/grype@v1"] = releases["o/r@v1"]
			resolver.Releases = recordedReleases{releases: releases, branch: test.branch}
			resolver.Keys["anchore/grype"], resolver.Signatures = resolver.Keys["o/r"], Sigstore{Trust: recordedTrust(t)}
			stale := syntheticStale("https://github.com/anchore/grype/releases/download/v1/r.tgz")
			stale.Pins[0].URL = "https://github.com/anchore/grype/releases/download/v0.124.0/r.tgz"
			downloads := resolver.Downloads.(recordedDownloads)
			downloads.files[stale.Pins[0].URL], downloads.digests[stale.Pins[0].URL] = test.content, sumOf(test.content)
			resolution, err := resolver.Resolve(t.Context(), "acme/shop", stale)
			if test.want != nil {
				if !errors.Is(err, test.want) || !strings.Contains(err.Error(), test.text) {
					t.Fatalf("err = %v", err)
				}
				return
			}
			if err != nil || len(resolution.Evidence[0].DownloadKeys) != 1 {
				t.Fatalf("resolution = %+v, %v", resolution, err)
			}
		})
	}
}

func TestTheSignatureOfTheOldChecksumFileIsNotVerified(t *testing.T) {
	t.Parallel()
	resolver := keyedRelease(sharedEd25519(), armoredAsset)
	resolver.Releases.(recordedReleases).releases["o/r@v1"] = github.Release{Tag: "v1", Assets: []github.Asset{{Name: "r.tgz"}}}
	old := []byte(oldAMD64 + "  r.tgz\n")
	addAssets(resolver, "o/r@v1", map[string][]byte{"checksums.txt": old, "checksums.txt.asc": sign(newKey(nil).PrivateKey, old, nil)})
	if resolution, err := resolver.Resolve(t.Context(), "acme/shop", syntheticStale(syntheticDownload)); err != nil || resolution.Sums()[2] != newAMD64 {
		t.Fatalf("resolution = %+v, %v", resolution, err)
	}
}

func TestStreamedCheck(t *testing.T) {
	t.Parallel()
	refused := errors.New("refused")
	first := newStreamedCheck(func(io.Reader) (string, error) { return "", refused })
	if err := first.start(); !errors.Is(err, refused) {
		t.Errorf("a check that fails before it reads: %v", err)
	}
	if err := newStreamedCheck(func(io.Reader) (string, error) { return "key", nil }).start(); !errors.Is(err, errUnread) {
		t.Errorf("a check that reads nothing: %v", err)
	}
	early := newStreamedCheck(func(file io.Reader) (string, error) {
		_, err := io.ReadFull(file, make([]byte, 3))
		return "", errors.Join(err, refused)
	})
	if err := early.start(); err != nil {
		t.Fatal(err)
	}
	if copied, err := io.Copy(early, strings.NewReader("four")); copied != 0 || !errors.Is(err, refused) {
		t.Errorf("a check that fails in the middle: %d, %v", copied, err)
	}
	var stopped error
	abandoned := newStreamedCheck(func(file io.Reader) (string, error) {
		_, stopped = io.ReadAll(file)
		return "", stopped
	})
	if err := abandoned.start(); err != nil {
		t.Fatal(err)
	}
	if abandoned.stop(); !errors.Is(stopped, io.ErrClosedPipe) {
		t.Errorf("a check that is given up: %v", stopped)
	}
	defer func() {
		if caught := recover(); caught != "invented" {
			t.Errorf("a panic in a check: %v", caught)
		}
	}()
	_ = newStreamedCheck(func(io.Reader) (string, error) { panic("invented") }).start()
}

func TestProposalTextNamesTheKeyOfTheDownload(t *testing.T) {
	t.Parallel()
	resolver := releaseWithDownload(signedDownload, map[string][]byte{"r.tgz.asc": sign(sharedEd25519().PrivateKey, signedDownload, nil)})
	resolution, err := resolver.Resolve(t.Context(), "acme/shop", syntheticStale(syntheticDownload))
	if err != nil {
		t.Fatal(err)
	}
	want := "  - the SHA-256 of the downloaded file, and its OpenPGP signature `r.tgz.asc` verifies against key `" + fingerprintOf(sharedEd25519().PrimaryKey) + "`, which the configuration lists for `o/r`\n"
	if body := (Proposal{Pull: grypePull(), Resolutions: []Resolution{resolution}}).Body(); !strings.Contains(body, want) {
		t.Fatalf("body lacks %q:\n%s", want, body)
	}
}
