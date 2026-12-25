package pinfix

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/ProtonMail/go-crypto/openpgp"

	"github.com/sharpintelligence/peephole/internal/github"
)

const (
	syntheticDownload = "https://github.com/o/r/releases/download/v1/r.tgz"
	sumsAddress       = "https://x.example/sums"
)

var (
	syntheticFile = github.Asset{Name: "r.tgz"}
	syntheticSums = github.Asset{Name: "checksums.txt", URL: sumsAddress}
	armoredAsset  = github.Asset{Name: "checksums.txt.asc", URL: sumsAddress + ".asc"}
	binaryAsset   = github.Asset{Name: "checksums.txt.sig", URL: sumsAddress + ".sig"}
)

func keyedRelease(signer *openpgp.Entity, assets ...github.Asset) Resolver {
	resolver := syntheticRelease(append([]github.Asset{syntheticFile, syntheticSums}, assets...)...)
	resolver.OpenPGP, resolver.Keys = OpenPGP{Now: clockAt(verifiedAt)}, map[string]Keyring{"o/r": keyringOf(sharedEd25519())}
	signature := sign(signer.PrivateKey, signedSums, nil)
	files := resolver.Downloads.(recordedDownloads).files
	files[armoredAsset.URL], files[binaryAsset.URL] = armoredSignature(signature), signature
	return resolver
}

func oldRelease(resolver Resolver, assets ...github.Asset) Resolver {
	resolver.Releases.(recordedReleases).releases["o/r@v1"] = github.Release{Tag: "v1", Assets: append([]github.Asset{{Name: "r.tgz", Digest: "sha256:" + oldAMD64}, {Name: "checksums.txt"}}, assets...)}
	return resolver
}

func TestResolveAChecksumFileSignedWithListedKeys(t *testing.T) {
	t.Parallel()
	fingerprint := fingerprintOf(sharedEd25519().PrimaryKey)
	for name, test := range map[string]struct {
		resolver func() Resolver
		download string
		want     []KeySignature
	}{
		"one signature": {
			resolver: func() Resolver { return keyedRelease(sharedEd25519(), armoredAsset) },
			want:     []KeySignature{{Asset: armoredAsset, Fingerprint: fingerprint}},
		},
		"two signatures": {
			resolver: func() Resolver { return keyedRelease(sharedEd25519(), armoredAsset, binaryAsset) },
			want:     []KeySignature{{Asset: binaryAsset, Fingerprint: fingerprint}, {Asset: armoredAsset, Fingerprint: fingerprint}},
		},
		"a repository written in other letters": {
			resolver: func() Resolver {
				resolver := keyedRelease(sharedEd25519(), armoredAsset)
				releases := resolver.Releases.(recordedReleases).releases
				releases["O/R@v1"], releases["O/R@v2"] = releases["o/r@v1"], releases["o/r@v2"]
				resolver.Downloads.(recordedDownloads).digests["https://github.com/O/R/releases/download/v2/r.tgz"] = newAMD64
				return resolver
			},
			download: "https://github.com/O/R/releases/download/v1/r.tgz",
			want:     []KeySignature{{Asset: armoredAsset, Fingerprint: fingerprint}},
		},
		"an old release that was signed as well": {
			resolver: func() Resolver { return oldRelease(keyedRelease(sharedEd25519(), armoredAsset), armoredAsset) },
			want:     []KeySignature{{Asset: armoredAsset, Fingerprint: fingerprint}},
		},
		"an old release with a Sigstore bundle": {
			resolver: func() Resolver {
				return oldRelease(keyedRelease(sharedEd25519(), armoredAsset), github.Asset{Name: "checksums.txt.sigstore.json"})
			},
			want: []KeySignature{{Asset: armoredAsset, Fingerprint: fingerprint}},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			stale := syntheticStale(syntheticDownload)
			if test.download != "" {
				stale.Pins[0].Previous, stale.Pins[0].URL = test.download, strings.Replace(test.download, "/v1/", "/v2/", 1)
			}
			resolution, err := test.resolver().Resolve(t.Context(), "acme/shop", stale)
			if err != nil || len(resolution.Evidence) != 1 || resolution.Evidence[0].Signer != nil || resolution.Sums()[2] != newAMD64 || !reflect.DeepEqual(resolution.Evidence[0].Keys, test.want) {
				t.Fatalf("resolution = %+v, %v", resolution, err)
			}
		})
	}
}

func TestResolveRefusesOpenPGPSignatures(t *testing.T) {
	t.Parallel()
	without := func(resolver Resolver) Resolver {
		resolver.Keys = nil
		return resolver
	}
	for name, test := range map[string]struct {
		resolver func() Resolver
		want     error
		text     string
	}{
		"no keys": {func() Resolver { return without(keyedRelease(sharedEd25519(), armoredAsset)) }, ErrUnverifiable, "checksums.txt.asc, and fixes.keys lists no keys for o/r"},
		"keys for another repository": {func() Resolver {
			resolver := keyedRelease(sharedEd25519(), armoredAsset)
			resolver.Keys = map[string]Keyring{"o/other": resolver.Keys["o/r"], "someone/r": resolver.Keys["o/r"]}
			return resolver
		}, ErrUnverifiable, "lists no keys for o/r"},
		"a key that is not listed": {func() Resolver { return keyedRelease(newKey(nil), armoredAsset) }, ErrSignature, "checksums.txt.asc: "},
		"a signature for another file": {func() Resolver {
			resolver := keyedRelease(sharedEd25519(), armoredAsset)
			resolver.Downloads.(recordedDownloads).files[armoredAsset.URL] = armoredSignature(sign(sharedEd25519().PrivateKey, []byte(newARM64+"  r.tgz\n"), nil))
			return resolver
		}, ErrSignature, "verification failure"},
		"one good signature and one bad": {func() Resolver {
			resolver := keyedRelease(sharedEd25519(), armoredAsset, binaryAsset)
			resolver.Downloads.(recordedDownloads).files[armoredAsset.URL] = armoredSignature(sign(newKey(nil).PrivateKey, signedSums, nil))
			return resolver
		}, ErrSignature, "checksums.txt.asc: "},
		"a signature of cosign": {func() Resolver {
			resolver := keyedRelease(sharedEd25519(), binaryAsset)
			resolver.Downloads.(recordedDownloads).files[binaryAsset.URL] = []byte("MEUCIQDpfFNKiCTwRBDoBjkJOW4jPFdUuVh5YV1FXPSvSCXcMAIgWb5ZxSoqbRDcKIQ5GLkdCeFoOjKnzlU+1FoMtDfTKO8=\n")
			return resolver
		}, ErrSignature, "checksums.txt.sig: "},
		"a signature of cosign with its certificate": {func() Resolver {
			return keyedRelease(sharedEd25519(), binaryAsset, github.Asset{Name: "checksums.txt.pem"})
		}, ErrUnverifiable, "checksums.txt.pem"},
		"a signature of minisign beside a good one": {func() Resolver {
			return keyedRelease(sharedEd25519(), armoredAsset, github.Asset{Name: "checksums.txt.minisig"})
		}, ErrUnverifiable, "checksums.txt.minisig"},
		"keys and no signature":                    {func() Resolver { return keyedRelease(sharedEd25519()) }, ErrSignature, "fixes.keys lists keys for o/r, and release v2 has no signature for checksums.txt"},
		"an old signature and none now":            {func() Resolver { return oldRelease(without(keyedRelease(sharedEd25519())), armoredAsset) }, ErrSignature, "the release of the old version v1 has checksums.txt.asc"},
		"an old signature and none now, with keys": {func() Resolver { return oldRelease(keyedRelease(sharedEd25519()), armoredAsset) }, ErrSignature, "has no signature for checksums.txt"},
		"an old signature that cannot be verified and none now": {func() Resolver {
			return oldRelease(without(keyedRelease(sharedEd25519())), github.Asset{Name: "checksums.txt.minisig"})
		}, ErrSignature, "the release of the old version v1 cannot be compared"},
		"a signature that cannot be fetched": {func() Resolver {
			resolver := keyedRelease(sharedEd25519(), armoredAsset)
			downloads := resolver.Downloads.(recordedDownloads)
			downloads.broken = map[string]bool{armoredAsset.URL: true}
			resolver.Downloads = downloads
			return resolver
		}, nil, "download checksums.txt.asc: " + armoredAsset.URL + " answered 500"},
		"a signature that is not there": {func() Resolver {
			resolver := keyedRelease(sharedEd25519(), armoredAsset)
			delete(resolver.Downloads.(recordedDownloads).files, armoredAsset.URL)
			return resolver
		}, ErrAbsent, "download checksums.txt.asc"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			resolution, err := test.resolver().Resolve(t.Context(), "acme/shop", syntheticStale(syntheticDownload))
			if err == nil || test.want != nil && !errors.Is(err, test.want) || test.want == nil && errors.Is(err, ErrSignature) || !strings.Contains(err.Error(), test.text) {
				t.Fatalf("resolution = %+v, %v", resolution, err)
			}
		})
	}
}

func signedGrype(t *testing.T, signer *openpgp.Entity) Resolver {
	t.Helper()
	resolver := grypeResolver(t)
	resolver.OpenPGP, resolver.Keys = OpenPGP{Now: clockAt(verifiedAt)}, map[string]Keyring{"anchore/grype": keyringOf(sharedEd25519())}
	signature := github.Asset{Name: grypeChecksums + ".asc", URL: "https://github.com/anchore/grype/releases/download/v0.124.0/" + grypeChecksums + ".asc"}
	releases := resolver.Releases.(recordedReleases).releases
	release := releases["anchore/grype@v0.124.0"]
	release.Assets = append(release.Assets, signature)
	releases["anchore/grype@v0.124.0"] = release
	resolver.Downloads.(recordedDownloads).files[signature.URL] = armoredSignature(sign(signer.PrivateKey, recorded(t, "grype-0.124.0/"+grypeChecksums), nil))
	return resolver
}

func TestASigstoreBundleBesideAnOpenPGPSignature(t *testing.T) {
	t.Parallel()
	plan := func(resolver Resolver) ([]Evidence, error) {
		proposal, _, err := Planner{Files: grypeFiles(t), Resolver: resolver, Prefix: "agent/peephole/"}.Plan(t.Context(), grypePull())
		if err != nil {
			return nil, err
		}
		return proposal.Resolutions[0].Evidence, nil
	}
	evidence, err := plan(signedGrype(t, sharedEd25519()))
	if err != nil || evidence[0].Signer == nil || len(evidence[0].Keys) != 1 || evidence[0].Keys[0].Fingerprint != fingerprintOf(sharedEd25519().PrimaryKey) {
		t.Fatalf("with keys and both signatures: %+v, %v", evidence, err)
	}
	if _, err := plan(signedGrype(t, newKey(nil))); !errors.Is(err, ErrSignature) || !strings.Contains(err.Error(), grypeChecksums+".asc: ") {
		t.Fatalf("with keys, a bundle that verifies and an OpenPGP signature that does not: %v", err)
	}
	unlisted := signedGrype(t, newKey(nil))
	unlisted.Keys = nil
	if evidence, err := plan(unlisted); err != nil || evidence[0].Signer == nil || len(evidence[0].Keys) != 0 {
		t.Fatalf("without keys the bundle decides, as before: %+v, %v", evidence, err)
	}
	bundleOnly := grypeResolver(t)
	bundleOnly.Keys = signedGrype(t, sharedEd25519()).Keys
	if evidence, err := plan(bundleOnly); err != nil || evidence[0].Signer == nil || len(evidence[0].Keys) != 0 {
		t.Fatalf("with keys and a project that only ever published a bundle: %+v, %v", evidence, err)
	}
	old := func(change func([]github.Asset) []github.Asset) Resolver {
		resolver := grypeResolver(t)
		resolver.Keys = signedGrype(t, sharedEd25519()).Keys
		releases := resolver.Releases.(recordedReleases).releases
		release := releases["anchore/grype@v0.122.1"]
		release.Assets = change(release.Assets)
		releases["anchore/grype@v0.122.1"] = release
		return resolver
	}
	dropped := old(func(assets []github.Asset) []github.Asset {
		return append(assets, github.Asset{Name: "grype_0.122.1_checksums.txt.asc"})
	})
	if _, err := plan(dropped); !errors.Is(err, ErrSignature) || !strings.Contains(err.Error(), "the checksum file has no OpenPGP signature, and the release of the old version v0.122.1 has grype_0.122.1_checksums.txt.asc") {
		t.Fatalf("with keys, a bundle, and an OpenPGP signature that only the old release has: %v", err)
	}
	dropped.Keys = nil
	if _, err := plan(dropped); err != nil {
		t.Fatalf("without keys the bundle decides, as before: %v", err)
	}
	incomparable := old(func(assets []github.Asset) []github.Asset {
		return append(assets, github.Asset{Name: "SHA256SUMS"})
	})
	if _, err := plan(incomparable); !errors.Is(err, ErrSignature) || !strings.Contains(err.Error(), "the release of the old version v0.122.1 cannot be compared") {
		t.Fatalf("with keys and an old release with two checksum files: %v", err)
	}
}

func TestKeysDoNotReachADownloadOutsideGitHub(t *testing.T) {
	t.Parallel()
	resolver := helmResolver(t, helmReleases(t))
	resolver.OpenPGP, resolver.Keys = OpenPGP{Now: clockAt(verifiedAt)}, map[string]Keyring{"helm/helm": keyringOf(sharedEd25519())}
	if proposal, _, err := (Planner{Files: helmFiles(t), Resolver: resolver}).Plan(t.Context(), grypePull()); !errors.Is(err, ErrHostedSignature) {
		t.Fatalf("planned %+v, %v", proposal.Changes, err)
	}
}

func TestProposalTextNamesTheKey(t *testing.T) {
	t.Parallel()
	proposal, _, err := Planner{Files: grypeFiles(t), Resolver: signedGrype(t, sharedEd25519()), Prefix: "agent/peephole/"}.Plan(t.Context(), grypePull())
	if err != nil {
		t.Fatal(err)
	}
	fingerprint := fingerprintOf(sharedEd25519().PrimaryKey)
	body, message := proposal.Body(), proposal.Message()
	if want := "](https://github.com/anchore/grype/releases/download/v0.124.0/" + grypeChecksums + "), its OpenPGP signature `" + grypeChecksums + ".asc` verifies against key `" + fingerprint + "`, which the configuration lists for `anchore/grype`, and its Sigstore bundle verifies against `https://github.com/anchore/grype/.github/workflows/release.yaml@refs/heads/main`\n"; !strings.Contains(body, want) {
		t.Errorf("body lacks %q:\n%s", want, body)
	}
	if want := ", whose OpenPGP signature " + grypeChecksums + ".asc verifies against key " + fingerprint + ", which the configuration lists for anchore/grype and whose Sigstore bundle verifies against https://github.com/anchore/grype/.github/workflows/release.yaml@refs/heads/main, and match the downloaded files.\n"; !strings.Contains(message, want) {
		t.Errorf("message = %q", message)
	}

	keyed := proposal
	keyed.Resolutions = []Resolution{{Stale: proposal.Resolutions[0].Stale, Evidence: []Evidence{proposal.Resolutions[0].Evidence[0]}}}
	evidence := &keyed.Resolutions[0].Evidence[0]
	evidence.Signer = nil
	evidence.Keys = []KeySignature{{Asset: github.Asset{Name: "sums.asc`](https://evil.example) @someone\n# heading"}, Fingerprint: fingerprint}}
	body, message = keyed.Body(), keyed.Message()
	if !strings.Contains(body, "its OpenPGP signature `sums.asc'](https://evil.example) @someone # heading` verifies against key `"+fingerprint+"`") || strings.Contains(body, "not signed") || strings.Contains(body, "Sigstore") {
		t.Errorf("keyed body:\n%s", body)
	}
	if strings.Count(message, "\n") != 3 || strings.Contains(message, "not signed") || strings.Contains(message, "Sigstore") {
		t.Errorf("keyed message = %q", message)
	}
}
