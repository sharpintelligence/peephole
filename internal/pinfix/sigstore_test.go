package pinfix

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/sigstore/sigstore-go/pkg/root"
)

const (
	grypeRepository = "anchore/grype"
	grypeTag        = "v0.124.0"
	grypeChecksums  = "grype_0.124.0_checksums.txt"
)

func recorded(t *testing.T, name string) []byte {
	t.Helper()
	content, err := os.ReadFile(filepath.Clean(filepath.Join("testdata", name)))
	if err != nil {
		t.Fatal(err)
	}
	return content
}

func recordedTrust(t *testing.T) func() (root.TrustedMaterial, error) {
	t.Helper()
	material, err := root.NewTrustedRootFromJSON(recorded(t, "trusted_root.json"))
	if err != nil {
		t.Fatal(err)
	}
	return func() (root.TrustedMaterial, error) { return material, nil }
}

func TestSigstoreVerifiesTheReleaseWorkflowOfTheSameRepository(t *testing.T) {
	t.Parallel()
	file, signature := recorded(t, "grype-0.124.0/"+grypeChecksums), recorded(t, "grype-0.124.0/"+grypeChecksums+".sigstore.json")
	signer, err := Sigstore{Trust: recordedTrust(t)}.Verify(file, signature, grypeRepository, grypeTag, "main")
	if err != nil {
		t.Fatal(err)
	}
	byDigest, err := Sigstore{Trust: recordedTrust(t)}.VerifyDigest(sumOf(file), signature, grypeRepository, grypeTag, "main")
	if err != nil || byDigest != signer {
		t.Fatalf("by its digest: %+v, %v", byDigest, err)
	}
	if signer.Ref != "refs/heads/main" || signer.Workflow != "https://github.com/anchore/grype/.github/workflows/release.yaml@refs/heads/main" {
		t.Fatalf("signer = %+v", signer)
	}
}

func TestSigstoreRefuses(t *testing.T) {
	t.Parallel()
	file, signature := recorded(t, "grype-0.124.0/"+grypeChecksums), recorded(t, "grype-0.124.0/"+grypeChecksums+".sigstore.json")
	tampered := append([]byte("0000000000000000000000000000000000000000000000000000000000000000  extra\n"), file...)
	broken := func() (root.TrustedMaterial, error) { return nil, errors.New("offline") }
	for name, test := range map[string]struct {
		file, signature []byte
		repository, tag string
		branch          string
		trust           func() (root.TrustedMaterial, error)
	}{
		"another repository":  {file, signature, "anchore/syft", grypeTag, "main", recordedTrust(t)},
		"another branch":      {file, signature, grypeRepository, grypeTag, "release", recordedTrust(t)},
		"a changed file":      {tampered, signature, grypeRepository, grypeTag, "main", recordedTrust(t)},
		"a malformed bundle":  {file, []byte(`{"mediaType":"nonsense"}`), grypeRepository, grypeTag, "main", recordedTrust(t)},
		"no trust root":       {file, signature, grypeRepository, grypeTag, "main", broken},
		"a pattern-like name": {file, signature, "anchore/gr.pe", grypeTag, "main", recordedTrust(t)},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if _, err := (Sigstore{Trust: test.trust}).Verify(test.file, test.signature, test.repository, test.tag, test.branch); !errors.Is(err, ErrSignature) {
				t.Fatalf("err = %v", err)
			}
			if _, err := (Sigstore{Trust: test.trust}).VerifyDigest(sumOf(test.file), test.signature, test.repository, test.tag, test.branch); !errors.Is(err, ErrSignature) {
				t.Fatalf("by its digest: %v", err)
			}
		})
	}
}

func TestSigstoreRefusesADigestThatIsNotHex(t *testing.T) {
	t.Parallel()
	if _, err := (Sigstore{Trust: recordedTrust(t)}).VerifyDigest("no hex", nil, grypeRepository, grypeTag, "main"); !errors.Is(err, ErrSignature) {
		t.Fatalf("err = %v", err)
	}
}

func TestCachedTrustKeepsTheRootForADay(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	fetched := 0
	failing := true
	material := &root.TrustedRoot{}
	trust := CachedTrust(func() (root.TrustedMaterial, error) {
		fetched++
		if failing {
			return nil, errors.New("offline")
		}
		return material, nil
	}, func() time.Time { return now })
	if _, err := trust(); err == nil {
		t.Fatal("a failed fetch gave a root")
	}
	failing = false
	for range 2 {
		if got, err := trust(); err != nil || got != material {
			t.Fatalf("trust() = %v, %v", got, err)
		}
	}
	now = now.Add(rootLifetime)
	if _, err := trust(); err != nil || fetched != 3 {
		t.Fatalf("fetched %d times, err %v", fetched, err)
	}
}
