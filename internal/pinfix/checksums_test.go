package pinfix

import (
	"errors"
	"slices"
	"testing"

	"github.com/sharpintelligence/peephole/internal/github"
)

func TestParseDownload(t *testing.T) {
	t.Parallel()
	for address, want := range map[string]Download{
		grypeAMD64: {Repository: "anchore/grype", Tag: "v0.124.0", Asset: "grype_0.124.0_linux_amd64.tar.gz"},
		"https://github.com/kubernetes-sigs/kustomize/releases/download/kustomize%2Fv5.8.3/kustomize_v5.8.3_linux_amd64.tar.gz": {
			Repository: "kubernetes-sigs/kustomize", Tag: "kustomize/v5.8.3", Asset: "kustomize_v5.8.3_linux_amd64.tar.gz",
		},
		"https://github.com/kubernetes-sigs/kustomize/releases/download/kustomize/v5.8.3/kustomize_v5.8.3_linux_amd64.tar.gz": {
			Repository: "kubernetes-sigs/kustomize", Tag: "kustomize/v5.8.3", Asset: "kustomize_v5.8.3_linux_amd64.tar.gz",
		},
	} {
		if got, err := ParseDownload(address); err != nil || got != want {
			t.Errorf("ParseDownload(%q) = %+v, %v", address, got, err)
		}
	}
	for _, address := range []string{
		"http://github.com/o/r/releases/download/v1/a.tgz",
		"https://get.helm.sh/helm-v4.3.3-linux-amd64.tar.gz",
		"https://github.com/o/r/archive/v1.tar.gz",
		"https://github.com/o/r/releases/download/v1/a.tgz?x=1",
		"https://github.com/o/r/releases/download/v1/a.tgz#x",
		"https://user@github.com/o/r/releases/download/v1/a.tgz",
		"https://github.com/o/r/releases/download/a.tgz",
		"https://github.com/o/r/releases/download/v1/",
		"https://github.com/o/r/releases/download/a//v1/a.tgz",
		"https://github.com/o/r/releases/download/./v1/a.tgz",
		"https://github.com/o/r/releases/download/../../../../x/y/releases/download/v1/a.tgz",
		"https://github.com/o/r/releases/download/%2E%2E/v1/a.tgz",
		"https://github.com/o/r/releases/download//a.tgz",
		"https://github.com/-o/r/releases/download/v1/a.tgz",
		"https://github.com/o/r/releases/download/v1/%zz",
		"https://github.com/o/r/releases/latest/v1/a.tgz",
		"::",
	} {
		if got, err := ParseDownload(address); err == nil {
			t.Errorf("ParseDownload(%q) = %+v", address, got)
		}
	}
}

func assets(names ...string) []github.Asset {
	var list []github.Asset
	for _, name := range names {
		list = append(list, github.Asset{Name: name, URL: "https://github.com/o/r/releases/download/v1/" + name})
	}
	return list
}

func TestFindSources(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		assets       []github.Asset
		checksums    string
		bundle       string
		signatures   []string
		own          bool
		unverifiable bool
	}{
		"a signed file for all":         {assets: assets("r.tgz", "r_checksums.txt", "r_checksums.txt.sigstore.json", "r.tgz.sha256"), checksums: "r_checksums.txt", bundle: "r_checksums.txt.sigstore.json"},
		"an unsigned file for all":      {assets: assets("r.tgz", "SHA256SUMS"), checksums: "SHA256SUMS"},
		"a file for the download alone": {assets: assets("r.tgz", "r.tgz.sha256", "other.tgz.sha256"), checksums: "r.tgz.sha256", own: true},
		"an older bundle name":          {assets: assets("r.tgz", "checksums.txt", "checksums.txt.sigstore"), checksums: "checksums.txt", bundle: "checksums.txt.sigstore"},
		"a bundle beside a signature": {
			assets: assets("r.tgz", "checksums.txt", "checksums.txt.sig", "checksums.txt.sigstore.json"), checksums: "checksums.txt", bundle: "checksums.txt.sigstore.json", signatures: []string{"checksums.txt.sig"},
		},
		"a bundle beside a signature and a certificate": {
			assets: assets("r.tgz", "checksums.txt", "checksums.txt.sig", "checksums.txt.pem", "checksums.txt.sigstore.json"), checksums: "checksums.txt", bundle: "checksums.txt.sigstore.json", signatures: []string{"checksums.txt.sig"},
		},
		"a GPG signature":                   {assets: assets("r.tgz", "SHA256SUMS", "SHA256SUMS.asc"), checksums: "SHA256SUMS", signatures: []string{"SHA256SUMS.asc"}},
		"a GPG signature without armor":     {assets: assets("r.tgz", "checksums.txt", "checksums.txt.gpg"), checksums: "checksums.txt", signatures: []string{"checksums.txt.gpg"}},
		"two GPG signatures":                {assets: assets("r.tgz", "checksums.txt", "checksums.txt.asc", "checksums.txt.sig"), checksums: "checksums.txt", signatures: []string{"checksums.txt.sig", "checksums.txt.asc"}},
		"a GPG signature for its own file":  {assets: assets("r.tgz", "r.tgz.sha256", "r.tgz.sha256.asc", "r.tgz.asc"), checksums: "r.tgz.sha256", signatures: []string{"r.tgz.sha256.asc"}, own: true},
		"a GPG signature of another file":   {assets: assets("r.tgz", "checksums.txt", "r.tgz.asc", "other.txt.asc"), checksums: "checksums.txt"},
		"a signature and certificate":       {assets: assets("r.tgz", "checksums.txt", "checksums.txt.sig", "checksums.txt.pem"), unverifiable: true},
		"a GPG signature and a certificate": {assets: assets("r.tgz", "checksums.txt", "checksums.txt.asc", "checksums.txt.pem"), unverifiable: true},
		"a signature of minisign":           {assets: assets("r.tgz", "checksums.txt", "checksums.txt.minisig"), unverifiable: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			sources, err := FindSources(test.assets, "r.tgz")
			if test.unverifiable {
				if !errors.Is(err, ErrUnverifiable) {
					t.Fatalf("err = %v", err)
				}
				return
			}
			bundle := ""
			if sources.Bundle != nil {
				bundle = sources.Bundle.Name
			}
			var signatures []string
			for _, signature := range sources.Signatures {
				signatures = append(signatures, signature.Name)
			}
			if err != nil || sources.Checksums.Name != test.checksums || bundle != test.bundle || sources.Own != test.own || !slices.Equal(signatures, test.signatures) || sources.Signed() != (bundle != "" || len(signatures) > 0) {
				t.Fatalf("sources = %+v, %v", sources, err)
			}
		})
	}
	for name, list := range map[string][]github.Asset{
		"none":       assets("r.tgz", "other.tgz.sha256"),
		"two":        assets("r.tgz", "checksums.txt", "sha256sums.txt"),
		"two of own": assets("r.tgz", "r.tgz.sha256", "r.tgz.sha256sum"),
	} {
		if _, err := FindSources(list, "r.tgz"); !errors.Is(err, ErrNoChecksums) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

func TestSumFor(t *testing.T) {
	t.Parallel()
	file := recorded(t, "grype-0.124.0/"+grypeChecksums)
	if sum, err := SumFor(file, "grype_0.124.0_linux_arm64.tar.gz", false); err != nil || sum != newARM64 {
		t.Fatalf("sum = %s, %v", sum, err)
	}
	upper := "EAC3D7BFDE660DCF286C32DA3E470E1DD957FE5FE31BF4B32967587B35FB28FE"
	for name, test := range map[string]struct {
		file string
		own  bool
		want string
	}{
		"binary mode":            {file: newAMD64 + " *r.tgz\n", want: newAMD64},
		"a relative path":        {file: newAMD64 + "  ./r.tgz\n", want: newAMD64},
		"upper case":             {file: upper + "  r.tgz\n", want: newAMD64},
		"only the sum":           {file: newAMD64 + "\n", own: true, want: newAMD64},
		"the same sum twice":     {file: newAMD64 + "  r.tgz\n" + newAMD64 + "  r.tgz\n", want: newAMD64},
		"only the sum, for all":  {file: newAMD64 + "\n"},
		"another file":           {file: newAMD64 + "  r.tgz.sbom\n"},
		"two sums":               {file: newAMD64 + "  r.tgz\n" + newARM64 + "  r.tgz\n"},
		"a sum that is too long": {file: newAMD64 + "0  r.tgz\n"},
	} {
		sum, err := SumFor([]byte(test.file), "r.tgz", test.own)
		if test.want == "" && err == nil || test.want != "" && (err != nil || sum != test.want) {
			t.Errorf("%s: sum = %s, %v", name, sum, err)
		}
	}
}
