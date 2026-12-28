package pinfix

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

const (
	keyMadeAt     = "20250101T000000"
	fileSignedAt  = "20250601T000000"
	keyCreated    = `(?m)^\[GNUPG:\] KEY_CREATED [PBS] ([0-9A-F]{40})`
	revocationDir = "openpgp-revocs.d"
)

type gnuPG struct {
	program string
	home    string
}

func realGnuPG(t *testing.T) gnuPG {
	t.Helper()
	gpg := os.Getenv(gpgVariable)
	if gpg == "" || os.Getenv(gpgvVariable) == "" {
		if os.Getenv("CI") != "" {
			t.Fatalf("%s and %s must name gpg and gpgv in CI, so that the real tools judge the signatures", gpgVariable, gpgvVariable)
		}
		t.Skipf("%s and %s are not set", gpgVariable, gpgvVariable)
	}
	home, err := os.MkdirTemp("", "gpg")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = exec.CommandContext(context.Background(), filepath.Join(filepath.Dir(gpg), "gpgconf"), "--homedir", home, "--kill", "all").Run() //nolint:gosec // the tools the test is told to judge with
		if err := os.RemoveAll(home); err != nil {
			t.Error(err)
		}
	})
	return gnuPG{program: gpg, home: home}
}

func (g gnuPG) run(t *testing.T, args ...string) []byte {
	t.Helper()
	return g.feed(t, nil, args...)
}

func (g gnuPG) feed(t *testing.T, input []byte, args ...string) []byte {
	t.Helper()
	command := exec.CommandContext(t.Context(), g.program, append([]string{"--homedir", g.home, "--batch", "--no-tty", "--pinentry-mode", "loopback", "--passphrase", ""}, args...)...) //nolint:gosec // the tool the test is told to judge with
	command.Stdin = bytes.NewReader(input)
	output, err := command.Output()
	if err != nil {
		var failed *exec.ExitError
		if errors.As(err, &failed) {
			t.Fatalf("gpg %s: %v\n%s", strings.Join(args, " "), err, failed.Stderr)
		}
		t.Fatal(err)
	}
	return output
}

func (g gnuPG) key(t *testing.T, name, clock string, kind ...string) string {
	t.Helper()
	args := []string{"--status-fd", "1"}
	if clock != "" {
		args = append(args, "--faked-system-time", clock)
	}
	created := regexp.MustCompile(keyCreated).FindSubmatch(g.run(t, append(append(args, "--quick-gen-key", name+" <"+testAddress+">"), kind...)...))
	if created == nil {
		t.Fatalf("gpg made no key for %s", name)
	}
	return string(created[1])
}

func (g gnuPG) sign(t *testing.T, fingerprint string, args ...string) []byte {
	t.Helper()
	return g.signFile(t, signedSums, fingerprint, args...)
}

func (g gnuPG) signFile(t *testing.T, content []byte, fingerprint string, args ...string) []byte {
	t.Helper()
	file := filepath.Join(t.TempDir(), "signed")
	if err := os.WriteFile(file, content, 0o600); err != nil {
		t.Fatal(err)
	}
	return g.run(t, append(append([]string{"--local-user", fingerprint + "!", "--output", "-"}, args...), file)...)
}

func TestOpenPGPAgreesWithGnuPG(t *testing.T) {
	t.Parallel()
	gpg := realGnuPG(t)
	type row struct {
		fingerprint string
		signature   []byte
		now         time.Time
		keys        string
		refused     string
	}
	rows := map[string]row{}
	for name, test := range map[string]struct {
		key     []string
		sign    []string
		refused string
		keys    string
		clock   string
	}{
		"Ed25519 with the defaults of gpg": {key: []string{"ed25519", "sign", "never"}, sign: []string{"--detach-sign"}},
		"Ed25519 in ASCII armor":           {key: []string{"ed25519", "sign", "never"}, sign: []string{"--armor", "--detach-sign"}},
		"RSA of 2048 bits and SHA-256":     {key: []string{"rsa2048", "sign", "never"}, sign: []string{"--digest-algo", "SHA256", "--detach-sign"}},
		"RSA of 3072 bits and SHA-384":     {key: []string{"rsa3072", "sign", "never"}, sign: []string{"--digest-algo", "SHA384", "--detach-sign"}},
		"RSA of 4096 bits and SHA-512":     {key: []string{"rsa4096", "sign", "never"}, sign: []string{"--digest-algo", "SHA512", "--detach-sign"}},
		"a key that expires later":         {key: []string{"ed25519", "sign", "20y"}, sign: []string{"--detach-sign"}},
		"a signature over text":            {key: []string{"ed25519", "sign", "never"}, sign: []string{"--textmode", "--detach-sign"}, refused: "type 0x01"},
		"a clearsigned file":               {key: []string{"ed25519", "sign", "never"}, sign: []string{"--clear-sign"}, refused: "not one block of ASCII armor"},
		"a signed file, not detached":      {key: []string{"ed25519", "sign", "never"}, sign: []string{"--sign"}, refused: "not exactly one signature packet"},
		"SHA-1":                            {key: []string{"rsa2048", "sign", "never"}, sign: []string{"--allow-weak-digest-algos", "--digest-algo", "SHA1", "--detach-sign"}, refused: "hashed with SHA-1"},
		"SHA-224":                          {key: []string{"rsa2048", "sign", "never"}, sign: []string{"--digest-algo", "SHA224", "--detach-sign"}, refused: "hashed with SHA-224"},
		"ECDSA on NIST P-256":              {key: []string{"nistp256", "sign", "never"}, sign: []string{"--detach-sign"}, keys: "algorithm 19 is not accepted"},
		"a key that expired after it signed": {
			clock: keyMadeAt, key: []string{"ed25519", "sign", "1y"}, sign: []string{"--faked-system-time", fileSignedAt, "--detach-sign"}, refused: "key expired",
		},
	} {
		fingerprint := gpg.key(t, name, test.clock, test.key...)
		rows[name] = row{fingerprint: fingerprint, signature: gpg.sign(t, fingerprint, test.sign...), refused: test.refused, keys: test.keys}
	}

	expired := rows["a key that expired after it signed"]
	expired.now, expired.refused = signedAt.Add(day), ""
	rows["a key that expired, on the day after it signed"] = expired

	primary := gpg.key(t, "a signing subkey", "", "ed25519", "cert", "never")
	subkey := regexp.MustCompile(keyCreated).FindSubmatch(gpg.run(t, "--status-fd", "1", "--quick-add-key", primary, "ed25519", "sign", "never"))
	if subkey == nil {
		t.Fatal("gpg made no subkey")
	}
	rows["a signing subkey"] = row{fingerprint: primary, signature: gpg.sign(t, string(subkey[1]), "--detach-sign")}

	revoked := gpg.key(t, "a revoked key", "", "ed25519", "sign", "never")
	signature := gpg.sign(t, revoked, "--detach-sign")
	certificate, err := os.ReadFile(filepath.Clean(filepath.Join(gpg.home, revocationDir, revoked+".rev")))
	if err != nil {
		t.Fatal(err)
	}
	gpg.feed(t, bytes.Replace(certificate, []byte(":-----BEGIN"), []byte("-----BEGIN"), 1), "--import")
	rows["a key that was revoked after it signed"] = row{fingerprint: revoked, signature: signature, refused: "is revoked"}

	exported := map[string][]byte{}
	for name, made := range rows {
		exported[name] = gpg.run(t, "--armor", "--export", made.fingerprint)
	}
	for name, made := range rows {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if madeByCosign(made.signature) {
				t.Error("taken for a signature of cosign")
			}
			keys, err := LoadKeyring(exported[name], []string{made.fingerprint})
			if made.keys != "" {
				if !errors.Is(err, ErrKeys) || !strings.Contains(err.Error(), made.keys) {
					t.Fatalf("LoadKeyring = %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			now := time.Now()
			if !made.now.IsZero() {
				now = made.now
			}
			fingerprint, err := OpenPGP{Now: clockAt(now)}.Verify(bytes.NewReader(signedSums), made.signature, keys)
			if made.refused != "" {
				if !errors.Is(err, ErrSignature) || !strings.Contains(err.Error(), made.refused) {
					t.Fatalf("Verify = %q, %v", fingerprint, err)
				}
				return
			}
			if err != nil || fingerprint != made.fingerprint {
				t.Fatalf("Verify = %q, %v", fingerprint, err)
			}
			if made.now.IsZero() {
				gpgvAccepts(t, signedFile{file: signedSums, signature: made.signature, keys: keys})
			}
		})
	}
}

func TestGnuPGFindsNoOpenPGPInASignatureOfCosign(t *testing.T) {
	t.Parallel()
	gpg := realGnuPG(t)
	file := filepath.Join(t.TempDir(), "sums.sig")
	if err := os.WriteFile(file, cosignSignature(t), 0o600); err != nil {
		t.Fatal(err)
	}
	output, err := exec.CommandContext(t.Context(), gpg.program, "--homedir", gpg.home, "--batch", "--list-packets", file).CombinedOutput() //nolint:gosec // the tool the test is told to judge with
	if err == nil || !strings.Contains(string(output), "no valid OpenPGP data found") {
		t.Fatalf("gpg reads it: %v\n%s", err, output)
	}
}

func TestResolveADownloadThatGnuPGSigned(t *testing.T) {
	t.Parallel()
	gpg := realGnuPG(t)
	fingerprint := gpg.key(t, "a download", "", "ed25519", "sign", "never")
	keys, err := LoadKeyring(gpg.run(t, "--armor", "--export", fingerprint), []string{fingerprint})
	if err != nil {
		t.Fatal(err)
	}
	signature := gpg.sign(t, fingerprint, "--armor", "--detach-sign")
	gpgvAccepts(t, signedFile{file: signedSums, signature: signature, keys: keys})
	for name, test := range map[string]struct {
		file    []byte
		refused bool
	}{
		"the file it signed": {file: signedSums},
		"another file":       {file: signedDownload, refused: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			resolver := releaseWithDownload(test.file, map[string][]byte{"r.tgz.asc": signature})
			resolver.OpenPGP = OpenPGP{Now: time.Now}
			resolver.Keys["o/r"] = Keyring{entities: append(keyringOf(sharedEd25519()).entities, keys.entities...)}
			resolution, err := resolver.Resolve(t.Context(), "acme/shop", syntheticStale(syntheticDownload))
			if test.refused {
				if !errors.Is(err, ErrSignature) {
					t.Fatalf("err = %v", err)
				}
				return
			}
			if err != nil || len(resolution.Evidence[0].DownloadKeys) != 1 || resolution.Evidence[0].DownloadKeys[0].Fingerprint != fingerprint {
				t.Fatalf("resolution = %+v, %v", resolution, err)
			}
		})
	}
}

func TestResolveAHostedDownloadThatGnuPGSigned(t *testing.T) {
	t.Parallel()
	gpg := realGnuPG(t)
	listed, stranger := gpg.key(t, "a host", "", "ed25519", "sign", "never"), gpg.key(t, "a stranger", "", "ed25519", "sign", "never")
	exported := gpg.run(t, "--armor", "--export", listed)
	const file = "helm-v4.3.3-linux-amd64.tar.gz"
	for name, test := range map[string]struct {
		signedWith func(content []byte) []byte
		refused    string
	}{
		"in ASCII armor": {signedWith: func(content []byte) []byte { return gpg.signFile(t, content, listed, "--armor", "--detach-sign") }},
		"without armor":  {signedWith: func(content []byte) []byte { return gpg.signFile(t, content, listed, "--detach-sign") }},
		"by a key that is not listed": {
			signedWith: func(content []byte) []byte { return gpg.signFile(t, content, stranger, "--detach-sign") }, refused: "not one signing key of the listed keys",
		},
		"over text": {
			signedWith: func(content []byte) []byte {
				return gpg.signFile(t, content, listed, "--textmode", "--detach-sign")
			}, refused: "type 0x01",
		},
		"the download by a key that is not listed": {signedWith: func(content []byte) []byte {
			if string(content) == file {
				return gpg.signFile(t, content, stranger, "--detach-sign")
			}
			return gpg.signFile(t, content, listed, "--detach-sign")
		}, refused: file + ".asc: "},
	} {
		keys, err := LoadKeyring(exported, []string{listed})
		if err != nil {
			t.Fatal(err)
		}
		signatures := map[string]signedFile{}
		resolver, stale := standInHelm(t, keys, func(content []byte) []byte {
			signature := test.signedWith(content)
			signatures[sumOf(signature)] = signedFile{file: content, signature: signature, keys: keys}
			return signature
		})
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			resolver.OpenPGP = OpenPGP{Now: time.Now}
			resolution, err := resolver.Resolve(t.Context(), "acme/shop", stale)
			if test.refused != "" {
				if !errors.Is(err, ErrSignature) || !strings.Contains(err.Error(), test.refused) {
					t.Fatalf("resolution = %+v, %v", resolution, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			evidence := resolution.Evidence[0]
			if verified := verifiedNames(t, append(evidence.Keys, evidence.DownloadKeys...), listed); len(verified) != len(signatures) || len(verified) != 3 {
				t.Fatalf("verified %v of %d", verified, len(signatures))
			}
			for _, signed := range signatures {
				gpgvAccepts(t, signed)
			}
		})
	}
}
