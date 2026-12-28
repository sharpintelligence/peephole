package pinfix

import (
	"bytes"
	"crypto"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/clearsign"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
)

const (
	gpgVariable  = "PEEPHOLE_GPG"
	gpgvVariable = "PEEPHOLE_GPGV"
	day          = 24 * time.Hour
	yearSeconds  = 365 * 24 * 60 * 60
	testIdentity = "peephole test key"
	testAddress  = "test@example.invalid"

	issuerFingerprintSubpacket = 33
	privateSubpacket           = 100
)

var (
	keyBorn    = time.Date(2025, time.January, 1, 0, 0, 0, 0, time.UTC)
	signedAt   = time.Date(2025, time.June, 1, 0, 0, 0, 0, time.UTC)
	verifiedAt = time.Date(2026, time.June, 1, 0, 0, 0, 0, time.UTC)
	signedSums = []byte(newAMD64 + "  r.tgz\n")

	sharedEd25519 = sync.OnceValue(func() *openpgp.Entity { return newKey(nil) })
	sharedRSA     = sync.OnceValue(func() *openpgp.Entity {
		return newKey(rsaOf(2048))
	})
)

func must[T any](value T, err error) T {
	check(err)
	return value
}

func check(err error) {
	if err != nil {
		panic(err)
	}
}

func clockAt(moment time.Time) func() time.Time {
	return func() time.Time { return moment }
}

func keyConfig(change func(*packet.Config)) *packet.Config {
	config := &packet.Config{Algorithm: packet.PubKeyAlgoEdDSA, Time: clockAt(keyBorn)}
	if change != nil {
		change(config)
	}
	return config
}

func rsaOf(bits int) func(*packet.Config) {
	return func(config *packet.Config) { config.Algorithm, config.RSABits = packet.PubKeyAlgoRSA, bits }
}

func ecdsaOnP256(config *packet.Config) {
	config.Algorithm, config.Curve = packet.PubKeyAlgoECDSA, packet.CurveNistP256
}

func version6(config *packet.Config) {
	config.Algorithm, config.V6Keys = packet.PubKeyAlgoEd25519, true
}

func newKey(change func(*packet.Config)) *openpgp.Entity {
	return must(openpgp.NewEntity(testIdentity, "", testAddress, keyConfig(change)))
}

func withSigningSubkey(entity *openpgp.Entity, change func(*packet.Config)) *openpgp.Entity {
	check(entity.AddSigningSubkey(keyConfig(change)))
	return entity
}

func signingSubkey(entity *openpgp.Entity) *openpgp.Subkey {
	return &entity.Subkeys[len(entity.Subkeys)-1]
}

func armored(kind string, write func(*bytes.Buffer)) []byte {
	var packets, text bytes.Buffer
	write(&packets)
	encoder := must(armor.Encode(&text, kind, nil))
	must(encoder.Write(packets.Bytes()))
	check(encoder.Close())
	return text.Bytes()
}

func publicKeys(entities ...*openpgp.Entity) []byte {
	return armored(openpgp.PublicKeyType, func(packets *bytes.Buffer) {
		for _, entity := range entities {
			check(entity.Serialize(packets))
		}
	})
}

func keyringOf(entities ...*openpgp.Entity) Keyring {
	var fingerprints []string
	for _, entity := range entities {
		fingerprints = append(fingerprints, fingerprintOf(entity.PrimaryKey))
	}
	return must(LoadKeyring(publicKeys(entities...), fingerprints))
}

func sign(key *packet.PrivateKey, file []byte, change func(*packet.Signature)) []byte {
	made := &packet.Signature{SigType: packet.SigTypeBinary, PubKeyAlgo: key.PubKeyAlgo, Hash: crypto.SHA512, CreationTime: signedAt, IssuerKeyId: &key.KeyId}
	if change != nil {
		change(made)
	}
	hash := made.Hash.New()
	hash.Write(file)
	unsalted := false
	check(made.Sign(hash, key, &packet.Config{Time: clockAt(signedAt), NonDeterministicSignaturesViaNotation: &unsalted}))
	var packets bytes.Buffer
	check(made.Serialize(&packets))
	return packets.Bytes()
}

func hashedWith(hash crypto.Hash) func(*packet.Signature) {
	return func(made *packet.Signature) { made.Hash = hash }
}

func madeAt(moment time.Time) func(*packet.Signature) {
	return func(made *packet.Signature) { made.CreationTime = moment }
}

func armoredSignature(signature []byte) []byte {
	return armored(openpgp.SignatureType, func(packets *bytes.Buffer) { packets.Write(signature) })
}

type signedFile struct {
	file      []byte
	signature []byte
	keys      Keyring
}

func signedBy(entity *openpgp.Entity, change func(*packet.Signature)) signedFile {
	return signedFile{file: signedSums, signature: sign(entity.PrivateKey, signedSums, change), keys: keyringOf(entity)}
}

func signedBySubkey(entity *openpgp.Entity) signedFile {
	return signedFile{file: signedSums, signature: sign(signingSubkey(entity).PrivateKey, signedSums, nil), keys: keyringOf(entity)}
}

func (s signedFile) with(signature []byte) signedFile {
	s.signature = signature
	return s
}

func (s signedFile) listing(entities ...*openpgp.Entity) signedFile {
	s.keys = keyringOf(entities...)
	return s
}

func gpgvAccepts(t *testing.T, signed signedFile) {
	t.Helper()
	gpgv := os.Getenv(gpgvVariable)
	if gpgv == "" {
		return
	}
	directory := t.TempDir()
	var keys bytes.Buffer
	for _, entity := range signed.keys.entities {
		check(entity.Serialize(&keys))
	}
	for name, content := range map[string][]byte{"keys.gpg": keys.Bytes(), "sums": signed.file, "sums.sig": signed.signature} {
		if err := os.WriteFile(filepath.Join(directory, name), content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	command := exec.CommandContext(t.Context(), gpgv, "--homedir", directory, "--keyring", filepath.Join(directory, "keys.gpg"), filepath.Join(directory, "sums.sig"), filepath.Join(directory, "sums")) //nolint:gosec // the tool the test is told to judge with
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("peephole accepts a signature that gpgv refuses: %v\n%s", err, output)
	}
}

func TestOpenPGPAcceptsOneShapeOfSignature(t *testing.T) {
	t.Parallel()
	for name, signed := range map[string]func() signedFile{
		"Ed25519 and SHA-512": func() signedFile { return signedBy(sharedEd25519(), nil) },
		"Ed25519 and SHA-256": func() signedFile { return signedBy(sharedEd25519(), hashedWith(crypto.SHA256)) },
		"RSA and SHA-256":     func() signedFile { return signedBy(sharedRSA(), hashedWith(crypto.SHA256)) },
		"RSA and SHA-384":     func() signedFile { return signedBy(sharedRSA(), hashedWith(crypto.SHA384)) },
		"ASCII armor": func() signedFile {
			signed := signedBy(sharedEd25519(), nil)
			return signed.with(armoredSignature(signed.signature))
		},
		"ASCII armor between blank lines": func() signedFile {
			signed := signedBy(sharedEd25519(), nil)
			return signed.with(slices.Concat([]byte("\r\n\n"), armoredSignature(signed.signature), []byte("\n\n")))
		},
		"a signing subkey of a listed key": func() signedFile { return signedBySubkey(withSigningSubkey(newKey(nil), nil)) },
		"a key that expires later": func() signedFile {
			return signedBy(newKey(func(config *packet.Config) { config.KeyLifetimeSecs = 20 * yearSeconds }), nil)
		},
		"one of two listed keys": func() signedFile { return signedBy(sharedEd25519(), nil).listing(sharedRSA(), sharedEd25519()) },
		"a listed key in a file with others": func() signedFile {
			signed := signedBy(sharedEd25519(), nil)
			signed.keys = must(LoadKeyring(publicKeys(sharedRSA(), sharedEd25519()), []string{strings.ToLower(fingerprintOf(sharedEd25519().PrimaryKey))}))
			return signed
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			signed := signed()
			fingerprint, err := OpenPGP{Now: clockAt(verifiedAt)}.Verify(bytes.NewReader(signed.file), signed.signature, signed.keys)
			if err != nil || !slices.Contains(signed.keys.Fingerprints(), fingerprint) || len(fingerprint) != 40 || fingerprint != strings.ToUpper(fingerprint) {
				t.Fatalf("Verify = %q, %v", fingerprint, err)
			}
			if signer := must(openpgp.CheckDetachedSignature(signed.keys.entities, bytes.NewReader(signed.file), bytes.NewReader(signaturePackets(signed.signature)), &packet.Config{Time: clockAt(verifiedAt)})); fingerprintOf(signer.PrimaryKey) != fingerprint {
				t.Fatalf("named %s, signed by %s", fingerprint, fingerprintOf(signer.PrimaryKey))
			}
			gpgvAccepts(t, signed)
		})
	}
}

func signaturePackets(signature []byte) []byte {
	return must(signaturePacket(signature))
}

func TestOpenPGPRefusesEverythingElse(t *testing.T) {
	t.Parallel()
	tomorrow := verifiedAt.Add(day)
	revokedAt := func(moment time.Time, reason packet.ReasonForRevocation) *openpgp.Entity {
		entity := newKey(nil)
		check(entity.RevokeKey(reason, "", &packet.Config{Time: clockAt(moment)}))
		return entity
	}
	for name, test := range map[string]struct {
		signed func() signedFile
		now    time.Time
		want   string
	}{
		"another file": {signed: func() signedFile {
			signed := signedBy(sharedEd25519(), nil)
			signed.file = []byte(newARM64 + "  r.tgz\n")
			return signed
		}, want: "verification failure"},
		"a signature over text": {signed: func() signedFile {
			var signature bytes.Buffer
			check(openpgp.DetachSignText(&signature, sharedEd25519(), bytes.NewReader(signedSums), &packet.Config{Time: clockAt(signedAt)}))
			return signedBy(sharedEd25519(), nil).with(signature.Bytes())
		}, want: "type 0x01"},
		"a clearsigned file": {signed: func() signedFile {
			var message bytes.Buffer
			writer := must(clearsign.Encode(&message, sharedEd25519().PrivateKey, &packet.Config{Time: clockAt(signedAt)}))
			must(writer.Write(signedSums))
			check(writer.Close())
			return signedBy(sharedEd25519(), nil).with(message.Bytes())
		}, want: "not one block of ASCII armor"},
		"two signatures": {signed: func() signedFile {
			signed := signedBy(sharedEd25519(), nil)
			return signed.with(slices.Concat(signed.signature, signed.signature))
		}, want: "not exactly one signature packet"},
		"a byte after the signature": {signed: func() signedFile {
			signed := signedBy(sharedEd25519(), nil)
			return signed.with(append(signed.signature, 0))
		}, want: "not exactly one signature packet"},
		"two armored signatures": {signed: func() signedFile {
			signed := signedBy(sharedEd25519(), nil)
			return signed.with(slices.Concat(armoredSignature(signed.signature), armoredSignature(signed.signature)))
		}, want: "not one block of ASCII armor"},
		"two signatures in one armor": {signed: func() signedFile {
			signed := signedBy(sharedEd25519(), nil)
			return signed.with(armoredSignature(slices.Concat(signed.signature, signed.signature)))
		}, want: "not exactly one signature packet"},
		"text after the armor": {signed: func() signedFile {
			signed := signedBy(sharedEd25519(), nil)
			return signed.with(append(armoredSignature(signed.signature), "\nsigned\n"...))
		}, want: "not one block of ASCII armor"},
		"text before the armor": {signed: func() signedFile {
			signed := signedBy(sharedEd25519(), nil)
			return signed.with(append([]byte("signed\n"), armoredSignature(signed.signature)...))
		}, want: "tag byte"},
		"armor that is cut off": {signed: func() signedFile {
			signed := signedBy(sharedEd25519(), nil)
			text := armoredSignature(signed.signature)
			return signed.with(slices.Concat(text[:60], text[len(text)-28:]))
		}},
		"armor with nothing in it": {signed: func() signedFile {
			return signedBy(sharedEd25519(), nil).with([]byte("-----BEGIN PGP SIGNATURE-----\n-----END PGP SIGNATURE-----\n"))
		}},
		"a version 6 signature": {signed: func() signedFile {
			var signature bytes.Buffer
			check(openpgp.DetachSign(&signature, newKey(version6), bytes.NewReader(signedSums), &packet.Config{Time: clockAt(signedAt)}))
			return signedBy(sharedEd25519(), nil).with(signature.Bytes())
		}, want: "a version 6 signature is not accepted"},
		"a signature that names no key": {signed: func() signedFile {
			signed := signedBy(sharedEd25519(), func(made *packet.Signature) { made.IssuerKeyId = nil })
			named := bytes.Index(signed.signature, append([]byte{issuerFingerprintSubpacket, keyVersion}, sharedEd25519().PrimaryKey.Fingerprint...))
			signed.signature[named] = privateSubpacket
			return signed
		}, want: "names no key"},
		"a public key in place of the signature": {signed: func() signedFile {
			return signedBy(sharedEd25519(), nil).with(publicKeys(sharedEd25519()))
		}, want: "not one block of ASCII armor"},
		"a binary public key in place of the signature": {signed: func() signedFile {
			var key bytes.Buffer
			check(sharedEd25519().PrimaryKey.Serialize(&key))
			return signedBy(sharedEd25519(), nil).with(key.Bytes())
		}, want: "not exactly one signature packet"},
		"a public key under the armor of a signature": {signed: func() signedFile {
			return signedBy(sharedEd25519(), nil).with(armored(openpgp.SignatureType, func(packets *bytes.Buffer) { check(sharedEd25519().PrimaryKey.Serialize(packets)) }))
		}, want: "not exactly one signature packet"},
		"an empty signature": {signed: func() signedFile { return signedBy(sharedEd25519(), nil).with(nil) }, want: "empty"},
		"a signature that is too large": {signed: func() signedFile {
			return signedBy(sharedEd25519(), nil).with(make([]byte, maxBundleBytes+1))
		}, want: "larger than"},
		"a signature of minisign": {signed: func() signedFile {
			return signedBy(sharedEd25519(), nil).with([]byte("untrusted comment: signature from minisign secret key\nRUQf6LRCGA9i559r3g7V1qNyJDApGip8MfqcadIgT9CuhV3EMhHoN1mGTkUidF/z7SrlQgXdy8ofjb7bNJJylDOocrCo8KLzZwo=\n"))
		}, want: "tag byte"},
		"a signature of cosign": {signed: func() signedFile {
			return signedBy(sharedEd25519(), nil).with([]byte("MEUCIQDpfFNKiCTwRBDoBjkJOW4jPFdUuVh5YV1FXPSvSCXcMAIgWb5ZxSoqbRDcKIQ5GLkdCeFoOjKnzlU+1FoMtDfTKO8=\n"))
		}},
		"SHA-1":      {signed: func() signedFile { return signedBy(sharedEd25519(), hashedWith(crypto.SHA1)) }, want: "hashed with SHA-1"},
		"SHA-224":    {signed: func() signedFile { return signedBy(sharedEd25519(), hashedWith(crypto.SHA224)) }, want: "hashed with SHA-224"},
		"SHA3-256":   {signed: func() signedFile { return signedBy(sharedEd25519(), hashedWith(crypto.SHA3_256)) }, want: "hashed with SHA3-256"},
		"RSA, SHA-1": {signed: func() signedFile { return signedBy(sharedRSA(), hashedWith(crypto.SHA1)) }, want: "hashed with SHA-1"},
		"a key that is not listed": {signed: func() signedFile {
			return signedBy(newKey(nil), nil).listing(sharedEd25519())
		}, want: "not one signing key of the listed keys"},
		"a key in the file that is not listed": {signed: func() signedFile {
			signed := signedBy(newKey(nil), nil)
			file := publicKeys(sharedEd25519(), newKey(nil))
			signed.keys = must(LoadKeyring(file, []string{fingerprintOf(sharedEd25519().PrimaryKey)}))
			return signed
		}, want: "not one signing key of the listed keys"},
		"a subkey of a key that is not listed": {signed: func() signedFile {
			return signedBySubkey(withSigningSubkey(newKey(nil), nil)).listing(sharedEd25519())
		}, want: "not one signing key of the listed keys"},
		"a signature that names a listed key and is made by another": {signed: func() signedFile {
			return signedBy(newKey(nil), func(made *packet.Signature) { made.IssuerKeyId = &sharedEd25519().PrimaryKey.KeyId }).listing(sharedEd25519())
		}, want: "not one signing key of the listed keys"},
		"an RSA subkey of 1024 bits": {signed: func() signedFile {
			return signedBySubkey(withSigningSubkey(newKey(nil), rsaOf(1024)))
		}, want: "an RSA key of 1024 bits is not accepted"},
		"an ECDSA subkey": {signed: func() signedFile {
			return signedBySubkey(withSigningSubkey(newKey(nil), ecdsaOnP256))
		}, want: "a key of algorithm 19 is not accepted"},
		"a key that expired after it signed": {signed: func() signedFile {
			return signedBy(newKey(func(config *packet.Config) { config.KeyLifetimeSecs = yearSeconds }), nil)
		}, want: "key expired"},
		"a subkey that expired after it signed": {signed: func() signedFile {
			return signedBySubkey(withSigningSubkey(newKey(nil), func(config *packet.Config) { config.KeyLifetimeSecs = yearSeconds }))
		}, want: "key expired"},
		"a key that was retired after it signed": {signed: func() signedFile {
			return signedBy(revokedAt(verifiedAt.Add(-day), packet.KeyRetired), nil)
		}, want: "is revoked"},
		"a key that is retired from tomorrow": {signed: func() signedFile {
			return signedBy(revokedAt(tomorrow, packet.KeyRetired), nil)
		}, want: "is revoked"},
		"a key that was compromised": {signed: func() signedFile {
			return signedBy(revokedAt(verifiedAt.Add(-day), packet.KeyCompromised), nil)
		}, want: "is revoked"},
		"a subkey that was revoked after it signed": {signed: func() signedFile {
			entity := withSigningSubkey(newKey(nil), nil)
			check(entity.RevokeSubkey(signingSubkey(entity), packet.KeySuperseded, "", &packet.Config{Time: clockAt(verifiedAt.Add(-day))}))
			return signedBySubkey(entity)
		}, want: "is revoked"},
		"a signature from tomorrow":        {signed: func() signedFile { return signedBy(sharedEd25519(), madeAt(tomorrow)) }, want: "signature expired"},
		"a signature older than its key":   {signed: func() signedFile { return signedBy(sharedEd25519(), madeAt(keyBorn.Add(-day))) }, want: "older than key"},
		"a key that is made tomorrow":      {signed: func() signedFile { return signedBy(sharedEd25519(), nil) }, now: keyBorn.Add(-day), want: "expired"},
		"a signature before it was made":   {signed: func() signedFile { return signedBy(sharedEd25519(), nil) }, now: signedAt.Add(-day), want: "signature expired"},
		"a signature that expired":         {signed: func() signedFile { return signedBy(sharedEd25519(), expiringAfter(yearSeconds/2)) }, want: "signature expired"},
		"a signature that expires in time": {signed: func() signedFile { return signedBy(sharedEd25519(), expiringAfter(2*yearSeconds)) }, now: keyBorn.Add(-day), want: "expired"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			signed, now := test.signed(), verifiedAt
			if !test.now.IsZero() {
				now = test.now
			}
			fingerprint, err := OpenPGP{Now: clockAt(now)}.Verify(bytes.NewReader(signed.file), signed.signature, signed.keys)
			if !errors.Is(err, ErrSignature) || !strings.Contains(err.Error(), test.want) || fingerprint != "" {
				t.Fatalf("Verify = %q, %v", fingerprint, err)
			}
		})
	}
}

func expiringAfter(seconds uint32) func(*packet.Signature) {
	return func(made *packet.Signature) { made.SigLifetimeSecs = &seconds }
}

func TestOpenPGPJudgesAKeyNowAndNotWhenItSigned(t *testing.T) {
	t.Parallel()
	signed := signedBy(newKey(func(config *packet.Config) { config.KeyLifetimeSecs = yearSeconds }), nil)
	expires := keyBorn.Add(yearSeconds * time.Second)
	if _, err := (OpenPGP{Now: clockAt(expires)}).Verify(bytes.NewReader(signed.file), signed.signature, signed.keys); err != nil {
		t.Fatalf("at the last second of the key: %v", err)
	}
	if _, err := (OpenPGP{Now: clockAt(expires.Add(time.Second))}).Verify(bytes.NewReader(signed.file), signed.signature, signed.keys); !errors.Is(err, ErrSignature) {
		t.Fatalf("a second after the key expired: %v", err)
	}
	longer := signedBy(newKey(nil), expiringAfter(yearSeconds))
	if _, err := (OpenPGP{Now: clockAt(signedAt.Add(yearSeconds * time.Second))}).Verify(bytes.NewReader(longer.file), longer.signature, longer.keys); err != nil {
		t.Fatalf("at the last second of the signature: %v", err)
	}
}

func TestAcceptedKeys(t *testing.T) {
	t.Parallel()
	generated := func(change func(*packet.Config)) func() *openpgp.Entity {
		return func() *openpgp.Entity { return newKey(change) }
	}
	for name, test := range map[string]struct {
		key  func() *openpgp.Entity
		want string
	}{
		"Ed25519":          {key: sharedEd25519},
		"RSA of 2048 bits": {key: sharedRSA},
		"RSA of 1024 bits": {key: generated(rsaOf(1024)), want: "an RSA key of 1024 bits"},
		"ECDSA":            {key: generated(ecdsaOnP256), want: "algorithm 19"},
		"a version 6 key":  {key: generated(version6), want: "a version 6 key"},
		"EdDSA on Ed448":   {key: generated(func(config *packet.Config) { config.Curve = packet.Curve448 }), want: "only Ed25519"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			err := acceptedKey(test.key().PrimaryKey)
			if test.want == "" && err != nil || test.want != "" && (err == nil || !strings.Contains(err.Error(), test.want)) {
				t.Fatalf("acceptedKey = %v", err)
			}
		})
	}
}

func TestLoadKeyring(t *testing.T) {
	t.Parallel()
	listed, other := sharedEd25519(), sharedRSA()
	fingerprint := fingerprintOf(listed.PrimaryKey)
	keyring, err := LoadKeyring(publicKeys(other, listed), []string{strings.ToLower(fingerprint)})
	if err != nil || !slices.Equal(keyring.Fingerprints(), []string{fingerprint}) {
		t.Fatalf("keyring = %v, %v", keyring.Fingerprints(), err)
	}
	withSubkey := withSigningSubkey(newKey(nil), nil)
	if keyring, err := LoadKeyring(publicKeys(withSubkey), []string{fingerprintOf(withSubkey.PrimaryKey)}); err != nil || len(keyring.entities[0].Subkeys) != 2 {
		t.Fatalf("a key with a signing subkey: %v", err)
	}
	victim := withSigningSubkey(newKey(nil), nil)
	adopted := func(binding func(*bytes.Buffer, *openpgp.Entity)) (file []byte, fingerprints []string) {
		thief := newKey(nil)
		return armored(openpgp.PublicKeyType, func(packets *bytes.Buffer) {
			check(thief.Serialize(packets))
			check(signingSubkey(victim).PublicKey.Serialize(packets))
			binding(packets, thief)
		}), []string{fingerprintOf(thief.PrimaryKey)}
	}
	for name, test := range map[string]struct {
		file         func() ([]byte, []string)
		want         string
		fingerprints []string
	}{
		"a fingerprint that the file lacks": {file: func() ([]byte, []string) { return publicKeys(other), []string{fingerprint} }, want: "no readable primary key with fingerprint " + fingerprint},
		"one of two fingerprints that the file lacks": {file: func() ([]byte, []string) {
			return publicKeys(listed), []string{fingerprint, fingerprintOf(other.PrimaryKey)}
		}, want: "no readable primary key"},
		"the fingerprint of a subkey": {file: func() ([]byte, []string) {
			return publicKeys(withSubkey), []string{fingerprintOf(signingSubkey(withSubkey).PublicKey)}
		}, want: "no readable primary key"},
		"a key without armor": {file: func() ([]byte, []string) {
			var packets bytes.Buffer
			check(listed.Serialize(&packets))
			return packets.Bytes(), []string{fingerprint}
		}, want: "not one block of ASCII armor"},
		"two blocks of armor": {file: func() ([]byte, []string) {
			return slices.Concat(publicKeys(listed), publicKeys(other)), []string{fingerprint}
		}, want: "not one block of ASCII armor"},
		"a secret key": {file: func() ([]byte, []string) {
			return armored(openpgp.PrivateKeyType, func(packets *bytes.Buffer) { check(newKey(nil).SerializePrivate(packets, nil)) }), []string{fingerprint}
		}, want: "not one block of ASCII armor"},
		"a secret key under the armor of a public key": {file: func() ([]byte, []string) {
			secret := newKey(nil)
			return armored(openpgp.PublicKeyType, func(packets *bytes.Buffer) { check(secret.SerializePrivate(packets, nil)) }), []string{fingerprintOf(secret.PrimaryKey)}
		}, want: "holds the secret key"},
		"a signature in place of the keys": {file: func() ([]byte, []string) {
			return armored(openpgp.PublicKeyType, func(packets *bytes.Buffer) { packets.Write(sign(listed.PrivateKey, signedSums, nil)) }), []string{fingerprint}
		}},
		"armor with nothing in it": {file: func() ([]byte, []string) {
			return armored(openpgp.PublicKeyType, func(*bytes.Buffer) {}), []string{fingerprint}
		}, want: "no readable primary key"},
		"armor that is cut off": {file: func() ([]byte, []string) {
			text := publicKeys(listed)
			return slices.Concat(text[:80], text[len(text)-35:]), []string{fingerprint}
		}},
		"an RSA key of 1024 bits": {file: func() ([]byte, []string) {
			small := newKey(rsaOf(1024))
			return publicKeys(small), []string{fingerprintOf(small.PrimaryKey)}
		}, want: "an RSA key of 1024 bits is not accepted"},
		"an ECDSA key": {file: func() ([]byte, []string) {
			curve := newKey(ecdsaOnP256)
			return publicKeys(curve), []string{fingerprintOf(curve.PrimaryKey)}
		}, want: "algorithm 19 is not accepted"},
		"a version 6 key": {file: func() ([]byte, []string) {
			modern := newKey(version6)
			return publicKeys(modern), []string{fingerprintOf(modern.PrimaryKey)[:40]}
		}, want: "no readable primary key"},
		"a subkey of another key with no binding": {file: func() ([]byte, []string) {
			return adopted(func(*bytes.Buffer, *openpgp.Entity) {})
		}, want: "subkey packet not followed by signature"},
		"a subkey of another key with that key's binding": {file: func() ([]byte, []string) {
			return adopted(func(packets *bytes.Buffer, _ *openpgp.Entity) { check(signingSubkey(victim).Sig.Serialize(packets)) })
		}, want: "subkey signature invalid"},
		"a subkey of another key bound without its consent": {file: func() ([]byte, []string) {
			return adopted(func(packets *bytes.Buffer, thief *openpgp.Entity) {
				binding := &packet.Signature{SigType: packet.SigTypeSubkeyBinding, PubKeyAlgo: thief.PrimaryKey.PubKeyAlgo, Hash: crypto.SHA512, CreationTime: keyBorn, IssuerKeyId: &thief.PrimaryKey.KeyId, FlagsValid: true, FlagSign: true}
				check(binding.SignKey(signingSubkey(victim).PublicKey, thief.PrivateKey, keyConfig(nil)))
				check(binding.Serialize(packets))
			})
		}, want: "missing cross-signature"},
		"a key whose only self-signature revokes its user ID": {file: func() ([]byte, []string) {
			bare := withSigningSubkey(newKey(nil), nil)
			return armored(openpgp.PublicKeyType, func(packets *bytes.Buffer) {
				check(bare.PrimaryKey.Serialize(packets))
				for _, identity := range bare.Identities {
					revocation := &packet.Signature{SigType: packet.SigTypeCertificationRevocation, PubKeyAlgo: bare.PrimaryKey.PubKeyAlgo, Hash: crypto.SHA512, CreationTime: keyBorn, IssuerKeyId: &bare.PrimaryKey.KeyId}
					check(revocation.SignUserId(identity.UserId.Id, bare.PrimaryKey, bare.PrivateKey, keyConfig(nil)))
					check(identity.UserId.Serialize(packets))
					check(revocation.Serialize(packets))
				}
				check(signingSubkey(bare).PublicKey.Serialize(packets))
				check(signingSubkey(bare).Sig.Serialize(packets))
			}), []string{fingerprintOf(bare.PrimaryKey)}
		}, want: "no self-signature"},
		"no fingerprint": {file: func() ([]byte, []string) { return publicKeys(listed), nil }, want: "no fingerprints"},
		"a fingerprint with blanks": {file: func() ([]byte, []string) {
			return publicKeys(listed), []string{fingerprint[:20] + " " + fingerprint[20:]}
		}, want: "40 hex digits"},
		"a key ID": {file: func() ([]byte, []string) { return publicKeys(listed), []string{fingerprint[24:]} }, want: "40 hex digits"},
		"a fingerprint twice": {file: func() ([]byte, []string) {
			return publicKeys(listed), []string{fingerprint, strings.ToLower(fingerprint)}
		}, want: "listed twice"},
		"a fingerprint of 64 digits":    {file: func() ([]byte, []string) { return publicKeys(listed), []string{fingerprint + fingerprint[:24]} }, want: "40 hex digits"},
		"a fingerprint that is not hex": {file: func() ([]byte, []string) { return publicKeys(listed), []string{"G" + fingerprint[1:]} }, want: "40 hex digits"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			file, fingerprints := test.file()
			keyring, err := LoadKeyring(file, fingerprints)
			if !errors.Is(err, ErrKeys) || !strings.Contains(err.Error(), test.want) || len(keyring.entities) != 0 {
				t.Fatalf("LoadKeyring = %v, %v", keyring.Fingerprints(), err)
			}
		})
	}
	if err := (SigningKeys{Fingerprints: []string{fingerprint}}).Validate(); !errors.Is(err, ErrKeys) || !strings.Contains(err.Error(), "no file") {
		t.Fatalf("keys without a file: %v", err)
	}
}
