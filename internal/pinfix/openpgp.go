package pinfix

import (
	"bytes"
	"crypto"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"

	"github.com/sharpintelligence/peephole/internal/github"
)

const (
	keyVersion       = 4
	signatureVersion = 4
	minRSABits       = 2048
	armorBegin       = "-----BEGIN "
	armorEnd         = "-----END "
	armorLine        = "-----"
)

var (
	// ErrKeys means that the OpenPGP keys of a project cannot be used.
	ErrKeys = errors.New("invalid signing keys")

	fingerprintHex  = regexp.MustCompile(`^[0-9A-Fa-f]{40}$`)
	signatureHashes = []crypto.Hash{crypto.SHA256, crypto.SHA384, crypto.SHA512}
)

// SigningKeys says which OpenPGP keys sign the releases of a project:
// a file of public keys in ASCII armor, and the fingerprints of the primary
// keys in it that count.
type SigningKeys struct {
	File         string   `yaml:"file"`
	Fingerprints []string `yaml:"fingerprints"`
}

// Validate refuses keys without a file, without a fingerprint, or with a
// fingerprint that is not 40 hex digits or is listed twice.
func (k SigningKeys) Validate() error {
	if k.File == "" {
		return fmt.Errorf("%w: no file", ErrKeys)
	}
	if len(k.Fingerprints) == 0 {
		return fmt.Errorf("%w: no fingerprints", ErrKeys)
	}
	seen := map[string]bool{}
	for _, fingerprint := range k.Fingerprints {
		if !fingerprintHex.MatchString(fingerprint) {
			return fmt.Errorf("%w: fingerprint %q must be the 40 hex digits of a primary key, without blanks", ErrKeys, fingerprint)
		}
		if seen[strings.ToUpper(fingerprint)] {
			return fmt.Errorf("%w: fingerprint %s is listed twice", ErrKeys, fingerprint)
		}
		seen[strings.ToUpper(fingerprint)] = true
	}
	return nil
}

// Keyring holds the public keys that may sign for one project.
type Keyring struct {
	entities openpgp.EntityList
}

// Fingerprints lists the primary keys of the keyring, in upper case.
func (k Keyring) Fingerprints() []string {
	var fingerprints []string
	for _, entity := range k.entities {
		fingerprints = append(fingerprints, fingerprintOf(entity.PrimaryKey))
	}
	return fingerprints
}

// LoadKeyring reads public keys in ASCII armor and keeps those whose primary
// key has one of the fingerprints. Every fingerprint must name a primary key
// that is in the file, is readable, certifies itself and is of an accepted
// kind: version 4, and RSA of at least 2048 bits or Ed25519. A subkey cannot
// be listed, and a file with a secret key is refused.
func LoadKeyring(armored []byte, fingerprints []string) (Keyring, error) {
	if err := (SigningKeys{File: "-", Fingerprints: fingerprints}).Validate(); err != nil {
		return Keyring{}, err
	}
	block, err := singleBlock(armored, openpgp.PublicKeyType)
	if err != nil {
		return Keyring{}, fmt.Errorf("%w: %w", ErrKeys, err)
	}
	entities, err := openpgp.ReadKeyRing(bytes.NewReader(block))
	if err != nil {
		return Keyring{}, fmt.Errorf("%w: %w", ErrKeys, err)
	}
	var keyring Keyring
	for _, fingerprint := range fingerprints {
		index := slices.IndexFunc(entities, func(entity *openpgp.Entity) bool {
			return strings.EqualFold(fingerprintOf(entity.PrimaryKey), fingerprint)
		})
		if index < 0 {
			return Keyring{}, fmt.Errorf("%w: the file has no readable primary key with fingerprint %s", ErrKeys, fingerprint)
		}
		entity := entities[index]
		if entity.PrivateKey != nil {
			return Keyring{}, fmt.Errorf("%w: the file holds the secret key of %s", ErrKeys, fingerprint)
		}
		if err := acceptedKey(entity.PrimaryKey); err != nil {
			return Keyring{}, fmt.Errorf("%w: %s: %w", ErrKeys, fingerprint, err)
		}
		if signature, _ := entity.PrimarySelfSignature(); signature == nil {
			return Keyring{}, fmt.Errorf("%w: %s: the key has no self-signature", ErrKeys, fingerprint)
		}
		keyring.entities = append(keyring.entities, entity)
	}
	return keyring, nil
}

// KeySignature is a verified OpenPGP signature for a file: the file of the
// release that holds it, and the fingerprint of the listed primary key
// that it verifies against.
type KeySignature struct {
	Asset       github.Asset
	Fingerprint string
}

// OpenPGP verifies detached OpenPGP signatures at the time Now returns.
type OpenPGP struct {
	Now func() time.Time
}

// Verify checks that signature signs file under a key of keys, and returns
// the fingerprint of that key's primary key. Only one shape is accepted: one
// detached version 4 signature packet over binary data, with or without ASCII
// armor, hashed with SHA-256, SHA-384 or SHA-512, made by an RSA key of at
// least 2048 bits or an Ed25519 key that is the listed primary key or a
// signing subkey bound to it. The key and its primary key must be neither
// expired nor revoked now, whenever the signature was made, and the signature
// must be neither expired, dated in the future nor older than its key. file is
// read only once the signature and its key have the accepted shape.
func (o OpenPGP) Verify(file io.Reader, signature []byte, keys Keyring) (string, error) {
	body, err := signaturePacket(signature)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrSignature, err)
	}
	reader := bytes.NewReader(body)
	read, err := packet.Read(reader)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrSignature, err)
	}
	made, isSignature := read.(*packet.Signature)
	if !isSignature || reader.Len() != 0 {
		return "", fmt.Errorf("%w: not exactly one signature packet", ErrSignature)
	}
	key, err := signingKey(made, keys)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrSignature, err)
	}
	if _, err := openpgp.CheckDetachedSignature(openpgp.EntityList{key.Entity}, file, bytes.NewReader(body), &packet.Config{Time: o.Now}); err != nil {
		return "", fmt.Errorf("%w: %w", ErrSignature, err)
	}
	return fingerprintOf(key.Entity.PrimaryKey), nil
}

func signaturePacket(signature []byte) ([]byte, error) {
	switch {
	case len(signature) == 0:
		return nil, errors.New("the signature is empty")
	case len(signature) > maxBundleBytes:
		return nil, fmt.Errorf("the signature is larger than %d bytes", maxBundleBytes)
	case bytes.HasPrefix(bytes.TrimSpace(signature), []byte(armorLine)):
		return singleBlock(signature, openpgp.SignatureType)
	}
	return signature, nil
}

func singleBlock(armored []byte, kind string) ([]byte, error) {
	text := bytes.TrimSpace(armored)
	first, last := armorBegin+kind+armorLine, armorEnd+kind+armorLine
	if !bytes.HasPrefix(text, []byte(first)) || !bytes.HasSuffix(text, []byte(last)) || bytes.Count(text, []byte(armorBegin)) != 1 || bytes.Count(text, []byte(armorEnd)) != 1 {
		return nil, fmt.Errorf("not one block of ASCII armor from %q to %q and nothing else", first, last)
	}
	block, err := armor.Decode(bytes.NewReader(text))
	if err != nil {
		return nil, err
	}
	return io.ReadAll(block.Body)
}

func signingKey(made *packet.Signature, keys Keyring) (openpgp.Key, error) {
	switch {
	case made.Version != signatureVersion:
		return openpgp.Key{}, fmt.Errorf("a version %d signature is not accepted", made.Version)
	case made.SigType != packet.SigTypeBinary:
		return openpgp.Key{}, fmt.Errorf("a signature of type 0x%02x is not accepted, only one over binary data", uint8(made.SigType))
	case !slices.Contains(signatureHashes, made.Hash):
		return openpgp.Key{}, fmt.Errorf("a signature hashed with %s is not accepted", made.Hash)
	case made.IssuerKeyId == nil:
		return openpgp.Key{}, errors.New("the signature names no key")
	}
	candidates := keys.entities.KeysByIdUsage(*made.IssuerKeyId, packet.KeyFlagSign)
	if len(candidates) != 1 {
		return openpgp.Key{}, fmt.Errorf("made by key %016X, which is not one signing key of the listed keys", *made.IssuerKeyId)
	}
	key := candidates[0]
	switch {
	case len(key.Entity.Revocations) > 0 || len(key.Revocations) > 0:
		return openpgp.Key{}, fmt.Errorf("key %s is revoked", fingerprintOf(key.PublicKey))
	case made.CreationTime.Before(key.PublicKey.CreationTime):
		return openpgp.Key{}, fmt.Errorf("the signature is older than key %s", fingerprintOf(key.PublicKey))
	}
	if err := acceptedKey(key.PublicKey); err != nil {
		return openpgp.Key{}, err
	}
	return key, acceptedKey(key.Entity.PrimaryKey)
}

func acceptedKey(key *packet.PublicKey) error {
	if key.Version != keyVersion {
		return fmt.Errorf("a version %d key is not accepted", key.Version)
	}
	if key.PubKeyAlgo == packet.PubKeyAlgoRSA {
		if bits, err := key.BitLength(); err != nil || bits < minRSABits {
			return fmt.Errorf("an RSA key of %d bits is not accepted, only %d and more", bits, minRSABits)
		}
		return nil
	}
	if key.PubKeyAlgo == packet.PubKeyAlgoEdDSA {
		if curve, err := key.Curve(); err != nil || curve != packet.Curve25519 {
			return fmt.Errorf("an EdDSA key on %q is not accepted, only Ed25519", curve)
		}
		return nil
	}
	return fmt.Errorf("a key of algorithm %d is not accepted, only RSA and Ed25519", key.PubKeyAlgo)
}

func fingerprintOf(key *packet.PublicKey) string {
	return strings.ToUpper(hex.EncodeToString(key.Fingerprint))
}
