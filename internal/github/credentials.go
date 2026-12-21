package github

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	tokenRefreshMargin = 5 * time.Minute
	assertionBackdate  = time.Minute
	assertionLifetime  = 9 * time.Minute
	assertionHeader    = `{"alg":"RS256","typ":"JWT"}`
	minimumKeyBits     = 2048
	readAccess         = "read"
	writeAccess        = "write"
)

// ErrCredentials means no usable token could be obtained. It never contains a secret.
var ErrCredentials = errors.New("no GitHub token")

// Credentials supply a token that can read one repository.
type Credentials interface {
	Token(ctx context.Context, repository string) (string, error)
}

// TokenFile reads a token from a file each time, so that it can be rotated.
type TokenFile string

// Token implements Credentials.
func (f TokenFile) Token(context.Context, string) (string, error) {
	return readSecret(string(f))
}

func readSecret(path string) (string, error) {
	content, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrCredentials, err)
	}
	secret := strings.TrimSpace(string(content))
	if secret == "" || strings.ContainsAny(secret, " \t\r\n") {
		return "", fmt.Errorf("%w: %s does not hold exactly one token", ErrCredentials, path)
	}
	return secret, nil
}

type expiringToken struct {
	value     string
	expiresAt time.Time
}

type tokenCache struct {
	mutex  sync.Mutex
	tokens map[string]expiringToken
}

func (c *tokenCache) token(repository string, now time.Time, issue func() (expiringToken, error)) (string, error) {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	if cached := c.tokens[repository]; now.Add(tokenRefreshMargin).Before(cached.expiresAt) {
		return cached.value, nil
	}
	issued, err := issue()
	if err != nil {
		return "", err
	}
	if issued.value == "" || !issued.expiresAt.After(now) {
		return "", fmt.Errorf("%w: the issued token is empty or expired", ErrCredentials)
	}
	if c.tokens == nil {
		c.tokens = map[string]expiringToken{}
	}
	c.tokens[repository] = issued
	return issued.value, nil
}

type tokenResponse struct {
	Token     string    `json:"token"`
	ExpiresAt time.Time `json:"expires_at"`
}

// TokenEndpoint asks another service for a short-lived token. BearerFile is
// read again for every request to it.
type TokenEndpoint struct {
	URL        string
	BearerFile string
	HTTPClient *http.Client
	Now        func() time.Time

	cache tokenCache
}

// Token implements Credentials.
func (e *TokenEndpoint) Token(ctx context.Context, repository string) (string, error) {
	return e.cache.token(repository, e.Now(), func() (expiringToken, error) {
		bearer, err := readSecret(e.BearerFile)
		if err != nil {
			return expiringToken{}, err
		}
		address, err := url.Parse(e.URL)
		if err != nil {
			return expiringToken{}, fmt.Errorf("%w: invalid token endpoint URL", ErrCredentials)
		}
		query := address.Query()
		query.Set("repo", repository)
		address.RawQuery = query.Encode()
		return requestToken(ctx, withoutRedirects(e.HTTPClient), http.MethodGet, address.String(), bearer, nil)
	})
}

func withoutRedirects(client *http.Client) *http.Client {
	pinned := *client
	pinned.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &pinned
}

func requestToken(ctx context.Context, client *http.Client, method, address, bearer string, payload []byte) (expiringToken, error) {
	received, err := exchange(ctx, client, method, address, bearer, nil, payload)
	if err != nil {
		return expiringToken{}, fmt.Errorf("%w: %w", ErrCredentials, err)
	}
	if received.status != http.StatusOK && received.status != http.StatusCreated {
		return expiringToken{}, fmt.Errorf("%w: the issuer answered %d", ErrCredentials, received.status)
	}
	var issued tokenResponse
	if err := json.Unmarshal(received.body, &issued); err != nil {
		return expiringToken{}, fmt.Errorf("%w: the issuer sent malformed JSON", ErrCredentials)
	}
	return expiringToken{value: issued.Token, expiresAt: issued.ExpiresAt}, nil
}

// App authenticates as a GitHub App and narrows every token to one repository
// and to the permissions peephole needs. With ProposesFixes the token can
// write contents and pull requests, and do nothing else.
type App struct {
	ID               string
	PrivateKeyFile   string
	APIURL           string
	ProposesFixes    bool
	CanComment       bool
	ReportRepository string
	HTTPClient       *http.Client
	Now              func() time.Time

	cache tokenCache
}

// Token implements Credentials.
func (a *App) Token(ctx context.Context, repository string) (string, error) {
	return a.cache.token(repository, a.Now(), func() (expiringToken, error) {
		assertion, err := a.assertion()
		if err != nil {
			return expiringToken{}, err
		}
		installation, err := a.installation(ctx, repository, assertion)
		if err != nil {
			return expiringToken{}, err
		}
		_, name, _ := strings.Cut(repository, "/")
		payload, err := json.Marshal(map[string]any{"repositories": []string{name}, "permissions": a.permissions(repository)})
		if err != nil {
			return expiringToken{}, err
		}
		address := strings.TrimSuffix(a.APIURL, "/") + "/app/installations/" + strconv.FormatInt(installation, 10) + "/access_tokens"
		return requestToken(ctx, a.HTTPClient, http.MethodPost, address, assertion, payload)
	})
}

func (a *App) permissions(repository string) map[string]string {
	if a.ProposesFixes {
		return map[string]string{"metadata": readAccess, "contents": writeAccess, "pull_requests": writeAccess}
	}
	permissions := map[string]string{
		"metadata": readAccess, "contents": readAccess, "pull_requests": readAccess,
		"checks": readAccess, "statuses": readAccess, "actions": readAccess,
	}
	if a.CanComment {
		permissions["pull_requests"] = writeAccess
	}
	if a.ReportRepository != "" && repository == a.ReportRepository {
		permissions["issues"] = writeAccess
	}
	return permissions
}

func (a *App) installation(ctx context.Context, repository, assertion string) (int64, error) {
	address := strings.TrimSuffix(a.APIURL, "/") + "/repos/" + repository + "/installation"
	received, err := exchange(ctx, a.HTTPClient, http.MethodGet, address, assertion, nil, nil)
	if err != nil {
		return 0, fmt.Errorf("%w: %w", ErrCredentials, err)
	}
	var found struct {
		ID int64 `json:"id"`
	}
	if received.status != http.StatusOK || json.Unmarshal(received.body, &found) != nil || found.ID == 0 {
		return 0, fmt.Errorf("%w: the App has no installation for %s (status %d)", ErrCredentials, repository, received.status)
	}
	return found.ID, nil
}

func (a *App) assertion() (string, error) {
	key, err := readPrivateKey(a.PrivateKeyFile)
	if err != nil {
		return "", err
	}
	now := a.Now()
	claims, err := json.Marshal(map[string]any{
		"iat": now.Add(-assertionBackdate).Unix(), "exp": now.Add(assertionLifetime).Unix(), "iss": a.ID,
	})
	if err != nil {
		return "", err
	}
	encoding := base64.RawURLEncoding
	input := encoding.EncodeToString([]byte(assertionHeader)) + "." + encoding.EncodeToString(claims)
	sum := sha256.Sum256([]byte(input))
	signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		return "", fmt.Errorf("%w: sign: %w", ErrCredentials, err)
	}
	return input + "." + encoding.EncodeToString(signature), nil
}

func readPrivateKey(path string) (*rsa.PrivateKey, error) {
	content, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrCredentials, err)
	}
	block, _ := pem.Decode(content)
	if block == nil {
		return nil, fmt.Errorf("%w: %s holds no PEM block", ErrCredentials, path)
	}
	key, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	if err != nil {
		parsed, _ := x509.ParsePKCS8PrivateKey(block.Bytes)
		rsaKey, isRSA := parsed.(*rsa.PrivateKey)
		if !isRSA {
			return nil, fmt.Errorf("%w: %s is not an RSA private key", ErrCredentials, path)
		}
		key = rsaKey
	}
	if key.N.BitLen() < minimumKeyBits {
		return nil, fmt.Errorf("%w: the key in %s is shorter than %d bits", ErrCredentials, path, minimumKeyBits)
	}
	return key, nil
}
