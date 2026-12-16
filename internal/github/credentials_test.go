package github_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/github"
)

func writeFile(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func clock() time.Time { return now }

func TestTokenFile(t *testing.T) {
	t.Parallel()

	path := writeFile(t, "first\n")
	credentials := github.TokenFile(path)
	if got, err := credentials.Token(t.Context(), repository); err != nil || got != "first" {
		t.Errorf("token = %q, %v", got, err)
	}
	if err := os.WriteFile(path, []byte("second"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := credentials.Token(t.Context(), repository); err != nil || got != "second" {
		t.Errorf("token after rotation = %q, %v", got, err)
	}
	for _, bad := range []string{"", "\n", "two words"} {
		_, err := github.TokenFile(writeFile(t, bad)).Token(t.Context(), repository)
		if !errors.Is(err, github.ErrCredentials) || strings.Contains(err.Error(), "two words") {
			t.Errorf("%q: error = %v", bad, err)
		}
	}
	if _, err := github.TokenFile(path+"x").Token(t.Context(), repository); !errors.Is(err, github.ErrCredentials) {
		t.Errorf("missing file: %v", err)
	}
}

func TestTokenEndpoint(t *testing.T) {
	t.Parallel()

	var requests atomic.Int32
	var bearer atomic.Value
	bearer.Store("one")
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		requests.Add(1)
		if request.Method != http.MethodGet || request.URL.Query().Get("repo") == "" || request.URL.Query().Get("keep") != "1" || request.Header.Get("Authorization") != "Bearer "+bearer.Load().(string) {
			writer.WriteHeader(http.StatusForbidden)
			return
		}
		_ = json.NewEncoder(writer).Encode(map[string]any{"token": "for " + request.URL.Query().Get("repo"), "expires_at": now.Add(time.Hour)})
	}))
	t.Cleanup(server.Close)

	var elapsed atomic.Int64
	path := writeFile(t, "one")
	endpoint := &github.TokenEndpoint{URL: server.URL + "/token?keep=1", BearerFile: path, HTTPClient: server.Client(), Now: func() time.Time { return now.Add(time.Duration(elapsed.Load())) }}
	for _, name := range []string{repository, repository, "acme/other"} {
		if got, err := endpoint.Token(t.Context(), name); err != nil || got != "for "+name {
			t.Errorf("%s: %q, %v", name, got, err)
		}
	}
	if requests.Load() != 2 {
		t.Errorf("%d requests, want one for each repository", requests.Load())
	}
	bearer.Store("two")
	if err := os.WriteFile(path, []byte("two"), 0o600); err != nil {
		t.Fatal(err)
	}
	elapsed.Store(int64(56 * time.Minute))
	if _, err := endpoint.Token(t.Context(), repository); err != nil || requests.Load() != 3 {
		t.Errorf("a token close to its expiry was not renewed with the new bearer: %v after %d requests", err, requests.Load())
	}
}

func TestTokenEndpointRefuses(t *testing.T) {
	t.Parallel()

	for name, answer := range map[string]http.HandlerFunc{
		"denied": func(writer http.ResponseWriter, _ *http.Request) {
			writer.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(writer, "hunter2")
		},
		"malformed": func(writer http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(writer, "hunter2") },
		"empty": func(writer http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(writer, `{"token":"","expires_at":"2027-01-01T00:00:00Z"}`)
		},
		"expired": func(writer http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(writer, `{"token":"hunter2","expires_at":"2026-01-01T00:00:00Z"}`)
		},
		"no expiry": func(writer http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(writer, `{"token":"hunter2"}`)
		},
		"redirect": func(writer http.ResponseWriter, request *http.Request) {
			http.Redirect(writer, request, "/elsewhere", http.StatusFound)
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			server := httptest.NewServer(answer)
			t.Cleanup(server.Close)
			endpoint := &github.TokenEndpoint{URL: server.URL, BearerFile: writeFile(t, "bearer"), HTTPClient: server.Client(), Now: clock}
			_, err := endpoint.Token(t.Context(), repository)
			if !errors.Is(err, github.ErrCredentials) || strings.Contains(err.Error(), "hunter2") {
				t.Errorf("error = %v", err)
			}
		})
	}
	for name, endpoint := range map[string]*github.TokenEndpoint{
		"no bearer":   {URL: "http://127.0.0.1:1", BearerFile: "/nonexistent"},
		"bad URL":     {URL: "http://[", BearerFile: writeFile(t, "bearer")},
		"unreachable": {URL: "http://127.0.0.1:1", BearerFile: writeFile(t, "bearer")},
	} {
		endpoint.HTTPClient, endpoint.Now = http.DefaultClient, clock
		if _, err := endpoint.Token(t.Context(), repository); !errors.Is(err, github.ErrCredentials) {
			t.Errorf("%s: error = %v", name, err)
		}
	}
}

func encodeKey(t *testing.T, kind string, key any) string {
	t.Helper()
	var der []byte
	var err error
	if rsaKey, ok := key.(*rsa.PrivateKey); ok && kind == "RSA PRIVATE KEY" {
		der = x509.MarshalPKCS1PrivateKey(rsaKey)
	} else if der, err = x509.MarshalPKCS8PrivateKey(key); err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}))
}

func newKey(t *testing.T, bits int) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func validAssertion(key *rsa.PublicKey, authorization string) bool {
	parts := strings.Split(strings.TrimPrefix(authorization, "Bearer "), ".")
	if len(parts) != 3 {
		return false
	}
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return false
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	claims, _ := base64.RawURLEncoding.DecodeString(parts[1])
	var decoded struct {
		Issuer  string `json:"iss"`
		Expires int64  `json:"exp"`
	}
	return json.Unmarshal(claims, &decoded) == nil && decoded.Issuer == "12" && decoded.Expires > now.Unix() &&
		decoded.Expires <= now.Add(10*time.Minute).Unix() && rsa.VerifyPKCS1v15(key, crypto.SHA256, sum[:], signature) == nil
}

func TestApp(t *testing.T) {
	t.Parallel()

	key := newKey(t, 2048)
	for _, kind := range []string{"RSA PRIVATE KEY", "PRIVATE KEY"} {
		for _, comments := range []bool{false, true} {
			t.Run(kind, func(t *testing.T) {
				t.Parallel()

				server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
					if !validAssertion(&key.PublicKey, request.Header.Get("Authorization")) {
						writer.WriteHeader(http.StatusUnauthorized)
						return
					}
					if request.URL.Path == "/repos/acme/shop/installation" {
						_, _ = io.WriteString(writer, `{"id":5}`)
						return
					}
					var asked struct {
						Repositories []string          `json:"repositories"`
						Permissions  map[string]string `json:"permissions"`
					}
					_ = json.NewDecoder(request.Body).Decode(&asked)
					wantPulls := map[bool]string{false: "read", true: "write"}[comments]
					if request.URL.Path != "/app/installations/5/access_tokens" || len(asked.Repositories) != 1 || asked.Repositories[0] != "shop" ||
						asked.Permissions["pull_requests"] != wantPulls || asked.Permissions["contents"] != "read" || len(asked.Permissions) != 6 {
						writer.WriteHeader(http.StatusUnprocessableEntity)
						return
					}
					writer.WriteHeader(http.StatusCreated)
					_ = json.NewEncoder(writer).Encode(map[string]any{"token": "issued", "expires_at": now.Add(time.Hour)})
				}))
				t.Cleanup(server.Close)
				app := &github.App{ID: "12", PrivateKeyFile: writeFile(t, encodeKey(t, kind, key)), APIURL: server.URL + "/", CanComment: comments, HTTPClient: server.Client(), Now: clock}
				if got, err := app.Token(t.Context(), repository); err != nil || got != "issued" {
					t.Errorf("token = %q, %v", got, err)
				}
				if _, err := app.Token(t.Context(), "acme/uninstalled"); !errors.Is(err, github.ErrCredentials) {
					t.Errorf("uninstalled: %v", err)
				}
			})
		}
	}
}

func TestAppRefusesBadKeys(t *testing.T) {
	t.Parallel()

	curve, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	paths := map[string]string{
		"missing":   "/nonexistent",
		"not PEM":   writeFile(t, "key"),
		"not a key": writeFile(t, string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("x")}))),
		"not RSA":   writeFile(t, encodeKey(t, "PRIVATE KEY", curve)),
		"too short": writeFile(t, encodeKey(t, "PRIVATE KEY", newKey(t, 1024))),
		"no server": writeFile(t, encodeKey(t, "PRIVATE KEY", newKey(t, 2048))),
	}
	for name, path := range paths {
		app := &github.App{ID: "12", PrivateKeyFile: path, APIURL: "http://127.0.0.1:1", HTTPClient: http.DefaultClient, Now: clock}
		if _, err := app.Token(t.Context(), repository); !errors.Is(err, github.ErrCredentials) {
			t.Errorf("%s: error = %v", name, err)
		}
	}
}

func TestClientReportsMissingCredentials(t *testing.T) {
	t.Parallel()

	client, err := github.New(github.Options{APIURL: "http://127.0.0.1:1", Credentials: github.TokenFile("/nonexistent")})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.CreateComment(t.Context(), repository, 1, "x"); !errors.Is(err, github.ErrCredentials) {
		t.Errorf("error = %v", err)
	}
}

func TestAppAsksForIssuesOnlyForTheReportRepository(t *testing.T) {
	t.Parallel()

	key := newKey(t, 2048)
	asked := map[string]map[string]string{}
	var mutex sync.Mutex
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if strings.HasSuffix(request.URL.Path, "/installation") {
			_, _ = io.WriteString(writer, `{"id":5}`)
			return
		}
		var payload struct {
			Repositories []string          `json:"repositories"`
			Permissions  map[string]string `json:"permissions"`
		}
		_ = json.NewDecoder(request.Body).Decode(&payload)
		mutex.Lock()
		asked[payload.Repositories[0]] = payload.Permissions
		mutex.Unlock()
		writer.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(writer).Encode(map[string]any{"token": "issued", "expires_at": now.Add(time.Hour)})
	}))
	t.Cleanup(server.Close)
	app := &github.App{ID: "12", PrivateKeyFile: writeFile(t, encodeKey(t, "PRIVATE KEY", key)), APIURL: server.URL + "/", ReportRepository: "acme/reports", HTTPClient: server.Client(), Now: clock}
	for _, repository := range []string{"acme/reports", "acme/shop"} {
		if _, err := app.Token(t.Context(), repository); err != nil {
			t.Fatal(err)
		}
	}
	if asked["reports"]["issues"] != "write" || asked["reports"]["pull_requests"] != "read" {
		t.Errorf("report repository: %v", asked["reports"])
	}
	if _, found := asked["shop"]["issues"]; found || len(asked["shop"]) != 6 {
		t.Errorf("other repository: %v", asked["shop"])
	}
}
