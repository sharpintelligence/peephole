package github_test

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/sharpintelligence/peephole/internal/github"
)

// tagObject is the annotated tag v0.5.18 of github.com/ulikunitz/xz.
const tagObject = "17f23e6b35f96a3fac2e5523fcbaf36b68c74b9b"

// TestFileReadsWhatGitHubAnswered uses recorded answers: a file at an annotated
// tag, a directory, a link to a directory, a submodule and a path that is not
// there. They are cut to the fields that are read.
func TestFileReadsWhatGitHubAnswered(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		path    string
		content string
		want    error
	}{
		"file.json":                {"doc/.gitignore", "# .gitignore\nLZMA2.html\n", nil},
		"directory.json":           {"doc", "", github.ErrNoFile},
		"link-to-a-directory.json": {"scripts/dtc/include-prefixes/arm", "", github.ErrNoFile},
		"submodule.json":           {"sha1collisiondetection", "", github.ErrNoFile},
		"not-found.json":           {"CHANGELOG.md", "", github.ErrNotFound},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			answer, err := os.ReadFile(filepath.Join("testdata", "contents", name)) //nolint:gosec // the names are written in this test
			if err != nil {
				t.Fatal(err)
			}
			client := newClient(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				if want := "/repos/acme/tool/contents/" + test.path + "?ref=" + tagObject; request.URL.String() != want {
					t.Errorf("asked for %s, want %s", request.URL, want)
				}
				if errors.Is(test.want, github.ErrNotFound) {
					writer.WriteHeader(http.StatusNotFound)
				}
				_, _ = writer.Write(answer)
			}))
			file, err := client.File(t.Context(), repository, "acme/tool", tagObject, test.path)
			if !errors.Is(err, test.want) || string(file.Content) != test.content {
				t.Errorf("file = %q, %v, want %q, %v", file.Content, err, test.content, test.want)
			}
			if test.want == nil && file.URL != "https://github.com/ulikunitz/xz/blob/"+tagObject+"/doc/.gitignore" {
				t.Errorf("address = %q", file.URL)
			}
		})
	}
}

func TestFileComparesTheAnswerWithTheQuestion(t *testing.T) {
	t.Parallel()

	answer := func(kind, path, encoding string, size int, content string) string {
		return fmt.Sprintf(`{"type":%q,"path":%q,"encoding":%q,"size":%d,"content":%q}`, kind, path, encoding, size, content)
	}
	largest := bytes.Repeat([]byte("a"), github.MaxFileBytes)
	for name, test := range map[string]struct {
		answer string
		want   error
	}{
		"the file":                {answer("file", "NEWS", "base64", 4, "YWJj\nZA==\n"), nil},
		"an empty file":           {answer("file", "NEWS", "base64", 0, ""), nil},
		"the largest file":        {answer("file", "NEWS", "base64", len(largest), base64.StdEncoding.EncodeToString(largest)), nil},
		"one byte more":           {answer("file", "NEWS", "base64", len(largest)+1, base64.StdEncoding.EncodeToString(append(largest, 'a'))), github.ErrTooLarge},
		"without its content":     {answer("file", "NEWS", "none", 2<<20, ""), github.ErrTooLarge},
		"small, without content":  {answer("file", "NEWS", "none", 4, ""), github.ErrIncomplete},
		"another file":            {answer("file", "OLDS", "base64", 4, "YWJjZA=="), github.ErrIncomplete},
		"another case":            {answer("file", "News", "base64", 4, "YWJjZA=="), github.ErrIncomplete},
		"cut":                     {answer("file", "NEWS", "base64", 5, "YWJjZA=="), github.ErrIncomplete},
		"more than it says":       {answer("file", "NEWS", "base64", 3, "YWJjZA=="), github.ErrIncomplete},
		"another encoding":        {answer("file", "NEWS", "utf-8", 4, "abcd"), github.ErrIncomplete},
		"not in its encoding":     {answer("file", "NEWS", "base64", 4, "?"), github.ErrIncomplete},
		"a link":                  {answer("symlink", "NEWS", "", 4, ""), github.ErrNoFile},
		"no type":                 {`{"path":"NEWS"}`, github.ErrIncomplete},
		"nothing":                 {`{}`, github.ErrIncomplete},
		"something else entirely": {`"NEWS"`, github.ErrIncomplete},
		"an empty directory":      {` []`, github.ErrNoFile},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			client := newClient(t, routes{"/repos/acme/tool/contents/NEWS": test.answer})
			if file, err := client.File(t.Context(), repository, "acme/tool", tagObject, "NEWS"); !errors.Is(err, test.want) || err != nil && file.Content != nil {
				t.Errorf("%d bytes, %v, want %v", len(file.Content), err, test.want)
			}
		})
	}
}

// TestFileIsReadOnlyAtAnObject refuses every name whose content can change,
// before anything is asked.
func TestFileIsReadOnlyAtAnObject(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, request *http.Request) { t.Errorf("asked for %s", request.URL) }))
	t.Cleanup(server.Close)
	client, err := github.New(github.Options{APIURL: server.URL, Credentials: staticToken("secret")})
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"", "main", "v1.2.3", "refs/tags/v1.2.3", tagObject[:12], tagObject + "0", "X" + tagObject[1:], tagObject + "\n"} {
		if _, err := client.File(t.Context(), repository, "acme/tool", name, "NEWS"); !errors.Is(err, github.ErrIncomplete) {
			t.Errorf("%q: %v", name, err)
		}
	}
}
