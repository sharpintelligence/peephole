package render_test

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/render"
)

func TestParseRemote(t *testing.T) {
	t.Parallel()

	commit := strings.Repeat("a", 40)
	for entry, want := range map[string]render.RemoteSource{
		"https://github.com/acme/base//deploy/all?ref=" + commit: {Repository: "acme/base", Commit: commit, Directory: "deploy/all"},
		"github.com/acme/base?ref=" + commit:                     {Repository: "acme/base", Commit: commit, Directory: "."},
		"https://github.com/acme/base.git//deploy?ref=" + commit: {Repository: "acme/base", Commit: commit, Directory: "deploy"},
		"https://github.com/acme/base//../x?ref=" + commit:       {},
		"https://github.com/acme/base?ref=v1.2.3":                {},
		"https://github.com/acme/base":                           {},
		"https://github.com/acme/base?ref=" + commit + "&a=b":    {},
		"https://other.example/acme/base?ref=" + commit:          {},
		"https://github.com/acme/base/raw/" + commit + "/a.yaml": {},
		"git@github.com:acme/base?ref=" + commit:                 {},
	} {
		got, pinned := render.ParseRemote(entry)
		if got != want || pinned != (want.Commit != "") || !render.IsRemote(entry) {
			t.Errorf("%s: %+v, %t", entry, got, pinned)
		}
	}
	if render.IsRemote("../base") {
		t.Error("a local path counts as remote")
	}
}

func TestWithin(t *testing.T) {
	t.Parallel()

	for relative, want := range map[string]string{"../b": "b", "./c.yaml": "a/c.yaml", "..": ".", "../..": "", "../../b": "", "/etc": "", `..\b`: ""} {
		got, err := render.Within("a", relative)
		if got != want || (err != nil) != (want == "") || err != nil && !errors.Is(err, render.ErrOutside) {
			t.Errorf("%q: %q, %v", relative, got, err)
		}
	}
}

func TestBases(t *testing.T) {
	t.Parallel()

	bases, err := render.Bases([]byte("resources: [a]\ncomponents: [b]\nbases: [c]\ngenerators: [d]\nimages: [{name: e}]"))
	if err != nil || strings.Join(bases, " ") != "a b c d" {
		t.Errorf("bases = %v, %v", bases, err)
	}
	if _, err := render.Bases([]byte("a: b: c")); err == nil {
		t.Error("malformed YAML was accepted")
	}
}

func answer(reasons, diff string) string {
	return `{"request":"DIGEST","reasons":` + reasons + `,"added":0,"changed":0,"removed":0,"visible":0,"complete":true,"left_out":[],"unused":[],"diff":"` + diff + `","diff_truncated":false,"tool":"helm"}`
}

func TestClientRefusesWhatTheContractDoesNotAllow(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		status int
		body   string
		valid  bool
	}{
		"complete":           {http.StatusOK, answer(`[{"code":"crd-added","detail":"a"}]`, ""), true},
		"only no reasons":    {http.StatusOK, `{"reasons":[]}`, false},
		"no unused files":    {http.StatusOK, strings.Replace(answer("[]", ""), `"unused":[],`, "", 1), false},
		"not complete or so": {http.StatusOK, strings.Replace(answer("[]", ""), `"complete":true,`, "", 1), false},
		"null":               {http.StatusOK, strings.Replace(answer("[]", ""), `"unused":[]`, `"unused":null`, 1), false},
		"more text":          {http.StatusOK, answer("[]", "") + answer("[]", ""), false},
		"another request":    {http.StatusOK, strings.Replace(answer("[]", ""), "DIGEST", "0", 1), false},
		"unknown field":      {http.StatusOK, strings.Replace(answer("[]", ""), "{", `{"result":"reversible",`, 1), false},
		"negative count":     {http.StatusOK, strings.Replace(answer("[]", ""), `"added":0`, `"added":-1`, 1), false},
		"code with text":     {http.StatusOK, answer(`[{"code":"[a](b)","detail":"a"}]`, ""), false},
		"reason, no code":    {http.StatusOK, answer(`[{"detail":"a"}]`, ""), false},
		"long diff":          {http.StatusOK, answer("[]", strings.Repeat("x", render.MaxDiffBytes+1)), false},
		"long answer":        {http.StatusOK, strings.Repeat(" ", render.MaxResponseBytes+1), false},
		"not JSON":           {http.StatusOK, "ok", false},
		"error":              {http.StatusInternalServerError, `{"reasons":[]}`, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				if request.URL.Path != render.Path || request.Header.Get("Content-Type") != "application/json" || request.Header.Get("Authorization") != "" {
					t.Errorf("request %s with %v", request.URL, request.Header)
				}
				question, _ := io.ReadAll(request.Body)
				writer.WriteHeader(test.status)
				_, _ = io.WriteString(writer, strings.ReplaceAll(test.body, "DIGEST", render.Digest(question)))
			}))
			t.Cleanup(server.Close)
			response, err := render.Client{URL: server.URL, HTTP: server.Client()}.Render(t.Context(), render.Request{})
			if (err == nil) != test.valid || test.valid && response.Reasons[0].Code != facts.CRDAdded {
				t.Errorf("response = %+v, %v", response, err)
			}
		})
	}
}

func TestClientWithoutAWorker(t *testing.T) {
	t.Parallel()

	for _, address := range []string{"http://127.0.0.1:1", "://"} {
		if _, err := (render.Client{URL: address, HTTP: http.DefaultClient}).Render(t.Context(), render.Request{}); err == nil {
			t.Errorf("%s: no error", address)
		}
	}
	large := render.Request{Before: render.Source{Files: []render.File{{Path: "a", Content: make([]byte, render.MaxRequestBytes)}}}}
	response, err := render.Client{}.Render(t.Context(), large)
	if err != nil || len(response.Reasons) != 1 || response.Reasons[0].Code != facts.RenderTooLarge {
		t.Errorf("a large request: %+v, %v", response, err)
	}
}
