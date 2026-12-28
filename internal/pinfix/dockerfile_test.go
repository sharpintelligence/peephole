package pinfix

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

const (
	grypeAMD64 = "https://github.com/anchore/grype/releases/download/v0.124.0/grype_0.124.0_linux_amd64.tar.gz"
	grypeARM64 = "https://github.com/anchore/grype/releases/download/v0.124.0/grype_0.124.0_linux_arm64.tar.gz"
	oldAMD64   = "f1ba7e2917ee1395618de20a98da0aa7c0fb1788927797651047c50502a37538"
	oldARM64   = "819e5be3d9516432fedb7b6b56df7306c3a16607606dfc05826eefbb00e471da"
	newAMD64   = "eac3d7bfde660dcf286c32da3e470e1dd957fe5fe31bf4b32967587b35fb28fe"
	newARM64   = "aa47fcf12b17facbb55c7d620ce2eb819e2bc4a2fd3f1b5a67c416532cb5f145"
)

func TestFindTheGrypeChecksumsThatRenovateLeftBehind(t *testing.T) {
	t.Parallel()
	stale, err := Find("Dockerfile", recorded(t, "grype-0.124.0/base.txt"), recorded(t, "grype-0.124.0/bot.txt"))
	if err != nil {
		t.Fatal(err)
	}
	want := []Stale{{
		Path: "Dockerfile", Variable: "GRYPE_VERSION", From: "0.122.1", To: "0.124.0",
		Pins: []Pin{
			{Line: 57, Sum: oldAMD64, URL: grypeAMD64, Previous: strings.ReplaceAll(grypeAMD64, "0.124.0", "0.122.1")},
			{Line: 63, Sum: oldARM64, URL: grypeARM64, Previous: strings.ReplaceAll(grypeARM64, "0.124.0", "0.122.1")},
		},
	}}
	if !reflect.DeepEqual(stale, want) {
		t.Fatalf("stale = %+v", stale)
	}
}

func TestFindOnlyWhenNothingButArgumentsChanged(t *testing.T) {
	t.Parallel()
	const pinned = "ARG TOOL_VERSION=%s\nARG OTHER=1\nFROM scratch\nARG TOOL_VERSION\nADD --checksum=sha256:" + oldAMD64 + " https://github.com/o/tool/releases/download/v${TOOL_VERSION}/tool-$TOOL_VERSION.tgz /tool.tgz\n"
	before := strings.ReplaceAll(pinned, "%s", "1.0.0")
	for name, test := range map[string]struct {
		before, after string
		pins          int
	}{
		"only the version":           {before, strings.ReplaceAll(pinned, "%s", "1.1.0"), 1},
		"the checksum too":           {before, strings.ReplaceAll(strings.ReplaceAll(pinned, "%s", "1.1.0"), oldAMD64, newAMD64), 0},
		"another line":               {before, strings.ReplaceAll(strings.ReplaceAll(pinned, "%s", "1.1.0"), "FROM scratch", "FROM busybox"), 0},
		"a line added":               {before, strings.ReplaceAll(pinned, "%s", "1.1.0") + "RUN true\n", 0},
		"nothing":                    {before, before, 0},
		"an argument renamed":        {before, strings.ReplaceAll(strings.ReplaceAll(pinned, "%s", "1.0.0"), "ARG OTHER=1", "ARG ANOTHER=1"), 0},
		"an argument nobody uses":    {before, strings.ReplaceAll(strings.ReplaceAll(pinned, "%s", "1.0.0"), "ARG OTHER=1", "ARG OTHER=2"), 0},
		"a version without checksum": {"ARG A=1\nRUN true\n", "ARG A=2\nRUN true\n", 0},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			stale, err := Find("Dockerfile", []byte(test.before), []byte(test.after))
			if err != nil {
				t.Fatal(err)
			}
			pins := 0
			for _, moved := range stale {
				pins += len(moved.Pins)
			}
			if pins != test.pins {
				t.Fatalf("found %+v", stale)
			}
		})
	}
}

func TestFindRefusesAddressesItCannotWorkOut(t *testing.T) {
	t.Parallel()
	for name, file := range map[string]string{
		"an argument without a value": "ARG V=%s\nADD --checksum=sha256:" + oldAMD64 + " https://github.com/o/r/releases/download/v${V}/r_${TARGETARCH}.tgz /r.tgz\n",
		"two values":                  "ARG V=%s\nARG V=9\nADD --checksum=sha256:" + oldAMD64 + " https://github.com/o/r/releases/download/v${V}/r.tgz /r.tgz\n",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			before, after := strings.Replace(file, "%s", "1", 1), strings.Replace(file, "%s", "2", 1)
			if _, err := Find("Dockerfile", []byte(before), []byte(after)); !errors.Is(err, ErrUnplaced) {
				t.Fatalf("err = %v", err)
			}
		})
	}
}

func TestFindAddressesOfBothVersions(t *testing.T) {
	t.Parallel()
	before := "ARG V=1\nADD --link --checksum=sha256:" + oldAMD64 + " --chmod=755 https://github.com/o/r/releases/download/v$V/r.tgz /r.tgz"
	after := strings.Replace(before, "V=1", "V=2", 1)
	stale, err := Find("Dockerfile", []byte(before), []byte(after))
	if err != nil || len(stale) != 1 || len(stale[0].Pins) != 1 {
		t.Fatalf("stale = %+v, %v", stale, err)
	}
	if pin := stale[0].Pins[0]; pin.URL != "https://github.com/o/r/releases/download/v2/r.tgz" || pin.Previous != "https://github.com/o/r/releases/download/v1/r.tgz" {
		t.Fatalf("pin = %+v", pin)
	}
}

func TestAFileIsReadAndRewrittenAsWhatItsNameSays(t *testing.T) {
	t.Parallel()
	dockerfile := "ARG V_VERSION=1\nADD --checksum=sha256:" + oldAMD64 + " https://github.com/o/r/releases/download/v${V_VERSION}/r.tgz /r.tgz\n"
	role := "v_version: \"1\"\nv_url: https://github.com/o/r/releases/download/v{{ v_version }}/r.tgz\nv_sha256: " + oldAMD64 + "\n"
	for name, want := range map[string]struct{ dockerfile, yaml bool }{
		"Dockerfile": {dockerfile: true}, "build/Containerfile.release": {dockerfile: true}, "app.Dockerfile": {dockerfile: true},
		"Dockerfile.yaml": {yaml: true}, "Containerfile.yml": {yaml: true}, "defaults/main.yml": {yaml: true}, "notes.txt": {},
		"defaults/main.YML": {}, "defaults/main.Yaml": {}, "Dockerfile.YAML": {dockerfile: true},
	} {
		for kind, test := range map[string]struct {
			before, after string
			want          bool
		}{
			"dockerfile": {dockerfile, strings.Replace(dockerfile, "VERSION=1", "VERSION=2", 1), want.dockerfile},
			"yaml":       {role, strings.Replace(role, `"1"`, `"2"`, 1), want.yaml},
		} {
			stale, err := LeftBehind(name, "+version", []byte(test.before), []byte(test.after), nil)
			if err != nil || (len(stale) == 1) != test.want {
				t.Errorf("%s with the text of a %s: %+v, %v", name, kind, stale, err)
			}
			if !test.want {
				continue
			}
			fixed, err := rewrite(name, []byte(test.after), map[int]string{stale[0].Pins[0].Line: newAMD64})
			if err != nil || string(fixed) != strings.Replace(test.after, oldAMD64, newAMD64, 1) {
				t.Errorf("%s rewritten to %q, %v", name, fixed, err)
			}
		}
	}
}

func TestRewriteChangesOnlyTheChecksums(t *testing.T) {
	t.Parallel()
	fixed, err := Rewrite(recorded(t, "grype-0.124.0/bot.txt"), map[int]string{57: newAMD64, 63: newARM64})
	if err != nil {
		t.Fatal(err)
	}
	if string(fixed) != string(recorded(t, "grype-0.124.0/fixed.txt")) {
		t.Fatalf("the rewrite differs from the fix made by hand:\n%s", fixed)
	}
	for name, sums := range map[string]map[int]string{
		"a line that is not a checksum": {1: newAMD64},
		"a line beyond the end":         {500: newAMD64},
		"line zero":                     {0: newAMD64},
		"a sum that is not hex":         {57: strings.ToUpper(newAMD64)},
	} {
		if _, err := Rewrite(recorded(t, "grype-0.124.0/bot.txt"), sums); err == nil {
			t.Errorf("%s: rewritten", name)
		}
	}
}
