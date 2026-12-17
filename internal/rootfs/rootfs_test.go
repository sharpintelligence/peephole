package rootfs_test

import (
	"slices"
	"testing"

	"github.com/sharpintelligence/peephole/internal/rootfs"
)

func debian(programs ...string) *rootfs.Image {
	image := rootfs.New(rootfs.Config{Environment: []string{"LANG=C", "PATH=/app/bin:/usr/bin:/bin"}, WorkingDirectory: "/app"})
	image.AddLink("/bin", "usr/bin")
	for _, program := range programs {
		image.AddFile(program, true)
	}
	return image
}

func TestGone(t *testing.T) {
	t.Parallel()

	before := debian("/usr/bin/dash", "/usr/bin/python3.11", "/app/bin/server", "/opt/tool", "/usr/lib/libc.so.6")
	before.AddLink("/usr/bin/sh", "dash")
	before.AddLink("/usr/bin/python3", "/usr/bin/python3.11")
	before.AddLink("/usr/bin/broken", "nowhere")
	before.AddLink("/usr/bin/loop", "loop")
	before.AddFile("/etc/passwd", false)
	after := debian("/usr/bin/dash", "/usr/bin/python3.12", "/usr/local/server", "/opt/tool")
	after.AddLink("/usr/bin/sh", "/bin/dash")
	after.AddLink("/usr/bin/python3", "python3.12")
	after.AddLink("/app/bin/server", "../../usr/local/server")
	if got, want := rootfs.Gone(before, after), []string{"/bin/python3.11", "/usr/bin/python3.11", "python3.11"}; !slices.Equal(got, want) {
		t.Errorf("gone = %v, want %v", got, want)
	}
	if got := rootfs.Gone(before, debian("/usr/bin/python3.11", "/opt/tool")); !slices.Contains(got, "sh") || !slices.Contains(got, "/bin/sh") || slices.Contains(got, "/opt/tool") || slices.Contains(got, "broken") {
		t.Errorf("gone = %v", got)
	}
	unset := rootfs.New(rootfs.Config{})
	unset.AddFile("/bin/sh", true)
	if got := rootfs.Gone(unset, rootfs.New(rootfs.Config{})); !slices.Equal(got, []string{"/bin/sh", "sh"}) {
		t.Errorf("without PATH: gone = %v", got)
	}
}

func TestGoneInTheWorkingDirectory(t *testing.T) {
	t.Parallel()

	before := rootfs.New(rootfs.Config{WorkingDirectory: "/app"})
	for _, program := range []string{"/app/server", "/app/bin/tool", "/app/kept", "/srv/other"} {
		before.AddFile(program, true)
	}
	after := rootfs.New(rootfs.Config{WorkingDirectory: "/app"})
	after.AddFile("/app/kept", true)
	if got, want := rootfs.Gone(before, after), []string{"./bin/tool", "./server", "/app/bin/tool", "/app/server", "/srv/other"}; !slices.Equal(got, want) {
		t.Errorf("gone = %v, want %v", got, want)
	}
	root := rootfs.New(rootfs.Config{})
	root.AddFile("/server", true)
	root.AddFile("/opt/tool", true)
	if got, want := rootfs.Gone(root, after), []string{"./server", "/opt/tool", "/server"}; !slices.Equal(got, want) {
		t.Errorf("gone = %v, want %v", got, want)
	}
}

func TestMissingAtStart(t *testing.T) {
	t.Parallel()

	with := func(image *rootfs.Image, entrypoint, command []string) *rootfs.Image {
		image.Config.Entrypoint, image.Config.Command = entrypoint, command
		return image
	}
	for _, test := range []struct {
		name          string
		before, after *rootfs.Image
		want          string
	}{
		{"still there", with(debian("/app/server"), []string{"/app/server"}, nil), with(debian("/app/server"), []string{"/app/server"}, nil), ""},
		{"moved along with the entrypoint", with(debian("/app/server"), []string{"/app/server"}, nil), with(debian("/srv/server"), []string{"/srv/server"}, nil), ""},
		{"gone", with(debian("/app/server"), []string{"/app/server"}, nil), with(debian("/other"), []string{"/app/server"}, nil), "/app/server"},
		{"relative to the working directory", with(debian("/app/server"), []string{"./server"}, nil), with(debian("/other"), []string{"./server"}, nil), "./server"},
		{"new entrypoint that never existed", with(debian("/app/server"), []string{"/app/server"}, nil), with(debian("/app/server"), []string{"/app/start"}, nil), "/app/start"},
		{"started by a shell", with(debian("/usr/bin/sh", "/usr/bin/java"), []string{"sh", "-c", "exec java -jar a"}, nil), with(debian("/usr/bin/sh"), []string{"sh", "-c", "exec java -jar a"}, nil), "java"},
		{"command after an entrypoint", with(debian("/usr/bin/tini", "/app/bin/server"), []string{"tini", "--"}, []string{"server"}), with(debian("/usr/bin/tini"), []string{"tini", "--"}, []string{"server"}), "server"},
		{"not explained before either", with(debian("/a"), []string{"/secret"}, nil), with(debian("/a"), []string{"/secret"}, nil), ""},
		{"nothing to start", debian("/a"), debian("/a"), ""},
	} {
		if got := rootfs.MissingAtStart(test.before, test.after); got != test.want {
			t.Errorf("%s: missing = %q, want %q", test.name, got, test.want)
		}
	}
}

func TestStarted(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		arguments []string
		want      []string
	}{
		{nil, nil},
		{[]string{"server", "--log-level", "info", "--tls=/etc/tls"}, []string{"/etc/tls", "server"}},
		{[]string{"sh", "-c", "set -e; X=1 curl -f http://a/info | jq . && timeout 5 python3 x"}, []string{"-c", "curl", "jq", "python3", "set", "sh", "timeout"}},
		{[]string{"CMD", "curl", "-f", "wget"}, []string{"CMD", "curl"}},
		{[]string{"tini", "-g", "--", "app", "date"}, []string{"--", "app", "tini"}},
		{[]string{"gosu", "app", "server", "date"}, []string{"gosu", "server"}},
		{[]string{"/sbin/su-exec", "1000:1000", "./server"}, []string{"./server", "/sbin/su-exec"}},
		{[]string{"setpriv", "--reuid", "app", "--clear-groups", "--regid=app", "bin/server"}, []string{"./bin/server", "setpriv"}},
		{[]string{"env", "-u", "HOME", "A=b", "server"}, []string{"env", "server"}},
		{[]string{"sh", "-c", "exec gosu app ./server --x"}, []string{"-c", "./server", "exec", "gosu", "sh"}},
		{[]string{"/bin/bash", "-ec", "if [ -f a ]; then exec '/opt/x' $(hostname); fi"}, []string{"/bin/bash", "/opt/x", "[", "exec", "fi", "hostname", "if", "then"}},
	} {
		if got := rootfs.Started(test.arguments); !slices.Equal(got, test.want) {
			t.Errorf("%q starts %q, want %q", test.arguments, got, test.want)
		}
	}
}
