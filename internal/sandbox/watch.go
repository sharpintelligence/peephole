package sandbox

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

var beat = sync.OnceFunc(func() {
	go func() {
		last := time.Now()
		for {
			time.Sleep(10 * time.Millisecond)
			if gap := time.Since(last); gap > 200*time.Millisecond {
				fmt.Fprintf(os.Stderr, "STRESS scheduler gap %s at %s\n", gap, time.Now().Format("15:04:05.000"))
			}
			last = time.Now()
		}
	}()
})

func watch(pid int, done chan struct{}) {
	beat()
	pipes := map[string]bool{}
	for _, number := range []string{"1", "2"} {
		if link, err := os.Readlink(fmt.Sprintf("/proc/%d/fd/%s", pid, number)); err == nil {
			pipes[link] = true
		}
	}
	for {
		stat, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
		if err != nil || strings.Contains(string(stat), ") Z ") {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	gone := time.Now()
	for _, wait := range []time.Duration{150 * time.Millisecond, 350 * time.Millisecond, 500 * time.Millisecond, time.Second, 2 * time.Second} {
		select {
		case <-done:
			if held := time.Since(gone); held > 150*time.Millisecond {
				fmt.Fprintf(os.Stderr, "STRESS pid %d finished %s after its exit\n", pid, held)
			}
			return
		case <-time.After(wait):
		}
		var holders []string
		links, _ := filepath.Glob("/proc/[0-9]*/fd/*")
		for _, link := range links {
			target, err := os.Readlink(link)
			if err != nil || !pipes[target] {
				continue
			}
			process := strings.Split(link, "/")[2]
			info, _ := os.ReadFile(link[:strings.Index(link, "/fd/")] + "/fdinfo/" + filepath.Base(link))
			line, _ := os.ReadFile("/proc/" + process + "/cmdline")
			state, _ := os.ReadFile("/proc/" + process + "/stat")
			where, _ := os.ReadFile("/proc/" + process + "/wchan")
			flags := strings.Join(strings.Fields(string(info)), " ")
			holders = append(holders, fmt.Sprintf("[%s fd %s %s flags{%s} stat{%.60s} wchan{%s} cmd{%.80q}]", process, filepath.Base(link), target, flags, state, where, line))
		}
		load, _ := os.ReadFile("/proc/loadavg")
		pressure, _ := os.ReadFile("/proc/pressure/memory")
		fmt.Fprintf(os.Stderr, "STRESS pid %d gone for %s, self %d, pipes %v, load %s mem %.60q holders %s\n", pid, time.Since(gone), os.Getpid(), pipes, strings.TrimSpace(string(load)), pressure, strings.Join(holders, " "))
	}
	<-done
	fmt.Fprintf(os.Stderr, "STRESS pid %d finished %s after its exit\n", pid, time.Since(gone))
}
