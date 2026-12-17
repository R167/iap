package cli

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/R167/iap/expose"
	"github.com/R167/iap/iapclient"
)

func TestParseReserve(t *testing.T) {
	for in, want := range map[string]time.Duration{
		"":    0,
		"7d":  7 * 24 * time.Hour,
		"30d": 30 * 24 * time.Hour,
		"36h": 36 * time.Hour,
		"90m": 90 * time.Minute,
	} {
		if got, err := parseReserve(in); err != nil || got != want {
			t.Errorf("%q: %v %v", in, got, err)
		}
	}
	for _, bad := range []string{"31d", "721h", "-1h", "xd", "soon", "106751991167301d", "9223372036854775807d"} {
		if _, err := parseReserve(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// tokensErr fails every mint with err.
type tokensErr struct{ err error }

func (t tokensErr) Token(context.Context, string) (iapclient.Token, error) {
	return iapclient.Token{}, t.err
}

func testExposeOptions(err error) expose.Options {
	return expose.Options{
		Name: "app", Domain: "iap.example.com", Backend: "127.0.0.1:1",
		Tokens: tokensErr{err}, MinBackoff: 10 * time.Millisecond, MaxBackoff: 20 * time.Millisecond,
	}
}

// The command's exit status is the CLI's, and the tunnel stops with it.
func TestExposeCommandExitStatus(t *testing.T) {
	err := exposeWithCommand(context.Background(), testExposeOptions(errors.New("transient")), []string{"sh", "-c", "exit 3"}, &bytes.Buffer{})
	var code exitCode
	if !errors.As(err, &code) || code != 3 {
		t.Fatalf("got %v", err)
	}
}

// A final tunnel error stops the command.
func TestExposeTunnelEndsCommand(t *testing.T) {
	var out bytes.Buffer
	start := time.Now()
	err := exposeWithCommand(context.Background(), testExposeOptions(iapclient.ErrInvalidGrant), []string{"sleep", "30"}, &out)
	var code exitCode
	if !errors.As(err, &code) || code != 1 || time.Since(start) > 10*time.Second {
		t.Fatalf("got %v after %s", err, time.Since(start))
	}
	if !bytes.Contains(out.Bytes(), []byte("stopping sleep")) {
		t.Fatalf("output %q", out.String())
	}
}

// tokensAfterFile fails with err once file exists (the command has started
// what it starts).
type tokensAfterFile struct {
	file string
	err  error
}

func (t tokensAfterFile) Token(ctx context.Context, _ string) (iapclient.Token, error) {
	for {
		if b, err := os.ReadFile(t.file); err == nil && len(b) > 0 && b[len(b)-1] == '\n' {
			return iapclient.Token{}, t.err
		}
		select {
		case <-ctx.Done():
			return iapclient.Token{}, ctx.Err()
		case <-time.After(10 * time.Millisecond):
		}
	}
}

// gone waits for pid to stop existing (it is reparented and reaped once
// killed).
func gone(t *testing.T, pid int) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if err := syscall.Kill(pid, 0); errors.Is(err, syscall.ESRCH) {
			return
		}
	}
	_ = syscall.Kill(pid, syscall.SIGKILL)
	t.Fatalf("pid %d outlived the command", pid)
}

func grandchildPid(t *testing.T, file string) int {
	t.Helper()
	b, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil {
		t.Fatal(err)
	}
	return pid
}

// What the command started (a dev server's own children) is stopped with
// it: the command runs in its own process group and the group is signalled.
func TestExposeStopsGrandchildren(t *testing.T) {
	dir := t.TempDir()
	// The tunnel fails for good: the whole group is stopped.
	f1 := filepath.Join(dir, "a")
	opts := testExposeOptions(nil)
	opts.Tokens = tokensAfterFile{file: f1, err: iapclient.ErrInvalidGrant}
	err := exposeWithCommand(context.Background(), opts,
		[]string{"sh", "-c", "sleep 30 & echo $! > " + f1 + "; wait"}, &bytes.Buffer{})
	var code exitCode
	if !errors.As(err, &code) || code != 1 {
		t.Fatalf("got %v", err)
	}
	gone(t, grandchildPid(t, f1))

	// The command exits on its own and leaves a child behind.
	f2 := filepath.Join(dir, "b")
	err = exposeWithCommand(context.Background(), testExposeOptions(errors.New("transient")),
		[]string{"sh", "-c", "sleep 30 & echo $! > " + f2 + "; exit 3"}, &bytes.Buffer{})
	if !errors.As(err, &code) || code != 3 {
		t.Fatalf("got %v", err)
	}
	gone(t, grandchildPid(t, f2))
}

// tokensCount fails every mint and prints a line for each, so another process
// can see that the tunnel is still trying.
type tokensCount struct{}

func (tokensCount) Token(context.Context, string) (iapclient.Token, error) {
	fmt.Println("mint")
	return iapclient.Token{}, errors.New("transient")
}

// TestHelperExpose is not a test: TestExposeHangup runs it in a process of its
// own. "alone" and "command" run expose; "child" is the command, one that
// handles SIGHUP itself (as node does) whatever it inherited.
func TestHelperExpose(t *testing.T) {
	opts := testExposeOptions(nil)
	opts.Tokens = tokensCount{}
	switch os.Getenv("IAP_TEST_EXPOSE") {
	case "alone":
		if err := exposeAlone(context.Background(), opts); err != nil {
			os.Exit(1)
		}
		os.Exit(0)
	case "command":
		t.Setenv("IAP_TEST_EXPOSE", "child")
		err := exposeWithCommand(context.Background(), opts, []string{os.Args[0], "-test.run=^TestHelperExpose$"}, os.Stderr)
		var code exitCode
		if errors.As(err, &code) {
			os.Exit(int(code))
		}
		os.Exit(0)
	case "child":
		hup := make(chan os.Signal, 1)
		signal.Notify(hup, syscall.SIGHUP)
		fmt.Println("child ready")
		select {
		case <-hup:
			os.Exit(9)
		case <-time.After(30 * time.Second):
			os.Exit(1)
		}
	default:
		t.Skip("helper process for TestExposeHangup")
	}
}

// A hangup stops expose, unless SIGHUP was ignored when it started (nohup).
func TestExposeHangup(t *testing.T) {
	for _, c := range []struct {
		mode  string
		nohup bool
		exit  int // after the hangup; with nohup, after the SIGTERM that ends the test
	}{
		{"alone", false, 0},
		{"alone", true, 0},
		{"command", false, 9},
		{"command", true, -1}, // the child dies of SIGTERM
	} {
		t.Run(fmt.Sprintf("%s nohup=%v", c.mode, c.nohup), func(t *testing.T) {
			if !c.nohup && signal.Ignored(syscall.SIGHUP) {
				t.Skip("SIGHUP is ignored in this test run")
			}
			script := `exec "$0" "$@"`
			if c.nohup {
				script = `trap '' HUP; ` + script
			}
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, "/bin/sh", "-c", script, os.Args[0], "-test.run=^TestHelperExpose$")
			cmd.Env = append(os.Environ(), "IAP_TEST_EXPOSE="+c.mode)
			out, err := cmd.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			lines := bufio.NewScanner(out)
			// Signals are registered before the first mint, which alone is
			// printed by this process; the command must be ready too.
			minted, ready := false, c.mode == "alone"
			for !(minted && ready) && lines.Scan() {
				minted = minted || lines.Text() == "mint"
				ready = ready || lines.Text() == "child ready"
			}
			if !minted || !ready {
				t.Fatalf("did not start: %v", cmd.Wait())
			}
			if err := cmd.Process.Signal(syscall.SIGHUP); err != nil {
				t.Fatal(err)
			}
			if c.nohup {
				// Still trying, many attempts later (10-20 ms apart).
				for i := range 25 {
					if !lines.Scan() {
						t.Fatalf("ended %d attempts after the hangup: %v", i, cmd.Wait())
					}
				}
				_ = cmd.Process.Signal(syscall.SIGTERM)
			}
			for lines.Scan() {
			}
			_ = cmd.Wait()
			want := c.exit
			if want == -1 {
				want = 255 // exitCode(-1), as a shell sees it
			}
			if got := cmd.ProcessState.ExitCode(); got != want {
				t.Errorf("exit status %d, want %d", got, want)
			}
		})
	}
}
