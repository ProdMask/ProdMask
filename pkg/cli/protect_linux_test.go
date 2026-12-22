package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// childArgs holds, as JSON, the arguments of the prodmask command that this
// test binary runs as a child process.
const childArgs = "PRODMASK_TEST_CHILD_ARGS"

// TestChildCommand isn't a test of its own: child starts this binary again to
// run a prodmask command through App.Run in a process of its own.
func TestChildCommand(t *testing.T) {
	var args []string
	if err := json.Unmarshal([]byte(os.Getenv(childArgs)), &args); err != nil {
		t.Skip("only runs as a child process")
	}
	os.Exit(New("1.2.3").Run(context.Background(), args, os.Stdout, os.Stderr))
}

// child is a prodmask command in a process of its own, not started yet.
func child(t *testing.T, ctx context.Context, args ...string) (cmd *exec.Cmd, stdout, stderr *bytes.Buffer) {
	t.Helper()
	b, err := json.Marshal(args)
	if err != nil {
		t.Fatal(err)
	}
	cmd = exec.CommandContext(ctx, os.Args[0], "-test.run=^TestChildCommand$")
	cmd.Env = append(os.Environ(), childArgs+"="+string(b), "PRODMASK_DSN=", "PRODMASK_PASSWORD=made-up-password", keyEnv+"=")
	stdout, stderr = &bytes.Buffer{}, &bytes.Buffer{}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	return cmd, stdout, stderr
}

// TestScanEnvironmentUnreadable starts a scan of a server that accepts the
// connection and never answers, so the scan waits with its password in its
// environment, and tries to read that as the same user.
func TestScanEnvironmentUnreadable(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root, which reads any process's environment")
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	l.(*net.TCPListener).SetDeadline(time.Now().Add(30 * time.Second))
	cmd, _, stderr := child(t, ctx, "scan", "--dsn", "mysql://reader@"+l.Addr().String()+"/shop")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	conn, err := l.Accept() // the command is running
	if err != nil {
		cancel()
		cmd.Wait()
		t.Fatalf("the scan didn't connect: %v\n%s", err, stderr)
	}
	defer conn.Close()
	_, err = os.ReadFile(fmt.Sprintf("/proc/%d/environ", cmd.Process.Pid))
	cancel()
	cmd.Wait()
	if !errors.Is(err, fs.ErrPermission) {
		t.Errorf("the scan's environment, with its password, was readable by the same user (%v)", err)
	}
}

// TestProtectedCommandsReadDescriptors gives commands their files as open file
// descriptors, as a shell does for <(command) and < file. A protected process
// can still open its own.
func TestProtectedCommandsReadDescriptors(t *testing.T) {
	dir := t.TempDir()
	key, hashes := filepath.Join(dir, "leak.key"), filepath.Join(dir, "hashes.json")
	if code, _, stderr := run(New("1.2.3"), "leak-check", "key", "--out", key); code != ExitOK {
		t.Fatalf("leak-check key: status %d\n%s", code, stderr)
	}
	dump := writeDump(t, dumpHead+"CREATE TABLE `people` (`id` int NOT NULL, `email` varchar(100), PRIMARY KEY (`id`));\n"+
		"INSERT INTO `people` VALUES (1,'customer.one@fixture-store.gr');\n")
	open := func(path string) *os.File {
		t.Helper()
		f, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { f.Close() })
		return f
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	cmd, stdout, stderr := child(t, ctx, "leak-check", "hash", "--dump", dump, "--key-file", "/dev/fd/3", "--out", hashes)
	cmd.ExtraFiles = []*os.File{open(key)} // descriptor 3
	if err := cmd.Run(); err != nil || !strings.Contains(stdout.String(), "people.email") {
		t.Errorf("leak-check hash with its key on a descriptor: %v\n%s%s", err, stdout, stderr)
	}

	cmd, stdout, stderr = child(t, ctx, "scan", "--dump", "/dev/stdin")
	cmd.Stdin = open(dump)
	if err := cmd.Run(); err != nil || !strings.Contains(stdout.String(), "people") {
		t.Errorf("scan of a dump on standard input: %v\n%s%s", err, stdout, stderr)
	}
}
