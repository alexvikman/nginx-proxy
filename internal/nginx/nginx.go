// Package nginx runs the nginx master process and applies new configurations
// safely: a configuration that fails `nginx -t` is rolled back and never
// reaches the running server.
package nginx

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"
)

const checkTimeout = 10 * time.Second

// Server manages one nginx master process.
type Server struct {
	Bin          string // nginx binary
	ConfPath     string // generated config file, e.g. /etc/nginx/conf.d/default.conf
	MainConfPath string // main nginx.conf, defaults to /etc/nginx/nginx.conf

	cmd         *exec.Cmd
	done        chan error
	fingerprint string
}

// Apply checks conf with nginx -t, writes it to ConfPath, and reloads nginx
// when it is running. Nothing happens when both conf and the state of the
// files it references (fingerprint, see Fingerprint) are unchanged. When
// nginx -t rejects conf, ConfPath is left untouched and the error is a
// *CheckError with nginx's output.
func (s *Server) Apply(ctx context.Context, conf []byte, fingerprint string) (changed bool, err error) {
	old, readErr := os.ReadFile(s.ConfPath)
	confSame := readErr == nil && bytes.Equal(old, conf)
	if confSame && fingerprint == s.fingerprint {
		return false, nil
	}
	if err := s.Check(ctx, conf); err != nil {
		return false, err
	}
	if !confSame {
		if err := writeAtomic(s.ConfPath, conf); err != nil {
			return false, err
		}
	}
	s.fingerprint = fingerprint
	if s.cmd != nil {
		if err := s.cmd.Process.Signal(syscall.SIGHUP); err != nil {
			return true, fmt.Errorf("reload nginx: %w", err)
		}
	}
	return true, nil
}

// CheckError is returned when nginx -t rejects a configuration. Output is
// nginx's own message.
type CheckError struct{ Output string }

func (e *CheckError) Error() string {
	return "nginx -t rejected the configuration, keeping the running one: " + e.Output
}

// Check reports whether nginx would accept conf in place of ConfPath, without
// touching ConfPath when an isolated wrapper config can be created.
func (s *Server) Check(ctx context.Context, conf []byte) error {
	if err, isolated := s.checkIsolated(ctx, conf); isolated {
		return err
	}
	// Fallback when nginx.conf was replaced or its directory is read-only.
	old, readErr := os.ReadFile(s.ConfPath)
	if err := writeAtomic(s.ConfPath, conf); err != nil {
		return err
	}
	defer s.restore(old, readErr)
	return s.testConfig(ctx, "")
}

// checkIsolated tests conf via a temporary wrapper nginx.conf without ever
// overwriting live ConfPath. It prefers the directory of MainConfPath (so any
// custom relative includes keep resolving) and falls back to os.TempDir() when
// the root filesystem is read-only.
func (s *Server) checkIsolated(ctx context.Context, conf []byte) (error, bool) {
	mainPath := s.MainConfPath
	if mainPath == "" {
		mainPath = "/etc/nginx/nginx.conf"
	}
	mainData, err := os.ReadFile(mainPath)
	if err != nil {
		return nil, false
	}
	confDir := filepath.Dir(s.ConfPath)
	re := regexp.MustCompile(`include\s+` + regexp.QuoteMeta(filepath.Join(confDir, "*.conf")) + `\s*;`)
	if !re.Match(mainData) {
		return nil, false
	}

	tmpDir := filepath.Dir(mainPath)
	cand, err := os.CreateTemp(tmpDir, ".nginx-proxy-candidate-*.conf")
	if err != nil {
		tmpDir = os.TempDir()
		cand, err = os.CreateTemp(tmpDir, ".nginx-proxy-candidate-*.conf")
		if err != nil {
			return nil, false
		}
	}
	candPath := cand.Name()
	defer os.Remove(candPath)
	if _, err := cand.Write(conf); err != nil {
		cand.Close()
		return nil, false
	}
	if err := cand.Chmod(0o644); err != nil {
		cand.Close()
		return nil, false
	}
	if err := cand.Close(); err != nil {
		return nil, false
	}

	var includes strings.Builder
	matches, _ := filepath.Glob(filepath.Join(confDir, "*.conf"))
	slices.Sort(matches)
	for _, m := range matches {
		if m != s.ConfPath {
			fmt.Fprintf(&includes, "include %s;\n", m)
		}
	}
	fmt.Fprintf(&includes, "include %s;", candPath)

	wrapped := re.ReplaceAllString(string(mainData), includes.String())
	wrap, err := os.CreateTemp(tmpDir, ".nginx-proxy-check-*.conf")
	if err != nil {
		return nil, false
	}
	wrapPath := wrap.Name()
	defer os.Remove(wrapPath)
	if _, err := wrap.WriteString(wrapped); err != nil {
		wrap.Close()
		return nil, false
	}
	if err := wrap.Chmod(0o644); err != nil {
		wrap.Close()
		return nil, false
	}
	if err := wrap.Close(); err != nil {
		return nil, false
	}
	return s.testConfig(ctx, wrapPath), true
}

// testConfig runs nginx -t with a bounded timeout.
func (s *Server) testConfig(ctx context.Context, configPath string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	tctx, cancel := context.WithTimeout(ctx, checkTimeout)
	defer cancel()
	args := []string{"-t", "-q"}
	if configPath != "" {
		args = append(args, "-c", configPath)
	}
	out, err := exec.CommandContext(tctx, s.Bin, args...).CombinedOutput()
	if err != nil {
		if tctx.Err() != nil {
			return tctx.Err()
		}
		return &CheckError{Output: strings.TrimSpace(string(out))}
	}
	return nil
}

// restore puts back what ReadFile returned for ConfPath before it was
// overwritten.
func (s *Server) restore(old []byte, readErr error) {
	if readErr == nil {
		_ = writeAtomic(s.ConfPath, old)
	} else {
		_ = os.Remove(s.ConfPath)
	}
}

// Fingerprint summarises the size and modification time of files, so that a
// renewed certificate or an edited include file triggers a reload.
func Fingerprint(files []string) string {
	h := sha256.New()
	for _, f := range files {
		fi, err := os.Stat(f)
		if err != nil {
			fmt.Fprintf(h, "%s missing\n", f)
			continue
		}
		fmt.Fprintf(h, "%s %d %d\n", f, fi.Size(), fi.ModTime().UnixNano())
	}
	return hex.EncodeToString(h.Sum(nil))
}

// Start launches nginx in the foreground. Done reports when it exits.
func (s *Server) Start() error {
	if s.cmd != nil {
		return errors.New("nginx already started")
	}
	cmd := exec.Command(s.Bin, "-g", "daemon off;")
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start nginx: %w", err)
	}
	s.cmd = cmd
	s.done = make(chan error, 1)
	go func() { s.done <- cmd.Wait() }()
	return nil
}

// Done is closed with nginx's exit status when the master process exits.
func (s *Server) Done() <-chan error { return s.done }

// Stop asks nginx to shut down gracefully (SIGQUIT) and waits for it.
func (s *Server) Stop() error {
	if s.cmd == nil {
		return nil
	}
	_ = s.cmd.Process.Signal(syscall.SIGQUIT)
	return <-s.done
}

func writeAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".nginx-proxy-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Chmod(0o644); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
