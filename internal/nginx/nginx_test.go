package nginx

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCheckIsolatedDoesNotTouchLiveConfig(t *testing.T) {
	dir := t.TempDir()
	confD := filepath.Join(dir, "conf.d")
	if err := os.MkdirAll(confD, 0o755); err != nil {
		t.Fatal(err)
	}
	mainConf := filepath.Join(dir, "nginx.conf")
	if err := os.WriteFile(mainConf, []byte("http {\n    include "+filepath.Join(confD, "*.conf")+";\n}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	liveConf := filepath.Join(confD, "default.conf")
	if err := os.WriteFile(liveConf, []byte("# live good config\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	extraConf := filepath.Join(confD, "extra.conf")
	if err := os.WriteFile(extraConf, []byte("# extra user config\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Fake nginx binary that checks live default.conf was NOT modified and
	// inspects the -c wrapper config to verify extra.conf + candidate are included.
	stub := filepath.Join(dir, "fake-nginx")
	script := `#!/bin/sh
set -e
if [ "$(cat "` + liveConf + `")" != "# live good config" ]; then
  echo "live default.conf was overwritten!" >&2
  exit 1
fi
cfg=""
while [ $# -gt 0 ]; do
  if [ "$1" = "-c" ]; then
    cfg="$2"
    shift 2
  else
    shift
  fi
done
[ -n "$cfg" ] || { echo "missing -c" >&2; exit 1; }
grep -q "` + extraConf + `" "$cfg" || { echo "missing extra.conf in wrapper" >&2; exit 1; }
cand="$(grep -o '` + dir + `/\.nginx-proxy-candidate-[^;]*' "$cfg")"
[ -n "$cand" ] || { echo "missing candidate include" >&2; exit 1; }
if grep -q "BAD_SYNTAX" "$cand"; then
  echo "syntax error in candidate" >&2
  exit 1
fi
exit 0
`
	if err := os.WriteFile(stub, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	srv := &Server{Bin: stub, ConfPath: liveConf, MainConfPath: mainConf}

	// Rejected candidate must fail with *CheckError and leave liveConf untouched.
	err := srv.Check(context.Background(), []byte("BAD_SYNTAX\n"))
	var checkErr *CheckError
	if !errors.As(err, &checkErr) {
		t.Fatalf("expected *CheckError, got %v", err)
	}
	if got, _ := os.ReadFile(liveConf); string(got) != "# live good config\n" {
		t.Fatalf("live config changed after failed Check: %q", got)
	}

	// Valid candidate passes Check and leaves liveConf untouched.
	if err := srv.Check(context.Background(), []byte("# valid candidate\n")); err != nil {
		t.Fatalf("valid candidate failed Check: %v", err)
	}
	if got, _ := os.ReadFile(liveConf); string(got) != "# live good config\n" {
		t.Fatalf("live config changed after Check: %q", got)
	}

	// Apply with invalid config leaves liveConf untouched.
	if _, err := srv.Apply(context.Background(), []byte("BAD_SYNTAX\n"), "fp1"); !errors.As(err, &checkErr) {
		t.Fatalf("expected *CheckError on bad Apply, got %v", err)
	}
	if got, _ := os.ReadFile(liveConf); string(got) != "# live good config\n" {
		t.Fatalf("live config changed after failed Apply: %q", got)
	}

	// Apply with valid config updates liveConf.
	changed, err := srv.Apply(context.Background(), []byte("# updated config\n"), "fp2")
	if err != nil || !changed {
		t.Fatalf("Apply failed: changed=%v err=%v", changed, err)
	}
	if got, _ := os.ReadFile(liveConf); string(got) != "# updated config\n" {
		t.Fatalf("live config = %q, want updated config", got)
	}

	// Temp files must be cleaned up.
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".nginx-proxy-") {
			t.Errorf("left temp file behind: %s", e.Name())
		}
	}
}

func TestCheckRespectsCancelledContext(t *testing.T) {
	dir := t.TempDir()
	srv := &Server{Bin: "true", ConfPath: filepath.Join(dir, "default.conf")}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := srv.Check(ctx, []byte("# conf\n"))
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
}

func TestCheckIsolatedFallsBackToTempDirWhenReadOnly(t *testing.T) {
	dir := t.TempDir()
	roDir := filepath.Join(dir, "etc-nginx")
	confD := filepath.Join(roDir, "conf.d")
	if err := os.MkdirAll(confD, 0o755); err != nil {
		t.Fatal(err)
	}
	mainConf := filepath.Join(roDir, "nginx.conf")
	if err := os.WriteFile(mainConf, []byte("http {\n    include "+filepath.Join(confD, "*.conf")+";\n}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	liveConf := filepath.Join(confD, "default.conf")
	if err := os.WriteFile(liveConf, []byte("# live\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Make etc-nginx read-only (simulating read_only: true rootfs with writable /tmp and conf.d).
	if err := os.Chmod(roDir, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(roDir, 0o755) })

	stub := filepath.Join(dir, "fake-nginx")
	script := `#!/bin/sh
set -e
[ "$(cat "` + liveConf + `")" = "# live" ]
`
	if err := os.WriteFile(stub, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	srv := &Server{Bin: stub, ConfPath: liveConf, MainConfPath: mainConf}
	if err := srv.Check(context.Background(), []byte("# candidate\n")); err != nil {
		t.Fatalf("Check under read-only mainDir failed: %v", err)
	}
}
