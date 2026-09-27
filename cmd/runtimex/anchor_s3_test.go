package main

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

type s3Sink struct {
	mu     sync.Mutex
	status int
	puts   map[string][]byte
	lock   string
}

func (s *s3Sink) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.status != 0 {
		w.WriteHeader(s.status)
		_, _ = w.Write([]byte(`<Error><Code>AccessDenied</Code></Error>`))
		return
	}
	if s.puts == nil {
		s.puts = map[string][]byte{}
	}
	s.puts[r.URL.Path] = body
	s.lock = r.Header.Get("X-Amz-Object-Lock-Mode")
}

func setAWSEnv(t *testing.T) {
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIDEXAMPLE")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "test-secret-not-real")
	t.Setenv("AWS_SESSION_TOKEN", "")
}

// The locked S3 object carries exactly what the local anchor file does.
func TestAnchorPublishesLockedCopyToS3(t *testing.T) {
	setAWSEnv(t)
	sink := &s3Sink{}
	srv := httptest.NewServer(sink)
	defer srv.Close()

	evPath := writeChain(t)
	anchors := filepath.Join(t.TempDir(), "anchors.log")
	var out bytes.Buffer
	err := cmdAnchor([]string{"-evidence", evPath, "-anchors", anchors,
		"-s3-bucket", "rtx-evidence", "-s3-region", "eu-west-1", "-s3-prefix", "prod/",
		"-s3-retain-days", "30", "-s3-endpoint", srv.URL, "-s3-allow-insecure-http"}, &out)
	if err != nil {
		t.Fatalf("anchor: %v\n%s", err, out.String())
	}
	if !strings.Contains(out.String(), "locked 1 anchor(s) in s3://rtx-evidence/prod/anchors/") {
		t.Errorf("output does not report the locked object:\n%s", out.String())
	}

	local, err := os.ReadFile(anchors)
	if err != nil {
		t.Fatal(err)
	}
	sink.mu.Lock()
	defer sink.mu.Unlock()
	if len(sink.puts) != 1 {
		t.Fatalf("%d objects written, want 1", len(sink.puts))
	}
	for path, body := range sink.puts {
		if !strings.HasPrefix(path, "/rtx-evidence/prod/anchors/") {
			t.Errorf("object path %s", path)
		}
		if !bytes.Equal(body, local) {
			t.Error("the locked object differs from the local anchor file")
		}
	}
	if sink.lock != "COMPLIANCE" {
		t.Errorf("lock mode = %q", sink.lock)
	}
}

// If the WORM upload fails, the command fails and writes no local anchor: an
// operator who asked for a locked copy must never be left with only an
// unlocked one without knowing it.
func TestAnchorFailsClosedWhenS3Rejects(t *testing.T) {
	setAWSEnv(t)
	srv := httptest.NewServer(&s3Sink{status: http.StatusForbidden})
	defer srv.Close()

	evPath := writeChain(t)
	anchors := filepath.Join(t.TempDir(), "anchors.log")
	var out bytes.Buffer
	err := cmdAnchor([]string{"-evidence", evPath, "-anchors", anchors,
		"-s3-bucket", "rtx-evidence", "-s3-region", "eu-west-1", "-s3-retain-days", "30",
		"-s3-endpoint", srv.URL, "-s3-allow-insecure-http"}, &out)
	if err == nil || !strings.Contains(err.Error(), "AccessDenied") {
		t.Fatalf("err = %v, want the S3 rejection", err)
	}
	if _, statErr := os.Stat(anchors); statErr == nil {
		t.Fatal("a local anchor was written although the locked copy failed")
	}
}

func TestAnchorS3NeedsCredentialsAndRetention(t *testing.T) {
	evPath := writeChain(t)
	var out bytes.Buffer

	t.Setenv("AWS_ACCESS_KEY_ID", "")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "")
	if err := cmdAnchor([]string{"-evidence", evPath, "-s3-bucket", "rtx-evidence",
		"-s3-region", "eu-west-1", "-s3-retain-days", "30"}, &out); err == nil {
		t.Error("S3 publish accepted with no credentials")
	}

	setAWSEnv(t)
	if err := cmdAnchor([]string{"-evidence", evPath, "-s3-bucket", "rtx-evidence",
		"-s3-region", "eu-west-1"}, &out); err == nil {
		t.Error("S3 publish accepted with no retention period")
	}
}
