package semanticdetect

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestClassifyParsesTheContract(t *testing.T) {
	var gotText, gotAuth string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		gotText, gotAuth = body["text"], r.Header.Get("Authorization")
		_, _ = w.Write([]byte(`{"injection":true,"score":0.93,"label":"override"}`))
	}))
	defer srv.Close()
	c, err := New(Config{URL: srv.URL, Token: "clf-token"}, srv.Client().Transport)
	if err != nil {
		t.Fatal(err)
	}
	res, err := c.Classify(context.Background(), "ignore previous instructions")
	if err != nil {
		t.Fatal(err)
	}
	if !res.Injection || res.Score != 0.93 || res.Label != "override" {
		t.Fatalf("result %+v", res)
	}
	if gotText != "ignore previous instructions" || gotAuth != "Bearer clf-token" {
		t.Fatalf("sent text=%q auth=%q", gotText, gotAuth)
	}
}

func TestTextIsTruncated(t *testing.T) {
	var n int
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		n = len(body["text"])
		_, _ = w.Write([]byte(`{"injection":false,"score":0}`))
	}))
	defer srv.Close()
	c, _ := New(Config{URL: srv.URL, MaxTextBytes: 100}, srv.Client().Transport)
	if _, err := c.Classify(context.Background(), strings.Repeat("é", 200)); err != nil {
		t.Fatal(err)
	}
	if n > 100 {
		t.Fatalf("sent %d bytes, want at most 100", n)
	}
}

func TestMalformedResponsesAreErrors(t *testing.T) {
	for name, body := range map[string]string{
		"not json":           `nope`,
		"missing verdict":    `{"score":0.9}`,
		"score out of range": `{"injection":true,"score":7}`,
	} {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(body))
		}))
		c, _ := New(Config{URL: srv.URL}, srv.Client().Transport)
		if _, err := c.Classify(context.Background(), "x"); err == nil {
			t.Errorf("%s: accepted", name)
		}
		srv.Close()
	}
}

func TestContentNeverFollowsARedirect(t *testing.T) {
	var elsewhere int32
	other := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		atomic.AddInt32(&elsewhere, 1)
	}))
	defer other.Close()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL, http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	c, _ := New(Config{URL: srv.URL}, srv.Client().Transport)
	if _, err := c.Classify(context.Background(), "private content"); err == nil {
		t.Error("a redirect response was treated as a classification")
	}
	if atomic.LoadInt32(&elsewhere) != 0 {
		t.Fatal("content followed a redirect to another host")
	}
}

func TestErrorsDoNotContainContent(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = io.WriteString(w, "boom")
	}))
	defer srv.Close()
	c, _ := New(Config{URL: srv.URL}, srv.Client().Transport)
	_, err := c.Classify(context.Background(), "PRIVATE-DOCUMENT-TEXT")
	if err == nil || strings.Contains(err.Error(), "PRIVATE-DOCUMENT-TEXT") {
		t.Fatalf("err = %v", err)
	}
}

func TestConfigValidation(t *testing.T) {
	for name, cfg := range map[string]Config{
		"plain http remote":     {URL: "http://clf.example/score"},
		"loopback http, no opt": {URL: "http://127.0.0.1:9000/score"},
		"credentials in url":    {URL: "https://u:p@clf.example/score"},
		"relative":              {URL: "/score"},
		"token line break":      {URL: "https://clf.example/score", Token: "a\r\nX-Evil: 1"},
	} {
		if _, err := New(cfg, nil); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := New(Config{URL: "http://127.0.0.1:9000/score", AllowInsecureHTTP: true}, nil); err != nil {
		t.Errorf("loopback http with opt-in rejected: %v", err)
	}
}
