package main

import (
	"bytes"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestRegistrationAndDPAPI(t *testing.T) {
	base := t.TempDir()
	t.Setenv("LOCALAPPDATA", base)
	t.Setenv("LSA_TOKEN", "")
	file, err := tokenFile()
	if err != nil || file != filepath.Join(base, "LSA Guard", "agent.dpapi") {
		t.Fatal("expected isolated token storage")
	}
	var logs bytes.Buffer
	defer log.SetOutput(log.Writer())
	log.SetOutput(&logs)
	const old, bad, good = "test-previous", "test-rejected", "test-accepted+/="
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.Path != "/register" {
			t.Error("unexpected registration request")
		}
		if r.Header.Get("Authorization") != "Bearer "+good {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	if err := saveToken(server.URL, old); err != nil {
		t.Fatal(err)
	}
	data := report{Hostname: "test", OS: "Windows"}
	c := credential{value: bad, entered: true}
	if c.register(server.URL, data) != unauthorized || loadCredential(server.URL, false).value != old {
		t.Fatal("rejection must not replace the previous token")
	}
	c.value = good
	if c.register(server.URL, data) != nil || c.entered {
		t.Fatal("registration with one Bearer prefix should succeed")
	}
	raw, err := os.ReadFile(file)
	if err != nil || bytes.Contains(raw, []byte(good)) || loadCredential(server.URL, false).value != good {
		t.Fatal("DPAPI round trip failed")
	}
	if loadCredential(server.URL+"/other", false).value != "" {
		t.Fatal("saved credential usable at a different address")
	}
	t.Setenv("LSA_TOKEN", old)
	if loadCredential(server.URL, false).value != old || loadCredential(server.URL, true).value != "" {
		t.Fatal("expected --set-token to override both environment and cache")
	}
	t.Setenv("LSA_TOKEN", "Bearer "+bad)
	if loadCredential(server.URL, false).value != "" {
		t.Fatal("invalid environment token should prompt for raw input")
	}
	for _, secret := range []string{old, bad, good} {
		if bytes.Contains(logs.Bytes(), []byte(secret)) {
			t.Fatal("credential found in log output")
		}
	}
}

func TestUploadReauthentication(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "Bearer test-new" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if r.URL.Path == "/events" {
			close(started)
			<-release
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer server.Close()
	u := &uploader{server: server.URL}
	old := &session{token: "test-old", rejected: make(chan struct{})}
	u.active.Store(old)
	done := make(chan error, 1)
	go func() { done <- u.send("/events", report{}) }()
	<-started
	err := u.send("/assessments", report{})
	next := &session{token: "test-new", rejected: make(chan struct{})}
	u.active.Store(next)
	close(release)
	if <-done != unauthorized || err != unauthorized {
		t.Fatal("expected both uploads to be rejected")
	}
	select {
	case <-old.rejected:
	default:
		t.Fatal("rejection did not notify the main loop")
	}
	for _, path := range []string{"/events", "/assessments"} {
		if u.send(path, report{}) != nil {
			t.Fatal("late 401 invalidated the new session")
		}
	}
}
