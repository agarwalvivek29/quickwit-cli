package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestConfigValidateFailsClosed(t *testing.T) {
	// No audience and no explicit opt-in → refuse to start (the fail-open hole).
	if err := (config{}).validate(); err == nil {
		t.Error("validate() must reject an empty audience with no insecure opt-in")
	}

	// A client id is enough to start, and it is an enforced audience.
	c := config{oidcClientID: "qw-prod"}
	if err := c.validate(); err != nil {
		t.Errorf("validate() with a client id: %v", err)
	}
	if got := c.expectedAudiences(); len(got) != 1 || got[0] != "qw-prod" {
		t.Errorf("expectedAudiences() = %v, want [qw-prod]", got)
	}

	// Legacy QWPROXY_OIDC_AUDIENCE still satisfies the check.
	if err := (config{oidcAudience: "quickwit-api"}).validate(); err != nil {
		t.Errorf("validate() with legacy audience: %v", err)
	}

	// Multi-audience: client id, extra client ids, and the legacy audience are
	// all accepted, client id first, de-duplicated.
	got := config{oidcClientID: "cid", oidcClientIDs: []string{"grafana", "cid"}, oidcAudience: "aud"}.expectedAudiences()
	want := []string{"cid", "grafana", "aud"}
	if len(got) != len(want) {
		t.Fatalf("expectedAudiences() = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("expectedAudiences()[%d] = %q, want %q", i, got[i], want[i])
		}
	}

	// Explicit insecure opt-in → allowed to start with no audience.
	if err := (config{insecureSkipAudience: true}).validate(); err != nil {
		t.Errorf("insecure opt-in should permit an empty audience: %v", err)
	}
}

func TestNormalizePathPrefix(t *testing.T) {
	for in, want := range map[string]string{
		"": "", "/": "", "logs": "/logs", "/logs": "/logs", "/logs/": "/logs", " /a/b/ ": "/a/b",
	} {
		if got := normalizePathPrefix(in); got != want {
			t.Errorf("normalizePathPrefix(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestStripPathPrefix(t *testing.T) {
	var gotPath, gotRaw string
	h := stripPathPrefix("/logs", http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		gotPath, gotRaw = r.URL.Path, r.URL.RawPath
	}))
	cases := []struct{ target, wantPath, wantRaw string }{
		{"/logs/api/v1/indexes", "/api/v1/indexes", ""},
		{"/logs", "/", ""},
		{"/logs/", "/", ""},
		{"/logs/health?x=1", "/health", ""},
		// Unprefixed requests (pod probes, port-forwards) still work.
		{"/health", "/health", ""},
		{"/api/v1/indexes", "/api/v1/indexes", ""},
		// A sibling path that merely shares the prefix string is not stripped.
		{"/logsx/api", "/logsx/api", ""},
		// Escaped segments keep their RawPath, minus the prefix.
		{"/logs/api/v1/a%2Fb/search", "/api/v1/a/b/search", "/api/v1/a%2Fb/search"},
	}
	for _, c := range cases {
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, c.target, nil))
		if gotPath != c.wantPath || gotRaw != c.wantRaw {
			t.Errorf("%s → path %q raw %q, want %q %q", c.target, gotPath, gotRaw, c.wantPath, c.wantRaw)
		}
	}

	// No prefix: the handler is returned as-is.
	called := false
	inner := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true })
	stripPathPrefix("", inner).ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/x", nil))
	if !called {
		t.Error("empty prefix must pass requests through")
	}
}
