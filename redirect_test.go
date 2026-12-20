package ezclassify_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/ezclassify/sdk-go"
)

// A 307 or 308 repeats the request and its body, so a client that followed one
// on the decision route would record the same decision twice. The SDK's own
// client hands the redirect back as an *APIError and sends nothing further.
func TestDecideSendsOnceAndRefusesARedirect(t *testing.T) {
	for _, status := range []int{http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		var hits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			http.Redirect(w, r, "/elsewhere"+r.URL.Path, status)
		}))

		_, err := ezclassify.Connect(srv.URL, "records", "1.0.0").Document.Decide(context.Background(), decideRequest)
		srv.Close()

		var apiErr *ezclassify.APIError
		if !errors.As(err, &apiErr) || apiErr.StatusCode != status {
			t.Fatalf("status %d: error = %T(%v), want *APIError carrying that status", status, err, err)
		}
		if !strings.Contains(err.Error(), "redirect the client does not follow") {
			t.Errorf("status %d: message %q does not say the redirect was refused", status, err)
		}
		if got := hits.Load(); got != 1 {
			t.Errorf("status %d: server saw %d requests, want exactly 1", status, got)
		}
	}
}

func TestPingRefusesARedirect(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.Redirect(w, r, "/elsewhere", http.StatusFound)
	}))
	t.Cleanup(srv.Close)

	_, err := ezclassify.New(srv.URL).Ping(context.Background())
	var apiErr *ezclassify.APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusFound {
		t.Fatalf("error = %T(%v), want *APIError with status 302", err, err)
	}
	if got := hits.Load(); got != 1 {
		t.Errorf("server saw %d requests, want 1", got)
	}
}

// A supplied client is the caller's: the SDK does not override its redirect
// policy.
func TestASuppliedClientKeepsItsRedirectPolicy(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.Path == "/elsewhere" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"message":"final"}`))
			return
		}
		http.Redirect(w, r, "/elsewhere", http.StatusTemporaryRedirect)
	}))
	t.Cleanup(srv.Close)

	_, _ = ezclassify.New(srv.URL, ezclassify.WithHTTPClient(&http.Client{})).Ping(context.Background())
	if got := hits.Load(); got != 2 {
		t.Errorf("supplied following client made %d requests, want 2", got)
	}
}
