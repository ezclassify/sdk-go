package ezclassify_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/ezclassify/sdk-go"
)

const decideRoute = "/v1/ctx/records/1.0.0/document/decision"

var decideRequest = ezclassify.CtxDocumentDecisionRequest{
	Text:         "OPEN\nThis paragraph is sensitive.",
	DocumentDate: ptr("2026-12-05"),
	Actor:        ezclassify.GuideActor{ID: "reviewer-1", Name: "A. Reviewer"},
	Decision: ezclassify.GuideFindingDetermination{
		FindingID: "sha256:" + "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1",
		Decision:  ezclassify.GuideFindingDecisionAccepted,
		Reason:    ptr("Matches the guide"),
	},
}

// decideSuccess returns the corpus's recorded decision answer.
func decideSuccess(t *testing.T) map[string]any {
	t.Helper()
	corpus, err := loadWireCorpus("spec")
	if err != nil {
		t.Fatal(err)
	}
	for _, recorded := range corpus.Cases {
		if recorded.ID != "ctx-document-decision.accepted" {
			continue
		}
		var envelope map[string]any
		if err := json.Unmarshal(recorded.Response.Body, &envelope); err != nil {
			t.Fatal(err)
		}
		return envelope
	}
	t.Fatal("corpus has no ctx-document-decision.accepted case")
	return nil
}

// decideServer answers every decision with answer and counts what it received.
func decideServer(t *testing.T, answer any) (*httptest.Server, func() []recordedReq) {
	t.Helper()
	var mu sync.Mutex
	var received []recordedReq
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		received = append(received, recordedReq{method: r.Method, path: r.URL.Path, body: string(body)})
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-EzClassify-Resolved-Version", "1.0.0")
		_ = json.NewEncoder(w).Encode(answer)
	}))
	t.Cleanup(srv.Close)
	return srv, func() []recordedReq {
		mu.Lock()
		defer mu.Unlock()
		return append([]recordedReq(nil), received...)
	}
}

func TestDecideSendsTheDecisionEveryTimeAndReturnsTheRecord(t *testing.T) {
	srv, received := decideServer(t, decideSuccess(t))
	cx := ezclassify.Connect(srv.URL, "records", "1.0.0")

	for call := 0; call < 2; call++ {
		result, err := cx.Document.Decide(context.Background(), decideRequest)
		if err != nil {
			t.Fatalf("call %d: %v", call, err)
		}
		if result.Result.Record.Actor.Name != "A. Reviewer" || result.Result.Record.Decision != ezclassify.GuideFindingDecisionAccepted {
			t.Fatalf("call %d: result = %+v", call, result.Result.Record)
		}
	}

	sent := received()
	if len(sent) != 2 {
		t.Fatalf("server received %d decisions for 2 calls, want 2: a recorded decision is never answered from memory", len(sent))
	}
	if sent[0].method != http.MethodPost || sent[0].path != decideRoute {
		t.Fatalf("sent %s %s, want POST %s", sent[0].method, sent[0].path, decideRoute)
	}
	var body map[string]any
	if err := json.Unmarshal([]byte(sent[0].body), &body); err != nil {
		t.Fatal(err)
	}
	actor, _ := body["actor"].(map[string]any)
	decision, _ := body["decision"].(map[string]any)
	if actor["id"] != "reviewer-1" || decision["findingId"] != decideRequest.Decision.FindingID || body["documentDate"] != "2026-12-05" {
		t.Fatalf("request body = %s", sent[0].body)
	}
}

func TestDecideIsNotSentAgainAfterATransportFailure(t *testing.T) {
	var mu sync.Mutex
	attempts := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		mu.Lock()
		attempts++
		mu.Unlock()
		connection, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		_ = connection.Close()
	}))
	t.Cleanup(srv.Close)

	cx := ezclassify.Connect(srv.URL, "records", "1.0.0")
	if _, err := cx.Document.Decide(context.Background(), decideRequest); err == nil {
		t.Fatal("Decide succeeded although the connection dropped before an answer")
	}
	mu.Lock()
	defer mu.Unlock()
	if attempts != 1 {
		t.Fatalf("server received the decision %d times, want exactly once", attempts)
	}
}

func TestDecideRefusesTextThatCannotBeSerialized(t *testing.T) {
	srv, received := decideServer(t, decideSuccess(t))
	request := decideRequest
	request.Text = string([]byte{0xff})
	_, err := ezclassify.Connect(srv.URL, "records", "1.0.0").Document.Decide(context.Background(), request)
	var invalid *ezclassify.InvalidInputError
	if !errors.As(err, &invalid) || invalid.Detail != "invalid-unicode" {
		t.Fatalf("error = %v, want InvalidInputError with detail invalid-unicode", err)
	}
	if sent := received(); len(sent) != 0 {
		t.Fatalf("an unserializable decision reached the server %d times", len(sent))
	}
}
