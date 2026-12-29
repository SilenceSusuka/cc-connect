package core

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func newTestWebhook(t *testing.T, opts WebhookOptions) *WebhookServer {
	t.Helper()
	ws := NewWebhookServer(opts)
	t.Cleanup(ws.Stop)
	return ws
}

func webhookAuthRequest(t *testing.T, method, path, token string, body []byte) *http.Request {
	t.Helper()
	r := httptest.NewRequest(method, path, bytes.NewReader(body))
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	if body != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	return r
}

func TestWebhookServer_AuthBearer(t *testing.T) {
	ws := newTestWebhook(t, WebhookOptions{Token: "my-secret", Path: "/hook"})
	r := httptest.NewRequest(http.MethodPost, "/hook", nil)
	r.Header.Set("Authorization", "Bearer my-secret")
	if caller, deny := ws.authenticate(r); caller == nil || deny != "" {
		t.Error("expected auth to succeed with correct Bearer token")
	}
	r.Header.Set("Authorization", "Bearer wrong")
	if caller, deny := ws.authenticate(r); caller != nil || deny == "" {
		t.Error("expected auth to fail with wrong Bearer token")
	}
}

func TestWebhookServer_AuthHeader(t *testing.T) {
	ws := newTestWebhook(t, WebhookOptions{Token: "tok123", Path: "/hook"})
	r := httptest.NewRequest(http.MethodPost, "/hook", nil)
	r.Header.Set("X-Webhook-Token", "tok123")
	if caller, deny := ws.authenticate(r); caller == nil || deny != "" {
		t.Error("expected auth to succeed with X-Webhook-Token")
	}
}

func TestWebhookServer_AuthQueryRejected(t *testing.T) {
	ws := newTestWebhook(t, WebhookOptions{Token: "qsecret", Path: "/hook"})
	r := httptest.NewRequest(http.MethodPost, "/hook?token=qsecret", nil)
	if caller, deny := ws.authenticate(r); caller != nil || deny == "" {
		t.Error("expected query token to be rejected")
	}
	w := httptest.NewRecorder()
	body, _ := json.Marshal(WebhookRequest{SessionKey: "tg:1:1", Prompt: "hi"})
	req := httptest.NewRequest(http.MethodPost, "/hook?token=qsecret", bytes.NewReader(body))
	ws.handleHook(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Errorf("expected 401 for query token, got %d", w.Code)
	}
}

func TestWebhookServer_AuthHeaderMismatch(t *testing.T) {
	ws := newTestWebhook(t, WebhookOptions{Token: "secret", Path: "/hook"})
	r := httptest.NewRequest(http.MethodPost, "/hook", nil)
	r.Header.Set("Authorization", "Bearer secret")
	r.Header.Set("X-Webhook-Token", "other")
	if caller, deny := ws.authenticate(r); caller != nil || deny != "header mismatch" {
		t.Errorf("caller=%v deny=%q, want header mismatch", caller, deny)
	}
}

func TestWebhookServer_RefuseStartWithoutToken(t *testing.T) {
	ws := newTestWebhook(t, WebhookOptions{Path: "/hook"})
	if err := ws.Start(); err == nil {
		t.Fatal("expected Start to refuse without token")
	}
	if ws.server != nil {
		t.Fatal("server should not have been bound without token")
	}
}

func TestWebhookServer_HandleHook_MethodNotAllowed(t *testing.T) {
	ws := newTestWebhook(t, WebhookOptions{Token: "secret", Path: "/hook"})
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/hook", nil)
	ws.handleHook(w, r)
	if w.Code != http.StatusMethodNotAllowed {
		t.Errorf("expected 405, got %d", w.Code)
	}
}

func TestWebhookServer_HandleHook_Unauthorized(t *testing.T) {
	ws := newTestWebhook(t, WebhookOptions{Token: "secret", Path: "/hook"})
	w := httptest.NewRecorder()
	body, _ := json.Marshal(WebhookRequest{SessionKey: "tg:1:1", Prompt: "hi"})
	r := httptest.NewRequest(http.MethodPost, "/hook", bytes.NewReader(body))
	ws.handleHook(w, r)
	if w.Code != http.StatusUnauthorized {
		t.Errorf("expected 401, got %d", w.Code)
	}
}

func TestWebhookServer_HandleHook_Validation(t *testing.T) {
	ws := newTestWebhook(t, WebhookOptions{Token: "secret", Path: "/hook"})

	tests := []struct {
		name string
		body WebhookRequest
		code int
	}{
		{"missing session_key", WebhookRequest{Prompt: "hi"}, http.StatusBadRequest},
		{"missing prompt and exec", WebhookRequest{SessionKey: "tg:1:1"}, http.StatusBadRequest},
		{"both prompt and exec", WebhookRequest{SessionKey: "tg:1:1", Prompt: "hi", Exec: "ls"}, http.StatusBadRequest},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			body, _ := json.Marshal(tt.body)
			r := webhookAuthRequest(t, http.MethodPost, "/hook", "secret", body)
			ws.handleHook(w, r)
			if w.Code != tt.code {
				t.Errorf("expected %d, got %d: %s", tt.code, w.Code, w.Body.String())
			}
		})
	}
}

func TestWebhookServer_DefaultListenLoopback(t *testing.T) {
	ws := newTestWebhook(t, WebhookOptions{Token: "secret"})
	if ws.listen != "127.0.0.1" {
		t.Errorf("expected default listen 127.0.0.1, got %s", ws.listen)
	}
	if !webhookListenIsLoopback(ws.listen) {
		t.Fatal("default listen should be loopback")
	}
	if got, want := ws.addr(), "127.0.0.1:9111"; got != want {
		t.Errorf("addr = %q, want %q", got, want)
	}
	if webhookListenIsLoopback("0.0.0.0") || webhookListenIsLoopback("::") {
		t.Fatal("unspecified addresses must not count as loopback")
	}
}

func TestWebhookServer_DefaultValues(t *testing.T) {
	ws := newTestWebhook(t, WebhookOptions{Token: "secret"})
	if ws.port != 9111 {
		t.Errorf("expected default port 9111, got %d", ws.port)
	}
	if ws.path != "/hook" {
		t.Errorf("expected default path /hook, got %s", ws.path)
	}
	if ws.allowExec {
		t.Error("expected allow_exec to default false")
	}
	if ws.queueSize != 20 {
		t.Errorf("expected default queue_size 20, got %d", ws.queueSize)
	}
	if !ws.legacyToken {
		t.Error("expected legacy_token to default true")
	}
	if ws.idempotencyTTL != defaultWebhookIdempotencyTTL {
		t.Errorf("expected default idempotency_ttl %s, got %s", defaultWebhookIdempotencyTTL, ws.idempotencyTTL)
	}
	if ws.failedRetention != defaultWebhookFailedRetention {
		t.Errorf("expected default failed_retention %s, got %s", defaultWebhookFailedRetention, ws.failedRetention)
	}
	if len(ws.callers) != 1 || ws.callers[0].Name != "default" || ws.callers[0].AllowExec {
		t.Errorf("legacy caller = %#v, want name=default allow_exec=false", ws.callers)
	}
}

func TestWebhookServer_ExecDisabledByDefault(t *testing.T) {
	ws := newTestWebhook(t, WebhookOptions{Token: "secret", Path: "/hook"})
	w := httptest.NewRecorder()
	body, _ := json.Marshal(WebhookRequest{SessionKey: "test:1:1", Exec: "echo hi"})
	r := webhookAuthRequest(t, http.MethodPost, "/hook", "secret", body)
	ws.handleHook(w, r)
	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d: %s", w.Code, w.Body.String())
	}
	var got map[string]string
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got["error"] != "exec disabled" {
		t.Errorf("error = %q, want exec disabled", got["error"])
	}
}

func TestWebhookServer_CallerScopeEnforcement(t *testing.T) {
	ws, e := newWebhookEngine(t, WebhookOptions{
		Path: "/hook",
		Callers: []WebhookCaller{{
			Name:        "ci",
			Token:       "ci-token",
			Projects:    []string{"demo"},
			SessionKeys: []string{"test:allowed", "test:prefix-*"},
		}},
	})
	ws.RegisterEngine("other", e)
	for _, key := range []string{"test:allowed", "test:prefix-ok"} {
		if _, ok := e.sessions.GetOrCreateActive(key).TryLock(); !ok {
			t.Fatalf("failed to lock %s", key)
		}
	}

	post := func(project, sessionKey string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		body, _ := json.Marshal(WebhookRequest{Project: project, SessionKey: sessionKey, Prompt: "hi"})
		r := webhookAuthRequest(t, http.MethodPost, "/hook", "ci-token", body)
		ws.handleHook(w, r)
		return w
	}

	if w := post("other", "test:allowed"); w.Code != http.StatusForbidden {
		t.Errorf("other project: expected 403, got %d: %s", w.Code, w.Body.String())
	}
	if w := post("demo", "test:denied"); w.Code != http.StatusForbidden {
		t.Errorf("denied session: expected 403, got %d: %s", w.Code, w.Body.String())
	}
	if w := post("demo", "test:prefix-ok"); w.Code != http.StatusAccepted {
		t.Errorf("prefix session: expected 202, got %d: %s", w.Code, w.Body.String())
	}
	if w := post("demo", "test:allowed"); w.Code != http.StatusAccepted {
		t.Errorf("allowed session: expected 202, got %d: %s", w.Code, w.Body.String())
	}
}

func TestWebhookServer_DuplicateID(t *testing.T) {
	ws, e := newWebhookEngine(t, WebhookOptions{Token: "secret", Path: "/hook"})
	key := "test:dup"
	session := e.sessions.GetOrCreateActive(key)
	if _, ok := session.TryLock(); !ok {
		t.Fatal("failed to lock session")
	}

	body, _ := json.Marshal(WebhookRequest{ID: "same-id", SessionKey: key, Prompt: "hi", Project: "demo"})
	post := func() *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		r := webhookAuthRequest(t, http.MethodPost, "/hook", "secret", body)
		ws.handleHook(w, r)
		return w
	}

	first := post()
	if first.Code != http.StatusAccepted {
		t.Fatalf("first request: expected 202, got %d: %s", first.Code, first.Body.String())
	}
	second := post()
	if second.Code != http.StatusConflict {
		t.Fatalf("duplicate: expected 409, got %d: %s", second.Code, second.Body.String())
	}
	var got map[string]string
	if err := json.Unmarshal(second.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got["status"] != "in_progress" {
		t.Errorf("status = %q, want in_progress", got["status"])
	}
	if got["id"] != "same-id" {
		t.Errorf("id = %q, want same-id", got["id"])
	}
	if got["state"] != "queued" {
		t.Errorf("state = %q, want queued", got["state"])
	}
}

func TestWebhookServer_HMACValidInvalidExpired(t *testing.T) {
	const secret = "hmac-secret"
	ws, e := newWebhookEngine(t, WebhookOptions{
		Path: "/hook",
		Callers: []WebhookCaller{{
			Name:       "signed",
			Token:      "tok",
			HMACSecret: secret,
		}},
	})

	if _, ok := e.sessions.GetOrCreateActive("test:hmac").TryLock(); !ok {
		t.Fatal("failed to lock session")
	}

	payload, _ := json.Marshal(WebhookRequest{SessionKey: "test:hmac", Prompt: "hi", Project: "demo"})
	post := func(ts, sig string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		r := webhookAuthRequest(t, http.MethodPost, "/hook", "tok", payload)
		if ts != "" {
			r.Header.Set("X-Webhook-Timestamp", ts)
		}
		if sig != "" {
			r.Header.Set("X-Webhook-Signature", sig)
		}
		ws.handleHook(w, r)
		return w
	}

	now := strconv.FormatInt(time.Now().Unix(), 10)
	good := webhookHMACSignature(secret, now, payload)
	if w := post(now, good); w.Code != http.StatusAccepted {
		t.Fatalf("valid hmac: expected 202, got %d: %s", w.Code, w.Body.String())
	}
	if w := post(now, "sha256=deadbeef"); w.Code != http.StatusUnauthorized {
		t.Fatalf("invalid hmac: expected 401, got %d: %s", w.Code, w.Body.String())
	}
	if w := post("", ""); w.Code != http.StatusUnauthorized {
		t.Fatalf("missing hmac: expected 401, got %d: %s", w.Code, w.Body.String())
	}
	old := strconv.FormatInt(time.Now().Add(-10*time.Minute).Unix(), 10)
	expiredSig := webhookHMACSignature(secret, old, payload)
	if w := post(old, expiredSig); w.Code != http.StatusUnauthorized {
		t.Fatalf("expired hmac: expected 401, got %d: %s", w.Code, w.Body.String())
	}
}

func TestWebhookServer_BodyTooLarge(t *testing.T) {
	ws := newTestWebhook(t, WebhookOptions{Token: "secret", Path: "/hook"})
	w := httptest.NewRecorder()
	body := bytes.Repeat([]byte("x"), webhookMaxBodyBytes+1)
	r := webhookAuthRequest(t, http.MethodPost, "/hook", "secret", body)
	ws.handleHook(w, r)
	if w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413, got %d: %s", w.Code, w.Body.String())
	}
}

func TestWebhookServer_QueueFull(t *testing.T) {
	ws, e := newWebhookEngine(t, WebhookOptions{Token: "secret", Path: "/hook", QueueSize: 2})
	key := "test:queue"
	session := e.sessions.GetOrCreateActive(key)
	if _, ok := session.TryLock(); !ok {
		t.Fatal("failed to lock session")
	}

	post := func(id string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		body, _ := json.Marshal(WebhookRequest{ID: id, SessionKey: key, Prompt: "hi", Project: "demo"})
		r := webhookAuthRequest(t, http.MethodPost, "/hook", "secret", body)
		ws.handleHook(w, r)
		return w
	}

	if w := post("q1"); w.Code != http.StatusAccepted || !strings.Contains(w.Body.String(), `"queued"`) {
		t.Fatalf("first queue: expected 202 queued, got %d %s", w.Code, w.Body.String())
	}
	if w := post("q2"); w.Code != http.StatusAccepted || !strings.Contains(w.Body.String(), `"queued"`) {
		t.Fatalf("second queue: expected 202 queued, got %d %s", w.Code, w.Body.String())
	}
	w := post("q3")
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("queue full: expected 429, got %d: %s", w.Code, w.Body.String())
	}
}

func newWebhookEngine(t *testing.T, opts WebhookOptions) (*WebhookServer, *Engine) {
	t.Helper()
	ws, e, _ := newWebhookEngineWith(t, opts, nil)
	return ws, e
}

func newWebhookEngineWith(t *testing.T, opts WebhookOptions, agent Agent) (*WebhookServer, *Engine, *stubProactiveSendPlatform) {
	t.Helper()
	if agent == nil {
		agent = &stubAgent{}
	}
	p := &stubProactiveSendPlatform{
		stubMediaPlatform: stubMediaPlatform{stubPlatformEngine: stubPlatformEngine{n: "test"}},
	}
	e := NewEngine("demo", agent, []Platform{p}, "", LangEnglish)
	t.Cleanup(func() { _ = e.Stop() })
	ws := newTestWebhook(t, opts)
	ws.RegisterEngine("demo", e)
	return ws, e, p
}

type webhookQuickSession struct {
	stubAgentSession
	events chan Event
}

func newWebhookQuickSession() *webhookQuickSession {
	return &webhookQuickSession{events: make(chan Event, 8)}
}

func (s *webhookQuickSession) Send(string, string, []ImageAttachment, []FileAttachment) error {
	select {
	case s.events <- Event{Type: EventResult, Content: "ok", Done: true}:
	default:
	}
	return nil
}

func (s *webhookQuickSession) Events() <-chan Event { return s.events }

type webhookQuickAgent struct{ stubAgent }

func (a *webhookQuickAgent) StartSession(context.Context, string) (AgentSession, error) {
	return newWebhookQuickSession(), nil
}

func webhookQueueJSONFiles(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".json") {
			names = append(names, e.Name())
		}
	}
	return names
}

func webhookHMACSignature(secret, ts string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(ts))
	_, _ = mac.Write([]byte("."))
	_, _ = mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

func TestWebhookServer_QueueFullReleasesID(t *testing.T) {
	ws, e := newWebhookEngine(t, WebhookOptions{Token: "secret", Path: "/hook", QueueSize: 1})
	key := "test:retry"
	if _, ok := e.sessions.GetOrCreateActive(key).TryLock(); !ok {
		t.Fatal("failed to lock session")
	}

	post := func(id string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		body, _ := json.Marshal(WebhookRequest{ID: id, SessionKey: key, Prompt: "hi", Project: "demo"})
		r := webhookAuthRequest(t, http.MethodPost, "/hook", "secret", body)
		ws.handleHook(w, r)
		return w
	}

	if w := post("keep"); w.Code != http.StatusAccepted {
		t.Fatalf("keep: expected 202, got %d %s", w.Code, w.Body.String())
	}
	if w := post("retry-me"); w.Code != http.StatusTooManyRequests {
		t.Fatalf("full: expected 429, got %d %s", w.Code, w.Body.String())
	}

	_, _, _, laneKey := ws.promptSession(e, key)
	q := ws.queueFor(webhookQueueKey("demo", laneKey))
	q.mu.Lock()
	q.items = q.items[:0]
	q.mu.Unlock()

	w := post("retry-me")
	if w.Code != http.StatusAccepted {
		t.Fatalf("retry after 429: expected 202, got %d %s", w.Code, w.Body.String())
	}
}

func TestWebhookServer_InvalidSessionOrPlatformNot202(t *testing.T) {
	ws, _ := newWebhookEngine(t, WebhookOptions{Token: "secret", Path: "/hook"})
	post := func(sessionKey string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		body, _ := json.Marshal(WebhookRequest{SessionKey: sessionKey, Prompt: "hi", Project: "demo"})
		r := webhookAuthRequest(t, http.MethodPost, "/hook", "secret", body)
		ws.handleHook(w, r)
		return w
	}

	if w := post("nocolon"); w.Code == http.StatusAccepted {
		t.Fatalf("invalid session_key must not return 202, got %d %s", w.Code, w.Body.String())
	}
	if w := post("nosuch:1:1"); w.Code == http.StatusAccepted {
		t.Fatalf("unknown platform must not return 202, got %d %s", w.Code, w.Body.String())
	}
}

func TestWebhookServer_PersistedJobSurvivesRestart(t *testing.T) {
	dir := t.TempDir()
	ws1, e1 := newWebhookEngine(t, WebhookOptions{Token: "secret", Path: "/hook", QueueDir: dir})
	key := "test:persist"
	if _, ok := e1.sessions.GetOrCreateActive(key).TryLock(); !ok {
		t.Fatal("failed to lock session")
	}

	body, _ := json.Marshal(WebhookRequest{ID: "persist-1", SessionKey: key, Prompt: "do it", Project: "demo", Event: "git:commit"})
	w := httptest.NewRecorder()
	ws1.handleHook(w, webhookAuthRequest(t, http.MethodPost, "/hook", "secret", body))
	if w.Code != http.StatusAccepted {
		t.Fatalf("admit: expected 202, got %d %s", w.Code, w.Body.String())
	}
	if len(webhookQueueJSONFiles(t, dir)) == 0 {
		t.Fatal("expected persisted job file")
	}
	ws1.Stop()
	if len(webhookQueueJSONFiles(t, dir)) == 0 {
		t.Fatal("persisted job should survive Stop")
	}

	ws2, _, p2 := newWebhookEngineWith(t, WebhookOptions{Token: "secret", Path: "/hook", QueueDir: dir}, &webhookQuickAgent{})
	ws2.reloadPersistedJobs()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		for _, sent := range p2.getSent() {
			if strings.Contains(sent, "git:commit") {
				return
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("second server did not execute persisted job, sent=%v files=%v", p2.getSent(), webhookQueueJSONFiles(t, dir))
}

func TestWebhookServer_StopLogsPendingOnStop(t *testing.T) {
	dir := t.TempDir()
	var logs bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })

	ws, e := newWebhookEngine(t, WebhookOptions{Token: "secret", Path: "/hook", QueueDir: dir})
	key := "test:stop"
	if _, ok := e.sessions.GetOrCreateActive(key).TryLock(); !ok {
		t.Fatal("failed to lock session")
	}

	body, _ := json.Marshal(WebhookRequest{ID: "stop-1", SessionKey: key, Prompt: "hi", Project: "demo", Event: "git:x"})
	w := httptest.NewRecorder()
	ws.handleHook(w, webhookAuthRequest(t, http.MethodPost, "/hook", "secret", body))
	if w.Code != http.StatusAccepted {
		t.Fatalf("admit: expected 202, got %d %s", w.Code, w.Body.String())
	}
	if len(webhookQueueJSONFiles(t, dir)) == 0 {
		t.Fatal("expected persisted job file")
	}

	ws.Stop()
	out := logs.String()
	if !strings.Contains(out, "pending_on_stop") {
		t.Fatalf("expected pending_on_stop audit, logs=%s", out)
	}
	if !strings.Contains(out, "stop-1") {
		t.Fatalf("expected job id in audit, logs=%s", out)
	}
	if len(webhookQueueJSONFiles(t, dir)) == 0 {
		t.Fatal("Stop should leave persisted jobs on disk")
	}
}

func TestWebhookServer_QueueKeyIsolatesProjects(t *testing.T) {
	ws, e1 := newWebhookEngine(t, WebhookOptions{Token: "secret", Path: "/hook", QueueSize: 1})
	p2 := &stubProactiveSendPlatform{
		stubMediaPlatform: stubMediaPlatform{stubPlatformEngine: stubPlatformEngine{n: "test"}},
	}
	e2 := NewEngine("other", &stubAgent{}, []Platform{p2}, "", LangEnglish)
	t.Cleanup(func() { _ = e2.Stop() })
	ws.RegisterEngine("other", e2)

	key := "test:shared"
	if _, ok := e1.sessions.GetOrCreateActive(key).TryLock(); !ok {
		t.Fatal("failed to lock demo session")
	}
	if _, ok := e2.sessions.GetOrCreateActive(key).TryLock(); !ok {
		t.Fatal("failed to lock other session")
	}

	post := func(project, id string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		body, _ := json.Marshal(WebhookRequest{ID: id, Project: project, SessionKey: key, Prompt: "hi"})
		ws.handleHook(w, webhookAuthRequest(t, http.MethodPost, "/hook", "secret", body))
		return w
	}

	if w := post("demo", "d1"); w.Code != http.StatusAccepted {
		t.Fatalf("demo first: expected 202, got %d %s", w.Code, w.Body.String())
	}
	if w := post("demo", "d2"); w.Code != http.StatusTooManyRequests {
		t.Fatalf("demo full: expected 429, got %d %s", w.Code, w.Body.String())
	}
	if w := post("other", "o1"); w.Code != http.StatusAccepted {
		t.Fatalf("other project should have its own queue, got %d %s", w.Code, w.Body.String())
	}
}

func TestWebhookServer_LegacyCallerCannotExec(t *testing.T) {
	ws := newTestWebhook(t, WebhookOptions{Token: "secret", Path: "/hook", AllowExec: true})
	w := httptest.NewRecorder()
	body, _ := json.Marshal(WebhookRequest{SessionKey: "test:1:1", Exec: "echo hi"})
	ws.handleHook(w, webhookAuthRequest(t, http.MethodPost, "/hook", "secret", body))
	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d %s", w.Code, w.Body.String())
	}
}

func TestWebhookServer_LegacyTokenDisabled(t *testing.T) {
	ws := newTestWebhook(t, WebhookOptions{
		Token:       "legacy",
		Path:        "/hook",
		LegacyToken: boolPtr(false),
		Callers:     []WebhookCaller{{Name: "ci", Token: "ci-token"}},
	})

	body, _ := json.Marshal(WebhookRequest{SessionKey: "test:1:1", Prompt: "hi"})
	w := httptest.NewRecorder()
	ws.handleHook(w, webhookAuthRequest(t, http.MethodPost, "/hook", "legacy", body))
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("legacy token should be rejected, got %d %s", w.Code, w.Body.String())
	}

	w2 := httptest.NewRecorder()
	ws.handleHook(w2, webhookAuthRequest(t, http.MethodPost, "/hook", "ci-token", body))
	if w2.Code == http.StatusUnauthorized {
		t.Fatal("caller token should authenticate")
	}
}

func TestWebhookServer_StatusScopedPerCaller(t *testing.T) {
	dir := t.TempDir()
	ws, e := newWebhookEngine(t, WebhookOptions{
		Path:     "/hook",
		QueueDir: dir,
		Callers: []WebhookCaller{
			{Name: "alice", Token: "token-a"},
			{Name: "bob", Token: "token-b"},
		},
	})
	key := "test:status"
	if _, ok := e.sessions.GetOrCreateActive(key).TryLock(); !ok {
		t.Fatal("failed to lock session")
	}

	body, _ := json.Marshal(WebhookRequest{ID: "job-1", SessionKey: key, Prompt: "hi", Project: "demo"})
	w := httptest.NewRecorder()
	ws.handleHook(w, webhookAuthRequest(t, http.MethodPost, "/hook", "token-a", body))
	if w.Code != http.StatusAccepted {
		t.Fatalf("post: expected 202, got %d %s", w.Code, w.Body.String())
	}

	getStatus := func(token, id string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, "/hook/status?id="+id, nil)
		r.Header.Set("Authorization", "Bearer "+token)
		ws.handleStatus(rec, r)
		return rec
	}

	sa := getStatus("token-a", "job-1")
	if sa.Code != http.StatusOK {
		t.Fatalf("status alice: expected 200, got %d %s", sa.Code, sa.Body.String())
	}
	var got map[string]string
	if err := json.Unmarshal(sa.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got["state"] != "queued" {
		t.Errorf("alice state = %q, want queued", got["state"])
	}

	sb := getStatus("token-b", "job-1")
	if err := json.Unmarshal(sb.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got["state"] != "unknown" {
		t.Errorf("bob should see unknown, got %q %s", got["state"], sb.Body.String())
	}

	ws.Stop()
	ws2 := newTestWebhook(t, WebhookOptions{Path: "/hook", QueueDir: dir, Callers: []WebhookCaller{{Name: "alice", Token: "token-a"}}})
	disk := getStatusOn(ws2, "token-a", "job-1")
	if err := json.Unmarshal(disk.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got["state"] != "queued" {
		t.Errorf("disk status = %q, want queued (%s)", got["state"], disk.Body.String())
	}
}

func getStatusOn(ws *WebhookServer, token, id string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/hook/status?id="+id, nil)
	r.Header.Set("Authorization", "Bearer "+token)
	ws.handleStatus(rec, r)
	return rec
}

func TestWebhookServer_DuplicateCallerNameRejected(t *testing.T) {
	ws := newTestWebhook(t, WebhookOptions{
		Path: "/hook",
		Callers: []WebhookCaller{
			{Name: "ci", Token: "t1"},
			{Name: "ci", Token: "t2"},
		},
	})
	if err := ws.Start(); err == nil {
		t.Fatal("expected Start to reject duplicate caller names")
	}
	if ws.server != nil {
		t.Fatal("server should not have been bound")
	}
}

func TestWebhookServer_DuplicateCallerTokenRejected(t *testing.T) {
	ws := newTestWebhook(t, WebhookOptions{
		Token: "same-token",
		Path:  "/hook",
		Callers: []WebhookCaller{
			{Name: "ci", Token: "same-token"},
		},
	})
	if err := ws.Start(); err == nil {
		t.Fatal("expected Start to reject duplicate tokens")
	}
	if ws.server != nil {
		t.Fatal("server should not have been bound")
	}
}

type webhookFailAgent struct{ stubAgent }

func (a *webhookFailAgent) StartSession(context.Context, string) (AgentSession, error) {
	return nil, errors.New("agent start boom")
}

type webhookBlockSession struct {
	stubAgentSession
	started chan struct{}
	release chan struct{}
	events  chan Event
}

func (s *webhookBlockSession) Send(string, string, []ImageAttachment, []FileAttachment) error {
	select {
	case <-s.started:
	default:
		close(s.started)
	}
	<-s.release
	return errors.New("blocked send released")
}

func (s *webhookBlockSession) Events() <-chan Event { return s.events }

type webhookBlockAgent struct {
	stubAgent
	sess *webhookBlockSession
}

func (a *webhookBlockAgent) StartSession(context.Context, string) (AgentSession, error) {
	return a.sess, nil
}

type webhookOrderAgent struct {
	stubAgent
	mu      sync.Mutex
	prompts []string
}

func (a *webhookOrderAgent) StartSession(context.Context, string) (AgentSession, error) {
	return &webhookOrderSession{events: make(chan Event, 8), rec: a}, nil
}

type webhookOrderSession struct {
	stubAgentSession
	events chan Event
	rec    *webhookOrderAgent
}

func (s *webhookOrderSession) Send(prompt string, _ string, _ []ImageAttachment, _ []FileAttachment) error {
	s.rec.mu.Lock()
	s.rec.prompts = append(s.rec.prompts, prompt)
	s.rec.mu.Unlock()
	select {
	case s.events <- Event{Type: EventResult, Content: "ok", Done: true}:
	default:
	}
	return nil
}

func (s *webhookOrderSession) Events() <-chan Event { return s.events }

func writePersistedWebhookJob(t *testing.T, dir string, job webhookPersistedJob) string {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	name := fmt.Sprintf("%020d.json", job.Seq)
	path := filepath.Join(dir, name)
	data, err := json.Marshal(job)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestWebhookServer_ExecutionFailureMovesToFailed(t *testing.T) {
	dir := t.TempDir()
	ws, _, _ := newWebhookEngineWith(t, WebhookOptions{Token: "secret", Path: "/hook", QueueDir: dir}, &webhookFailAgent{})
	key := "test:fail"
	body, _ := json.Marshal(WebhookRequest{ID: "fail-1", SessionKey: key, Prompt: "do it", Project: "demo", Event: "git:x", Silent: true})
	w := httptest.NewRecorder()
	ws.handleHook(w, webhookAuthRequest(t, http.MethodPost, "/hook", "secret", body))
	if w.Code != http.StatusAccepted {
		t.Fatalf("admit: expected 202, got %d %s", w.Code, w.Body.String())
	}

	failedDir := filepath.Join(dir, webhookFailedDirName)
	deadline := time.Now().Add(5 * time.Second)
	var names []string
	for time.Now().Before(deadline) {
		names = webhookQueueJSONFiles(t, failedDir)
		if len(names) > 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if len(names) == 0 {
		t.Fatalf("expected job in failed/, queue=%v", webhookQueueJSONFiles(t, dir))
	}
	data, err := os.ReadFile(filepath.Join(failedDir, names[0]))
	if err != nil {
		t.Fatal(err)
	}
	var stored webhookPersistedJob
	if err := json.Unmarshal(data, &stored); err != nil {
		t.Fatal(err)
	}
	if stored.Reason == "" {
		t.Fatalf("failed job missing reason: %s", data)
	}
	if got := ws.lookupJobState("default", "fail-1"); got != "failed" {
		t.Errorf("state = %q, want failed", got)
	}
}

func TestWebhookServer_FailedStatusAfterRestart(t *testing.T) {
	dir := t.TempDir()
	failedDir := filepath.Join(dir, webhookFailedDirName)
	writePersistedWebhookJob(t, failedDir, webhookPersistedJob{
		Seq: 1, ID: "old-fail", Caller: "default", Event: "e", Project: "demo",
		SessionKey: "test:fail-restart", Prompt: "x", Reason: "execution failed",
	})
	ws, _ := newWebhookEngine(t, WebhookOptions{Token: "secret", Path: "/hook", QueueDir: dir})
	ws.reloadPersistedJobs()
	rec := getStatusOn(ws, "secret", "old-fail")
	if rec.Code != http.StatusOK {
		t.Fatalf("status: expected 200, got %d %s", rec.Code, rec.Body.String())
	}
	var got map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got["state"] != "failed" {
		t.Errorf("state = %q, want failed", got["state"])
	}
	if len(webhookQueueJSONFiles(t, dir)) != 0 {
		t.Fatal("failed jobs must not be re-executed from the queue dir")
	}
}

func TestWebhookServer_EngineShutdownKeepsJobForRetry(t *testing.T) {
	dir := t.TempDir()
	block := &webhookBlockSession{started: make(chan struct{}), release: make(chan struct{}), events: make(chan Event)}
	ws, e, _ := newWebhookEngineWith(t, WebhookOptions{Token: "secret", Path: "/hook", QueueDir: dir}, &webhookBlockAgent{sess: block})
	key := "test:shutdown"
	body, _ := json.Marshal(WebhookRequest{ID: "shut-1", SessionKey: key, Prompt: "hang", Project: "demo", Event: "git:hang"})
	w := httptest.NewRecorder()
	ws.handleHook(w, webhookAuthRequest(t, http.MethodPost, "/hook", "secret", body))
	if w.Code != http.StatusAccepted {
		t.Fatalf("admit: expected 202, got %d %s", w.Code, w.Body.String())
	}
	select {
	case <-block.started:
	case <-time.After(5 * time.Second):
		t.Fatal("job did not start")
	}
	if err := e.Stop(); err != nil {
		t.Fatal(err)
	}
	close(block.release)

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if len(webhookQueueJSONFiles(t, dir)) > 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if len(webhookQueueJSONFiles(t, dir)) == 0 {
		t.Fatalf("engine shutdown should keep the job file, failed=%v", webhookQueueJSONFiles(t, filepath.Join(dir, webhookFailedDirName)))
	}

	ws2, _, p2 := newWebhookEngineWith(t, WebhookOptions{Token: "secret", Path: "/hook", QueueDir: dir}, &webhookQuickAgent{})
	ws2.reloadPersistedJobs()
	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		for _, sent := range p2.getSent() {
			if strings.Contains(sent, "git:hang") {
				return
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("recovered job was not re-run, sent=%v files=%v", p2.getSent(), webhookQueueJSONFiles(t, dir))
}

func TestWebhookServer_RevokedCallerQuarantined(t *testing.T) {
	dir := t.TempDir()
	writePersistedWebhookJob(t, dir, webhookPersistedJob{
		Seq: 3, ID: "q-1", Caller: "revoked", Event: "git:x", Project: "demo",
		SessionKey: "test:quarantine", Prompt: "should not run",
	})
	var logs bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })

	ws, _, p := newWebhookEngineWith(t, WebhookOptions{Token: "secret", Path: "/hook", QueueDir: dir}, &webhookQuickAgent{})
	ws.reloadPersistedJobs()
	time.Sleep(100 * time.Millisecond)
	for _, sent := range p.getSent() {
		if strings.Contains(sent, "should not run") || strings.Contains(sent, "git:x") {
			t.Fatalf("quarantined job was executed, sent=%v", p.getSent())
		}
	}
	qdir := filepath.Join(dir, webhookQuarantineDirName)
	if len(webhookQueueJSONFiles(t, qdir)) == 0 {
		t.Fatalf("expected job in quarantine/, queue=%v logs=%s", webhookQueueJSONFiles(t, dir), logs.String())
	}
	if !strings.Contains(logs.String(), "quarantined reason=") {
		t.Fatalf("expected quarantined audit, logs=%s", logs.String())
	}
	if got := ws.lookupJobState("revoked", "q-1"); got != "quarantined" {
		t.Errorf("state = %q, want quarantined", got)
	}
}

func TestWebhookServer_ReloadEnqueuesAllBeforeDrain(t *testing.T) {
	dir := t.TempDir()
	agent := &webhookOrderAgent{}
	seq := int64(1)
	for _, key := range []string{"test:race-a", "test:race-b"} {
		for i := 1; i <= 3; i++ {
			writePersistedWebhookJob(t, dir, webhookPersistedJob{
				Seq: seq, ID: fmt.Sprintf("%s-%d", key, i), Caller: "default",
				Event: "e", Project: "demo", SessionKey: key,
				Prompt: fmt.Sprintf("job-%s-%d", key, i), Silent: true,
			})
			seq++
		}
	}
	ws, _, _ := newWebhookEngineWith(t, WebhookOptions{Token: "secret", Path: "/hook", QueueDir: dir}, agent)
	ws.reloadPersistedJobs()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		agent.mu.Lock()
		n := len(agent.prompts)
		agent.mu.Unlock()
		if n >= 6 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	agent.mu.Lock()
	got := append([]string(nil), agent.prompts...)
	agent.mu.Unlock()
	if len(got) < 6 {
		t.Fatalf("expected 6 jobs executed, got %d %v", len(got), got)
	}
	indexOf := func(substr string) int {
		for i, p := range got {
			if strings.Contains(p, substr) {
				return i
			}
		}
		return -1
	}
	for _, key := range []string{"test:race-a", "test:race-b"} {
		i1, i2, i3 := indexOf("job-"+key+"-1"), indexOf("job-"+key+"-2"), indexOf("job-"+key+"-3")
		if i1 < 0 || i2 < 0 || i3 < 0 {
			t.Fatalf("missing jobs for %s in %v", key, got)
		}
		if !(i1 < i2 && i2 < i3) {
			t.Fatalf("queue %s executed out of order: %v", key, got)
		}
	}
}

func TestWebhookServer_QueuedIDDoesNotExpire(t *testing.T) {
	ws, e := newWebhookEngine(t, WebhookOptions{Token: "secret", Path: "/hook", IdempotencyTTL: 40 * time.Millisecond})
	key := "test:ttl"
	if _, ok := e.sessions.GetOrCreateActive(key).TryLock(); !ok {
		t.Fatal("failed to lock session")
	}
	body, _ := json.Marshal(WebhookRequest{ID: "ttl-1", SessionKey: key, Prompt: "hi", Project: "demo"})
	w := httptest.NewRecorder()
	ws.handleHook(w, webhookAuthRequest(t, http.MethodPost, "/hook", "secret", body))
	if w.Code != http.StatusAccepted {
		t.Fatalf("admit: expected 202, got %d %s", w.Code, w.Body.String())
	}
	time.Sleep(120 * time.Millisecond)
	w2 := httptest.NewRecorder()
	ws.handleHook(w2, webhookAuthRequest(t, http.MethodPost, "/hook", "secret", body))
	if w2.Code != http.StatusConflict {
		t.Fatalf("queued id must not expire, got %d %s", w2.Code, w2.Body.String())
	}
	var got map[string]string
	if err := json.Unmarshal(w2.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got["status"] != "in_progress" || got["state"] != "queued" {
		t.Errorf("duplicate = %#v, want in_progress/queued", got)
	}
}

func TestWebhookServer_ConcurrentDuplicateInProgress(t *testing.T) {
	ws, e := newWebhookEngine(t, WebhookOptions{Token: "secret", Path: "/hook"})
	key := "test:conc"
	if _, ok := e.sessions.GetOrCreateActive(key).TryLock(); !ok {
		t.Fatal("failed to lock session")
	}
	body, _ := json.Marshal(WebhookRequest{ID: "conc-1", SessionKey: key, Prompt: "hi", Project: "demo"})
	var (
		wg     sync.WaitGroup
		codes  = make([]int, 2)
		states = make([]string, 2)
	)
	wg.Add(2)
	for i := 0; i < 2; i++ {
		go func(i int) {
			defer wg.Done()
			w := httptest.NewRecorder()
			ws.handleHook(w, webhookAuthRequest(t, http.MethodPost, "/hook", "secret", append([]byte(nil), body...)))
			codes[i] = w.Code
			var got map[string]string
			_ = json.Unmarshal(w.Body.Bytes(), &got)
			states[i] = got["state"]
		}(i)
	}
	wg.Wait()
	accepted, conflict := 0, 0
	for i, c := range codes {
		switch c {
		case http.StatusAccepted:
			accepted++
			if states[i] != "queued" {
				t.Errorf("accepted state = %q, want queued", states[i])
			}
		case http.StatusConflict:
			conflict++
			if states[i] == "" {
				t.Error("409 response missing state")
			}
		default:
			t.Errorf("unexpected status %d", c)
		}
	}
	if accepted != 1 || conflict != 1 {
		t.Fatalf("codes = %v, want one 202 and one 409", codes)
	}
}

func TestWebhookServer_StatusRateLimited(t *testing.T) {
	ws := newTestWebhook(t, WebhookOptions{Token: "secret", Path: "/hook", RatePerMin: 1})
	first := getStatusOn(ws, "secret", "any")
	if first.Code == http.StatusTooManyRequests {
		t.Fatalf("first status should not be rate limited: %s", first.Body.String())
	}
	second := getStatusOn(ws, "secret", "any")
	if second.Code != http.StatusTooManyRequests {
		t.Fatalf("second status: expected 429, got %d %s", second.Code, second.Body.String())
	}
}

func TestWebhookServer_RetentionPrunesFailedAndQuarantine(t *testing.T) {
	dir := t.TempDir()
	ws := newTestWebhook(t, WebhookOptions{Token: "secret", Path: "/hook", QueueDir: dir, FailedRetention: 50 * time.Millisecond})
	oldFailed := writePersistedWebhookJob(t, filepath.Join(dir, webhookFailedDirName), webhookPersistedJob{Seq: 1, ID: "old", Caller: "default"})
	keepFailed := writePersistedWebhookJob(t, filepath.Join(dir, webhookFailedDirName), webhookPersistedJob{Seq: 2, ID: "keep", Caller: "default"})
	oldQ := writePersistedWebhookJob(t, filepath.Join(dir, webhookQuarantineDirName), webhookPersistedJob{Seq: 3, ID: "oldq", Caller: "default"})
	old := time.Now().Add(-time.Hour)
	if err := os.Chtimes(oldFailed, old, old); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(oldQ, old, old); err != nil {
		t.Fatal(err)
	}
	ws.pruneTerminalJobs()
	if _, err := os.Stat(oldFailed); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("old failed job should be pruned")
	}
	if _, err := os.Stat(oldQ); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("old quarantined job should be pruned")
	}
	if _, err := os.Stat(keepFailed); err != nil {
		t.Fatalf("recent failed job should be kept: %v", err)
	}
}

func TestWebhookServer_RemovesOrphanTmpOnPrepare(t *testing.T) {
	dir := t.TempDir()
	tmp := filepath.Join(dir, "0001.json.tmp")
	if err := os.WriteFile(tmp, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	keep := writePersistedWebhookJob(t, dir, webhookPersistedJob{Seq: 9, ID: "keep", Caller: "default", Project: "demo", SessionKey: "test:tmp", Prompt: "x"})
	ws := newTestWebhook(t, WebhookOptions{Token: "secret", Path: "/hook", QueueDir: dir})
	ws.prepareQueueDir()
	if _, err := os.Stat(tmp); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("orphan tmp should be removed")
	}
	if _, err := os.Stat(keep); err != nil {
		t.Fatalf("json job should be kept: %v", err)
	}
}

func TestWebhookServer_RecoveredIdempotencyParticipatesInEviction(t *testing.T) {
	dir := t.TempDir()
	failedDir := filepath.Join(dir, webhookFailedDirName)
	writePersistedWebhookJob(t, failedDir, webhookPersistedJob{Seq: 1, ID: "rec-1", Caller: "default", Reason: "x"})
	writePersistedWebhookJob(t, failedDir, webhookPersistedJob{Seq: 2, ID: "rec-2", Caller: "default", Reason: "x"})
	ws := newTestWebhook(t, WebhookOptions{Token: "secret", Path: "/hook", QueueDir: dir})
	ws.reloadPersistedJobs()
	ws.idemMu.Lock()
	defer ws.idemMu.Unlock()
	if _, ok := ws.idem[webhookIDKey("default", "rec-1")]; !ok {
		t.Fatal("recovered failed id missing from idempotency map")
	}
	found := false
	for _, key := range ws.idemOrder {
		if key == webhookIDKey("default", "rec-1") {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("recovered failed id missing from eviction order")
	}
}

func TestWebhookServer_CallerScopeRevokedOnRecovery(t *testing.T) {
	dir := t.TempDir()
	writePersistedWebhookJob(t, dir, webhookPersistedJob{
		Seq: 4, ID: "scope-1", Caller: "ci", Event: "e", Project: "demo",
		SessionKey: "test:denied", Prompt: "nope",
	})
	ws, _, p := newWebhookEngineWith(t, WebhookOptions{
		Path:     "/hook",
		QueueDir: dir,
		Callers:  []WebhookCaller{{Name: "ci", Token: "ci-token", SessionKeys: []string{"test:allowed"}}},
	}, &webhookQuickAgent{})
	ws.reloadPersistedJobs()
	time.Sleep(80 * time.Millisecond)
	if len(p.getSent()) != 0 {
		t.Fatalf("out-of-scope job executed: %v", p.getSent())
	}
	if len(webhookQueueJSONFiles(t, filepath.Join(dir, webhookQuarantineDirName))) == 0 {
		t.Fatal("expected quarantine for session_key scope")
	}
}

func waitWebhookState(t *testing.T, ws *WebhookServer, caller, id, want string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	var last string
	for time.Now().Before(deadline) {
		last = ws.lookupJobState(caller, id)
		if last == want {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("state = %q, want %q", last, want)
}

type webhookPromptSendFailSession struct {
	stubAgentSession
	events chan Event
}

func (s *webhookPromptSendFailSession) Send(string, string, []ImageAttachment, []FileAttachment) error {
	return errors.New("prompt send boom")
}

func (s *webhookPromptSendFailSession) Events() <-chan Event { return s.events }

type webhookPromptSendFailAgent struct{ stubAgent }

func (a *webhookPromptSendFailAgent) StartSession(context.Context, string) (AgentSession, error) {
	return &webhookPromptSendFailSession{events: make(chan Event)}, nil
}

type webhookAgentErrorSession struct {
	stubAgentSession
	events chan Event
}

func (s *webhookAgentErrorSession) Send(string, string, []ImageAttachment, []FileAttachment) error {
	s.events <- Event{Type: EventError, Error: errors.New("agent boom"), Done: true}
	return nil
}

func (s *webhookAgentErrorSession) Events() <-chan Event { return s.events }

type webhookAgentErrorAgent struct{ stubAgent }

func (a *webhookAgentErrorAgent) StartSession(context.Context, string) (AgentSession, error) {
	return &webhookAgentErrorSession{events: make(chan Event, 2)}, nil
}

type webhookFailSendPlatform struct {
	stubProactiveSendPlatform
}

func (p *webhookFailSendPlatform) Reply(context.Context, any, string) error {
	return errors.New("platform reply boom")
}

func (p *webhookFailSendPlatform) Send(context.Context, any, string) error {
	return errors.New("platform send boom")
}

func TestWebhookServer_PromptSendFailureRecordsFailed(t *testing.T) {
	dir := t.TempDir()
	ws, _, _ := newWebhookEngineWith(t, WebhookOptions{Token: "secret", Path: "/hook", QueueDir: dir}, &webhookPromptSendFailAgent{})
	key := "test:send-fail"
	body, _ := json.Marshal(WebhookRequest{ID: "send-fail-1", SessionKey: key, Prompt: "do it", Project: "demo", Event: "git:x", Silent: true})
	w := httptest.NewRecorder()
	ws.handleHook(w, webhookAuthRequest(t, http.MethodPost, "/hook", "secret", body))
	if w.Code != http.StatusAccepted {
		t.Fatalf("admit: expected 202, got %d %s", w.Code, w.Body.String())
	}
	waitWebhookState(t, ws, "default", "send-fail-1", "failed")
	failedDir := filepath.Join(dir, webhookFailedDirName)
	names := webhookQueueJSONFiles(t, failedDir)
	if len(names) == 0 {
		t.Fatal("expected job in failed/")
	}
	data, err := os.ReadFile(filepath.Join(failedDir, names[0]))
	if err != nil {
		t.Fatal(err)
	}
	var stored webhookPersistedJob
	if err := json.Unmarshal(data, &stored); err != nil {
		t.Fatal(err)
	}
	if stored.Reason == "" || stored.Reason == "cancelled" {
		t.Fatalf("reason = %q, want execution failure", stored.Reason)
	}
}

func TestWebhookServer_EventErrorRecordsFailed(t *testing.T) {
	dir := t.TempDir()
	ws, _, _ := newWebhookEngineWith(t, WebhookOptions{Token: "secret", Path: "/hook", QueueDir: dir}, &webhookAgentErrorAgent{})
	key := "test:event-error"
	body, _ := json.Marshal(WebhookRequest{ID: "err-1", SessionKey: key, Prompt: "do it", Project: "demo", Event: "git:x", Silent: true})
	w := httptest.NewRecorder()
	ws.handleHook(w, webhookAuthRequest(t, http.MethodPost, "/hook", "secret", body))
	if w.Code != http.StatusAccepted {
		t.Fatalf("admit: expected 202, got %d %s", w.Code, w.Body.String())
	}
	waitWebhookState(t, ws, "default", "err-1", "failed")
	if len(webhookQueueJSONFiles(t, filepath.Join(dir, webhookFailedDirName))) == 0 {
		t.Fatal("expected job in failed/")
	}
}

func TestWebhookServer_DeliveryFailureRecordsDeliveryFailed(t *testing.T) {
	dir := t.TempDir()
	p := &webhookFailSendPlatform{
		stubProactiveSendPlatform: stubProactiveSendPlatform{
			stubMediaPlatform: stubMediaPlatform{stubPlatformEngine: stubPlatformEngine{n: "test"}},
		},
	}
	e := NewEngine("demo", &webhookQuickAgent{}, []Platform{p}, "", LangEnglish)
	t.Cleanup(func() { _ = e.Stop() })
	ws := newTestWebhook(t, WebhookOptions{Token: "secret", Path: "/hook", QueueDir: dir})
	ws.RegisterEngine("demo", e)
	key := "test:delivery"
	body, _ := json.Marshal(WebhookRequest{ID: "del-1", SessionKey: key, Prompt: "hi", Project: "demo", Event: "git:x", Silent: true})
	w := httptest.NewRecorder()
	ws.handleHook(w, webhookAuthRequest(t, http.MethodPost, "/hook", "secret", body))
	if w.Code != http.StatusAccepted {
		t.Fatalf("admit: expected 202, got %d %s", w.Code, w.Body.String())
	}
	waitWebhookState(t, ws, "default", "del-1", "failed")
	failedDir := filepath.Join(dir, webhookFailedDirName)
	names := webhookQueueJSONFiles(t, failedDir)
	if len(names) == 0 {
		t.Fatal("expected job in failed/")
	}
	data, err := os.ReadFile(filepath.Join(failedDir, names[0]))
	if err != nil {
		t.Fatal(err)
	}
	var stored webhookPersistedJob
	if err := json.Unmarshal(data, &stored); err != nil {
		t.Fatal(err)
	}
	if stored.Reason != "delivery failed" {
		t.Fatalf("reason = %q, want delivery failed", stored.Reason)
	}
}

func TestWebhookServer_StopRecordsCancelledNotReplayed(t *testing.T) {
	dir := t.TempDir()
	block := &webhookBlockSession{started: make(chan struct{}), release: make(chan struct{}), events: make(chan Event)}
	ws, e, p := newWebhookEngineWith(t, WebhookOptions{Token: "secret", Path: "/hook", QueueDir: dir}, &webhookBlockAgent{sess: block})
	key := "test:stop-cancel"
	body, _ := json.Marshal(WebhookRequest{ID: "stop-1", SessionKey: key, Prompt: "hang", Project: "demo", Event: "git:hang", Silent: true})
	w := httptest.NewRecorder()
	ws.handleHook(w, webhookAuthRequest(t, http.MethodPost, "/hook", "secret", body))
	if w.Code != http.StatusAccepted {
		t.Fatalf("admit: expected 202, got %d %s", w.Code, w.Body.String())
	}
	select {
	case <-block.started:
	case <-time.After(5 * time.Second):
		t.Fatal("job did not start")
	}
	e.cmdStop(p, &Message{SessionKey: key, Content: "/stop", ReplyCtx: "rctx"})
	close(block.release)
	waitWebhookState(t, ws, "default", "stop-1", "cancelled")
	failedDir := filepath.Join(dir, webhookFailedDirName)
	names := webhookQueueJSONFiles(t, failedDir)
	if len(names) == 0 {
		t.Fatal("cancelled job should land in failed/")
	}
	data, err := os.ReadFile(filepath.Join(failedDir, names[0]))
	if err != nil {
		t.Fatal(err)
	}
	var stored webhookPersistedJob
	if err := json.Unmarshal(data, &stored); err != nil {
		t.Fatal(err)
	}
	if stored.Reason != "cancelled" {
		t.Fatalf("reason = %q, want cancelled", stored.Reason)
	}

	ws2, _, p2 := newWebhookEngineWith(t, WebhookOptions{Token: "secret", Path: "/hook", QueueDir: dir}, &webhookQuickAgent{})
	ws2.reloadPersistedJobs()
	time.Sleep(120 * time.Millisecond)
	for _, sent := range p2.getSent() {
		if strings.Contains(sent, "hang") {
			t.Fatalf("cancelled job was replayed, sent=%v", p2.getSent())
		}
	}
	if got := ws2.lookupJobState("default", "stop-1"); got != "cancelled" {
		t.Errorf("restart state = %q, want cancelled", got)
	}
}

func TestWebhookServer_CancelledJobNotReplayedFromQueue(t *testing.T) {
	dir := t.TempDir()
	writePersistedWebhookJob(t, dir, webhookPersistedJob{
		Seq: 9, ID: "c-replay", Caller: "default", Event: "e", Project: "demo",
		SessionKey: "test:c-replay", Prompt: "should not run", Reason: "cancelled",
	})
	ws, _, p := newWebhookEngineWith(t, WebhookOptions{Token: "secret", Path: "/hook", QueueDir: dir}, &webhookQuickAgent{})
	ws.reloadPersistedJobs()
	time.Sleep(80 * time.Millisecond)
	for _, sent := range p.getSent() {
		if strings.Contains(sent, "should not run") {
			t.Fatalf("cancelled job executed: %v", p.getSent())
		}
	}
	if len(webhookQueueJSONFiles(t, dir)) != 0 {
		t.Fatal("cancelled job must leave the queue dir")
	}
	if len(webhookQueueJSONFiles(t, filepath.Join(dir, webhookFailedDirName))) == 0 {
		t.Fatal("cancelled job should be in failed/")
	}
	if got := ws.lookupJobState("default", "c-replay"); got != "cancelled" {
		t.Errorf("state = %q, want cancelled", got)
	}
}

func TestWebhookServer_StateTransitionsAreMonotonic(t *testing.T) {
	ws := newTestWebhook(t, WebhookOptions{Token: "secret", Path: "/hook"})
	ws.setIDState("default", "mono-1", "queued")
	ws.setIDState("default", "mono-1", "running")
	ws.setIDState("default", "mono-1", "done")
	ws.setIDState("default", "mono-1", "queued")
	if got := ws.lookupJobState("default", "mono-1"); got != "done" {
		t.Fatalf("late queued overwrote terminal state: %q", got)
	}
	ws.setIDState("default", "mono-2", "running")
	ws.setIDState("default", "mono-2", "queued") // retryable exception
	if got := ws.lookupJobState("default", "mono-2"); got != "queued" {
		t.Fatalf("retryable running→queued blocked: %q", got)
	}
}

func TestWebhookServer_InstantJobDoesNotStayQueued(t *testing.T) {
	dir := t.TempDir()
	ws, e, _ := newWebhookEngineWith(t, WebhookOptions{Token: "secret", Path: "/hook", QueueDir: dir}, &webhookQuickAgent{})
	key := "test:instant"
	session := e.sessions.GetOrCreateActive(key)
	lockGen, ok := session.TryLock()
	if !ok {
		t.Fatal("failed to lock session")
	}
	body, _ := json.Marshal(WebhookRequest{ID: "instant-1", SessionKey: key, Prompt: "hi", Project: "demo", Event: "git:x", Silent: true})
	w := httptest.NewRecorder()
	ws.handleHook(w, webhookAuthRequest(t, http.MethodPost, "/hook", "secret", body))
	if w.Code != http.StatusAccepted {
		t.Fatalf("admit: expected 202, got %d %s", w.Code, w.Body.String())
	}
	session.Unlock(lockGen)
	waitWebhookState(t, ws, "default", "instant-1", "done")
	time.Sleep(50 * time.Millisecond)
	if got := ws.lookupJobState("default", "instant-1"); got != "done" {
		t.Fatalf("state drifted to %q after done", got)
	}
}

func TestWebhookServer_DuplicateWaitsUntilPersisted(t *testing.T) {
	dir := t.TempDir()
	ws, e := newWebhookEngine(t, WebhookOptions{Token: "secret", Path: "/hook", QueueDir: dir})
	key := "test:persist-wait"
	if _, ok := e.sessions.GetOrCreateActive(key).TryLock(); !ok {
		t.Fatal("failed to lock session")
	}
	hold := make(chan struct{})
	entered := make(chan struct{})
	ws.persistHold = hold
	ws.persistEntered = entered
	body, _ := json.Marshal(WebhookRequest{ID: "wait-1", SessionKey: key, Prompt: "hi", Project: "demo", Silent: true})

	firstDone := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		w := httptest.NewRecorder()
		ws.handleHook(w, webhookAuthRequest(t, http.MethodPost, "/hook", "secret", append([]byte(nil), body...)))
		firstDone <- w
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("first request did not reach persist")
	}
	if names := webhookQueueJSONFiles(t, dir); len(names) != 0 {
		t.Fatalf("job persisted before hold released: %v", names)
	}

	secondDone := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		w := httptest.NewRecorder()
		ws.handleHook(w, webhookAuthRequest(t, http.MethodPost, "/hook", "secret", append([]byte(nil), body...)))
		secondDone <- w
	}()
	select {
	case rec := <-secondDone:
		t.Fatalf("duplicate returned before persist: %d %s", rec.Code, rec.Body.String())
	case <-time.After(80 * time.Millisecond):
	}

	close(hold)
	first := <-firstDone
	if first.Code != http.StatusAccepted {
		t.Fatalf("first: expected 202, got %d %s", first.Code, first.Body.String())
	}
	second := <-secondDone
	if second.Code != http.StatusConflict {
		t.Fatalf("duplicate: expected 409 after persist, got %d %s", second.Code, second.Body.String())
	}
	var got map[string]string
	if err := json.Unmarshal(second.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got["status"] != "in_progress" || (got["state"] != "queued" && got["state"] != "running") {
		t.Errorf("duplicate = %#v, want in_progress queued|running", got)
	}
}

func readWebhookFailedJob(t *testing.T, dir string) webhookPersistedJob {
	t.Helper()
	failedDir := filepath.Join(dir, webhookFailedDirName)
	deadline := time.Now().Add(5 * time.Second)
	var names []string
	for time.Now().Before(deadline) {
		names = webhookQueueJSONFiles(t, failedDir)
		if len(names) > 0 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if len(names) == 0 {
		t.Fatalf("expected job in failed/, queue=%v", webhookQueueJSONFiles(t, dir))
	}
	data, err := os.ReadFile(filepath.Join(failedDir, names[0]))
	if err != nil {
		t.Fatal(err)
	}
	var stored webhookPersistedJob
	if err := json.Unmarshal(data, &stored); err != nil {
		t.Fatal(err)
	}
	return stored
}

type webhookResultErrorSession struct {
	stubAgentSession
	events chan Event
}

func (s *webhookResultErrorSession) Send(string, string, []ImageAttachment, []FileAttachment) error {
	s.events <- Event{Type: EventResult, Done: true, Error: errors.New("SSE disconnected, reconnecting")}
	return nil
}

func (s *webhookResultErrorSession) Events() <-chan Event { return s.events }

type webhookResultErrorAgent struct{ stubAgent }

func (a *webhookResultErrorAgent) StartSession(context.Context, string) (AgentSession, error) {
	return &webhookResultErrorSession{events: make(chan Event, 2)}, nil
}

func TestWebhookServer_EventResultErrorRecordsFailed(t *testing.T) {
	dir := t.TempDir()
	ws, _, _ := newWebhookEngineWith(t, WebhookOptions{Token: "secret", Path: "/hook", QueueDir: dir}, &webhookResultErrorAgent{})
	key := "test:result-error"
	body, _ := json.Marshal(WebhookRequest{ID: "res-err-1", SessionKey: key, Prompt: "do it", Project: "demo", Event: "git:x", Silent: true})
	w := httptest.NewRecorder()
	ws.handleHook(w, webhookAuthRequest(t, http.MethodPost, "/hook", "secret", body))
	if w.Code != http.StatusAccepted {
		t.Fatalf("admit: expected 202, got %d %s", w.Code, w.Body.String())
	}
	waitWebhookState(t, ws, "default", "res-err-1", "failed")
	stored := readWebhookFailedJob(t, dir)
	if stored.Reason == "" || stored.Reason == "cancelled" || stored.Reason == "delivery failed" {
		t.Fatalf("reason = %q, want execution failed", stored.Reason)
	}
}

type webhookFailFinalizeCard struct{}

func (c *webhookFailFinalizeCard) Update(context.Context, string) error { return nil }
func (c *webhookFailFinalizeCard) Finalize(context.Context, string) error {
	return errors.New("finalize boom")
}
func (c *webhookFailFinalizeCard) Failed() bool { return false }

type webhookFailStreamPlatform struct {
	stubProactiveSendPlatform
}

func (p *webhookFailStreamPlatform) CreateStreamingCard(context.Context, any) (StreamingCard, error) {
	return &webhookFailFinalizeCard{}, nil
}

func (p *webhookFailStreamPlatform) Reply(context.Context, any, string) error {
	return errors.New("platform reply boom")
}

func (p *webhookFailStreamPlatform) Send(context.Context, any, string) error {
	return errors.New("platform send boom")
}

func TestWebhookServer_StreamCardFallbackDeliveryFailureRecordsDeliveryFailed(t *testing.T) {
	dir := t.TempDir()
	p := &webhookFailStreamPlatform{
		stubProactiveSendPlatform: stubProactiveSendPlatform{
			stubMediaPlatform: stubMediaPlatform{stubPlatformEngine: stubPlatformEngine{n: "test"}},
		},
	}
	e := NewEngine("demo", &webhookQuickAgent{}, []Platform{p}, "", LangEnglish)
	t.Cleanup(func() { _ = e.Stop() })
	ws := newTestWebhook(t, WebhookOptions{Token: "secret", Path: "/hook", QueueDir: dir})
	ws.RegisterEngine("demo", e)
	key := "test:stream-del"
	body, _ := json.Marshal(WebhookRequest{ID: "stream-del-1", SessionKey: key, Prompt: "hi", Project: "demo", Event: "git:x", Silent: true})
	w := httptest.NewRecorder()
	ws.handleHook(w, webhookAuthRequest(t, http.MethodPost, "/hook", "secret", body))
	if w.Code != http.StatusAccepted {
		t.Fatalf("admit: expected 202, got %d %s", w.Code, w.Body.String())
	}
	waitWebhookState(t, ws, "default", "stream-del-1", "failed")
	stored := readWebhookFailedJob(t, dir)
	if stored.Reason != "delivery failed" {
		t.Fatalf("reason = %q, want delivery failed", stored.Reason)
	}
}

type webhookLateSendSession struct {
	stubAgentSession
	events     chan Event
	continueCh chan struct{}
}

func (s *webhookLateSendSession) Send(string, string, []ImageAttachment, []FileAttachment) error {
	s.events <- Event{Type: EventResult, Content: "late-ok", Done: true}
	<-s.continueCh
	return errors.New("late send boom")
}

func (s *webhookLateSendSession) Events() <-chan Event { return s.events }

type webhookLateSendAgent struct {
	stubAgent
	sess *webhookLateSendSession
}

func (a *webhookLateSendAgent) StartSession(context.Context, string) (AgentSession, error) {
	return a.sess, nil
}

func TestWebhookServer_LateSendErrorAfterEventResultRecordsDeliveryFailed(t *testing.T) {
	dir := t.TempDir()
	sess := &webhookLateSendSession{events: make(chan Event, 2), continueCh: make(chan struct{})}
	ws, _, p := newWebhookEngineWith(t, WebhookOptions{Token: "secret", Path: "/hook", QueueDir: dir}, &webhookLateSendAgent{sess: sess})
	key := "test:late-send"
	body, _ := json.Marshal(WebhookRequest{ID: "late-1", SessionKey: key, Prompt: "hi", Project: "demo", Event: "git:x", Silent: true})
	w := httptest.NewRecorder()
	ws.handleHook(w, webhookAuthRequest(t, http.MethodPost, "/hook", "secret", body))
	if w.Code != http.StatusAccepted {
		t.Fatalf("admit: expected 202, got %d %s", w.Code, w.Body.String())
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		for _, sent := range p.getSent() {
			if strings.Contains(sent, "late-ok") {
				close(sess.continueCh)
				waitWebhookState(t, ws, "default", "late-1", "failed")
				stored := readWebhookFailedJob(t, dir)
				if stored.Reason != "delivery failed" {
					t.Fatalf("reason = %q, want delivery failed", stored.Reason)
				}
				return
			}
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("did not observe EventResult delivery, sent=%v", p.getSent())
}

type webhookTwoTurnSession struct {
	stubAgentSession
	started chan struct{}
	release chan struct{}
	events  chan Event
	sends   atomic.Int32
}

func (s *webhookTwoTurnSession) Send(string, string, []ImageAttachment, []FileAttachment) error {
	n := s.sends.Add(1)
	if n == 1 {
		select {
		case <-s.started:
		default:
			close(s.started)
		}
		<-s.release
		s.events <- Event{Type: EventResult, Content: "webhook-ok", Done: true}
		return nil
	}
	s.events <- Event{Type: EventError, Error: errors.New("queued boom"), Done: true}
	return nil
}

func (s *webhookTwoTurnSession) Events() <-chan Event { return s.events }

type webhookTwoTurnAgent struct {
	stubAgent
	sess *webhookTwoTurnSession
}

func (a *webhookTwoTurnAgent) StartSession(context.Context, string) (AgentSession, error) {
	return a.sess, nil
}

func TestWebhookServer_LaterQueuedTurnFailureDoesNotOverwriteWebhookDone(t *testing.T) {
	dir := t.TempDir()
	sess := &webhookTwoTurnSession{
		started: make(chan struct{}),
		release: make(chan struct{}),
		events:  make(chan Event, 4),
	}
	ws, e, p := newWebhookEngineWith(t, WebhookOptions{Token: "secret", Path: "/hook", QueueDir: dir}, &webhookTwoTurnAgent{sess: sess})
	key := "test:queue-overwrite"
	body, _ := json.Marshal(WebhookRequest{ID: "qw-1", SessionKey: key, Prompt: "webhook first", Project: "demo", Event: "git:x", Silent: true})
	w := httptest.NewRecorder()
	ws.handleHook(w, webhookAuthRequest(t, http.MethodPost, "/hook", "secret", body))
	if w.Code != http.StatusAccepted {
		t.Fatalf("admit: expected 202, got %d %s", w.Code, w.Body.String())
	}
	select {
	case <-sess.started:
	case <-time.After(5 * time.Second):
		t.Fatal("job did not start")
	}
	queued := &Message{SessionKey: key, Platform: "test", Content: "later fail", MessageID: "queued-1", ReplyCtx: "reply", UserID: "u1"}
	if !e.queueMessageForBusySession(p, queued, e.interactiveKeyForSessionKey(key)) {
		t.Fatal("failed to queue follow-up message")
	}
	close(sess.release)
	waitWebhookState(t, ws, "default", "qw-1", "done")
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if sess.sends.Load() >= 2 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if sess.sends.Load() < 2 {
		t.Fatalf("queued turn did not run, sends=%d", sess.sends.Load())
	}
	if got := ws.lookupJobState("default", "qw-1"); got != "done" {
		t.Fatalf("later turn overwrote webhook result: state=%q", got)
	}
	if len(webhookQueueJSONFiles(t, dir)) != 0 {
		t.Fatalf("successful webhook job should be removed, files=%v", webhookQueueJSONFiles(t, dir))
	}
	if len(webhookQueueJSONFiles(t, filepath.Join(dir, webhookFailedDirName))) != 0 {
		t.Fatal("webhook job must not land in failed/ because of a later queued turn")
	}
}

type webhookCancelTurnSession struct {
	stubAgentSession
	started  chan struct{}
	cancelCh chan struct{}
	events   chan Event
}

func (s *webhookCancelTurnSession) Send(string, string, []ImageAttachment, []FileAttachment) error {
	select {
	case <-s.started:
	default:
		close(s.started)
	}
	<-s.cancelCh
	s.events <- Event{Type: EventResult, Done: true}
	return nil
}

func (s *webhookCancelTurnSession) Events() <-chan Event { return s.events }

func (s *webhookCancelTurnSession) CancelTurn() error {
	select {
	case <-s.cancelCh:
	default:
		close(s.cancelCh)
	}
	return nil
}

type webhookCancelTurnAgent struct {
	stubAgent
	sess *webhookCancelTurnSession
}

func (a *webhookCancelTurnAgent) StartSession(context.Context, string) (AgentSession, error) {
	return a.sess, nil
}

func TestWebhookServer_CancelTurnRecordsCancelled(t *testing.T) {
	dir := t.TempDir()
	sess := &webhookCancelTurnSession{
		started:  make(chan struct{}),
		cancelCh: make(chan struct{}),
		events:   make(chan Event, 2),
	}
	ws, e, p := newWebhookEngineWith(t, WebhookOptions{Token: "secret", Path: "/hook", QueueDir: dir}, &webhookCancelTurnAgent{sess: sess})
	key := "test:cancel-turn"
	body, _ := json.Marshal(WebhookRequest{ID: "ct-1", SessionKey: key, Prompt: "hang", Project: "demo", Event: "git:hang", Silent: true})
	w := httptest.NewRecorder()
	ws.handleHook(w, webhookAuthRequest(t, http.MethodPost, "/hook", "secret", body))
	if w.Code != http.StatusAccepted {
		t.Fatalf("admit: expected 202, got %d %s", w.Code, w.Body.String())
	}
	select {
	case <-sess.started:
	case <-time.After(5 * time.Second):
		t.Fatal("job did not start")
	}
	e.cmdStop(p, &Message{SessionKey: key, Content: "/stop", ReplyCtx: "rctx"})
	waitWebhookState(t, ws, "default", "ct-1", "cancelled")
	stored := readWebhookFailedJob(t, dir)
	if stored.Reason != "cancelled" {
		t.Fatalf("reason = %q, want cancelled", stored.Reason)
	}
}
