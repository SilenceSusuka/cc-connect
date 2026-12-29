package core

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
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
	if second.Code != http.StatusOK {
		t.Fatalf("duplicate: expected 200, got %d: %s", second.Code, second.Body.String())
	}
	var got map[string]string
	if err := json.Unmarshal(second.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got["status"] != "duplicate" {
		t.Errorf("status = %q, want duplicate", got["status"])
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
