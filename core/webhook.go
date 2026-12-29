package core

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	defaultWebhookListen          = "127.0.0.1"
	defaultWebhookPort            = 9111
	defaultWebhookPath            = "/hook"
	defaultWebhookQueueSize       = 20
	defaultWebhookRatePerMin      = 60
	webhookMaxBodyBytes           = 1 << 20
	webhookHMACMaxSkew            = 300 * time.Second
	defaultWebhookIdempotencyTTL  = 6 * time.Hour
	defaultWebhookFailedRetention = 7 * 24 * time.Hour
	webhookIdempotencyMax         = 4096
	webhookQueuePollInterval      = 50 * time.Millisecond
	webhookShellTimeout           = 5 * time.Minute
	webhookStopWait               = 10 * time.Second
	webhookFailedDirName          = "failed"
	webhookQuarantineDirName      = "quarantine"
	webhookRetentionInterval      = time.Hour
	webhookOwnerDirPerm           = os.FileMode(0o700)
	webhookOwnerFilePerm          = os.FileMode(0o600)
	webhookPendingState           = "pending"
	webhookDuplicateWait          = 5 * time.Second
)

// WebhookCaller is a named credential with optional project/session scope.
type WebhookCaller struct {
	Name        string
	Token       string
	Projects    []string
	SessionKeys []string
	AllowExec   bool
	HMACSecret  string
}

// WebhookOptions configures NewWebhookServer.
type WebhookOptions struct {
	Listen          string
	Port            int
	Token           string
	Path            string
	AllowExec       bool
	QueueSize       int
	RatePerMin      int
	Callers         []WebhookCaller
	QueueDir        string
	LegacyToken     *bool // nil / true: accept the legacy single token; false: ignore it
	IdempotencyTTL  time.Duration
	FailedRetention time.Duration
}

// WebhookServer exposes an HTTP endpoint for external systems
// (git hooks, CI/CD, file watchers, etc.) to trigger agent or shell actions.
type WebhookServer struct {
	listen          string
	port            int
	token           string
	path            string
	allowExec       bool
	queueSize       int
	ratePerMin      int
	callers         []WebhookCaller
	queueDir        string
	legacyToken     bool
	idempotencyTTL  time.Duration
	failedRetention time.Duration

	server  *http.Server
	limiter *RateLimiter
	engines map[string]*Engine
	mu      sync.RWMutex

	queuesMu sync.Mutex
	queues   map[string]*webhookSessionQueue

	idemMu    sync.Mutex
	idem      map[string]webhookIDState
	idemOrder []string

	// persistHold, when non-nil, blocks persistJob until the channel is closed.
	// Tests use it to prove a duplicate waits until the first job is durable.
	persistHold    <-chan struct{}
	persistEntered chan struct{} // closed when persistJob hits persistHold

	stopCh   chan struct{}
	stopOnce sync.Once

	persistSeq atomic.Int64

	runningMu sync.Mutex
	running   []webhookPromptJob
	runningWG sync.WaitGroup
}

type webhookIDState struct {
	expire time.Time
	state  string
	ready  chan struct{} // closed when pending is persisted (queued) or released
}

type webhookSessionQueue struct {
	mu      sync.Mutex
	items   []webhookPromptJob
	running bool
}

type webhookPromptJob struct {
	engine      *Engine
	sessionKey  string
	prompt      string
	silent      bool
	event       string
	id          string
	caller      string
	project     string
	persistPath string
}

// webhookPersistedJob is the on-disk form of an admitted prompt job.
type webhookPersistedJob struct {
	Seq        int64  `json:"seq"`
	ID         string `json:"id,omitempty"`
	Caller     string `json:"caller"`
	Event      string `json:"event"`
	Project    string `json:"project"`
	SessionKey string `json:"session_key"`
	Prompt     string `json:"prompt"`
	Silent     bool   `json:"silent"`
	Reason     string `json:"reason,omitempty"`
}

// WebhookRequest is the JSON body for POST /hook.
type WebhookRequest struct {
	ID         string `json:"id,omitempty"`       // optional idempotency key
	Event      string `json:"event,omitempty"`    // event name for logging (e.g. "git:commit")
	Project    string `json:"project,omitempty"`  // target project; optional if single project
	SessionKey string `json:"session_key"`        // target session key (required)
	Prompt     string `json:"prompt,omitempty"`   // agent prompt (mutually exclusive with exec)
	Exec       string `json:"exec,omitempty"`     // shell command (mutually exclusive with prompt)
	WorkDir    string `json:"work_dir,omitempty"` // working dir for exec
	Silent     bool   `json:"silent,omitempty"`   // suppress notification
	Payload    any    `json:"payload,omitempty"`  // arbitrary extra data; appended to prompt context
}

type webhookHTTPResponse struct {
	Status string `json:"status,omitempty"`
	ID     string `json:"id,omitempty"`
	Event  string `json:"event,omitempty"`
	State  string `json:"state,omitempty"`
	Error  string `json:"error,omitempty"`
}

var (
	errWebhookAuthRequired     = errors.New("webhook: token is required when webhook is enabled")
	errWebhookDuplicateCaller  = errors.New("webhook: duplicate caller name or token")
	errWebhookQueueFull        = errors.New("webhook: queue full")
	errWebhookInvalidSession   = errors.New("invalid session_key")
	errWebhookPlatformNotFound = errors.New("platform not found")
	errWebhookNoReconstructor  = errors.New("platform does not support proactive messaging")
)

func webhookLegacyTokenEnabled(v *bool) bool {
	return v == nil || *v
}

func NewWebhookServer(opts WebhookOptions) *WebhookServer {
	port := opts.Port
	if port <= 0 {
		port = defaultWebhookPort
	}
	path := opts.Path
	if path == "" {
		path = defaultWebhookPath
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	listen := strings.TrimSpace(opts.Listen)
	if listen == "" {
		listen = defaultWebhookListen
	}
	queueSize := opts.QueueSize
	if queueSize <= 0 {
		queueSize = defaultWebhookQueueSize
	}
	ratePerMin := opts.RatePerMin
	if ratePerMin <= 0 {
		ratePerMin = defaultWebhookRatePerMin
	}

	legacyToken := webhookLegacyTokenEnabled(opts.LegacyToken)
	idempotencyTTL := opts.IdempotencyTTL
	if idempotencyTTL <= 0 {
		idempotencyTTL = defaultWebhookIdempotencyTTL
	}
	failedRetention := opts.FailedRetention
	if failedRetention <= 0 {
		failedRetention = defaultWebhookFailedRetention
	}
	callers := make([]WebhookCaller, 0, len(opts.Callers)+1)
	if opts.Token != "" && legacyToken {
		callers = append(callers, WebhookCaller{
			Name:      "default",
			Token:     opts.Token,
			AllowExec: false, // legacy token is never exec-capable
		})
	}
	for _, c := range opts.Callers {
		if c.Token == "" {
			continue
		}
		if c.Name == "" {
			c.Name = "caller"
		}
		callers = append(callers, c)
	}

	return &WebhookServer{
		listen:          listen,
		port:            port,
		token:           opts.Token,
		path:            path,
		allowExec:       opts.AllowExec,
		queueSize:       queueSize,
		ratePerMin:      ratePerMin,
		callers:         callers,
		queueDir:        strings.TrimSpace(opts.QueueDir),
		legacyToken:     legacyToken,
		idempotencyTTL:  idempotencyTTL,
		failedRetention: failedRetention,
		engines:         make(map[string]*Engine),
		queues:          make(map[string]*webhookSessionQueue),
		idem:            make(map[string]webhookIDState),
		limiter:         NewRateLimiter(ratePerMin, time.Minute),
		stopCh:          make(chan struct{}),
	}
}

func (ws *WebhookServer) RegisterEngine(name string, e *Engine) {
	ws.mu.Lock()
	defer ws.mu.Unlock()
	ws.engines[name] = e
}

func (ws *WebhookServer) hasCredentials() bool {
	for _, c := range ws.callers {
		if c.Token != "" {
			return true
		}
	}
	return false
}

func (ws *WebhookServer) addr() string {
	return net.JoinHostPort(ws.listen, strconv.Itoa(ws.port))
}

func (ws *WebhookServer) statusPath() string {
	return strings.TrimRight(ws.path, "/") + "/status"
}

func webhookListenIsLoopback(host string) bool {
	h := strings.TrimSpace(host)
	switch strings.ToLower(h) {
	case "", "localhost":
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// Start binds the webhook HTTP server. If no token (and no per-caller tokens)
// is configured it logs an error and returns without listening so the rest of
// cc-connect can keep running.
func (ws *WebhookServer) Start() error {
	if !ws.hasCredentials() {
		slog.Error("webhook: token is required when webhook is enabled; server not started")
		return errWebhookAuthRequired
	}
	if err := ws.validateCallers(); err != nil {
		return err
	}
	if ws.legacyToken && ws.token != "" {
		hasCallers := false
		for _, c := range ws.callers {
			if c.Name != "default" {
				hasCallers = true
				break
			}
		}
		if hasCallers {
			slog.Warn("webhook: legacy token is active alongside [[webhook.callers]]; set legacy_token = false after migrating callers")
		}
	}

	mux := http.NewServeMux()
	mux.HandleFunc(ws.path, ws.handleHook)
	mux.HandleFunc(ws.statusPath(), ws.handleStatus)

	addr := ws.addr()
	if !webhookListenIsLoopback(ws.listen) {
		slog.Warn("webhook: listen address is not loopback; endpoint may be reachable from the network",
			"listen", ws.listen, "addr", addr)
	}

	ws.server = &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
	}

	ln, err := net.Listen("tcp", addr)
	if err != nil {
		slog.Error("webhook: listen failed", "addr", addr, "error", err)
		return err
	}

	ws.prepareQueueDir()
	ws.reloadPersistedJobs()
	go ws.retentionLoop()

	go func() {
		slog.Info("webhook: server started", "addr", addr, "path", ws.path)
		if err := ws.server.Serve(ln); err != nil && err != http.ErrServerClosed {
			slog.Error("webhook: server error", "error", err)
		}
	}()
	return nil
}

func (ws *WebhookServer) validateCallers() error {
	names := make(map[string]struct{}, len(ws.callers))
	tokens := make(map[string]string, len(ws.callers))
	for _, c := range ws.callers {
		if c.Name != "" {
			if _, ok := names[c.Name]; ok {
				slog.Error("webhook: duplicate caller name", "name", c.Name)
				return fmt.Errorf("%w: name %q", errWebhookDuplicateCaller, c.Name)
			}
			names[c.Name] = struct{}{}
		}
		if c.Token == "" {
			continue
		}
		if other, ok := tokens[c.Token]; ok {
			slog.Error("webhook: duplicate caller token", "caller", c.Name, "other", other)
			return fmt.Errorf("%w: callers %q and %q", errWebhookDuplicateCaller, other, c.Name)
		}
		tokens[c.Token] = c.Name
	}
	return nil
}

func (ws *WebhookServer) Stop() {
	if ws == nil {
		return
	}
	ws.stopOnce.Do(func() {
		if ws.stopCh != nil {
			close(ws.stopCh)
		}
		if ws.server != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			_ = ws.server.Shutdown(ctx)
			cancel()
		}
		ws.waitRunning(webhookStopWait)
		ws.auditPendingOnStop()
		if ws.limiter != nil {
			ws.limiter.Stop()
		}
	})
}

func (ws *WebhookServer) waitRunning(d time.Duration) {
	done := make(chan struct{})
	go func() {
		ws.runningWG.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(d):
		slog.Warn("webhook: running job did not finish before stop timeout")
	}
}

func (ws *WebhookServer) auditPendingOnStop() {
	seen := make(map[string]struct{})
	audit := func(job webhookPromptJob) {
		key := job.caller + "\x00" + job.id + "\x00" + job.persistPath + "\x00" + job.sessionKey
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		ws.audit(job.caller, "", job.event, job.project, job.sessionKey, job.id, "pending_on_stop")
	}

	ws.queuesMu.Lock()
	queues := make([]*webhookSessionQueue, 0, len(ws.queues))
	for _, q := range ws.queues {
		queues = append(queues, q)
	}
	ws.queuesMu.Unlock()
	for _, q := range queues {
		q.mu.Lock()
		items := append([]webhookPromptJob(nil), q.items...)
		q.mu.Unlock()
		for _, job := range items {
			audit(job)
		}
	}

	ws.runningMu.Lock()
	running := append([]webhookPromptJob(nil), ws.running...)
	ws.runningMu.Unlock()
	for _, job := range running {
		audit(job)
	}
}

func (ws *WebhookServer) stopped() bool {
	if ws.stopCh == nil {
		return false
	}
	select {
	case <-ws.stopCh:
		return true
	default:
		return false
	}
}

func writeWebhookJSON(w http.ResponseWriter, code int, resp webhookHTTPResponse) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(resp)
}

func (ws *WebhookServer) audit(caller, remote, event, project, sessionKey, id, result string) {
	slog.Info("webhook: request",
		"caller", caller,
		"remote", remote,
		"event", event,
		"project", project,
		"session_key", sessionKey,
		"id", id,
		"result", result,
	)
}

func (ws *WebhookServer) handleStatus(w http.ResponseWriter, r *http.Request) {
	remote := r.RemoteAddr
	if r.Method != http.MethodGet {
		ws.audit("", remote, "", "", "", "", "denied method not allowed")
		http.Error(w, "GET only", http.StatusMethodNotAllowed)
		return
	}

	caller, deny := ws.authenticate(r)
	if deny != "" || caller == nil {
		if deny == "" {
			deny = "unauthorized"
		}
		ws.audit("", remote, "", "", "", "", "denied "+deny)
		writeWebhookJSON(w, http.StatusUnauthorized, webhookHTTPResponse{Error: deny})
		return
	}
	if ws.limiter != nil && !ws.limiter.Allow(caller.Name) {
		ws.audit(caller.Name, remote, "", "", "", "", "denied rate limited")
		writeWebhookJSON(w, http.StatusTooManyRequests, webhookHTTPResponse{Error: "rate limited"})
		return
	}

	if caller.HMACSecret != "" {
		body, _ := io.ReadAll(io.LimitReader(r.Body, webhookMaxBodyBytes))
		if reason := verifyWebhookHMAC(caller.HMACSecret, r, body); reason != "" {
			ws.audit(caller.Name, remote, "", "", "", "", "denied "+reason)
			writeWebhookJSON(w, http.StatusUnauthorized, webhookHTTPResponse{Error: reason})
			return
		}
	}

	id := strings.TrimSpace(r.URL.Query().Get("id"))
	if id == "" {
		ws.audit(caller.Name, remote, "", "", "", "", "denied id required")
		writeWebhookJSON(w, http.StatusBadRequest, webhookHTTPResponse{Error: "id is required"})
		return
	}

	state := ws.lookupJobState(caller.Name, id)
	ws.audit(caller.Name, remote, "", "", "", id, "status "+state)
	writeWebhookJSON(w, http.StatusOK, webhookHTTPResponse{ID: id, State: state})
}

func (ws *WebhookServer) handleHook(w http.ResponseWriter, r *http.Request) {
	remote := r.RemoteAddr
	if ws.stopped() {
		ws.audit("", remote, "", "", "", "", "denied shutting down")
		writeWebhookJSON(w, http.StatusServiceUnavailable, webhookHTTPResponse{Error: "shutting down"})
		return
	}
	if r.Method != http.MethodPost {
		ws.audit("", remote, "", "", "", "", "denied method not allowed")
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, webhookMaxBodyBytes)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			ws.audit("", remote, "", "", "", "", "denied payload too large")
			writeWebhookJSON(w, http.StatusRequestEntityTooLarge, webhookHTTPResponse{Error: "payload too large"})
			return
		}
		ws.audit("", remote, "", "", "", "", "denied invalid body")
		http.Error(w, "invalid body", http.StatusBadRequest)
		return
	}

	caller, deny := ws.authenticate(r)
	if deny != "" || caller == nil {
		if deny == "" {
			deny = "unauthorized"
		}
		ws.audit("", remote, "", "", "", "", "denied "+deny)
		writeWebhookJSON(w, http.StatusUnauthorized, webhookHTTPResponse{Error: deny})
		return
	}

	if ws.limiter != nil && !ws.limiter.Allow(caller.Name) {
		ws.audit(caller.Name, remote, "", "", "", "", "denied rate limited")
		writeWebhookJSON(w, http.StatusTooManyRequests, webhookHTTPResponse{Error: "rate limited"})
		return
	}

	if caller.HMACSecret != "" {
		if reason := verifyWebhookHMAC(caller.HMACSecret, r, body); reason != "" {
			ws.audit(caller.Name, remote, "", "", "", "", "denied "+reason)
			writeWebhookJSON(w, http.StatusUnauthorized, webhookHTTPResponse{Error: reason})
			return
		}
	}

	var req WebhookRequest
	if err := json.Unmarshal(body, &req); err != nil {
		ws.audit(caller.Name, remote, "", "", "", "", "denied invalid json")
		http.Error(w, "invalid JSON: "+err.Error(), http.StatusBadRequest)
		return
	}

	eventName := req.Event
	if eventName == "" {
		eventName = "webhook"
	}

	if req.SessionKey == "" {
		ws.audit(caller.Name, remote, eventName, req.Project, req.SessionKey, req.ID, "denied session_key required")
		http.Error(w, "session_key is required", http.StatusBadRequest)
		return
	}
	if req.Prompt == "" && req.Exec == "" {
		ws.audit(caller.Name, remote, eventName, req.Project, req.SessionKey, req.ID, "denied prompt or exec required")
		http.Error(w, "either prompt or exec is required", http.StatusBadRequest)
		return
	}
	if req.Prompt != "" && req.Exec != "" {
		ws.audit(caller.Name, remote, eventName, req.Project, req.SessionKey, req.ID, "denied prompt and exec exclusive")
		http.Error(w, "prompt and exec are mutually exclusive", http.StatusBadRequest)
		return
	}

	if req.Exec != "" && !(ws.allowExec && caller.AllowExec) {
		ws.audit(caller.Name, remote, eventName, req.Project, req.SessionKey, req.ID, "denied exec disabled")
		writeWebhookJSON(w, http.StatusForbidden, webhookHTTPResponse{Error: "exec disabled"})
		return
	}

	if !callerAllowsProject(caller, req.Project) {
		ws.audit(caller.Name, remote, eventName, req.Project, req.SessionKey, req.ID, "denied project scope")
		writeWebhookJSON(w, http.StatusForbidden, webhookHTTPResponse{Error: "project not allowed"})
		return
	}
	if !callerAllowsSessionKey(caller, req.SessionKey) {
		ws.audit(caller.Name, remote, eventName, req.Project, req.SessionKey, req.ID, "denied session_key scope")
		writeWebhookJSON(w, http.StatusForbidden, webhookHTTPResponse{Error: "session_key not allowed"})
		return
	}

	engine, projectName, err := ws.resolveEngine(req.Project)
	if err != nil {
		ws.audit(caller.Name, remote, eventName, req.Project, req.SessionKey, req.ID, "denied "+err.Error())
		writeWebhookJSON(w, http.StatusBadRequest, webhookHTTPResponse{Error: err.Error()})
		return
	}
	if !callerAllowsProject(caller, projectName) {
		ws.audit(caller.Name, remote, eventName, projectName, req.SessionKey, req.ID, "denied project scope")
		writeWebhookJSON(w, http.StatusForbidden, webhookHTTPResponse{Error: "project not allowed"})
		return
	}

	if err := ws.validateDelivery(engine, req.SessionKey); err != nil {
		code := http.StatusBadRequest
		if !errors.Is(err, errWebhookInvalidSession) && !errors.Is(err, errWebhookPlatformNotFound) && !errors.Is(err, errWebhookNoReconstructor) {
			code = http.StatusBadGateway
		}
		ws.audit(caller.Name, remote, eventName, projectName, req.SessionKey, req.ID, "denied "+err.Error())
		writeWebhookJSON(w, code, webhookHTTPResponse{Error: err.Error()})
		return
	}

	if ws.stopped() {
		ws.audit(caller.Name, remote, eventName, projectName, req.SessionKey, req.ID, "denied shutting down")
		writeWebhookJSON(w, http.StatusServiceUnavailable, webhookHTTPResponse{Error: "shutting down"})
		return
	}

	if req.ID != "" {
		reserved, state := ws.tryReserveID(caller.Name, req.ID)
		if !reserved {
			// 409 in_progress means the first request's job is persisted and
			// queued/running. A duplicate must not see 409 until then; tryReserveID
			// waits up to webhookDuplicateWait for that outcome.
			if state == webhookPendingState {
				ws.audit(caller.Name, remote, eventName, projectName, req.SessionKey, req.ID, "denied idempotency pending")
				writeWebhookJSON(w, http.StatusServiceUnavailable, webhookHTTPResponse{Error: "idempotency pending"})
				return
			}
			if webhookStateInProgress(state) {
				ws.audit(caller.Name, remote, eventName, projectName, req.SessionKey, req.ID, "in_progress")
				writeWebhookJSON(w, http.StatusConflict, webhookHTTPResponse{Status: "in_progress", ID: req.ID, State: state})
				return
			}
			ws.audit(caller.Name, remote, eventName, projectName, req.SessionKey, req.ID, "duplicate")
			writeWebhookJSON(w, http.StatusOK, webhookHTTPResponse{Status: "duplicate", ID: req.ID, State: state})
			return
		}
	}

	if req.Exec != "" {
		ws.setIDState(caller.Name, req.ID, "running")
		go func() {
			ws.executeShell(engine, req, eventName)
			ws.setIDState(caller.Name, req.ID, "done")
		}()
		ws.audit(caller.Name, remote, eventName, projectName, req.SessionKey, req.ID, "accepted")
		writeWebhookJSON(w, http.StatusAccepted, webhookHTTPResponse{Status: "accepted", ID: req.ID, Event: eventName})
		return
	}

	prompt := req.Prompt
	if req.Payload != nil {
		if payloadJSON, err := json.Marshal(req.Payload); err == nil {
			prompt += "\n\nContext:\n```json\n" + string(payloadJSON) + "\n```"
		}
	}

	job := webhookPromptJob{
		engine:     engine,
		sessionKey: req.SessionKey,
		prompt:     prompt,
		silent:     req.Silent,
		event:      eventName,
		id:         req.ID,
		caller:     caller.Name,
		project:    projectName,
	}
	status, admitErr := ws.admitPrompt(job)
	if admitErr != nil {
		ws.releaseID(caller.Name, req.ID)
		if errors.Is(admitErr, errWebhookQueueFull) {
			ws.audit(caller.Name, remote, eventName, projectName, req.SessionKey, req.ID, "denied queue full")
			writeWebhookJSON(w, http.StatusTooManyRequests, webhookHTTPResponse{Error: "queue full"})
			return
		}
		ws.audit(caller.Name, remote, eventName, projectName, req.SessionKey, req.ID, "denied "+admitErr.Error())
		writeWebhookJSON(w, http.StatusInternalServerError, webhookHTTPResponse{Error: admitErr.Error()})
		return
	}
	ws.audit(caller.Name, remote, eventName, projectName, req.SessionKey, req.ID, status)
	writeWebhookJSON(w, http.StatusAccepted, webhookHTTPResponse{Status: status, ID: req.ID, Event: eventName, State: "queued"})
}

func verifyWebhookHMAC(secret string, r *http.Request, body []byte) string {
	ts := r.Header.Get("X-Webhook-Timestamp")
	sig := r.Header.Get("X-Webhook-Signature")
	if ts == "" || sig == "" {
		return "hmac missing"
	}
	unix, err := strconv.ParseInt(ts, 10, 64)
	if err != nil {
		return "hmac invalid"
	}
	now := time.Now().Unix()
	skew := int64(webhookHMACMaxSkew / time.Second)
	if unix < now-skew || unix > now+skew {
		return "hmac expired"
	}
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(ts))
	_, _ = mac.Write([]byte("."))
	_, _ = mac.Write(body)
	expected := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(expected), []byte(sig)) != 1 {
		return "hmac invalid"
	}
	return ""
}

// authenticate matches Authorization: Bearer / X-Webhook-Token against configured
// callers using constant-time compare. Query-string tokens are ignored.
// deny is a short reason when authentication fails.
func (ws *WebhookServer) authenticate(r *http.Request) (caller *WebhookCaller, deny string) {
	if len(ws.callers) == 0 {
		return nil, "unauthorized"
	}

	var bearer string
	if auth := r.Header.Get("Authorization"); strings.HasPrefix(auth, "Bearer ") {
		bearer = strings.TrimPrefix(auth, "Bearer ")
	}
	header := r.Header.Get("X-Webhook-Token")
	if bearer != "" && header != "" && subtle.ConstantTimeCompare([]byte(bearer), []byte(header)) != 1 {
		return nil, "header mismatch"
	}

	token := bearer
	if token == "" {
		token = header
	}
	if token == "" {
		return nil, "unauthorized"
	}

	var matched *WebhookCaller
	for i := range ws.callers {
		if subtle.ConstantTimeCompare([]byte(token), []byte(ws.callers[i].Token)) == 1 {
			matched = &ws.callers[i]
		}
	}
	if matched == nil {
		return nil, "unauthorized"
	}
	return matched, ""
}

func callerAllowsProject(c *WebhookCaller, project string) bool {
	if c == nil || len(c.Projects) == 0 {
		return true
	}
	if project == "" {
		return false
	}
	for _, p := range c.Projects {
		if p == project {
			return true
		}
	}
	return false
}

func callerAllowsSessionKey(c *WebhookCaller, key string) bool {
	if c == nil || len(c.SessionKeys) == 0 {
		return true
	}
	for _, pattern := range c.SessionKeys {
		if strings.HasSuffix(pattern, "*") {
			if strings.HasPrefix(key, strings.TrimSuffix(pattern, "*")) {
				return true
			}
			continue
		}
		if pattern == key {
			return true
		}
	}
	return false
}

func webhookIDKey(caller, id string) string {
	return caller + "\x00" + id
}

func webhookStateInProgress(state string) bool {
	return state == "queued" || state == "running"
}

func webhookStateTerminal(state string) bool {
	switch state {
	case "done", "failed", "quarantined", "cancelled":
		return true
	default:
		return false
	}
}

// webhookStateRank is used to keep idempotency transitions monotonic:
// pending → queued → running → terminal. running → queued is allowed only
// for a retryable deferral. Never go back from running/terminal to queued
// otherwise (a late "queued" write must not clobber done).
func webhookStateRank(state string) int {
	switch webhookNormalizeState(state) {
	case webhookPendingState:
		return 0
	case "queued":
		return 1
	case "running":
		return 2
	case "done", "failed", "quarantined", "cancelled":
		return 3
	default:
		return 0
	}
}

func webhookStateCanApply(from, to string) bool {
	from, to = webhookNormalizeState(from), webhookNormalizeState(to)
	if from == "" || from == webhookPendingState || from == to {
		return true
	}
	if webhookStateRank(to) > webhookStateRank(from) {
		return true
	}
	return from == "running" && to == "queued"
}

func webhookNormalizeState(state string) string {
	if state == "" {
		return "queued"
	}
	return state
}

func (ws *WebhookServer) tryReserveID(caller, id string) (reserved bool, state string) {
	if id == "" {
		return true, ""
	}
	key := webhookIDKey(caller, id)
	deadline := time.Now().Add(webhookDuplicateWait)
	for {
		now := time.Now()
		ws.idemMu.Lock()
		if ws.idem == nil {
			ws.idem = make(map[string]webhookIDState)
		}
		if ent, ok := ws.idem[key]; ok {
			st := webhookNormalizeState(ent.state)
			if st == webhookPendingState {
				ready := ent.ready
				ws.idemMu.Unlock()
				if ready == nil {
					return false, webhookPendingState
				}
				remaining := time.Until(deadline)
				if remaining <= 0 {
					return false, webhookPendingState
				}
				timer := time.NewTimer(remaining)
				select {
				case <-ready:
					timer.Stop()
					continue
				case <-timer.C:
					return false, webhookPendingState
				}
			}
			if webhookStateInProgress(st) {
				ws.idemMu.Unlock()
				return false, st
			}
			if webhookStateTerminal(st) && (ent.expire.IsZero() || now.Before(ent.expire)) {
				ws.idemMu.Unlock()
				return false, st
			}
		}
		ws.rememberIDLocked(key, webhookPendingState, time.Time{})
		ent := ws.idem[key]
		ent.ready = make(chan struct{})
		ws.idem[key] = ent
		ws.evictIdemLocked(now)
		ws.idemMu.Unlock()
		return true, webhookPendingState
	}
}

func (ws *WebhookServer) releaseID(caller, id string) {
	if id == "" {
		return
	}
	key := webhookIDKey(caller, id)
	ws.idemMu.Lock()
	defer ws.idemMu.Unlock()
	if ent, ok := ws.idem[key]; ok {
		ws.closePendingReadyLocked(ent)
	}
	delete(ws.idem, key)
}

func (ws *WebhookServer) setIDState(caller, id, state string) {
	if id == "" {
		return
	}
	key := webhookIDKey(caller, id)
	now := time.Now()
	ws.idemMu.Lock()
	defer ws.idemMu.Unlock()
	if existing, ok := ws.idem[key]; ok && !webhookStateCanApply(existing.state, state) {
		return
	}
	expire := time.Time{}
	if webhookStateTerminal(state) {
		expire = now.Add(ws.effectiveIdempotencyTTL())
	}
	ws.rememberIDLocked(key, state, expire)
}

func (ws *WebhookServer) closePendingReadyLocked(ent webhookIDState) {
	if ent.ready != nil {
		select {
		case <-ent.ready:
		default:
			close(ent.ready)
		}
	}
}

func (ws *WebhookServer) rememberIDLocked(key, state string, expire time.Time) {
	if ws.idem == nil {
		ws.idem = make(map[string]webhookIDState)
	}
	prev, exists := ws.idem[key]
	if !exists {
		ws.idemOrder = append(ws.idemOrder, key)
	}
	ent := webhookIDState{expire: expire, state: webhookNormalizeState(state), ready: prev.ready}
	if exists && prev.state == webhookPendingState && state != webhookPendingState {
		ws.closePendingReadyLocked(prev)
		ent.ready = nil
	}
	ws.idem[key] = ent
}

func (ws *WebhookServer) effectiveIdempotencyTTL() time.Duration {
	if ws.idempotencyTTL <= 0 {
		return defaultWebhookIdempotencyTTL
	}
	return ws.idempotencyTTL
}

func (ws *WebhookServer) lookupJobState(caller, id string) string {
	if id == "" {
		return "unknown"
	}
	key := webhookIDKey(caller, id)
	now := time.Now()
	ws.idemMu.Lock()
	if ent, ok := ws.idem[key]; ok {
		st := webhookNormalizeState(ent.state)
		if st == webhookPendingState {
			ws.idemMu.Unlock()
			if disk := ws.diskJobState(caller, id); disk != "" {
				return disk
			}
			return "unknown"
		}
		if webhookStateInProgress(st) || ent.expire.IsZero() || now.Before(ent.expire) {
			ws.idemMu.Unlock()
			return st
		}
	}
	ws.idemMu.Unlock()

	if state := ws.diskJobState(caller, id); state != "" {
		return state
	}
	return "unknown"
}

func (ws *WebhookServer) diskJobState(caller, id string) string {
	if ws.queueDir == "" || id == "" {
		return ""
	}
	if ws.jobFileMatches(ws.queueDir, caller, id) {
		return "queued"
	}
	if ws.jobFileMatches(filepath.Join(ws.queueDir, webhookFailedDirName), caller, id) {
		return "failed"
	}
	if ws.jobFileMatches(filepath.Join(ws.queueDir, webhookQuarantineDirName), caller, id) {
		return "quarantined"
	}
	return ""
}

func (ws *WebhookServer) jobFileMatches(dir, caller, id string) bool {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	for _, ent := range entries {
		if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".json") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, ent.Name()))
		if err != nil {
			continue
		}
		var job webhookPersistedJob
		if err := json.Unmarshal(data, &job); err != nil {
			continue
		}
		if job.Caller == caller && job.ID == id {
			return true
		}
	}
	return false
}

func (ws *WebhookServer) evictIdemLocked(now time.Time) {
	kept := ws.idemOrder[:0]
	over := len(ws.idem) > webhookIdempotencyMax
	for _, key := range ws.idemOrder {
		ent, ok := ws.idem[key]
		if !ok {
			continue
		}
		st := webhookNormalizeState(ent.state)
		if webhookStateInProgress(st) || st == webhookPendingState {
			kept = append(kept, key)
			continue
		}
		expired := !ent.expire.IsZero() && !now.Before(ent.expire)
		if expired || (over && webhookStateTerminal(st) && len(ws.idem) > webhookIdempotencyMax) {
			delete(ws.idem, key)
			over = len(ws.idem) > webhookIdempotencyMax
			continue
		}
		kept = append(kept, key)
	}
	ws.idemOrder = kept
}

func (ws *WebhookServer) resolveEngine(project string) (*Engine, string, error) {
	ws.mu.RLock()
	defer ws.mu.RUnlock()

	if project != "" {
		e, ok := ws.engines[project]
		if !ok {
			return nil, "", fmt.Errorf("project %q not found", project)
		}
		return e, project, nil
	}

	if len(ws.engines) == 1 {
		for name, e := range ws.engines {
			return e, name, nil
		}
	}

	return nil, "", fmt.Errorf("project is required (multiple projects configured)")
}

func platformNameFromSessionKey(sessionKey string) string {
	if idx := strings.Index(sessionKey, ":"); idx > 0 {
		return sessionKey[:idx]
	}
	return ""
}

func findPlatformByName(engine *Engine, platformName string) Platform {
	if engine == nil || platformName == "" {
		return nil
	}
	for _, p := range engine.platformSnapshot() {
		if p.Name() == platformName {
			return p
		}
	}
	return nil
}

func (ws *WebhookServer) validateDelivery(engine *Engine, sessionKey string) error {
	platformName := platformNameFromSessionKey(sessionKey)
	if platformName == "" {
		return errWebhookInvalidSession
	}
	targetPlatform := findPlatformByName(engine, platformName)
	if targetPlatform == nil {
		return fmt.Errorf("%w: %q", errWebhookPlatformNotFound, platformName)
	}
	rc, ok := targetPlatform.(ReplyContextReconstructor)
	if !ok {
		return fmt.Errorf("%w: %q", errWebhookNoReconstructor, platformName)
	}
	if _, err := rc.ReconstructReplyCtx(BaseKeyForLaneKey(sessionKey)); err != nil {
		return fmt.Errorf("reconstruct reply context: %w", err)
	}
	return nil
}

func (ws *WebhookServer) promptSession(engine *Engine, sessionKey string) (session *Session, sessions *SessionManager, agent Agent, laneKey string) {
	baseSessionKey := BaseKeyForLaneKey(sessionKey)
	laneKey = engine.foregroundLaneKeyForSession(baseSessionKey)
	agent, sessions = engine.sessionContextForKey(laneKey)
	if sessions == nil {
		sessions = engine.sessions
		agent = engine.agent
	}
	session = sessions.GetOrCreateActive(laneKey)
	return session, sessions, agent, laneKey
}

func webhookQueueKey(project, laneKey string) string {
	return project + "|" + laneKey
}

// admitPrompt either starts the prompt immediately or enqueues it. err is
// errWebhookQueueFull when the per-session queue is full (HTTP 429).
//
// The engine's pendingMessages / drainOrphanedQueue path is for inbound user
// chat: it shares max_depth (default 5), treats a full queue as a user-facing
// reply rather than HTTP 429, and is coupled to busy-steer and receipts.
// Webhook keeps a dedicated FIFO of queue_size and polls TryLock when free.
//
// Prompt jobs are persisted to queue_dir before this function returns success
// so a restart can reload them.
func (ws *WebhookServer) admitPrompt(job webhookPromptJob) (status string, err error) {
	session, _, _, laneKey := ws.promptSession(job.engine, job.sessionKey)
	qKey := webhookQueueKey(job.project, laneKey)

	q := ws.queueFor(qKey)
	q.mu.Lock()
	canRunNow := false
	var lockGen uint64
	if len(q.items) == 0 {
		var locked bool
		lockGen, locked = session.TryLock()
		if locked {
			canRunNow = true
		}
	}
	if !canRunNow && len(q.items) >= ws.effectiveQueueSize() {
		q.mu.Unlock()
		return "", errWebhookQueueFull
	}
	q.mu.Unlock()

	path, persistErr := ws.persistJob(job)
	if persistErr != nil {
		if canRunNow {
			session.Unlock(lockGen)
		}
		return "", persistErr
	}
	job.persistPath = path

	if canRunNow {
		ws.setIDState(job.caller, job.id, "queued")
		ws.trackRunning(job)
		go func() {
			defer ws.untrackRunning(job)
			ws.runLockedPrompt(job, session, lockGen)
		}()
		return "accepted", nil
	}

	q = ws.queueFor(qKey)
	q.mu.Lock()
	if len(q.items) >= ws.effectiveQueueSize() {
		q.mu.Unlock()
		ws.removePersistedJob(path)
		return "", errWebhookQueueFull
	}
	// State must be queued before the job is visible to the drainer, or an
	// instantly-finishing job can reach running/done and then be overwritten
	// by a late queued write (which never expires).
	ws.setIDState(job.caller, job.id, "queued")
	q.items = append(q.items, job)
	start := !q.running
	if start {
		q.running = true
	}
	q.mu.Unlock()
	if start {
		go ws.drainPromptQueue(qKey)
	}
	return "queued", nil
}

// executePrompt runs or enqueues a prompt without HTTP admission. Used by
// tests and any in-process caller that already holds an Engine.
func (ws *WebhookServer) executePrompt(engine *Engine, sessionKey, prompt string, silent bool, event string) {
	project := ""
	if engine != nil {
		project = engine.name
	}
	session, _, _, laneKey := ws.promptSession(engine, sessionKey)
	job := webhookPromptJob{
		engine:     engine,
		sessionKey: sessionKey,
		prompt:     prompt,
		silent:     silent,
		event:      event,
		project:    project,
	}
	qKey := webhookQueueKey(project, laneKey)
	q := ws.queueFor(qKey)
	q.mu.Lock()
	if len(q.items) == 0 {
		lockGen, locked := session.TryLock()
		if locked {
			q.mu.Unlock()
			ws.trackRunning(job)
			ws.runLockedPrompt(job, session, lockGen)
			ws.untrackRunning(job)
			return
		}
	}
	if len(q.items) >= ws.effectiveQueueSize() {
		q.mu.Unlock()
		slog.Warn("webhook: session busy, queue full, prompt dropped", "event", event, "session_key", laneKey)
		return
	}
	q.items = append(q.items, job)
	start := !q.running
	if start {
		q.running = true
	}
	q.mu.Unlock()
	if start {
		go ws.drainPromptQueue(qKey)
	}
}

func (ws *WebhookServer) effectiveQueueSize() int {
	if ws.queueSize <= 0 {
		return defaultWebhookQueueSize
	}
	return ws.queueSize
}

func (ws *WebhookServer) queueFor(key string) *webhookSessionQueue {
	ws.queuesMu.Lock()
	defer ws.queuesMu.Unlock()
	if ws.queues == nil {
		ws.queues = make(map[string]*webhookSessionQueue)
	}
	q := ws.queues[key]
	if q == nil {
		q = &webhookSessionQueue{}
		ws.queues[key] = q
	}
	return q
}

func (ws *WebhookServer) tryRemoveIdleQueue(key string, q *webhookSessionQueue) {
	ws.queuesMu.Lock()
	defer ws.queuesMu.Unlock()
	if ws.queues[key] != q {
		return
	}
	q.mu.Lock()
	idle := !q.running && len(q.items) == 0
	q.mu.Unlock()
	if idle {
		delete(ws.queues, key)
	}
}

func (ws *WebhookServer) drainPromptQueue(qKey string) {
	for {
		if ws.stopped() {
			q := ws.queueFor(qKey)
			q.mu.Lock()
			q.running = false
			q.mu.Unlock()
			ws.tryRemoveIdleQueue(qKey, q)
			return
		}
		q := ws.queueFor(qKey)
		q.mu.Lock()
		if len(q.items) == 0 {
			q.running = false
			q.mu.Unlock()
			ws.tryRemoveIdleQueue(qKey, q)
			return
		}
		job := q.items[0]
		q.mu.Unlock()

		session, _, _, _ := ws.promptSession(job.engine, job.sessionKey)
		lockGen, locked := session.TryLock()
		if !locked {
			select {
			case <-ws.stopCh:
				q.mu.Lock()
				q.running = false
				q.mu.Unlock()
				ws.tryRemoveIdleQueue(qKey, q)
				return
			case <-time.After(webhookQueuePollInterval):
			}
			continue
		}
		q.mu.Lock()
		if len(q.items) > 0 {
			q.items = q.items[1:]
		}
		q.mu.Unlock()
		ws.trackRunning(job)
		ws.runLockedPrompt(job, session, lockGen)
		ws.untrackRunning(job)
	}
}

func (ws *WebhookServer) trackRunning(job webhookPromptJob) {
	ws.runningWG.Add(1)
	ws.runningMu.Lock()
	ws.running = append(ws.running, job)
	ws.runningMu.Unlock()
}

func (ws *WebhookServer) untrackRunning(job webhookPromptJob) {
	ws.runningMu.Lock()
	for i := range ws.running {
		if ws.running[i].persistPath == job.persistPath && ws.running[i].caller == job.caller && ws.running[i].id == job.id {
			ws.running = append(ws.running[:i], ws.running[i+1:]...)
			break
		}
	}
	ws.runningMu.Unlock()
	ws.runningWG.Done()
}

func (ws *WebhookServer) runLockedPrompt(job webhookPromptJob, session *Session, lockGen uint64) {
	engine := job.engine
	sessionKey := job.sessionKey
	prompt := job.prompt
	silent := job.silent
	event := job.event

	ws.setIDState(job.caller, job.id, "running")
	finish := func(result interactiveTurnResult) {
		switch result {
		case turnResultOK:
			ws.setIDState(job.caller, job.id, "done")
			ws.removePersistedJob(job.persistPath)
		case turnResultRetryable:
			ws.setIDState(job.caller, job.id, "queued")
			slog.Info("webhook: prompt deferred for retry", "event", event, "session_key", sessionKey, "id", job.id)
		case turnResultCancelled:
			ws.setIDState(job.caller, job.id, "cancelled")
			ws.failPersistedJob(job.persistPath, result.reason())
		default:
			ws.setIDState(job.caller, job.id, "failed")
			ws.failPersistedJob(job.persistPath, result.reason())
		}
	}

	platformName := platformNameFromSessionKey(sessionKey)
	targetPlatform := findPlatformByName(engine, platformName)
	if targetPlatform == nil {
		session.Unlock(lockGen)
		slog.Error("webhook: platform not found", "event", event, "platform", platformName)
		finish(turnResultFailed)
		return
	}

	rc, ok := targetPlatform.(ReplyContextReconstructor)
	if !ok {
		session.Unlock(lockGen)
		slog.Error("webhook: platform does not support proactive messaging", "event", event, "platform", platformName)
		finish(turnResultFailed)
		return
	}

	replyCtx, err := rc.ReconstructReplyCtx(BaseKeyForLaneKey(sessionKey))
	if err != nil {
		session.Unlock(lockGen)
		slog.Error("webhook: reconstruct reply context failed", "event", event, "error", err)
		finish(turnResultFailed)
		return
	}

	if !silent {
		engine.send(targetPlatform, replyCtx, fmt.Sprintf("🪝 %s", event))
	}

	baseSessionKey := BaseKeyForLaneKey(sessionKey)
	_, sessions, agent, laneKey := ws.promptSession(engine, sessionKey)
	laneID := 1
	if lane := sessions.LaneByKey(laneKey); lane != nil {
		laneID = lane.ID
	}

	msg := &Message{
		SessionKey: baseSessionKey,
		LaneKey:    laneKey,
		LaneID:     laneID,
		Platform:   platformName,
		UserID:     "webhook",
		UserName:   "webhook",
		Content:    prompt,
		ReplyCtx:   replyCtx,
	}

	sessions.SetLaneQuestion(laneKey, prompt)
	sessions.SetLaneStatus(laneKey, LaneStatusRunning, "")
	interactiveKey := engine.interactiveKeyForSessionKey(laneKey)
	workspaceDir := engine.sendWorkDirForSession(laneKey)
	if workspaceDir == "" {
		workspaceDir = engine.sendWorkDirForSession(baseSessionKey)
	}
	result := engine.processInteractiveMessageWithResult(targetPlatform, msg, session, agent, sessions, interactiveKey, workspaceDir, baseSessionKey, laneKey, lockGen)
	slog.Info("webhook: prompt executed", "event", event, "session_key", laneKey, "result", result.String())
	finish(result)
}

func (ws *WebhookServer) executeShell(engine *Engine, req WebhookRequest, event string) {
	sessionKey := req.SessionKey
	platformName := platformNameFromSessionKey(sessionKey)

	targetPlatform := findPlatformByName(engine, platformName)
	if targetPlatform == nil {
		slog.Error("webhook: platform not found for shell exec", "event", event, "platform", platformName)
		return
	}

	rc, ok := targetPlatform.(ReplyContextReconstructor)
	if !ok {
		slog.Error("webhook: platform does not support proactive messaging", "event", event, "platform", platformName)
		return
	}

	replyCtx, err := rc.ReconstructReplyCtx(BaseKeyForLaneKey(sessionKey))
	if err != nil {
		slog.Error("webhook: reconstruct reply context failed", "event", event, "error", err)
		return
	}

	if !req.Silent {
		engine.send(targetPlatform, replyCtx, fmt.Sprintf("🪝 %s: `%s`", event, truncateStr(req.Exec, 60)))
	}

	workDir := req.WorkDir
	if workDir == "" {
		if wd, ok := engine.agent.(interface{ GetWorkDir() string }); ok {
			workDir = wd.GetWorkDir()
		}
	}
	if workDir == "" {
		workDir, _ = os.Getwd()
	}

	ctx, cancel := context.WithTimeout(context.Background(), webhookShellTimeout)
	defer cancel()

	cmd := shellExecCommand(ctx, engine.shell, engine.shellFlag, engine.shellProfile, req.Exec)
	cmd.Dir = workDir
	output, execErr := cmd.CombinedOutput()

	result := strings.TrimSpace(string(output))

	if ctx.Err() == context.DeadlineExceeded {
		engine.send(targetPlatform, replyCtx, fmt.Sprintf("🪝 ⚠️ timeout: `%s`", truncateStr(req.Exec, 60)))
		return
	}

	if execErr != nil {
		msg := fmt.Sprintf("🪝 ❌ `%s`", truncateStr(req.Exec, 60))
		if result != "" {
			msg += "\n\n" + truncateStr(result, 3000)
		}
		msg += "\n\nerror: " + execErr.Error()
		engine.send(targetPlatform, replyCtx, msg)
	} else {
		if result == "" {
			result = "(no output)"
		}
		engine.send(targetPlatform, replyCtx, fmt.Sprintf("🪝 ✅ `%s`\n\n%s", truncateStr(req.Exec, 60), truncateStr(result, 3000)))
	}

	slog.Info("webhook: shell executed", "event", event, "session_key", sessionKey, "success", execErr == nil)
}

func (ws *WebhookServer) persistJob(job webhookPromptJob) (string, error) {
	if hold := ws.persistHold; hold != nil {
		if entered := ws.persistEntered; entered != nil {
			select {
			case <-entered:
			default:
				close(entered)
			}
		}
		<-hold
	}
	if ws.queueDir == "" {
		return "", nil
	}
	if err := webhookMkdirOwnerOnly(ws.queueDir); err != nil {
		return "", fmt.Errorf("webhook: create queue dir: %w", err)
	}
	seq := ws.persistSeq.Add(1)
	stored := webhookPersistedJob{
		Seq:        seq,
		ID:         job.id,
		Caller:     job.caller,
		Event:      job.event,
		Project:    job.project,
		SessionKey: job.sessionKey,
		Prompt:     job.prompt,
		Silent:     job.silent,
	}
	name := fmt.Sprintf("%020d.json", seq)
	final := filepath.Join(ws.queueDir, name)
	tmp := final + ".tmp"
	data, err := json.Marshal(stored)
	if err != nil {
		return "", fmt.Errorf("webhook: marshal job: %w", err)
	}
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, webhookOwnerFilePerm)
	if err != nil {
		return "", fmt.Errorf("webhook: write job: %w", err)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return "", fmt.Errorf("webhook: write job: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return "", fmt.Errorf("webhook: fsync job: %w", err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return "", fmt.Errorf("webhook: close job: %w", err)
	}
	if err := os.Rename(tmp, final); err != nil {
		_ = os.Remove(tmp)
		return "", fmt.Errorf("webhook: rename job: %w", err)
	}
	if dir, err := os.Open(ws.queueDir); err == nil {
		_ = dir.Sync()
		_ = dir.Close()
	}
	return final, nil
}

func (ws *WebhookServer) removePersistedJob(path string) {
	if path == "" {
		return
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		slog.Warn("webhook: remove persisted job", "path", path, "error", err)
	}
}

func (ws *WebhookServer) failPersistedJob(path, reason string) {
	ws.relocatePersistedJob(path, webhookFailedDirName, reason)
}

func (ws *WebhookServer) quarantinePersistedJob(path, reason string) {
	ws.relocatePersistedJob(path, webhookQuarantineDirName, reason)
}

func (ws *WebhookServer) relocatePersistedJob(path, subdir, reason string) {
	if path == "" || ws.queueDir == "" {
		return
	}
	destDir := filepath.Join(ws.queueDir, subdir)
	if err := webhookMkdirOwnerOnly(destDir); err != nil {
		slog.Warn("webhook: create job dir", "dir", destDir, "error", err)
		return
	}
	if reason != "" {
		ws.patchPersistedReason(path, reason)
	}
	dest := filepath.Join(destDir, filepath.Base(path))
	if err := os.Rename(path, dest); err != nil && !errors.Is(err, os.ErrNotExist) {
		slog.Warn("webhook: move job", "path", path, "dest", dest, "error", err)
	}
}

func (ws *WebhookServer) patchPersistedReason(path, reason string) {
	data, err := os.ReadFile(path)
	if err != nil {
		return
	}
	var job webhookPersistedJob
	if err := json.Unmarshal(data, &job); err != nil {
		return
	}
	job.Reason = reason
	out, err := json.Marshal(job)
	if err != nil {
		return
	}
	if err := os.WriteFile(path, out, webhookOwnerFilePerm); err != nil {
		slog.Warn("webhook: write job reason", "path", path, "error", err)
	}
}

func (ws *WebhookServer) reloadPersistedJobs() {
	if ws.queueDir == "" {
		return
	}
	ws.restoreTerminalIdempotency(filepath.Join(ws.queueDir, webhookFailedDirName), "failed")
	ws.restoreTerminalIdempotency(filepath.Join(ws.queueDir, webhookQuarantineDirName), "quarantined")

	entries, err := os.ReadDir(ws.queueDir)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			slog.Error("webhook: read queue dir", "dir", ws.queueDir, "error", err)
		}
		return
	}
	type loaded struct {
		name string
		job  webhookPersistedJob
	}
	var jobs []loaded
	var maxSeq int64
	for _, ent := range entries {
		if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".json") {
			continue
		}
		path := filepath.Join(ws.queueDir, ent.Name())
		data, err := os.ReadFile(path)
		if err != nil {
			slog.Warn("webhook: read persisted job", "path", path, "error", err)
			continue
		}
		var job webhookPersistedJob
		if err := json.Unmarshal(data, &job); err != nil {
			slog.Warn("webhook: parse persisted job", "path", path, "error", err)
			continue
		}
		if job.Seq > maxSeq {
			maxSeq = job.Seq
		}
		jobs = append(jobs, loaded{name: ent.Name(), job: job})
	}
	if maxSeq > ws.persistSeq.Load() {
		ws.persistSeq.Store(maxSeq)
	}
	sort.Slice(jobs, func(i, j int) bool {
		if jobs[i].job.Seq != jobs[j].job.Seq {
			return jobs[i].job.Seq < jobs[j].job.Seq
		}
		return jobs[i].name < jobs[j].name
	})

	type queuedJob struct {
		job  webhookPromptJob
		qKey string
	}
	var admitted []queuedJob
	for _, item := range jobs {
		pj := item.job
		path := filepath.Join(ws.queueDir, item.name)
		if strings.EqualFold(pj.Reason, "cancelled") {
			ws.setIDState(pj.Caller, pj.ID, "cancelled")
			ws.failPersistedJob(path, "cancelled")
			continue
		}
		if ok, reason := ws.authorizeRecoveredJob(pj); !ok {
			ws.setIDState(pj.Caller, pj.ID, "quarantined")
			ws.quarantinePersistedJob(path, reason)
			ws.audit(pj.Caller, "", pj.Event, pj.Project, pj.SessionKey, pj.ID, "quarantined reason="+reason)
			continue
		}
		ws.mu.RLock()
		engine := ws.engines[pj.Project]
		ws.mu.RUnlock()
		if engine == nil {
			slog.Warn("webhook: persisted job project not registered; leaving on disk",
				"project", pj.Project, "id", pj.ID, "session_key", pj.SessionKey)
			continue
		}
		job := webhookPromptJob{
			engine:      engine,
			sessionKey:  pj.SessionKey,
			prompt:      pj.Prompt,
			silent:      pj.Silent,
			event:       pj.Event,
			id:          pj.ID,
			caller:      pj.Caller,
			project:     pj.Project,
			persistPath: path,
		}
		if job.id != "" {
			ws.setIDState(job.caller, job.id, "queued")
		}
		_, _, _, laneKey := ws.promptSession(engine, job.sessionKey)
		admitted = append(admitted, queuedJob{job: job, qKey: webhookQueueKey(job.project, laneKey)})
	}

	startKeys := make([]string, 0)
	started := make(map[string]bool)
	for _, item := range admitted {
		q := ws.queueFor(item.qKey)
		q.mu.Lock()
		q.items = append(q.items, item.job)
		if !q.running {
			q.running = true
			if !started[item.qKey] {
				started[item.qKey] = true
				startKeys = append(startKeys, item.qKey)
			}
		}
		q.mu.Unlock()
	}
	for _, qKey := range startKeys {
		go ws.drainPromptQueue(qKey)
	}
	if len(jobs) > 0 {
		slog.Info("webhook: reloaded persisted jobs", "count", len(admitted), "dir", ws.queueDir)
	}
}

func (ws *WebhookServer) restoreTerminalIdempotency(dir, state string) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	type loaded struct {
		mod  time.Time
		job  webhookPersistedJob
		name string
	}
	var jobs []loaded
	for _, ent := range entries {
		if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".json") {
			continue
		}
		path := filepath.Join(dir, ent.Name())
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		var job webhookPersistedJob
		if err := json.Unmarshal(data, &job); err != nil || job.ID == "" {
			continue
		}
		info, err := ent.Info()
		mod := time.Now()
		if err == nil {
			mod = info.ModTime()
		}
		jobs = append(jobs, loaded{mod: mod, job: job, name: ent.Name()})
	}
	sort.Slice(jobs, func(i, j int) bool {
		if !jobs[i].mod.Equal(jobs[j].mod) {
			return jobs[i].mod.Before(jobs[j].mod)
		}
		return jobs[i].name < jobs[j].name
	})
	ttl := ws.effectiveIdempotencyTTL()
	now := time.Now()
	ws.idemMu.Lock()
	defer ws.idemMu.Unlock()
	for _, item := range jobs {
		key := webhookIDKey(item.job.Caller, item.job.ID)
		expire := item.mod.Add(ttl)
		if !expire.After(now) {
			continue
		}
		restored := state
		if strings.EqualFold(item.job.Reason, "cancelled") {
			restored = "cancelled"
		}
		ws.rememberIDLocked(key, restored, expire)
	}
	ws.evictIdemLocked(now)
}

func (ws *WebhookServer) callerByName(name string) *WebhookCaller {
	for i := range ws.callers {
		if ws.callers[i].Name == name {
			return &ws.callers[i]
		}
	}
	return nil
}

func (ws *WebhookServer) authorizeRecoveredJob(job webhookPersistedJob) (bool, string) {
	caller := ws.callerByName(job.Caller)
	if caller == nil {
		return false, "caller not found"
	}
	if job.Caller == "default" && !ws.legacyToken {
		return false, "legacy token disabled"
	}
	if !callerAllowsProject(caller, job.Project) {
		return false, "project not allowed"
	}
	if !callerAllowsSessionKey(caller, job.SessionKey) {
		return false, "session_key not allowed"
	}
	return true, ""
}

func webhookMkdirOwnerOnly(path string) error {
	if err := os.MkdirAll(path, webhookOwnerDirPerm); err != nil {
		return err
	}
	if err := os.Chmod(path, webhookOwnerDirPerm); err != nil {
		slog.Warn("webhook: chmod dir", "path", path, "error", err)
	}
	return nil
}

func (ws *WebhookServer) prepareQueueDir() {
	if ws.queueDir == "" {
		return
	}
	if err := webhookMkdirOwnerOnly(ws.queueDir); err != nil {
		slog.Warn("webhook: create queue dir", "dir", ws.queueDir, "error", err)
		return
	}
	_ = webhookMkdirOwnerOnly(filepath.Join(ws.queueDir, webhookFailedDirName))
	_ = webhookMkdirOwnerOnly(filepath.Join(ws.queueDir, webhookQuarantineDirName))
	ws.removeOrphanTmp()
	ws.pruneTerminalJobs()
}

func (ws *WebhookServer) removeOrphanTmp() {
	if ws.queueDir == "" {
		return
	}
	entries, err := os.ReadDir(ws.queueDir)
	if err != nil {
		return
	}
	for _, ent := range entries {
		if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".tmp") {
			continue
		}
		path := filepath.Join(ws.queueDir, ent.Name())
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			slog.Warn("webhook: remove orphan tmp", "path", path, "error", err)
		}
	}
}

func (ws *WebhookServer) effectiveFailedRetention() time.Duration {
	if ws.failedRetention <= 0 {
		return defaultWebhookFailedRetention
	}
	return ws.failedRetention
}

func (ws *WebhookServer) pruneTerminalJobs() {
	if ws.queueDir == "" {
		return
	}
	cutoff := time.Now().Add(-ws.effectiveFailedRetention())
	ws.pruneDirOlderThan(filepath.Join(ws.queueDir, webhookFailedDirName), cutoff)
	ws.pruneDirOlderThan(filepath.Join(ws.queueDir, webhookQuarantineDirName), cutoff)
}

func (ws *WebhookServer) pruneDirOlderThan(dir string, cutoff time.Time) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, ent := range entries {
		if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".json") {
			continue
		}
		info, err := ent.Info()
		if err != nil {
			continue
		}
		if info.ModTime().After(cutoff) {
			continue
		}
		path := filepath.Join(dir, ent.Name())
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			slog.Warn("webhook: prune job", "path", path, "error", err)
		}
	}
}

func (ws *WebhookServer) retentionLoop() {
	if ws.queueDir == "" {
		return
	}
	ticker := time.NewTicker(webhookRetentionInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ws.stopCh:
			return
		case <-ticker.C:
			ws.pruneTerminalJobs()
		}
	}
}
