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
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	defaultWebhookListen     = "127.0.0.1"
	defaultWebhookPort       = 9111
	defaultWebhookPath       = "/hook"
	defaultWebhookQueueSize  = 20
	defaultWebhookRatePerMin = 60
	webhookMaxBodyBytes      = 1 << 20
	webhookHMACMaxSkew       = 300 * time.Second
	webhookIdempotencyTTL    = 10 * time.Minute
	webhookIdempotencyMax    = 4096
	webhookQueuePollInterval = 50 * time.Millisecond
	webhookShellTimeout      = 5 * time.Minute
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
	Listen     string
	Port       int
	Token      string
	Path       string
	AllowExec  bool
	QueueSize  int
	RatePerMin int
	Callers    []WebhookCaller
}

// WebhookServer exposes an HTTP endpoint for external systems
// (git hooks, CI/CD, file watchers, etc.) to trigger agent or shell actions.
type WebhookServer struct {
	listen     string
	port       int
	token      string
	path       string
	allowExec  bool
	queueSize  int
	ratePerMin int
	callers    []WebhookCaller

	server  *http.Server
	limiter *RateLimiter
	engines map[string]*Engine
	mu      sync.RWMutex

	queuesMu sync.Mutex
	queues   map[string]*webhookSessionQueue

	idemMu    sync.Mutex
	idem      map[string]time.Time
	idemOrder []string

	stopCh   chan struct{}
	stopOnce sync.Once
}

type webhookSessionQueue struct {
	mu      sync.Mutex
	items   []webhookPromptJob
	running bool
}

type webhookPromptJob struct {
	engine     *Engine
	sessionKey string
	prompt     string
	silent     bool
	event      string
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
	Error  string `json:"error,omitempty"`
}

var errWebhookAuthRequired = errors.New("webhook: token is required when webhook is enabled")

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

	callers := make([]WebhookCaller, 0, len(opts.Callers)+1)
	if opts.Token != "" {
		callers = append(callers, WebhookCaller{
			Name:      "default",
			Token:     opts.Token,
			AllowExec: true, // unrestricted aside from the global allow_exec gate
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
		listen:     listen,
		port:       port,
		token:      opts.Token,
		path:       path,
		allowExec:  opts.AllowExec,
		queueSize:  queueSize,
		ratePerMin: ratePerMin,
		callers:    callers,
		engines:    make(map[string]*Engine),
		queues:     make(map[string]*webhookSessionQueue),
		idem:       make(map[string]time.Time),
		limiter:    NewRateLimiter(ratePerMin, time.Minute),
		stopCh:     make(chan struct{}),
	}
}

func (ws *WebhookServer) RegisterEngine(name string, e *Engine) {
	ws.mu.Lock()
	defer ws.mu.Unlock()
	ws.engines[name] = e
}

func (ws *WebhookServer) hasCredentials() bool {
	if ws.token != "" {
		return true
	}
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

	mux := http.NewServeMux()
	mux.HandleFunc(ws.path, ws.handleHook)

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

	go func() {
		slog.Info("webhook: server started", "addr", addr, "path", ws.path)
		if err := ws.server.Serve(ln); err != nil && err != http.ErrServerClosed {
			slog.Error("webhook: server error", "error", err)
		}
	}()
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
		if ws.limiter != nil {
			ws.limiter.Stop()
		}
		if ws.server != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = ws.server.Shutdown(ctx)
		}
	})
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

func (ws *WebhookServer) handleHook(w http.ResponseWriter, r *http.Request) {
	remote := r.RemoteAddr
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
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if !callerAllowsProject(caller, projectName) {
		ws.audit(caller.Name, remote, eventName, projectName, req.SessionKey, req.ID, "denied project scope")
		writeWebhookJSON(w, http.StatusForbidden, webhookHTTPResponse{Error: "project not allowed"})
		return
	}

	if req.ID != "" && ws.seenID(caller.Name, req.ID) {
		ws.audit(caller.Name, remote, eventName, projectName, req.SessionKey, req.ID, "duplicate")
		writeWebhookJSON(w, http.StatusOK, webhookHTTPResponse{Status: "duplicate", ID: req.ID})
		return
	}

	if req.Exec != "" {
		go ws.executeShell(engine, req, eventName)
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

	status, ok := ws.admitPrompt(engine, req.SessionKey, prompt, req.Silent, eventName)
	if !ok {
		ws.audit(caller.Name, remote, eventName, projectName, req.SessionKey, req.ID, "denied queue full")
		writeWebhookJSON(w, http.StatusTooManyRequests, webhookHTTPResponse{Error: "queue full"})
		return
	}
	ws.audit(caller.Name, remote, eventName, projectName, req.SessionKey, req.ID, status)
	writeWebhookJSON(w, http.StatusAccepted, webhookHTTPResponse{Status: status, ID: req.ID, Event: eventName})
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

func (ws *WebhookServer) seenID(caller, id string) bool {
	key := caller + "\x00" + id
	now := time.Now()
	ws.idemMu.Lock()
	defer ws.idemMu.Unlock()
	if ws.idem == nil {
		ws.idem = make(map[string]time.Time)
	}
	if exp, ok := ws.idem[key]; ok && now.Before(exp) {
		return true
	}
	ws.idem[key] = now.Add(webhookIdempotencyTTL)
	ws.idemOrder = append(ws.idemOrder, key)
	ws.evictIdemLocked(now)
	return false
}

func (ws *WebhookServer) evictIdemLocked(now time.Time) {
	for len(ws.idemOrder) > 0 {
		oldest := ws.idemOrder[0]
		exp, ok := ws.idem[oldest]
		if ok && now.Before(exp) && len(ws.idemOrder) <= webhookIdempotencyMax {
			break
		}
		ws.idemOrder = ws.idemOrder[1:]
		if !ok || !now.Before(exp) || len(ws.idem) > webhookIdempotencyMax {
			delete(ws.idem, oldest)
		}
	}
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

// admitPrompt either starts the prompt immediately or enqueues it. ok is false
// when the per-session queue is full (HTTP 429).
//
// The engine's pendingMessages / drainOrphanedQueue path is for inbound user
// chat: it shares max_depth (default 5), treats a full queue as a user-facing
// reply rather than HTTP 429, and is coupled to busy-steer and receipts.
// Webhook keeps a dedicated FIFO of queue_size and polls TryLock when free.
func (ws *WebhookServer) admitPrompt(engine *Engine, sessionKey, prompt string, silent bool, event string) (status string, ok bool) {
	session, _, _, laneKey := ws.promptSession(engine, sessionKey)
	job := webhookPromptJob{
		engine:     engine,
		sessionKey: sessionKey,
		prompt:     prompt,
		silent:     silent,
		event:      event,
	}

	q := ws.queueFor(laneKey)
	q.mu.Lock()
	if len(q.items) == 0 {
		lockGen, locked := session.TryLock()
		if locked {
			q.mu.Unlock()
			go ws.runLockedPrompt(job, session, lockGen)
			return "accepted", true
		}
	}
	if len(q.items) >= ws.effectiveQueueSize() {
		q.mu.Unlock()
		return "", false
	}
	q.items = append(q.items, job)
	start := !q.running
	if start {
		q.running = true
	}
	q.mu.Unlock()
	if start {
		go ws.drainPromptQueue(laneKey)
	}
	return "queued", true
}

func (ws *WebhookServer) effectiveQueueSize() int {
	if ws.queueSize <= 0 {
		return defaultWebhookQueueSize
	}
	return ws.queueSize
}

func (ws *WebhookServer) queueFor(laneKey string) *webhookSessionQueue {
	ws.queuesMu.Lock()
	defer ws.queuesMu.Unlock()
	if ws.queues == nil {
		ws.queues = make(map[string]*webhookSessionQueue)
	}
	q := ws.queues[laneKey]
	if q == nil {
		q = &webhookSessionQueue{}
		ws.queues[laneKey] = q
	}
	return q
}

func (ws *WebhookServer) drainPromptQueue(laneKey string) {
	for {
		if ws.stopped() {
			q := ws.queueFor(laneKey)
			q.mu.Lock()
			q.running = false
			q.mu.Unlock()
			return
		}
		q := ws.queueFor(laneKey)
		q.mu.Lock()
		if len(q.items) == 0 {
			q.running = false
			q.mu.Unlock()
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
		ws.runLockedPrompt(job, session, lockGen)
	}
}

func (ws *WebhookServer) executePrompt(engine *Engine, sessionKey, prompt string, silent bool, event string) {
	session, _, _, laneKey := ws.promptSession(engine, sessionKey)
	job := webhookPromptJob{
		engine:     engine,
		sessionKey: sessionKey,
		prompt:     prompt,
		silent:     silent,
		event:      event,
	}
	q := ws.queueFor(laneKey)
	q.mu.Lock()
	if len(q.items) == 0 {
		lockGen, locked := session.TryLock()
		if locked {
			q.mu.Unlock()
			ws.runLockedPrompt(job, session, lockGen)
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
		go ws.drainPromptQueue(laneKey)
	}
}

func (ws *WebhookServer) runLockedPrompt(job webhookPromptJob, session *Session, lockGen uint64) {
	engine := job.engine
	sessionKey := job.sessionKey
	prompt := job.prompt
	silent := job.silent
	event := job.event

	platformName := ""
	if idx := strings.Index(sessionKey, ":"); idx > 0 {
		platformName = sessionKey[:idx]
	}

	var targetPlatform Platform
	for _, p := range engine.platformSnapshot() {
		if p.Name() == platformName {
			targetPlatform = p
			break
		}
	}
	if targetPlatform == nil {
		session.Unlock(lockGen)
		slog.Error("webhook: platform not found", "event", event, "platform", platformName)
		return
	}

	rc, ok := targetPlatform.(ReplyContextReconstructor)
	if !ok {
		session.Unlock(lockGen)
		slog.Error("webhook: platform does not support proactive messaging", "event", event, "platform", platformName)
		return
	}

	replyCtx, err := rc.ReconstructReplyCtx(BaseKeyForLaneKey(sessionKey))
	if err != nil {
		session.Unlock(lockGen)
		slog.Error("webhook: reconstruct reply context failed", "event", event, "error", err)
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
	engine.processInteractiveMessageWith(targetPlatform, msg, session, agent, sessions, interactiveKey, workspaceDir, baseSessionKey, laneKey, lockGen)
	slog.Info("webhook: prompt executed", "event", event, "session_key", laneKey)
}

func (ws *WebhookServer) executeShell(engine *Engine, req WebhookRequest, event string) {
	sessionKey := req.SessionKey
	platformName := ""
	if idx := strings.Index(sessionKey, ":"); idx > 0 {
		platformName = sessionKey[:idx]
	}

	var targetPlatform Platform
	for _, p := range engine.platformSnapshot() {
		if p.Name() == platformName {
			targetPlatform = p
			break
		}
	}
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
