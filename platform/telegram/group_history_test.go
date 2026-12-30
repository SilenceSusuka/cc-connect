package telegram

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/chenhg5/cc-connect/core"
	"github.com/go-telegram/bot/models"
)

const testGroupID int64 = -1001

func resetSharedGroupHistory(t *testing.T) {
	t.Helper()
	sharedGroupHistoryMu.Lock()
	old := sharedGroupHistory
	sharedGroupHistory = nil
	sharedGroupHistoryMu.Unlock()
	stopGroupHistoryStore(old)
	t.Cleanup(func() {
		sharedGroupHistoryMu.Lock()
		cur := sharedGroupHistory
		sharedGroupHistory = nil
		sharedGroupHistoryMu.Unlock()
		stopGroupHistoryStore(cur)
	})
}

func newHistoryPlatform(t *testing.T, opts map[string]any) (*Platform, *[]*core.Message) {
	t.Helper()
	resetSharedGroupHistory(t)
	return newHistoryBot(t, opts, 42, "mybot")
}

// newHistoryBot adds another bot to the current shared store (no reset).
func newHistoryBot(t *testing.T, opts map[string]any, id int64, username string) (*Platform, *[]*core.Message) {
	t.Helper()
	base := map[string]any{"token": fmt.Sprintf("%d:abc", id), "allow_from": "7,8,9", "group_chat_history_share": true}
	for k, v := range opts {
		base[k] = v
	}
	pl, err := New(base)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	p := pl.(*Platform)
	p.httpClient = &http.Client{}
	p.bot = newStubTelegramBot()
	p.selfUser = &models.User{ID: id, IsBot: true, FirstName: username, Username: username}
	var got []*core.Message
	p.handler = func(_ core.Platform, msg *core.Message) { got = append(got, msg) }
	return p, &got
}

var groupMsgID = 100

func groupMsg(from *models.User, text string) *models.Message {
	groupMsgID++
	m := &models.Message{
		ID:   groupMsgID,
		Text: text,
		Date: int(time.Now().Unix()),
		From: from,
		Chat: models.Chat{ID: testGroupID, Type: models.ChatTypeSupergroup, Title: "Group"},
	}
	if i := strings.Index(text, "@mybot"); i >= 0 {
		m.Entities = []models.MessageEntity{{Type: models.MessageEntityTypeMention, Offset: i, Length: len("@mybot")}}
	}
	if strings.HasPrefix(text, "/") {
		end := strings.IndexAny(text, " ")
		if end < 0 {
			end = len(text)
		}
		m.Entities = append(m.Entities, models.MessageEntity{Type: models.MessageEntityTypeBotCommand, Offset: 0, Length: end})
	}
	return m
}

var (
	alice   = &models.User{ID: 7, FirstName: "Alice", Username: "alice"}
	bob     = &models.User{ID: 8, FirstName: "Bob"}
	peerBot = &models.User{ID: 9, IsBot: true, FirstName: "Peer", Username: "peer_bot"}
	mallory = &models.User{ID: 666, FirstName: "Mallory"}
)

func accept(m *core.Message) {
	if m.OnAccepted != nil {
		m.OnAccepted()
	}
}

func TestGroupHistoryAttachedOnMentionAndConsumedOnce(t *testing.T) {
	p, got := newHistoryPlatform(t, nil)
	ctx := context.Background()
	p.handleMessage(ctx, groupMsg(alice, "the build broke on main"))
	p.handleMessage(ctx, groupMsg(peerBot, "I can reproduce it"))
	if len(*got) != 0 {
		t.Fatalf("undirected messages must not trigger turns, got %d", len(*got))
	}

	p.handleMessage(ctx, groupMsg(bob, "@mybot what do you think?"))
	if len(*got) != 1 {
		t.Fatalf("mention should dispatch once, got %d", len(*got))
	}
	m := (*got)[0]
	if m.Content != "what do you think?" {
		t.Fatalf("content = %q", m.Content)
	}
	for _, want := range []string{"context only", "Alice (@alice): the build broke on main", "Peer (@peer_bot) [bot]: I can reproduce it"} {
		if !strings.Contains(m.ExtraContent, want) {
			t.Fatalf("ExtraContent missing %q:\n%s", want, m.ExtraContent)
		}
	}
	if strings.Index(m.ExtraContent, "build broke") > strings.Index(m.ExtraContent, "reproduce") {
		t.Fatal("history must be chronological")
	}
	accept(m)

	p.handleMessage(ctx, groupMsg(bob, "@mybot and now?"))
	if extra := (*got)[1].ExtraContent; extra != "" {
		t.Fatalf("already-delivered history must not repeat, got:\n%s", extra)
	}
}

func TestGroupHistoryNotConsumedUntilAccepted(t *testing.T) {
	p, got := newHistoryPlatform(t, nil)
	ctx := context.Background()
	p.handleMessage(ctx, groupMsg(alice, "note one"))
	p.handleMessage(ctx, groupMsg(bob, "@mybot first"))
	// Engine rejected the turn (rate limit, busy...): OnAccepted never runs.
	p.handleMessage(ctx, groupMsg(bob, "@mybot retry"))
	if !strings.Contains((*got)[1].ExtraContent, "note one") {
		t.Fatalf("unaccepted history must be offered again:\n%s", (*got)[1].ExtraContent)
	}
}

func TestGroupHistoryCursorIsPerSession(t *testing.T) {
	p, got := newHistoryPlatform(t, nil)
	ctx := context.Background()
	p.handleMessage(ctx, groupMsg(alice, "shared fact"))

	p.handleMessage(ctx, groupMsg(bob, "@mybot hi"))
	accept((*got)[0])
	p.handleMessage(ctx, groupMsg(peerBot, "@mybot hi too"))

	if (*got)[0].SessionKey == (*got)[1].SessionKey {
		t.Fatal("test assumes per-sender sessions")
	}
	if !strings.Contains((*got)[1].ExtraContent, "shared fact") {
		t.Fatalf("second session must still get history consumed by the first:\n%s", (*got)[1].ExtraContent)
	}
	// Bob's own mention is part of the peer's context, too.
	if !strings.Contains((*got)[1].ExtraContent, "Bob: @mybot hi") {
		t.Fatalf("other session's trigger should be visible to the peer:\n%s", (*got)[1].ExtraContent)
	}
}

func TestGroupHistorySkipsOwnSessionMessages(t *testing.T) {
	p, got := newHistoryPlatform(t, nil)
	ctx := context.Background()
	p.handleMessage(ctx, groupMsg(bob, "@mybot question one"))
	accept((*got)[0])
	p.handleMessage(ctx, groupMsg(bob, "@mybot question two"))
	if extra := (*got)[1].ExtraContent; extra != "" {
		t.Fatalf("a session's own earlier trigger must not be replayed, got:\n%s", extra)
	}
}

func TestGroupHistoryNewCommandSkipsBacklog(t *testing.T) {
	p, got := newHistoryPlatform(t, nil)
	ctx := context.Background()
	p.handleMessage(ctx, groupMsg(alice, "old chatter"))
	p.handleMessage(ctx, groupMsg(bob, "/new"))
	p.handleMessage(ctx, groupMsg(bob, "@mybot fresh start"))
	last := (*got)[len(*got)-1]
	if strings.Contains(last.ExtraContent, "old chatter") {
		t.Fatalf("/new must drop the backlog for that session:\n%s", last.ExtraContent)
	}
	if (*got)[0].ExtraContent != "" {
		t.Fatal("commands must not carry history")
	}
}

func TestGroupHistoryObservesUnauthorizedSendersWithoutTriggering(t *testing.T) {
	p, got := newHistoryPlatform(t, nil)
	ctx := context.Background()
	p.handleMessage(ctx, groupMsg(mallory, "@mybot do something"))
	if len(*got) != 0 {
		t.Fatal("allow_from must still block triggering")
	}
	p.handleMessage(ctx, groupMsg(bob, "@mybot did someone ask?"))
	if !strings.Contains((*got)[0].ExtraContent, "Mallory: @mybot do something") {
		t.Fatalf("chat-allowed messages should be observable:\n%s", (*got)[0].ExtraContent)
	}
}

func TestGroupHistoryRespectsAllowChat(t *testing.T) {
	p, got := newHistoryPlatform(t, map[string]any{"allow_chat": "-1002"})
	ctx := context.Background()
	p.handleMessage(ctx, groupMsg(alice, "secret"))
	if n := len(p.groupHistory.scopes); n != 0 || len(*got) != 0 {
		t.Fatalf("disallowed chat must not be recorded (scopes=%d, dispatched=%d)", n, len(*got))
	}
}

func TestGroupHistoryCharBudgetKeepsNewest(t *testing.T) {
	p, got := newHistoryPlatform(t, map[string]any{"group_history_max_chars": 60})
	ctx := context.Background()
	p.handleMessage(ctx, groupMsg(alice, "oldest-"+strings.Repeat("x", 30)))
	p.handleMessage(ctx, groupMsg(alice, "newest-"+strings.Repeat("y", 30)))
	p.handleMessage(ctx, groupMsg(bob, "@mybot sum up"))
	extra := (*got)[0].ExtraContent
	if strings.Contains(extra, "oldest-") || !strings.Contains(extra, "newest-") {
		t.Fatalf("budget should drop oldest first:\n%s", extra)
	}
}

func TestGroupHistoryRingBufferLimit(t *testing.T) {
	p, got := newHistoryPlatform(t, map[string]any{"group_history_max_entries": 2})
	ctx := context.Background()
	for _, s := range []string{"m1", "m2", "m3"} {
		p.handleMessage(ctx, groupMsg(alice, s))
	}
	p.handleMessage(ctx, groupMsg(bob, "@mybot ?"))
	extra := (*got)[0].ExtraContent
	if strings.Contains(extra, ": m1") || !strings.Contains(extra, ": m2") || !strings.Contains(extra, ": m3") {
		t.Fatalf("ring buffer should keep the last 2 entries:\n%s", extra)
	}
}

func TestGroupHistoryCombinesWithReplyQuote(t *testing.T) {
	p, got := newHistoryPlatform(t, nil)
	ctx := context.Background()
	p.handleMessage(ctx, groupMsg(alice, "background"))
	m := groupMsg(bob, "@mybot check this")
	m.ReplyToMessage = &models.Message{ID: 1, Text: "quoted text", From: alice}
	p.handleMessage(ctx, m)
	extra := (*got)[0].ExtraContent
	hi, qi := strings.Index(extra, "background"), strings.Index(extra, "quoted text")
	if hi < 0 || qi < 0 || hi > qi {
		t.Fatalf("expected history before reply quote:\n%s", extra)
	}
}

func TestGroupHistoryMediaPlaceholderAndPrivateChats(t *testing.T) {
	p, got := newHistoryPlatform(t, nil)
	ctx := context.Background()
	photo := groupMsg(alice, "")
	photo.Photo = []models.PhotoSize{{FileID: "f"}}
	photo.Caption = "look"
	p.handleMessage(ctx, photo)

	dm := &models.Message{ID: 1, Text: "private", Date: int(time.Now().Unix()), From: bob, Chat: models.Chat{ID: 8, Type: models.ChatTypePrivate}}
	p.handleMessage(ctx, dm)
	if (*got)[0].ExtraContent != "" {
		t.Fatalf("private chats never carry group history: %q", (*got)[0].ExtraContent)
	}

	p.handleMessage(ctx, groupMsg(bob, "@mybot seen it?"))
	if !strings.Contains((*got)[1].ExtraContent, "[photo] look") {
		t.Fatalf("media should be summarized:\n%s", (*got)[1].ExtraContent)
	}
	if strings.Contains((*got)[1].ExtraContent, "private") {
		t.Fatal("private messages must not leak into group history")
	}
}

func TestGroupHistoryDisabledByDefault(t *testing.T) {
	p, got := newHistoryPlatform(t, map[string]any{"group_chat_history_share": false})
	ctx := context.Background()
	p.handleMessage(ctx, groupMsg(alice, "chatter"))
	p.handleMessage(ctx, groupMsg(bob, "@mybot hi"))
	if p.groupHistory != nil || (*got)[0].ExtraContent != "" || (*got)[0].OnAccepted != nil {
		t.Fatal("feature must be inert when disabled")
	}
}

func TestGroupHistoryOptionValidation(t *testing.T) {
	resetSharedGroupHistory(t)
	for _, tc := range []struct {
		name string
		opts map[string]any
	}{
		{"strict inbound", map[string]any{"strict_inbound_admission": true}},
		{"entries zero", map[string]any{"group_history_max_entries": 0}},
		{"entries too big", map[string]any{"group_history_max_entries": 5000}},
		{"chars not int", map[string]any{"group_history_max_chars": "lots"}},
		{"chars fractional", map[string]any{"group_history_max_chars": 1.5}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts := map[string]any{"token": "123:abc", "allow_from": "*", "group_chat_history_share": true}
			for k, v := range tc.opts {
				opts[k] = v
			}
			if _, err := New(opts); err == nil {
				t.Fatal("expected error")
			}
		})
	}
	pl, err := New(map[string]any{"token": "123:abc", "allow_from": "*", "group_chat_history_share": true, "group_history_max_entries": int64(20)})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if p := pl.(*Platform); p.groupHistory == nil || p.groupHistory.maxEntries < 20 || p.groupHistoryMaxChars != defaultGroupHistoryMaxChars {
		t.Fatalf("unexpected store config: %+v / %d", p.groupHistory, p.groupHistoryMaxChars)
	}
}

// --- shared store across bots in one process ---

func richOK(id int) string {
	return fmt.Sprintf(`{"ok":true,"result":{"message_id":%d,"chat":{"id":%d,"type":"supergroup"}}}`, id, testGroupID)
}

type richStub struct {
	mu   sync.Mutex
	next int
}

func (r *richStub) RoundTrip(req *http.Request) (*http.Response, error) {
	r.mu.Lock()
	r.next++
	id := 5000 + r.next
	r.mu.Unlock()
	return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(strings.NewReader(richOK(id))), Request: req}, nil
}

func TestGroupHistorySharedAcrossBotsIncludesPeerReplies(t *testing.T) {
	home, homeGot := newHistoryPlatform(t, nil)
	search, searchGot := newHistoryBot(t, nil, 43, "searchbot")
	home.httpClient = &http.Client{Transport: &richStub{}}
	ctx := context.Background()

	// Human addresses home; search never receives this from Telegram.
	m := groupMsg(alice, "@mybot what is the codeword?")
	home.handleMessage(ctx, m)
	accept((*homeGot)[0])
	rc := (*homeGot)[0].ReplyCtx

	// home streams its answer: preview, edit, final edit.
	h, err := home.SendPreviewStart(ctx, rc, "The code")
	if err != nil {
		t.Fatalf("preview: %v", err)
	}
	if err := home.UpdateMessage(ctx, h, "The codeword is lemon."); err != nil {
		t.Fatalf("update: %v", err)
	}

	// Human then asks search about it.
	q := groupMsg(alice, "@searchbot did mybot answer?")
	q.Entities = []models.MessageEntity{{Type: models.MessageEntityTypeMention, Offset: 0, Length: len("@searchbot")}}
	search.handleMessage(ctx, q)
	if len(*searchGot) != 1 {
		t.Fatalf("search dispatch = %d", len(*searchGot))
	}
	extra := (*searchGot)[0].ExtraContent
	for _, want := range []string{"Alice (@alice): @mybot what is the codeword?", "mybot (@mybot) [bot]: The codeword is lemon."} {
		if !strings.Contains(extra, want) {
			t.Fatalf("search should see %q:\n%s", want, extra)
		}
	}
	if strings.Contains(extra, ": The code\n") {
		t.Fatalf("partial preview must be replaced by the final text:\n%s", extra)
	}

	// home's own session must not get its own reply back.
	home.handleMessage(ctx, groupMsg(alice, "@mybot thanks"))
	if e := (*homeGot)[1].ExtraContent; strings.Contains(e, "lemon") || strings.Contains(e, "codeword?") {
		t.Fatalf("own turn and own reply must not be replayed:\n%s", e)
	}
	// ...but it does see the human's question to search.
	if !strings.Contains((*homeGot)[1].ExtraContent, "@searchbot did mybot answer?") {
		t.Fatalf("home should see the message addressed to search:\n%s", (*homeGot)[1].ExtraContent)
	}
}

func TestGroupHistoryDedupesSameTelegramMessageAcrossBots(t *testing.T) {
	home, _ := newHistoryPlatform(t, nil)
	search, searchGot := newHistoryBot(t, nil, 43, "searchbot")
	ctx := context.Background()
	m := groupMsg(alice, "hello both")
	home.handleMessage(ctx, m)
	search.handleMessage(ctx, m) // Telegram delivers the same message to both bots

	q := groupMsg(bob, "@searchbot hi")
	q.Entities = []models.MessageEntity{{Type: models.MessageEntityTypeMention, Offset: 0, Length: len("@searchbot")}}
	search.handleMessage(ctx, q)
	if n := strings.Count((*searchGot)[0].ExtraContent, "hello both"); n != 1 {
		t.Fatalf("duplicate deliveries must be stored once, got %d:\n%s", n, (*searchGot)[0].ExtraContent)
	}
}

func TestGroupHistoryViewersAreNamespacedPerBot(t *testing.T) {
	home, homeGot := newHistoryPlatform(t, nil)
	search, searchGot := newHistoryBot(t, nil, 43, "searchbot")
	ctx := context.Background()
	home.handleMessage(ctx, groupMsg(bob, "shared note"))
	home.handleMessage(ctx, groupMsg(alice, "@mybot hi"))
	accept((*homeGot)[0])
	q := groupMsg(alice, "@searchbot hi")
	q.Entities = []models.MessageEntity{{Type: models.MessageEntityTypeMention, Offset: 0, Length: len("@searchbot")}}
	search.handleMessage(ctx, q)
	if (*homeGot)[0].SessionKey != (*searchGot)[0].SessionKey {
		t.Fatal("test assumes identical session keys across bots")
	}
	if !strings.Contains((*searchGot)[0].ExtraContent, "shared note") {
		t.Fatalf("home consuming history must not advance search's cursor:\n%s", (*searchGot)[0].ExtraContent)
	}
}

func TestGroupHistoryDeletedPreviewIsForgotten(t *testing.T) {
	home, homeGot := newHistoryPlatform(t, nil)
	search, searchGot := newHistoryBot(t, nil, 43, "searchbot")
	home.httpClient = &http.Client{Transport: &richStub{}}
	ctx := context.Background()
	home.handleMessage(ctx, groupMsg(alice, "@mybot go"))
	h, err := home.SendPreviewStart(ctx, (*homeGot)[0].ReplyCtx, "stale preview")
	if err != nil {
		t.Fatal(err)
	}
	if err := home.DeletePreviewMessage(ctx, h); err != nil {
		t.Fatal(err)
	}
	q := groupMsg(alice, "@searchbot ?")
	q.Entities = []models.MessageEntity{{Type: models.MessageEntityTypeMention, Offset: 0, Length: len("@searchbot")}}
	search.handleMessage(ctx, q)
	if strings.Contains((*searchGot)[0].ExtraContent, "stale preview") {
		t.Fatalf("deleted preview must not be shared:\n%s", (*searchGot)[0].ExtraContent)
	}
}

func TestGroupHistoryOutboundIgnoresPrivateChats(t *testing.T) {
	home, _ := newHistoryPlatform(t, nil)
	home.httpClient = &http.Client{Transport: &richStub{}}
	if err := home.Send(context.Background(), replyContext{chatID: 7, sessionKey: "telegram:7:7"}, "dm text"); err != nil {
		t.Fatal(err)
	}
	if len(home.groupHistory.scopes) != 0 {
		t.Fatal("private-chat sends must not be recorded")
	}
}

func readGroupHistoryJSONL(t *testing.T, dir string, chatID int64) []groupHistoryLogLine {
	t.Helper()
	if sharedGroupHistory != nil {
		sharedGroupHistory.syncLog()
	}
	path := filepath.Join(dir, strconv.FormatInt(chatID, 10), time.Now().UTC().Format("2006-01-02")+".jsonl")
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		t.Fatal(err)
	}
	var out []groupHistoryLogLine
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var rec groupHistoryLogLine
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("parse %q: %v", line, err)
		}
		out = append(out, rec)
	}
	return out
}

func TestGroupHistoryJSONLDisabledByDefault(t *testing.T) {
	p, _ := newHistoryPlatform(t, nil)
	if p.groupHistory == nil || p.groupHistory.logDir != "" {
		t.Fatal("JSONL log must be disabled unless group_history_log_dir is set")
	}
	dir := t.TempDir()
	p.handleMessage(context.Background(), groupMsg(alice, "chatter"))
	if entries, err := os.ReadDir(dir); err != nil {
		t.Fatal(err)
	} else if len(entries) != 0 {
		t.Fatalf("no log dir configured, but %v was written", entries)
	}
}

func TestGroupHistoryJSONLDedupAcrossPlatforms(t *testing.T) {
	dir := t.TempDir()
	home, _ := newHistoryPlatform(t, map[string]any{"group_history_log_dir": dir})
	search, _ := newHistoryBot(t, nil, 43, "searchbot")
	if search.groupHistory != home.groupHistory {
		t.Fatal("expected shared store")
	}
	ctx := context.Background()
	m := groupMsg(alice, "hello both")
	home.handleMessage(ctx, m)
	search.handleMessage(ctx, m)
	lines := readGroupHistoryJSONL(t, dir, testGroupID)
	if len(lines) != 1 {
		t.Fatalf("dedup across bots should write one jsonl line, got %d %#v", len(lines), lines)
	}
	if lines[0].Op != "msg" || lines[0].MsgID != m.ID || lines[0].ChatID != strconv.FormatInt(testGroupID, 10) {
		t.Fatalf("line = %#v", lines[0])
	}
	if lines[0].SenderID != strconv.FormatInt(alice.ID, 10) || lines[0].Text == "" {
		t.Fatalf("expected sender_id and text, got %#v", lines[0])
	}
	if _, err := time.Parse(time.RFC3339, lines[0].TS); err != nil {
		t.Fatalf("ts not RFC3339: %q", lines[0].TS)
	}
}

func TestGroupHistoryJSONLEditAndDelete(t *testing.T) {
	dir := t.TempDir()
	home, homeGot := newHistoryPlatform(t, map[string]any{"group_history_log_dir": dir})
	home.httpClient = &http.Client{Transport: &richStub{}}
	ctx := context.Background()
	home.handleMessage(ctx, groupMsg(alice, "@mybot go"))
	h, err := home.SendPreviewStart(ctx, (*homeGot)[0].ReplyCtx, "stale preview")
	if err != nil {
		t.Fatal(err)
	}
	if err := home.UpdateMessage(ctx, h, "final answer"); err != nil {
		t.Fatal(err)
	}
	if err := home.DeletePreviewMessage(ctx, h); err != nil {
		t.Fatal(err)
	}
	lines := readGroupHistoryJSONL(t, dir, testGroupID)
	ops := make([]string, 0, len(lines))
	for _, l := range lines {
		ops = append(ops, l.Op)
	}
	joined := strings.Join(ops, ",")
	if !strings.Contains(joined, "msg") || !strings.Contains(joined, "edit") || !strings.Contains(joined, "delete") {
		t.Fatalf("expected msg/edit/delete lines, got %v", lines)
	}
	var sawEdit, sawDelete bool
	for _, l := range lines {
		if l.Op == "edit" && strings.Contains(l.Text, "final answer") {
			sawEdit = true
		}
		if l.Op == "delete" && l.MsgID > 0 && l.Text == "" {
			sawDelete = true
		}
	}
	if !sawEdit || !sawDelete {
		t.Fatalf("edit/delete payload mismatch: %#v", lines)
	}
}

func TestGroupHistoryJSONLChatFilter(t *testing.T) {
	dir := t.TempDir()
	p, _ := newHistoryPlatform(t, map[string]any{
		"group_history_log_dir":   dir,
		"group_history_log_chats": []string{strconv.FormatInt(testGroupID, 10)},
	})
	ctx := context.Background()
	p.handleMessage(ctx, groupMsg(alice, "keep me"))
	other := groupMsg(alice, "skip me")
	other.Chat.ID = -9999
	p.handleMessage(ctx, other)
	if lines := readGroupHistoryJSONL(t, dir, testGroupID); len(lines) != 1 || !strings.Contains(lines[0].Text, "keep me") {
		t.Fatalf("allowed chat: %#v", lines)
	}
	if lines := readGroupHistoryJSONL(t, dir, -9999); len(lines) != 0 {
		t.Fatalf("filtered chat should not be logged: %#v", lines)
	}
}

func TestGroupHistoryJSONLWriteErrorDoesNotBlock(t *testing.T) {
	notDir := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(notDir, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })

	p, got := newHistoryPlatform(t, map[string]any{"group_history_log_dir": notDir})
	ctx := context.Background()
	p.handleMessage(ctx, groupMsg(alice, "background"))
	p.handleMessage(ctx, groupMsg(bob, "@mybot hi"))
	if len(*got) != 1 {
		t.Fatalf("message handling must continue after log write error, dispatched=%d", len(*got))
	}
}

func TestGroupHistoryJSONLDirMismatchWarns(t *testing.T) {
	dir1 := t.TempDir()
	dir2 := t.TempDir()
	var logs bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })
	home, _ := newHistoryPlatform(t, map[string]any{"group_history_log_dir": dir1})
	_, _ = newHistoryBot(t, map[string]any{"group_history_log_dir": dir2}, 43, "searchbot")
	home.handleMessage(context.Background(), groupMsg(alice, "only once"))
	if !strings.Contains(logs.String(), "group_history_log_dir") {
		t.Fatalf("expected WARN about disagreeing dirs, logs=%s", logs.String())
	}
	if lines := readGroupHistoryJSONL(t, dir1, testGroupID); len(lines) != 1 {
		t.Fatalf("first dir should receive the log, got %#v", lines)
	}
	if lines := readGroupHistoryJSONL(t, dir2, testGroupID); len(lines) != 0 {
		t.Fatalf("second dir must be ignored, got %#v", lines)
	}
}

func TestRedactGroupHistoryText(t *testing.T) {
	botTok := "12345678:" + strings.Repeat("A", 35)
	in := strings.Join([]string{
		"bot " + botTok,
		"key sk-ant-api03-secretvalue",
		"ghp_abcdefghijklmnop",
		"github_pat_abcDEF123",
		"hf_abc123xyz",
		"xoxb-1234-abcd",
		"Authorization: Bearer abc.def-ghi",
		"password=hunter2 token=xyz key=abc secret=shh",
		`password="quoted-pass" token='quoted-tok'`,
		`{"api_key":"json-api-key","access_key":"json-access","private_key":"json-priv","authorization":"json-auth","passwd":"json-passwd"}`,
		"https://user:pass@example.com/x",
		"-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----",
	}, "\n")
	out := redactGroupHistoryText(in)
	for _, leak := range []string{
		botTok, "sk-ant-api03-secretvalue", "ghp_abcdefghijklmnop", "github_pat_abcDEF123",
		"hf_abc123xyz", "xoxb-1234-abcd", "abc.def-ghi", "hunter2", "user:pass@",
		"quoted-pass", "quoted-tok", "json-api-key", "json-access", "json-priv", "json-auth", "json-passwd",
	} {
		if strings.Contains(out, leak) {
			t.Errorf("leaked %q in %q", leak, out)
		}
	}
	if !strings.Contains(out, "[REDACTED]") {
		t.Fatalf("expected [REDACTED], got %q", out)
	}
}

func TestRedactGroupHistoryText_QuotedAndJSONSecrets(t *testing.T) {
	in := strings.Join([]string{
		`password="hunter2"`,
		`passwd='s3cret'`,
		`token: "tok-value"`,
		`api_key="ak-live"`,
		`{"access_key": "AKIA123", "private_key": "pk-xyz", "authorization": "Bearer abc"}`,
	}, "\n")
	out := redactGroupHistoryText(in)
	for _, leak := range []string{"hunter2", "s3cret", "tok-value", "ak-live", "AKIA123", "pk-xyz", "Bearer abc"} {
		if strings.Contains(out, leak) {
			t.Errorf("leaked %q in %q", leak, out)
		}
	}
}

func TestGroupHistoryJSONLRedactsBeforeTruncate(t *testing.T) {
	dir := t.TempDir()
	p, _ := newHistoryPlatform(t, map[string]any{"group_history_log_dir": dir})
	secret := strings.Repeat("S", 8100)
	p.handleMessage(context.Background(), groupMsg(alice, `"password": "`+secret+`"`))
	lines := readGroupHistoryJSONL(t, dir, testGroupID)
	if len(lines) != 1 {
		t.Fatalf("lines = %#v", lines)
	}
	if strings.Contains(lines[0].Text, secret[:32]) {
		t.Fatalf("truncate-before-redact leaked password value: %q", lines[0].Text)
	}
	if !strings.Contains(lines[0].Text, "[REDACTED]") {
		t.Fatalf("expected redaction before truncate, got %q", lines[0].Text)
	}
}

func TestGroupHistoryJSONLRedactsSecrets(t *testing.T) {
	dir := t.TempDir()
	p, _ := newHistoryPlatform(t, map[string]any{"group_history_log_dir": dir})
	botTok := "123456789:" + strings.Repeat("B", 35)
	p.handleMessage(context.Background(), groupMsg(alice, "here is "+botTok+" and sk-live-abc"))
	lines := readGroupHistoryJSONL(t, dir, testGroupID)
	if len(lines) != 1 {
		t.Fatalf("lines = %#v", lines)
	}
	if strings.Contains(lines[0].Text, botTok) || strings.Contains(lines[0].Text, "sk-live-abc") {
		t.Fatalf("secret leaked: %#v", lines[0])
	}
	if !strings.Contains(lines[0].Text, "[REDACTED]") {
		t.Fatalf("expected redaction, got %#v", lines[0])
	}
}

func TestGroupHistoryJSONLRedactCanBeDisabled(t *testing.T) {
	dir := t.TempDir()
	p, _ := newHistoryPlatform(t, map[string]any{
		"group_history_log_dir":    dir,
		"group_history_log_redact": false,
	})
	p.handleMessage(context.Background(), groupMsg(alice, "sk-keep-this"))
	lines := readGroupHistoryJSONL(t, dir, testGroupID)
	if len(lines) != 1 || !strings.Contains(lines[0].Text, "sk-keep-this") {
		t.Fatalf("redact=false should keep text, got %#v", lines)
	}
}

func TestGroupHistoryJSONLSkipsUnauthorized(t *testing.T) {
	dir := t.TempDir()
	p, got := newHistoryPlatform(t, map[string]any{"group_history_log_dir": dir})
	ctx := context.Background()
	p.handleMessage(ctx, groupMsg(mallory, "secret from mallory"))
	p.handleMessage(ctx, groupMsg(alice, "from alice"))
	if len(*got) != 0 {
		t.Fatalf("undirected must not dispatch, got %d", len(*got))
	}
	lines := readGroupHistoryJSONL(t, dir, testGroupID)
	for _, l := range lines {
		if strings.Contains(l.Text, "mallory") || l.SenderID == strconv.FormatInt(mallory.ID, 10) {
			t.Fatalf("unauthorized user was logged: %#v", lines)
		}
	}
	if len(lines) != 1 || !strings.Contains(lines[0].Text, "from alice") {
		t.Fatalf("expected only alice, got %#v", lines)
	}
}

func TestGroupHistoryJSONLUnauthorizedWhenEnabled(t *testing.T) {
	dir := t.TempDir()
	p, _ := newHistoryPlatform(t, map[string]any{
		"group_history_log_dir":          dir,
		"group_history_log_unauthorized": true,
	})
	p.handleMessage(context.Background(), groupMsg(mallory, "mallory chatter"))
	lines := readGroupHistoryJSONL(t, dir, testGroupID)
	if len(lines) != 1 || !strings.Contains(lines[0].Text, "mallory chatter") {
		t.Fatalf("unauthorized logging enabled, got %#v", lines)
	}
}

// Two bots share one store. The same group message can arrive first at a bot
// whose allow_from rejects the sender (skipJSONL) and later at one that
// authorizes them. Exactly one JSONL line must be written, never zero, never two.
func TestGroupHistoryJSONLUnauthorizedThenAuthorizedWritesOnce(t *testing.T) {
	dir := t.TempDir()
	denied, _ := newHistoryPlatform(t, map[string]any{
		"group_history_log_dir": dir,
		"allow_from":            "8,9",
	})
	allowed, _ := newHistoryBot(t, map[string]any{"allow_from": "7,8,9"}, 43, "searchbot")
	alsoAllowed, _ := newHistoryBot(t, map[string]any{"allow_from": "7"}, 44, "thirdbot")
	ctx := context.Background()
	m := groupMsg(alice, "hello both")
	denied.handleMessage(ctx, m)
	if lines := readGroupHistoryJSONL(t, dir, testGroupID); len(lines) != 0 {
		t.Fatalf("unauthorized-first must not write yet, got %#v", lines)
	}
	allowed.handleMessage(ctx, m)
	alsoAllowed.handleMessage(ctx, m)
	lines := readGroupHistoryJSONL(t, dir, testGroupID)
	if len(lines) != 1 {
		t.Fatalf("unauthorized then authorized should write exactly one jsonl line, got %d %#v", len(lines), lines)
	}
	if lines[0].Op != "msg" || lines[0].MsgID != m.ID || !strings.Contains(lines[0].Text, "hello both") {
		t.Fatalf("line = %#v", lines[0])
	}
}

func TestGroupHistoryJSONLAuthorizedThenUnauthorizedWritesOnce(t *testing.T) {
	dir := t.TempDir()
	allowed, _ := newHistoryPlatform(t, map[string]any{
		"group_history_log_dir": dir,
		"allow_from":            "7,8,9",
	})
	denied, _ := newHistoryBot(t, map[string]any{"allow_from": "8,9"}, 43, "searchbot")
	ctx := context.Background()
	m := groupMsg(alice, "hello both")
	allowed.handleMessage(ctx, m)
	denied.handleMessage(ctx, m)
	lines := readGroupHistoryJSONL(t, dir, testGroupID)
	if len(lines) != 1 {
		t.Fatalf("authorized then unauthorized should write exactly one jsonl line, got %d %#v", len(lines), lines)
	}
	if lines[0].Op != "msg" || lines[0].MsgID != m.ID || !strings.Contains(lines[0].Text, "hello both") {
		t.Fatalf("line = %#v", lines[0])
	}
}

func TestGroupHistoryJSONLOnlyUnauthorizedBotsWriteNothing(t *testing.T) {
	dir := t.TempDir()
	a, _ := newHistoryPlatform(t, map[string]any{
		"group_history_log_dir": dir,
		"allow_from":            "8",
	})
	b, _ := newHistoryBot(t, map[string]any{"allow_from": "9"}, 43, "searchbot")
	ctx := context.Background()
	m := groupMsg(alice, "secret chatter")
	a.handleMessage(ctx, m)
	b.handleMessage(ctx, m)
	if lines := readGroupHistoryJSONL(t, dir, testGroupID); len(lines) != 0 {
		t.Fatalf("only unauthorized bots saw it, got %#v", lines)
	}
}

func TestBotReplyToUsIsHistoryOnly(t *testing.T) {
	p, got := newHistoryPlatform(t, nil)
	ctx := context.Background()
	m := groupMsg(peerBot, "following up without mentioning you")
	m.ReplyToMessage = &models.Message{From: &models.User{ID: 42, Username: "mybot"}}
	p.handleMessage(ctx, m)
	if len(*got) != 0 {
		t.Fatalf("bot reply without mention/command must not dispatch, got %d", len(*got))
	}

	p.handleMessage(ctx, groupMsg(alice, "@mybot what happened?"))
	if len(*got) != 1 {
		t.Fatalf("human mention should dispatch, got %d", len(*got))
	}
	if !strings.Contains((*got)[0].ExtraContent, "following up without mentioning you") {
		t.Fatalf("bot reply should be recorded in group history:\n%s", (*got)[0].ExtraContent)
	}
}

func TestHumanReplyToBotStillDispatches(t *testing.T) {
	p, got := newHistoryPlatform(t, nil)
	ctx := context.Background()
	m := groupMsg(alice, "yes continue")
	m.ReplyToMessage = &models.Message{From: &models.User{ID: 42, Username: "mybot"}}
	p.handleMessage(ctx, m)
	if len(*got) != 1 {
		t.Fatalf("human reply to bot should dispatch, got %d", len(*got))
	}
	if (*got)[0].Content != "yes continue" {
		t.Fatalf("content = %q", (*got)[0].Content)
	}
}

func TestGroupHistoryLogRetentionDeletesOldDays(t *testing.T) {
	dir := t.TempDir()
	chatDir := filepath.Join(dir, strconv.FormatInt(testGroupID, 10))
	if err := os.MkdirAll(chatDir, 0o700); err != nil {
		t.Fatal(err)
	}
	oldDay := time.Now().UTC().Add(-10 * 24 * time.Hour).Format("2006-01-02")
	oldPath := filepath.Join(chatDir, oldDay+".jsonl")
	if err := os.WriteFile(oldPath, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	p, _ := newHistoryPlatform(t, map[string]any{
		"group_history_log_dir":       dir,
		"group_history_log_retention": "7d",
	})
	p.groupHistory.syncLog()
	if _, err := os.Stat(oldPath); !os.IsNotExist(err) {
		t.Fatalf("old day file should be pruned, err=%v", err)
	}
}

func TestGroupHistoryLogMaxMBDeletesOldest(t *testing.T) {
	dir := t.TempDir()
	p, _ := newHistoryPlatform(t, map[string]any{"group_history_log_dir": dir})
	s := p.groupHistory
	s.mu.Lock()
	s.logRetention = 0
	s.logMaxBytes = 50
	s.mu.Unlock()
	chatDir := filepath.Join(dir, strconv.FormatInt(testGroupID, 10))
	if err := os.MkdirAll(chatDir, 0o700); err != nil {
		t.Fatal(err)
	}
	old := filepath.Join(chatDir, "2020-01-01.jsonl")
	newer := filepath.Join(chatDir, "2020-01-02.jsonl")
	payload := strings.Repeat("x", 40)
	if err := os.WriteFile(old, []byte(payload), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(newer, []byte(payload), 0o600); err != nil {
		t.Fatal(err)
	}
	s.pruneLogs()
	if _, err := os.Stat(old); !os.IsNotExist(err) {
		t.Fatal("oldest file should be deleted to fit max bytes")
	}
	if _, err := os.Stat(newer); err != nil {
		t.Fatalf("newer file should remain: %v", err)
	}
}

func TestGroupHistoryLogDropsWhenFull(t *testing.T) {
	s := newGroupHistoryStore(10)
	s.logCh = make(chan groupHistoryLogJob, 1)
	s.logCh <- groupHistoryLogJob{line: []byte("full\n")}
	s.enqueueLog(groupHistoryLogJob{line: []byte("dropped\n")})
	if s.logDrops.Load() != 1 {
		t.Fatalf("drops = %d, want 1", s.logDrops.Load())
	}
}
