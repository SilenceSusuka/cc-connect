package telegram

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/chenhg5/cc-connect/core"
	"github.com/go-telegram/bot/models"
)

func inboundRichGroupMsg(t *testing.T, from *models.User, rich string) *models.Message {
	t.Helper()
	groupMsgID++
	fromJSON, err := json.Marshal(from)
	if err != nil {
		t.Fatal(err)
	}
	raw := fmt.Sprintf(`{
		"message_id": %d,
		"date": %d,
		"chat": {"id": %d, "type": "supergroup", "title": "Group"},
		"from": %s,
		"rich_message": %s
	}`, groupMsgID, time.Now().Unix(), testGroupID, fromJSON, rich)
	var msg models.Message
	if err := json.Unmarshal([]byte(raw), &msg); err != nil {
		t.Fatalf("unmarshal rich message: %v\n%s", err, raw)
	}
	if msg.From == nil {
		t.Fatal("from was dropped")
	}
	return &msg
}

func TestInboundRichMentionOfThisBotDispatches(t *testing.T) {
	p, got := newHistoryPlatform(t, nil)
	ctx := context.Background()
	rich := `{"blocks":[{"type":"paragraph","text":[{"type":"mention","text":"@mybot","username":"mybot"}," please review"]}]}`
	p.handleMessage(ctx, inboundRichGroupMsg(t, peerBot, rich))
	if len(*got) != 1 {
		t.Fatalf("mention of this bot should dispatch, got %d", len(*got))
	}
	if (*got)[0].Content != "please review" {
		t.Fatalf("content = %q, want %q", (*got)[0].Content, "please review")
	}
}

func TestInboundRichMentionOfOtherBotIsHistoryOnly(t *testing.T) {
	p, got := newHistoryPlatform(t, nil)
	ctx := context.Background()
	rich := `{"blocks":[{"type":"paragraph","text":[{"type":"mention","text":"@otherbot","username":"otherbot"}," hello"]}]}`
	p.handleMessage(ctx, inboundRichGroupMsg(t, peerBot, rich))
	if len(*got) != 0 {
		t.Fatalf("mention of another bot must not dispatch, got %d", len(*got))
	}

	p.handleMessage(ctx, groupMsg(bob, "@mybot what?"))
	if len(*got) != 1 {
		t.Fatalf("follow-up mention should dispatch, got %d", len(*got))
	}
	if !strings.Contains((*got)[0].ExtraContent, "@otherbot hello") {
		t.Fatalf("history missing flattened rich text:\n%s", (*got)[0].ExtraContent)
	}
}

func TestInboundRichNestedListAndQuoteFlattening(t *testing.T) {
	raw := []byte(`{"blocks":[
		{"type":"paragraph","text":"intro"},
		{"type":"list","items":[
			{"label":"-","blocks":[{"type":"paragraph","text":"one"}]},
			{"blocks":[{"type":"blockquote","blocks":[{"type":"paragraph","text":"quoted"}]}]}
		]},
		{"type":"heading","text":"Title"}
	]}`)
	got := parseInboundRich(raw).Text
	want := "intro\none\nquoted\nTitle"
	if got != want {
		t.Fatalf("flattened = %q, want %q", got, want)
	}
}

func TestInboundRichCommandDispatches(t *testing.T) {
	p, got := newHistoryPlatform(t, nil)
	ctx := context.Background()
	rich := `{"blocks":[{"type":"paragraph","text":"/help@mybot status"}]}`
	p.handleMessage(ctx, inboundRichGroupMsg(t, bob, rich))
	if len(*got) != 1 {
		t.Fatalf("command in rich text should dispatch, got %d", len(*got))
	}
	if !strings.Contains((*got)[0].Content, "status") {
		t.Fatalf("content = %q, want to keep command args", (*got)[0].Content)
	}
}

func TestInboundRichMalformedAndUnknownBlocksDoNotPanic(t *testing.T) {
	cases := []string{
		``,
		`null`,
		`{`,
		`[]`,
		`1`,
		`"plain"`,
		`{"blocks": null}`,
		`{"blocks": [1, "x", null, {"type": 3}]}`,
		`{"blocks":[{"type":"unknown_future","children":[{"text":"kept"}],"url":"http://x","file_id":"abc"}]}`,
		`{"blocks":[{"type":"paragraph","text":[{"type":"unknown_inline","text":"link","url":"http://x"}," ok"]}]}`,
		`{"blocks":[{"items":{"not":"array"},"blocks":{"also":"object"}}]}`,
	}
	for _, raw := range cases {
		func() {
			defer func() {
				if rec := recover(); rec != nil {
					t.Fatalf("parseInboundRich(%q) panicked: %v", raw, rec)
				}
			}()
			_ = parseInboundRich([]byte(raw))
		}()
		func() {
			defer func() {
				if rec := recover(); rec != nil {
					t.Fatalf("hydrateInboundRichMessage panicked on %q: %v", raw, rec)
				}
			}()
			msg := &models.Message{Chat: models.Chat{ID: 1, Type: models.ChatTypeGroup}}
			hydrateInboundRichMessage(msg)
			p := &Platform{selfUser: &models.User{ID: 42, Username: "mybot"}}
			_ = p.isDirectedAtBot(msg)
			_ = groupHistoryText(msg)
		}()
	}
}

func TestInboundRichLeavesPlainTextUnchanged(t *testing.T) {
	msg := groupMsg(alice, "@mybot hello")
	origText := msg.Text
	origEntities := append([]models.MessageEntity(nil), msg.Entities...)
	hydrateInboundRichMessage(msg)
	if msg.Text != origText {
		t.Fatalf("text mutated: %q → %q", origText, msg.Text)
	}
	if len(msg.Entities) != len(origEntities) {
		t.Fatalf("entities mutated: %#v → %#v", origEntities, msg.Entities)
	}

	p, got := newHistoryPlatform(t, nil)
	p.handleMessage(context.Background(), groupMsg(alice, "plain chatter"))
	if len(*got) != 0 {
		t.Fatalf("plain undirected text should stay history-only, got %d", len(*got))
	}
	p.handleMessage(context.Background(), groupMsg(bob, "@mybot ping"))
	if len(*got) != 1 || (*got)[0].Content != "ping" {
		t.Fatalf("plain mention should still dispatch, got %#v", *got)
	}
}

func TestInboundRichBotReplyWithoutMentionIsHistoryOnly(t *testing.T) {
	p, got := newHistoryPlatform(t, nil)
	ctx := context.Background()
	msg := inboundRichGroupMsg(t, peerBot, `{"blocks":[{"type":"paragraph","text":"following up"}]}`)
	msg.ReplyToMessage = &models.Message{From: &models.User{ID: 42, Username: "mybot"}}
	p.handleMessage(ctx, msg)
	if len(*got) != 0 {
		t.Fatalf("bot rich reply without mention/command must not dispatch, got %d", len(*got))
	}

	p.handleMessage(ctx, groupMsg(alice, "@mybot what happened?"))
	if len(*got) != 1 {
		t.Fatalf("human mention should dispatch, got %d", len(*got))
	}
	if !strings.Contains((*got)[0].ExtraContent, "following up") {
		t.Fatalf("bot rich reply should be recorded in group history:\n%s", (*got)[0].ExtraContent)
	}
}

func TestInboundRichTextMentionByUserIDIsDirected(t *testing.T) {
	p := &Platform{token: "token", selfUser: &models.User{ID: 42, Username: "mybot"}}
	rich := `{"blocks":[{"type":"paragraph","text":[{"type":"text_mention","text":"bot","user":{"id":42}}," hi"]}]}`
	msg := inboundRichGroupMsg(t, peerBot, rich)
	hydrateInboundRichMessage(msg)
	if !p.isDirectedAtBot(msg) {
		t.Fatal("text_mention of this bot id should be directed")
	}
	if msg.Text != "bot hi" {
		t.Fatalf("text = %q, want %q", msg.Text, "bot hi")
	}
}

func TestInboundRichMentionUsernameWithoutAtSign(t *testing.T) {
	p := &Platform{token: "token", selfUser: &models.User{ID: 42, Username: "mybot"}}
	rich := `{"blocks":[{"type":"paragraph","text":[{"type":"mention","text":"mybot","username":"mybot"}," ping"]}]}`
	msg := inboundRichGroupMsg(t, alice, rich)
	if !p.isDirectedAtBot(msg) {
		t.Fatal("mention username without @ should still target this bot")
	}
}

func TestParseInboundRichFlattensTableAndLinkText(t *testing.T) {
	raw := []byte(`{"blocks":[
		{"type":"table","cells":[[{"text":"A"},{"text":"B"}],[{"text":{"type":"url","text":"click","url":"http://hidden"}},{"text":"2"}]]},
		{"type":"unknown","children":[{"type":"paragraph","text":"nested"}]}
	]}`)
	got := parseInboundRich(raw).Text
	if !strings.Contains(got, "A | B") || !strings.Contains(got, "click | 2") {
		t.Fatalf("table flatten = %q", got)
	}
	if strings.Contains(got, "http://hidden") {
		t.Fatalf("link url leaked into text: %q", got)
	}
	if !strings.Contains(got, "nested") {
		t.Fatalf("unknown children not recursed: %q", got)
	}
}

func TestProcessUpdateEditedRichMessageDoesNotDispatch(t *testing.T) {
	handled := make(chan *core.Message, 1)
	p := &Platform{token: "token", httpClient: &http.Client{}}
	p.handler = func(_ core.Platform, msg *core.Message) { handled <- msg }
	p.selfUser = &models.User{ID: 42, Username: "mybot"}
	p.bot = newStubTelegramBot()

	msg := inboundRichGroupMsg(t, alice, `{"blocks":[{"type":"paragraph","text":[{"type":"mention","text":"@mybot","username":"mybot"}," edited"]}]}`)
	p.processUpdate(context.Background(), &models.Update{EditedMessage: msg})
	select {
	case got := <-handled:
		t.Fatalf("edited_message started a turn: %+v", got)
	default:
	}
	if msg.Text != "@mybot edited" {
		t.Fatalf("edited rich_message was not hydrated, text=%q", msg.Text)
	}
}

func TestNormalizeTelegramReplyBatchKeepsEditedRichMessageDecodable(t *testing.T) {
	raw := []byte(`{"ok":true,"result":[{"update_id":47,"edited_message":{"message_id":12,"date":1,"chat":{"id":-42,"type":"group"},"from":{"id":2,"is_bot":false,"first_name":"User"},"rich_message":{"blocks":[{"text":"edited rich"}]}}}]}`)
	update := decodeNormalizedUpdate(t, raw)
	if update.EditedMessage == nil || update.EditedMessage.RichMessage == nil {
		t.Fatal("edited rich message was lost")
	}
}

func TestIsDirectedAtBotRichParagraphMention(t *testing.T) {
	p := &Platform{token: "token", selfUser: &models.User{ID: 42, Username: "mybot"}}
	self := inboundRichGroupMsg(t, peerBot, `{"blocks":[{"type":"paragraph","text":[{"type":"mention","text":"@mybot","username":"mybot"}," x"]}]}`)
	other := inboundRichGroupMsg(t, peerBot, `{"blocks":[{"type":"paragraph","text":[{"type":"mention","text":"@otherbot","username":"otherbot"}," x"]}]}`)
	if !p.isDirectedAtBot(self) {
		t.Fatal("rich mention of this bot should be directed")
	}
	if p.isDirectedAtBot(other) {
		t.Fatal("rich mention of another bot should not be directed")
	}
}
