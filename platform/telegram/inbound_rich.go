package telegram

import (
	"bytes"
	"encoding/json"
	"strconv"
	"strings"
	"unicode/utf16"

	"github.com/go-telegram/bot/models"
)

const (
	maxInboundRichDepth = 48
	maxInboundRichNodes = 8192
)

type inboundMention struct {
	username string
	userID   int64
	text     string
}

type inboundRich struct {
	Text     string
	Mentions []inboundMention
	Entities []models.MessageEntity
}

func (c inboundRich) directedAt(self *models.User) bool {
	if self == nil {
		return false
	}
	for _, m := range c.Mentions {
		if mentionTargetsBot(m.username, self.Username) || mentionTargetsBot(m.text, self.Username) {
			return true
		}
		if m.userID != 0 && m.userID == self.ID {
			return true
		}
	}
	return false
}

// hydrateInboundRichMessage copies flattened rich_message content onto msg when
// Telegram omitted text/entities (Bot API 10.x sendRichMessage). Plain
// text/caption messages are left unchanged.
func hydrateInboundRichMessage(msg *models.Message) {
	if msg == nil || msg.Text != "" {
		return
	}
	raw := inboundRichRaw(msg)
	if len(raw) == 0 {
		return
	}
	parsed := parseInboundRich(raw)
	if parsed.Text == "" && len(parsed.Entities) == 0 {
		return
	}
	msg.Text = parsed.Text
	if len(msg.Entities) == 0 {
		msg.Entities = parsed.Entities
	}
}

func inboundRichPlainText(msg *models.Message) string {
	if msg == nil {
		return ""
	}
	if msg.Text != "" {
		return msg.Text
	}
	return parseInboundRich(inboundRichRaw(msg)).Text
}

func inboundRichDirectedAt(msg *models.Message, self *models.User) bool {
	if msg == nil || self == nil {
		return false
	}
	return parseInboundRich(inboundRichRaw(msg)).directedAt(self)
}

func inboundRichRaw(msg *models.Message) json.RawMessage {
	if msg == nil || msg.RichMessage == nil {
		return nil
	}
	raw, err := json.Marshal(msg.RichMessage)
	if err != nil {
		return nil
	}
	return raw
}

func parseInboundRich(raw []byte) (out inboundRich) {
	defer func() {
		if recover() != nil {
			out = inboundRich{}
		}
	}()
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || bytes.Equal(raw, []byte("null")) {
		return inboundRich{}
	}
	var value any
	if err := json.Unmarshal(raw, &value); err != nil {
		return inboundRich{}
	}
	p := inboundRichParser{remaining: maxInboundRichNodes}
	text := p.root(value)
	var mentions []inboundMention
	collectInboundMentions(value, 0, maxInboundRichNodes, &mentions)
	return inboundRich{
		Text:     text,
		Mentions: mentions,
		Entities: synthesizeInboundEntities(text, mentions),
	}
}

type inboundRichParser struct {
	remaining int
}

func (p *inboundRichParser) root(value any) string {
	if obj := asRichObject(value); obj != nil {
		if blocks, ok := obj["blocks"]; ok {
			return p.sequence(blocks, "\n", 0)
		}
	}
	return p.flatten(value, 0)
}

func (p *inboundRichParser) flatten(value any, depth int) string {
	if value == nil || depth >= maxInboundRichDepth || p.remaining <= 0 {
		return ""
	}
	p.remaining--
	switch v := value.(type) {
	case string:
		return v
	case []any:
		return p.sequence(v, "", depth)
	case map[string]any:
		return p.object(v, depth)
	default:
		return ""
	}
}

func (p *inboundRichParser) sequence(value any, sep string, depth int) string {
	items, ok := value.([]any)
	if !ok {
		return p.flatten(value, depth+1)
	}
	var b strings.Builder
	for _, item := range items {
		if p.remaining <= 0 {
			break
		}
		s := p.flatten(item, depth+1)
		if s == "" {
			continue
		}
		if b.Len() > 0 && sep != "" {
			b.WriteString(sep)
		}
		b.WriteString(s)
	}
	return b.String()
}

func (p *inboundRichParser) object(v map[string]any, depth int) string {
	kind, _ := v["type"].(string)
	switch kind {
	case "mention", "text_mention":
		return mentionVisibleText(v)
	case "anchor", "divider":
		return ""
	case "list":
		return p.sequence(v["items"], "\n", depth)
	case "table":
		return p.table(v["cells"], depth)
	case "blockquote", "expandable_blockquote", "quote", "pullquote":
		if s := p.sequence(v["blocks"], "\n", depth); s != "" {
			return s
		}
		return p.flatten(v["text"], depth+1)
	case "pre":
		return p.flatten(v["text"], depth+1)
	}
	if s := p.flatten(v["text"], depth+1); s != "" {
		return s
	}
	for _, key := range []string{"children", "items", "blocks"} {
		if s := p.sequence(v[key], "\n", depth); s != "" {
			return s
		}
	}
	return p.flatten(v["caption"], depth+1)
}

func (p *inboundRichParser) table(cells any, depth int) string {
	rows, _ := cells.([]any)
	var lines []string
	for _, row := range rows {
		if p.remaining <= 0 {
			break
		}
		p.remaining--
		cols, _ := row.([]any)
		parts := make([]string, 0, len(cols))
		for _, cell := range cols {
			if p.remaining <= 0 {
				break
			}
			p.remaining--
			if obj := asRichObject(cell); obj != nil {
				parts = append(parts, p.flatten(obj["text"], depth+1))
			} else {
				parts = append(parts, p.flatten(cell, depth+1))
			}
		}
		lines = append(lines, strings.Join(parts, " | "))
	}
	return strings.Join(lines, "\n")
}

func collectInboundMentions(value any, depth, remaining int, out *[]inboundMention) int {
	if remaining <= 0 || depth >= maxInboundRichDepth || value == nil {
		return remaining
	}
	remaining--
	switch v := value.(type) {
	case []any:
		for _, item := range v {
			remaining = collectInboundMentions(item, depth+1, remaining, out)
		}
	case map[string]any:
		kind, _ := v["type"].(string)
		if kind == "mention" || kind == "text_mention" {
			*out = append(*out, parseInboundMention(v))
		}
		for _, child := range v {
			remaining = collectInboundMentions(child, depth+1, remaining, out)
		}
	}
	return remaining
}

func parseInboundMention(v map[string]any) inboundMention {
	m := inboundMention{
		username: strings.TrimSpace(stringAll(v["username"])),
		userID:   richUserID(v["user"]),
		text:     mentionVisibleText(v),
	}
	if m.userID == 0 {
		m.userID = richUserID(v["user_id"])
	}
	return m
}

func mentionVisibleText(v map[string]any) string {
	if s := richVisibleText(v["text"]); s != "" {
		return s
	}
	username := strings.TrimSpace(stringAll(v["username"]))
	if username == "" {
		return ""
	}
	if strings.HasPrefix(username, "@") {
		return username
	}
	return "@" + username
}

func richVisibleText(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case []any:
		var b strings.Builder
		for _, item := range t {
			b.WriteString(richVisibleText(item))
		}
		return b.String()
	case map[string]any:
		if s := richVisibleText(t["text"]); s != "" {
			return s
		}
		return mentionVisibleText(t)
	default:
		return ""
	}
}

func richUserID(v any) int64 {
	switch id := v.(type) {
	case float64:
		return int64(id)
	case int64:
		return id
	case int:
		return int64(id)
	case json.Number:
		n, _ := id.Int64()
		return n
	case string:
		n, _ := strconv.ParseInt(id, 10, 64)
		return n
	case map[string]any:
		return richUserID(id["id"])
	default:
		return 0
	}
}

func stringAll(v any) string {
	s, _ := v.(string)
	return s
}

func asRichObject(v any) map[string]any {
	obj, _ := v.(map[string]any)
	return obj
}

func synthesizeInboundEntities(text string, mentions []inboundMention) []models.MessageEntity {
	var ents []models.MessageEntity
	if cmd, ok := leadingBotCommand(text); ok {
		ents = append(ents, models.MessageEntity{
			Type:   models.MessageEntityTypeBotCommand,
			Offset: 0,
			Length: utf16Len(cmd),
		})
	}
	from := 0
	for _, m := range mentions {
		needle := m.text
		if needle == "" {
			continue
		}
		idx := strings.Index(text[from:], needle)
		if idx < 0 {
			continue
		}
		abs := from + idx
		offset := utf16Len(text[:abs])
		length := utf16Len(needle)
		ent := models.MessageEntity{Offset: offset, Length: length}
		if m.userID != 0 {
			ent.Type = models.MessageEntityTypeTextMention
			ent.User = &models.User{ID: m.userID}
		} else {
			ent.Type = models.MessageEntityTypeMention
		}
		ents = append(ents, ent)
		from = abs + len(needle)
	}
	return ents
}

func leadingBotCommand(text string) (string, bool) {
	if !strings.HasPrefix(text, "/") {
		return "", false
	}
	end := strings.IndexAny(text, " \t\n")
	if end < 0 {
		end = len(text)
	}
	cmd := text[:end]
	if cmd == "/" {
		return "", false
	}
	return cmd, true
}

func utf16Len(s string) int {
	return len(utf16.Encode([]rune(s)))
}

func mentionTargetsBot(mention, botName string) bool {
	mention = strings.TrimPrefix(strings.TrimSpace(mention), "@")
	botName = strings.TrimPrefix(strings.TrimSpace(botName), "@")
	return botName != "" && strings.EqualFold(mention, botName)
}
