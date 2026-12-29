package telegram

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

type groupHistoryLogJob struct {
	dir  string
	path string
	line []byte
	sync chan struct{}
}

type groupHistoryLogFile struct {
	path string
	day  time.Time
	size int64
}

const groupHistorySecretKey = `(?:password|passwd|token|secret|api[_-]?key|access[_-]?key|private[_-]?key|authorization)`

var (
	reGroupHistoryBotToken           = regexp.MustCompile(`\d{8,10}:[A-Za-z0-9_-]{35}`)
	reGroupHistoryAPIKey             = regexp.MustCompile(`\b(?:sk-[A-Za-z0-9_-]+|ghp_[A-Za-z0-9]+|github_pat_[A-Za-z0-9_]+|hf_[A-Za-z0-9]+|xox[bpas]-[A-Za-z0-9-]+)`)
	reGroupHistoryBearer             = regexp.MustCompile(`(?i)\bBearer\s+[A-Za-z0-9._\-+=/]+`)
	reGroupHistoryPEM                = regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----`)
	reGroupHistoryJSONSecret         = regexp.MustCompile(`(?i)("(?:password|passwd|token|secret|api[_-]?key|access[_-]?key|private[_-]?key|authorization)"\s*:\s*)"(?:\\.|[^"\\])*"`)
	reGroupHistoryQuotedSecretDouble = regexp.MustCompile(`(?i)(\b` + groupHistorySecretKey + `\s*[=:]\s*")(?:\\.|[^"\\])*"`)
	reGroupHistoryQuotedSecretSingle = regexp.MustCompile(`(?i)(\b` + groupHistorySecretKey + `\s*[=:]\s*')(?:\\.|[^'\\])*'`)
	reGroupHistorySecret             = regexp.MustCompile(`(?i)(\b(?:password|passwd|token|key|secret|api[_-]?key|access[_-]?key|private[_-]?key|authorization)\s*[=:]\s*)[^\s&"'<>]+`)
	reGroupHistoryUserinfo           = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://)([^/@\s]+@)`)
)

func redactGroupHistoryText(s string) string {
	if s == "" {
		return s
	}
	s = reGroupHistoryPEM.ReplaceAllString(s, "[REDACTED]")
	s = reGroupHistoryBotToken.ReplaceAllString(s, "[REDACTED]")
	s = reGroupHistoryAPIKey.ReplaceAllString(s, "[REDACTED]")
	s = reGroupHistoryBearer.ReplaceAllString(s, "Bearer [REDACTED]")
	s = reGroupHistoryJSONSecret.ReplaceAllString(s, `${1}"[REDACTED]"`)
	s = reGroupHistoryQuotedSecretDouble.ReplaceAllString(s, `${1}[REDACTED]"`)
	s = reGroupHistoryQuotedSecretSingle.ReplaceAllString(s, `${1}[REDACTED]'`)
	s = reGroupHistorySecret.ReplaceAllString(s, "${1}[REDACTED]")
	s = reGroupHistoryUserinfo.ReplaceAllString(s, "${1}[REDACTED]@")
	return s
}

func (s *groupHistoryStore) startLogWriter() {
	if s.logCh != nil {
		return
	}
	s.logCh = make(chan groupHistoryLogJob, groupHistoryLogQueueSize)
	s.logStop = make(chan struct{})
	s.logWG.Add(1)
	go s.logWriterLoop()
}

func (s *groupHistoryStore) logWriterLoop() {
	defer s.logWG.Done()
	s.pruneLogs()
	ticker := time.NewTicker(24 * time.Hour)
	defer ticker.Stop()
	for {
		select {
		case job := <-s.logCh:
			s.handleLogJob(job)
		case <-ticker.C:
			s.pruneLogs()
		case <-s.logStop:
			s.drainLogCh()
			return
		}
	}
}

func (s *groupHistoryStore) drainLogCh() {
	for {
		select {
		case job := <-s.logCh:
			s.handleLogJob(job)
		default:
			return
		}
	}
}

func (s *groupHistoryStore) handleLogJob(job groupHistoryLogJob) {
	if job.sync != nil {
		close(job.sync)
		return
	}
	s.writeLogLine(job)
}

func (s *groupHistoryStore) enqueueLog(job groupHistoryLogJob) {
	if s == nil || s.logCh == nil {
		return
	}
	select {
	case s.logCh <- job:
	default:
		n := s.logDrops.Add(1)
		now := time.Now().UnixNano()
		last := s.logDropWarnAt.Load()
		if now-last >= int64(time.Minute) && s.logDropWarnAt.CompareAndSwap(last, now) {
			slog.Warn("telegram: group history log queue full, dropping lines", "dropped", n)
		}
	}
}

func (s *groupHistoryStore) syncLog() {
	if s == nil || s.logCh == nil {
		return
	}
	done := make(chan struct{})
	job := groupHistoryLogJob{sync: done}
	select {
	case s.logCh <- job:
		select {
		case <-done:
		case <-time.After(5 * time.Second):
		}
	case <-time.After(5 * time.Second):
	}
}

func (s *groupHistoryStore) writeHistoryLog(dir string, chats map[string]struct{}, op string, e groupHistoryEntry, text string) {
	if s == nil || dir == "" {
		return
	}
	chatID := strconv.FormatInt(e.chatID, 10)
	if len(chats) > 0 {
		if _, ok := chats[chatID]; !ok {
			return
		}
	}
	redact := s.logRedact
	rec := groupHistoryLogLine{
		TS:       time.Now().UTC().Format(time.RFC3339),
		Op:       op,
		ChatID:   chatID,
		ThreadID: e.threadID,
		MsgID:    e.msgID,
	}
	if op != "delete" {
		rec.SenderName = e.senderName
		if e.senderID != 0 {
			rec.SenderID = strconv.FormatInt(e.senderID, 10)
		}
		rec.IsBot = e.senderBot
		rec.Text = text
		if redact {
			rec.SenderName = redactGroupHistoryText(rec.SenderName)
			rec.Text = redactGroupHistoryText(rec.Text)
		}
	}
	line, err := json.Marshal(rec)
	if err != nil {
		slog.Warn("telegram: marshal group history log", "error", err)
		return
	}
	line = append(line, '\n')
	day := time.Now().UTC().Format("2006-01-02")
	chatDir := filepath.Join(dir, chatID)
	path := filepath.Join(chatDir, day+".jsonl")
	s.enqueueLog(groupHistoryLogJob{dir: dir, path: path, line: line})
}

func (s *groupHistoryStore) writeLogLine(job groupHistoryLogJob) {
	if len(job.line) == 0 || job.path == "" {
		return
	}
	chatDir := filepath.Dir(job.path)
	if err := os.MkdirAll(chatDir, groupHistoryLogDirPerm); err != nil {
		slog.Warn("telegram: create group history log dir", "dir", chatDir, "error", err)
		return
	}
	if job.dir != "" {
		if err := os.Chmod(job.dir, groupHistoryLogDirPerm); err != nil {
			slog.Debug("telegram: chmod group history log dir", "dir", job.dir, "error", err)
		}
	}
	if err := os.Chmod(chatDir, groupHistoryLogDirPerm); err != nil {
		slog.Debug("telegram: chmod group history log chat dir", "dir", chatDir, "error", err)
	}
	f, err := os.OpenFile(job.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, groupHistoryLogFilePerm)
	if err != nil {
		slog.Warn("telegram: open group history log", "path", job.path, "error", err)
		return
	}
	_, writeErr := f.Write(job.line)
	if closeErr := f.Close(); closeErr != nil && writeErr == nil {
		writeErr = closeErr
	}
	if writeErr != nil {
		slog.Warn("telegram: write group history log", "path", job.path, "error", writeErr)
	}
}

func (s *groupHistoryStore) pruneLogs() {
	if s == nil {
		return
	}
	s.mu.Lock()
	dir := s.logDir
	retention := s.logRetention
	maxBytes := s.logMaxBytes
	s.mu.Unlock()
	if dir == "" {
		return
	}
	files, err := listGroupHistoryLogFiles(dir)
	if err != nil {
		slog.Debug("telegram: list group history log files", "dir", dir, "error", err)
		return
	}
	if retention > 0 {
		cutoff := time.Now().UTC().Add(-retention).Truncate(24 * time.Hour)
		kept := files[:0]
		for _, f := range files {
			if !f.day.IsZero() && f.day.Before(cutoff) {
				if err := os.Remove(f.path); err != nil && !os.IsNotExist(err) {
					slog.Warn("telegram: prune group history log", "path", f.path, "error", err)
				}
				continue
			}
			kept = append(kept, f)
		}
		files = kept
	}
	if maxBytes <= 0 {
		return
	}
	var total int64
	for _, f := range files {
		total += f.size
	}
	if total <= maxBytes {
		return
	}
	sort.Slice(files, func(i, j int) bool {
		if !files[i].day.Equal(files[j].day) {
			if files[i].day.IsZero() {
				return true
			}
			if files[j].day.IsZero() {
				return false
			}
			return files[i].day.Before(files[j].day)
		}
		return files[i].path < files[j].path
	})
	for _, f := range files {
		if total <= maxBytes {
			break
		}
		if err := os.Remove(f.path); err != nil && !os.IsNotExist(err) {
			slog.Warn("telegram: prune group history log by size", "path", f.path, "error", err)
			continue
		}
		total -= f.size
	}
}

func listGroupHistoryLogFiles(dir string) ([]groupHistoryLogFile, error) {
	var files []groupHistoryLogFile
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return err
		}
		if d.IsDir() {
			return nil
		}
		if !strings.HasSuffix(d.Name(), ".jsonl") {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return nil
		}
		day, _ := time.Parse("2006-01-02", strings.TrimSuffix(d.Name(), ".jsonl"))
		files = append(files, groupHistoryLogFile{path: path, day: day, size: info.Size()})
		return nil
	})
	return files, err
}

func parseDurationWithDays(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	if s == "" || s == "0" {
		return 0, nil
	}
	if strings.HasSuffix(s, "d") || strings.HasSuffix(s, "D") {
		days, err := strconv.Atoi(strings.TrimSpace(s[:len(s)-1]))
		if err != nil || days < 0 {
			return 0, fmt.Errorf("invalid duration %q", s)
		}
		return time.Duration(days) * 24 * time.Hour, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return 0, err
	}
	if d < 0 {
		return 0, fmt.Errorf("invalid duration %q", s)
	}
	return d, nil
}

func parseBoolOption(opts map[string]any, key string, def bool) (bool, error) {
	raw, ok := opts[key]
	if !ok || raw == nil {
		return def, nil
	}
	b, ok := raw.(bool)
	if !ok {
		return false, fmt.Errorf("telegram: %s must be a boolean", key)
	}
	return b, nil
}

func parseLogRetentionOption(opts map[string]any) (time.Duration, error) {
	raw, ok := opts["group_history_log_retention"]
	if !ok || raw == nil {
		return defaultGroupHistoryLogRetention, nil
	}
	s, ok := raw.(string)
	if !ok {
		return 0, fmt.Errorf("telegram: group_history_log_retention must be a string")
	}
	d, err := parseDurationWithDays(s)
	if err != nil {
		return 0, fmt.Errorf("telegram: group_history_log_retention: %w", err)
	}
	return d, nil
}

func parseLogMaxBytesOption(opts map[string]any) (int64, error) {
	raw, ok := opts["group_history_log_max_mb"]
	if !ok || raw == nil {
		return int64(defaultGroupHistoryLogMaxMB) << 20, nil
	}
	var n int64
	switch v := raw.(type) {
	case int:
		n = int64(v)
	case int64:
		n = v
	case float64:
		if v != float64(int64(v)) {
			return 0, fmt.Errorf("telegram: group_history_log_max_mb must be an integer")
		}
		n = int64(v)
	default:
		return 0, fmt.Errorf("telegram: group_history_log_max_mb must be an integer")
	}
	if n < 0 || n > 1<<20 {
		return 0, fmt.Errorf("telegram: group_history_log_max_mb must be between 0 and %d", 1<<20)
	}
	return n << 20, nil
}
