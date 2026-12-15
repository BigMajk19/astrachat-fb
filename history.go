// The older history of secure (end-to-end encrypted) Messenger chats.
//
// A linked device gets only what is written after it was linked. Messenger keeps the earlier messages in an encrypted
// backup on Facebook's servers, opened with the owner's chat-backup PIN (as Messenger's own apps and the Meta bridge
// do). With the PIN the helper enrolls an archive device once; its keys stay in the encrypted secure.db, next to the
// linked device's. The PIN itself is used for that one request and is never kept, logged or sent anywhere else.
//
// Requests:  {"id":"8","cmd":"historyStatus"}            -> {"state":"none"|"locked"|"ready"|"unknown"}
//
//	{"id":"9","cmd":"historyUnlock","pin":"123456"}   -> {"state":"ready"}
//	  errors: BAD_PIN (with "attemptsLeft" when Messenger says), PIN_LIMIT, NO_BACKUP, SECURE_NOT_READY, BUSY,
//	          ENROLL_FAILED, NO_NETWORK, HISTORY_FAILED
//
// Events:    {"event":"historyState","state":"..."}
//
//	{"event":"archive","thread":"...","isGroup":false,"messages":[...]}   (older messages of a conversation)
package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"time"

	"go.mau.fi/whatsmeow"
	"go.mau.fi/whatsmeow/proto/waArmadilloBackupMessage"
	"go.mau.fi/whatsmeow/proto/waConsumerApplication"
	"go.mau.fi/whatsmeow/proto/waMsgApplication"
	waTypes "go.mau.fi/whatsmeow/types"
	"go.mau.fi/whatsmeow/types/events"
	"google.golang.org/protobuf/proto"

	"go.mau.fi/mautrix-meta/pkg/messagix/httpclient"
	"go.mau.fi/mautrix-meta/pkg/messagix/securehistory"
	"go.mau.fi/mautrix-meta/pkg/messagix/table"
)

const (
	archivePage     = 50   // messages asked for per page
	archivePerStart = 4    // pages of one conversation per start of the helper
	archiveMax      = 2000 // messages of one conversation fetched at most, over all starts
)

const (
	historyNone    = "none"    // no backup with a PIN on this account
	historyLocked  = "locked"  // a backup exists; the owner has not given its PIN here
	historyReady   = "ready"   // unlocked: the older messages come
	historyUnknown = "unknown" // not asked yet, or Facebook did not answer
)

// historyStore opens the helper's own tables in the encrypted secure.db (the same key as the linked device's).
func (h *helper) historyStore() (*sql.DB, error) {
	h.histLock.Lock()
	defer h.histLock.Unlock()
	if h.histDB != nil {
		return h.histDB, nil
	}
	if h.dsn == "" {
		return nil, errors.New("not started")
	}
	db, err := sql.Open("sqlite3", h.dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	ctx, cancel := context.WithTimeout(h.ctx, 20*time.Second)
	defer cancel()
	_, err = db.ExecContext(ctx, `
		CREATE TABLE IF NOT EXISTS astrachat_history (id INTEGER PRIMARY KEY CHECK (id = 1), device BLOB NOT NULL);
		CREATE TABLE IF NOT EXISTS astrachat_history_thread (
			thread TEXT PRIMARY KEY, before INTEGER NOT NULL, fetched INTEGER NOT NULL, done INTEGER NOT NULL);`)
	if err != nil {
		_ = db.Close()
		return nil, err
	}
	h.histDB = db
	return db, nil
}

// historyDevice is the enrolled archive device, nil while the backup is locked.
func (h *helper) historyDevice() *securehistory.Device {
	h.histLock.Lock()
	device := h.histDevice
	h.histLock.Unlock()
	if device != nil {
		return device
	}
	db, err := h.historyStore()
	if err != nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(h.ctx, 20*time.Second)
	defer cancel()
	var raw []byte
	if db.QueryRowContext(ctx, `SELECT device FROM astrachat_history WHERE id = 1`).Scan(&raw) != nil {
		return nil
	}
	var stored securehistory.Device
	if json.Unmarshal(raw, &stored) != nil || stored.ID == "" {
		return nil
	}
	h.histLock.Lock()
	defer h.histLock.Unlock()
	if h.histDevice == nil {
		h.histDevice = &stored
	}
	return h.histDevice
}

func (h *helper) saveHistoryDevice(device *securehistory.Device) error {
	db, err := h.historyStore()
	if err != nil {
		return err
	}
	raw, err := json.Marshal(device)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(h.ctx, 20*time.Second)
	defer cancel()
	if _, err = db.ExecContext(ctx, `INSERT INTO astrachat_history (id, device) VALUES (1, ?)
		ON CONFLICT (id) DO UPDATE SET device = excluded.device`, raw); err != nil {
		return err
	}
	h.histLock.Lock()
	h.histDevice = device
	h.histLock.Unlock()
	return nil
}

// forgetHistory removes the archive device and the progress with the rest of the account (signing out).
func (h *helper) forgetHistory() {
	if db, err := h.historyStore(); err == nil {
		ctx, cancel := context.WithTimeout(h.ctx, 20*time.Second)
		_, _ = db.ExecContext(ctx, `DELETE FROM astrachat_history; DELETE FROM astrachat_history_thread;`)
		cancel()
	}
	h.histLock.Lock()
	h.histDevice = nil
	h.histState = ""
	h.histLock.Unlock()
}

func (h *helper) announceHistory(state string) {
	h.histLock.Lock()
	changed := h.histState != state
	h.histState = state
	h.histLock.Unlock()
	if changed {
		h.event("historyState", map[string]any{"state": state})
	}
}

// historyCheck tells AstraChat whether there is older history to unlock, once the secure chats are connected.
func (h *helper) historyCheck() {
	h.diag("history: checking")
	if h.historyDevice() != nil {
		h.diag("history: device stored")
		h.announceHistory(historyReady)
		h.requestBackfill()
		return
	}
	if h.client == nil {
		return
	}
	// A failed check (Messenger busy, no network) is tried again a few times before giving up until the next start.
	for attempt, wait := range []time.Duration{0, time.Minute, 5 * time.Minute, 20 * time.Minute} {
		if wait > 0 {
			select {
			case <-h.ctx.Done():
				return
			case <-time.After(wait):
			}
		}
		ctx, cancel := context.WithTimeout(h.ctx, 45*time.Second)
		_, err := h.client.GetSecureHistoryClient().GetBackup(ctx)
		cancel()
		switch {
		case errors.Is(err, securehistory.ErrNoPINBackup):
			h.noteHistory(historyNone, "", attempt)
			h.announceHistory(historyNone)
			return
		case err != nil:
			h.noteHistory(historyUnknown, err.Error(), attempt)
			h.announceHistory(historyUnknown)
		default:
			h.noteHistory(historyLocked, "", attempt)
			h.announceHistory(historyLocked)
			return
		}
	}
}

// noteHistory leaves the outcome of the backup check next to the store, for support: the state and, after a failure,
// the library's error with long numbers cut out. Never a PIN, a name, a message or a cookie.
func (h *helper) noteHistory(state, reason string, attempt int) {
	h.diag(fmt.Sprintf("history attempt=%d state=%s %s", attempt, state, reason))
}

// diag appends one line about the connection's steps to diag.txt next to the store (kept short), for support: step
// names and library errors with long numbers cut out. Never a PIN, a name, a message, an id or a cookie.
func (h *helper) diag(line string) {
	if h.dataDir == "" {
		return
	}
	line = longNumber.ReplaceAllString(line, "#")
	if len(line) > 300 {
		line = line[:300]
	}
	path := filepath.Join(h.dataDir, "diag.txt")
	h.diagLock.Lock()
	defer h.diagLock.Unlock()
	if info, err := os.Stat(path); err == nil && info.Size() > 64<<10 {
		_ = os.Remove(path)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = fmt.Fprintf(f, "%s %s\n", time.Now().UTC().Format(time.RFC3339), line)
}

var longNumber = regexp.MustCompile(`[0-9]{6,}`)

func (h *helper) historyStatus(req request) {
	if h.client == nil {
		h.fail(req.ID, "NOT_LOGGED_IN")
		return
	}
	h.histLock.Lock()
	state := h.histState
	h.histLock.Unlock()
	if state == "" {
		state = historyUnknown
	}
	h.reply(req.ID, map[string]any{"state": state})
}

// validPIN: Messenger's backup PIN is digits (six in its apps); nothing else is sent.
func validPIN(pin string) bool {
	if len(pin) < 4 || len(pin) > 12 {
		return false
	}
	for _, c := range pin {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

func (h *helper) historyUnlock(req request) {
	if h.client == nil {
		h.fail(req.ID, "NOT_LOGGED_IN")
		return
	}
	if !validPIN(req.PIN) {
		h.fail(req.ID, "BAD_REQUEST")
		return
	}
	if h.historyDevice() != nil {
		h.reply(req.ID, map[string]any{"state": historyReady})
		return
	}
	cli := h.secureClient()
	if cli == nil || cli.Store == nil || cli.Store.IdentityKey == nil {
		h.fail(req.ID, "SECURE_NOT_READY")
		return
	}
	if !h.unlocking.CompareAndSwap(false, true) {
		h.fail(req.ID, "BUSY")
		return
	}
	defer h.unlocking.Store(false)

	pin := req.PIN
	ctx, cancel := context.WithTimeout(h.ctx, 2*time.Minute)
	defer cancel()

	history := h.client.GetSecureHistoryClient()
	backup, err := history.GetBackup(ctx)
	if err != nil {
		h.failHistory(req.ID, err)
		return
	}
	recovery, err := history.RecoverPIN(ctx, backup, pin)
	if err != nil {
		h.failHistory(req.ID, err)
		return
	}
	virtual, err := history.GetVirtualDevice(ctx, backup, h.self, recovery.Code)
	clear(recovery.Code)
	if err != nil {
		h.failHistory(req.ID, err)
		return
	}
	epochs, err := virtual.DeriveEpochs()
	if err != nil {
		h.failHistory(req.ID, err)
		return
	}
	enrollment, err := virtual.PrepareDevice(backup.ID, history.RegistrationID, cli.Store.IdentityKey, epochs)
	if err != nil {
		h.failHistory(req.ID, err)
		return
	}
	device, err := history.AddDevice(ctx, enrollment)
	if err != nil {
		h.failHistory(req.ID, err)
		return
	}
	if err := h.saveHistoryDevice(device); err != nil {
		h.fail(req.ID, "STORE_FAILED")
		return
	}
	h.reply(req.ID, map[string]any{"state": historyReady})
	h.announceHistory(historyReady)
	h.requestBackfill()
}

// failHistory answers an unlock that did not work with a code AstraChat explains; never the PIN or what came back.
func (h *helper) failHistory(id string, err error) {
	var recovery *securehistory.RecoveryError
	var enrollment *securehistory.EnrollmentError
	switch {
	case errors.Is(err, securehistory.ErrNoPINBackup):
		h.announceHistory(historyNone)
		h.fail(id, "NO_BACKUP")
	case errors.As(err, &recovery):
		if recovery.AttemptsRemaining != nil && *recovery.AttemptsRemaining <= 0 {
			h.fail(id, "PIN_LIMIT")
			return
		}
		answer := map[string]any{"id": id, "ok": false, "error": "BAD_PIN"}
		if recovery.AttemptsRemaining != nil {
			answer["attemptsLeft"] = *recovery.AttemptsRemaining
		}
		h.write(answer)
	case errors.As(err, &enrollment):
		h.fail(id, "ENROLL_FAILED")
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, httpclient.ErrRequestFailed):
		h.fail(id, "NO_NETWORK")
	default:
		h.fail(id, "HISTORY_FAILED")
	}
}

// requestBackfill fetches the older history of the secure conversations known now, the newest first. A request while
// a run is going makes it go round once more, for the conversations that came meanwhile.
func (h *helper) requestBackfill() {
	if h.historyDevice() == nil {
		return
	}
	h.histAgain.Store(true)
	if !h.histRunning.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer h.histRunning.Store(false)
		for h.histAgain.Swap(false) {
			if !h.backfillPass() {
				return
			}
		}
	}()
}

// backfillPass goes once through the secure conversations not yet fetched in this run; false when it has to stop.
func (h *helper) backfillPass() bool {
	type pending struct {
		key  int64
		tt   table.ThreadType
		time int64
	}
	var list []pending
	h.stateLock.Lock()
	for key, tt := range h.threadTypes {
		if tt.IsWhatsApp() && !h.histSeen[key] && h.threadTimes[key] > 0 {
			list = append(list, pending{key, tt, h.threadTimes[key]})
		}
	}
	h.stateLock.Unlock()
	sort.Slice(list, func(i, j int) bool { return list[i].time > list[j].time })
	for _, p := range list {
		if h.ctx.Err() != nil || h.historyDevice() == nil {
			return false
		}
		h.stateLock.Lock()
		h.histSeen[p.key] = true
		h.stateLock.Unlock()
		h.backfillThread(p.key, p.tt)
	}
	return true
}

// backfillThread brings a few pages of one conversation's older messages, going on where the last start stopped.
func (h *helper) backfillThread(key int64, tt table.ThreadType) {
	db, err := h.historyStore()
	if err != nil {
		return
	}
	thread := strconv.FormatInt(key, 10)
	isGroup := tt == table.ENCRYPTED_OVER_WA_GROUP
	chat := secureJID(key, tt)

	before, fetched, done := time.Now().Add(time.Minute).UnixMilli(), 0, false
	read, cancel := context.WithTimeout(h.ctx, 20*time.Second)
	_ = db.QueryRowContext(read, `SELECT before, fetched, done FROM astrachat_history_thread WHERE thread = ?`, thread).
		Scan(&before, &fetched, &done)
	cancel()
	if done || fetched >= archiveMax {
		return
	}
	history := h.client.GetSecureHistoryClient()
	for page := 0; page < archivePerStart && !done && fetched < archiveMax; page++ {
		device := h.historyDevice()
		if device == nil {
			return
		}
		ctx, cancel := context.WithTimeout(h.ctx, time.Minute)
		r, err := history.FetchMessages(ctx, device, thread, true, before, archivePage)
		if err != nil || r == nil {
			cancel()
			return // tried again at the next start
		}
		if r.ThreadMissing {
			done = true
		} else {
			if r.Epochs != nil && len(r.Epochs.Edges) > 0 {
				next, err := device.WithEpochs(r.Epochs)
				if err != nil || h.saveHistoryDevice(next) != nil {
					cancel()
					return
				}
				device = next
			}
			messages := make([]map[string]any, 0, len(r.Messages))
			for _, m := range r.Decrypt(ctx, device, thread, h.self, isGroup) {
				if f := h.archiveFields(m, chat); f != nil {
					messages = append(messages, f)
				}
			}
			if len(messages) > 0 {
				h.event("archive", map[string]any{"thread": thread, "isGroup": isGroup, "messages": messages})
			}
			fetched += len(r.Messages)
			more := r.Range != nil && r.Range.HasMoreBefore != nil && *r.Range.HasMoreBefore
			if !more || r.Range.Before <= 0 || r.Range.Before >= before {
				done = true
			} else {
				before = r.Range.Before
			}
		}
		cancel()
		write, cancelWrite := context.WithTimeout(h.ctx, 20*time.Second)
		_, err = db.ExecContext(write, `INSERT INTO astrachat_history_thread (thread, before, fetched, done) VALUES (?, ?, ?, ?)
			ON CONFLICT (thread) DO UPDATE SET before = excluded.before, fetched = excluded.fetched, done = excluded.done`,
			thread, before, fetched, boolInt(done))
		cancelWrite()
		if err != nil {
			return
		}
		select {
		case <-time.After(700 * time.Millisecond):
		case <-h.ctx.Done():
			return
		}
	}
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// archiveFields describes a message of the backup as one that comes now; with its latest edit, without reactions.
func (h *helper) archiveFields(m *securehistory.DecryptedMessage, chat waTypes.JID) map[string]any {
	if m == nil || m.Message == nil || m.Message.Message == nil {
		return nil
	}
	parent := h.decodeArchive(m.Message.Message, m.Message.TimestampMS, chat)
	if parent == nil {
		return nil
	}
	fields := h.secureFields(parent)
	if fields == nil {
		return nil
	}
	var editTime int64
	edited := ""
	for _, s := range m.Supplementals {
		if s == nil || s.Message == nil {
			continue
		}
		decoded := h.decodeArchive(s.Message, s.TimestampMS, chat)
		if decoded == nil || decoded.Info.Sender != parent.Info.Sender {
			continue
		}
		consumer, ok := decoded.Message.(*waConsumerApplication.ConsumerApplication)
		if !ok {
			continue
		}
		edit := consumer.GetPayload().GetContent().GetEditMessage()
		if edit == nil || edit.GetMessage() == nil || (edit.GetKey().GetID() != "" && edit.GetKey().GetID() != parent.Info.ID) {
			continue
		}
		if s.TimestampMS >= editTime {
			editTime, edited = s.TimestampMS, edit.GetMessage().GetText()
		}
	}
	if edited != "" && fields["kind"] == "text" {
		fields["text"] = edited
	}
	return fields
}

// decodeArchive turns a message of the backup into the form of one received now, as the Meta bridge does; nil for
// what is not a message (events, admin notices) or cannot be read.
func (h *helper) decodeArchive(message *waArmadilloBackupMessage.BackupMessage, timestampMS int64, chat waTypes.JID) *events.FBMessage {
	payload, ok := message.GetPayload().(*waArmadilloBackupMessage.BackupMessage_EncryptedTransportMessage)
	if !ok {
		return nil
	}
	var application waMsgApplication.MessageApplication
	if proto.Unmarshal(payload.EncryptedTransportMessage, &application) != nil {
		return nil
	}
	decoded, err := whatsmeow.DecodeFBApplication(&application)
	if err != nil {
		return nil
	}
	metadata := message.GetMetadata()
	sender := metadata.GetSenderID()
	if metadata.GetMessageID() == "" || sender == "" || timestampMS <= 0 {
		return nil
	}
	if _, err := strconv.ParseInt(sender, 10, 64); err != nil {
		return nil
	}
	decoded.Info = waTypes.MessageInfo{
		MessageSource: waTypes.MessageSource{
			Chat:     chat,
			Sender:   waTypes.NewJID(sender, waTypes.MessengerServer),
			IsFromMe: sender == strconv.FormatInt(h.self, 10),
			IsGroup:  chat.Server == waTypes.GroupServer,
		},
		ID:        metadata.GetMessageID(),
		Timestamp: time.UnixMilli(timestampMS),
	}
	return &decoded
}
