// astrachat-fb: the Messenger helper of AstraChat.
//
// Copyright (C) 2026 Astraloo. Licensed under the GNU Affero General Public License v3.0 (see LICENSE): it is built
// with mautrix-meta (AGPL-3.0), whatsmeow (MPL-2.0) and go.mau.fi/libsignal (GPL-3.0).
//
// AstraChat starts it as a separate process and talks to it over stdin/stdout, one JSON object per line. It connects
// to Facebook Messenger with the cookies of the facebook.com session the owner signed in to in AstraChat's Messenger
// panel. AstraChat keeps those cookies in the system's secret store and sends them over stdin; this helper never
// writes them to disk. Secure (end-to-end encrypted) chats use a linked device whose keys live in an encrypted SQLite
// file whose key AstraChat also sends over stdin. Nothing is logged, nothing goes to stderr.
//
// Requests:  {"id":"1","cmd":"start","dataDir":"...","key":"<64 hex>","cookies":{"c_user":"...","xs":"...",...},"dns":[...]}
//
//	{"id":"2","cmd":"send","thread":"<thread key>","text":"..."}
//	{"id":"3","cmd":"markRead","thread":"<thread key>","time":<ms>,"sender":"<jid>","ids":["..."]}
//	{"id":"4","cmd":"logout"}
//	{"id":"5","cmd":"avatar","thread":"<thread key>","known":"<photo id or empty>"}
//	  -> {"state":"unchanged"} | {"state":"none"} | {"state":"photo","id":"...","data":"<base64 picture>"}
//	{"id":"6","cmd":"download","ref":"<media ref of a message>"}   -> {"data":"<base64 file>"}
//	{"id":"7","cmd":"sendMedia","thread":"<thread key>","name":"kot.jpg","mime":"image/jpeg","data":"<base64>"}
//	  -> {"messageId":"..."}  (one photo or file, no caption: a text goes before it with "send")
//	{"id":"8","cmd":"historyStatus"} / {"id":"9","cmd":"historyUnlock","pin":"..."}   (older secure history, history.go)
//	"send" and "sendMedia" may carry "replyTo":"<message id>","fromMe":<the quoted message is the owner's>: Messenger
//	  shows the message as an answer to it.
//	{"id":"10","cmd":"react","thread":"<thread key>","message":"<message id>","fromMe":false,"emoji":"👍"}   ("" takes it away)
//
// A message with a photo, film, voice message or file carries "media":{"name":"...","mime":"...","size":<bytes>,"ref":"..."};
// the ref (base64url) is given back to "download" when the owner opens it.
//
// Answers:   {"id":"1","ok":true,...} or {"id":"1","ok":false,"error":"CODE"}
// Events:    {"event":"connected"} {"event":"disconnected"} {"event":"problem","reason":"CODE"}
//
//	{"event":"cookies","cookies":{...}}                   (Facebook refreshed the session; AstraChat stores it again)
//	{"event":"chat","thread":"...","name":"...","messages":[...],...}   (a conversation, messages newest first)
//	{"event":"message","thread":"...","messageId":"...","fromMe":false,"text":"...","kind":"text",...}   (arrives now)
//	{"event":"read","thread":"...","time":<ms>}           (the owner read the conversation on another device)
//	{"event":"reaction","thread":"...","messageId":"...","actor":"...","fromMe":false,"emoji":"👍"}   ("" taken away)
//	A message answering another carries "replyTo":"<its message id>".
//	{"event":"call","thread":"...","callId":"...","video":false,"state":"ringing"|"ended"|"missed"}   (secure 1:1 chats)
//
// Closing stdin disconnects and ends the helper.
package main

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"image"
	_ "image/gif"
	_ "image/jpeg"
	_ "image/png"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	_ "github.com/ncruces/go-sqlite3/driver"
	_ "github.com/ncruces/go-sqlite3/vfs/adiantum"
	"github.com/rs/zerolog"
	"go.mau.fi/util/exhttp"
	"go.mau.fi/util/variationselector"
	"go.mau.fi/whatsmeow"
	"go.mau.fi/whatsmeow/proto/waCommon"
	"go.mau.fi/whatsmeow/proto/waConsumerApplication"
	"go.mau.fi/whatsmeow/proto/waMediaTransport"
	"go.mau.fi/whatsmeow/proto/waMsgApplication"
	"go.mau.fi/whatsmeow/store"
	"go.mau.fi/whatsmeow/store/sqlstore"
	waTypes "go.mau.fi/whatsmeow/types"
	"go.mau.fi/whatsmeow/types/events"
	waLog "go.mau.fi/whatsmeow/util/log"

	"go.mau.fi/mautrix-meta/pkg/messagix"
	"go.mau.fi/mautrix-meta/pkg/messagix/cookies"
	"go.mau.fi/mautrix-meta/pkg/messagix/httpclient"
	"go.mau.fi/mautrix-meta/pkg/messagix/methods"
	"go.mau.fi/mautrix-meta/pkg/messagix/securehistory"
	"go.mau.fi/mautrix-meta/pkg/messagix/socket"
	"go.mau.fi/mautrix-meta/pkg/messagix/table"
	"go.mau.fi/mautrix-meta/pkg/messagix/types"
	"google.golang.org/protobuf/proto"
)

// maxLine: one request; a file to send comes as base64 (a third larger), everything else is far below this.
const maxLine = maxMedia/3*4 + 1<<20

type request struct {
	ID      string            `json:"id"`
	Cmd     string            `json:"cmd"`
	DataDir string            `json:"dataDir,omitempty"`
	Key     string            `json:"key,omitempty"`
	Cookies map[string]string `json:"cookies,omitempty"`
	Thread  string            `json:"thread,omitempty"`
	Text    string            `json:"text,omitempty"`
	Time    int64             `json:"time,omitempty"`
	Sender  string            `json:"sender,omitempty"`
	IDs     []string          `json:"ids,omitempty"`
	DNS     []string          `json:"dns,omitempty"`
	Known   string            `json:"known,omitempty"`
	Ref     string            `json:"ref,omitempty"`
	Name    string            `json:"name,omitempty"`
	Mime    string            `json:"mime,omitempty"`
	Data    string            `json:"data,omitempty"`
	PIN     string            `json:"pin,omitempty"` // the backup's PIN, used once and never kept
	ReplyTo string            `json:"replyTo,omitempty"`
	Message string            `json:"message,omitempty"`
	Emoji   *string           `json:"emoji,omitempty"`
	FromMe  bool              `json:"fromMe,omitempty"`
}

type helper struct {
	out     *json.Encoder
	outLock sync.Mutex
	ctx     context.Context

	client    *messagix.Client
	self      int64
	container *sqlstore.Container

	e2eeLock sync.Mutex
	e2ee     *whatsmeow.Client

	stateLock   sync.Mutex
	threadTypes map[int64]table.ThreadType
	names       map[int64]string // contact id -> name
	pictures    map[int64]string // contact id -> profile photo URL (short-lived, signed by Facebook's CDN)
	// thread key -> the conversation's own photo URL (groups; a one-to-one thread uses the person's photo)
	threadPictures map[int64]string
	// Facebook thread key -> the key of the same conversation in secure (end-to-end encrypted) Messenger, for chats
	// Facebook moved to encryption ("hybrid" threads); as the Meta bridge's MapWhatsAppThreadKey.
	secureKeys  map[int64]int64
	threadTimes map[int64]int64 // thread key -> last activity, to fetch the history of the newest first
	// secure message id -> its sender's address, for quoting and reacting in secure groups (this run only)
	senders     map[string]string
	lastCookies string

	// The older history of secure chats, from Messenger's backup (see history.go).
	dsn         string
	dataDir     string
	diagLock    sync.Mutex
	histLock    sync.Mutex
	histDB      *sql.DB
	histDevice  *securehistory.Device
	histState   string
	histSeen    map[int64]bool
	histRunning atomic.Bool
	histAgain   atomic.Bool
	unlocking   atomic.Bool
}

func main() {
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	h := &helper{
		out:            json.NewEncoder(os.Stdout),
		ctx:            ctx,
		threadTypes:    map[int64]table.ThreadType{},
		names:          map[int64]string{},
		pictures:       map[int64]string{},
		threadPictures: map[int64]string{},
		secureKeys:     map[int64]int64{},
		threadTimes:    map[int64]int64{},
		senders:        map[string]string{},
		histSeen:       map[int64]bool{},
	}
	h.out.SetEscapeHTML(false)

	var running sync.WaitGroup
	in := bufio.NewScanner(os.Stdin)
	in.Buffer(make([]byte, 64*1024), maxLine)
	for in.Scan() {
		var req request
		line := bytes.TrimPrefix(in.Bytes(), []byte("\xef\xbb\xbf")) // .NET may put a UTF-8 BOM before the first line
		if err := json.Unmarshal(line, &req); err != nil || req.ID == "" {
			continue
		}
		if req.Cmd == "start" {
			h.start(req) // in order: everything else reads h.client, which start sets once
			continue
		}
		running.Add(1)
		go func() {
			defer running.Done()
			h.handle(req)
		}()
	}

	// stdin closed: AstraChat is done with us. Let commands in flight answer first, but not for long.
	done := make(chan struct{})
	go func() { running.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
	}
	h.shutdown()
}

func (h *helper) shutdown() {
	h.e2eeLock.Lock()
	if h.e2ee != nil {
		h.e2ee.Disconnect()
	}
	h.e2eeLock.Unlock()
	if h.client != nil {
		h.client.Disconnect()
	}
	if h.container != nil {
		_ = h.container.Close()
	}
	h.histLock.Lock()
	if h.histDB != nil {
		_ = h.histDB.Close()
	}
	h.histLock.Unlock()
}

func (h *helper) write(v any) {
	h.outLock.Lock()
	defer h.outLock.Unlock()
	_ = h.out.Encode(v)
}

func (h *helper) reply(id string, fields map[string]any) {
	if fields == nil {
		fields = map[string]any{}
	}
	fields["id"] = id
	fields["ok"] = true
	h.write(fields)
}

func (h *helper) fail(id, code string) {
	h.write(map[string]any{"id": id, "ok": false, "error": code})
}

func (h *helper) event(name string, fields map[string]any) {
	if fields == nil {
		fields = map[string]any{}
	}
	fields["event"] = name
	h.write(fields)
}

func (h *helper) handle(req request) {
	switch req.Cmd {
	case "send":
		h.send(req)
	case "sendMedia":
		h.sendMedia(req)
	case "markRead":
		h.markRead(req)
	case "react":
		h.react(req)
	case "unsend":
		h.unsend(req)
	case "logout":
		h.logout(req)
	case "avatar":
		h.avatar(req)
	case "download":
		h.download(req)
	case "historyStatus":
		h.historyStatus(req)
	case "historyUnlock":
		h.historyUnlock(req)
	default:
		h.fail(req.ID, "UNKNOWN_COMMAND")
	}
}

// ---- Session ----

func (h *helper) start(req request) {
	if h.client != nil {
		h.fail(req.ID, "ALREADY_STARTED")
		return
	}
	key, err := hex.DecodeString(req.Key)
	if err != nil || len(key) != 32 || req.DataDir == "" || !filepath.IsAbs(req.DataDir) || len(req.Cookies) == 0 {
		h.fail(req.ID, "BAD_REQUEST")
		return
	}
	if err := os.MkdirAll(req.DataDir, 0o700); err != nil {
		h.fail(req.ID, "STORE_FAILED")
		return
	}
	useDNS(req.DNS)

	jar := &cookies.Cookies{Platform: types.Facebook}
	values := make(map[cookies.MetaCookieName]string, len(req.Cookies))
	for name, value := range req.Cookies {
		values[cookies.MetaCookieName(name)] = value
	}
	jar.UpdateValues(values)
	if !jar.IsLoggedIn() {
		h.fail(req.ID, "BAD_COOKIES")
		return
	}

	q := url.Values{}
	q.Set("vfs", "adiantum")
	q.Set("hexkey", req.Key)
	q.Add("_pragma", "foreign_keys(1)")
	q.Add("_pragma", "busy_timeout(5000)")
	dsn := "file:" + filepath.ToSlash(filepath.Join(req.DataDir, "secure.db")) + "?" + q.Encode()
	container, err := sqlstore.New(h.ctx, "sqlite3", dsn, waLog.Noop)
	if err != nil {
		h.fail(req.ID, "STORE_FAILED")
		return
	}
	h.container = container
	h.dsn = dsn
	h.dataDir = req.DataDir

	client := messagix.NewClient(jar, zerolog.Nop(), &messagix.Config{ClientSettings: exhttp.SensibleClientSettings})
	client.SetEventHandler(h.onMetaEvent)

	ctx, cancel := context.WithTimeout(h.ctx, 50*time.Second)
	defer cancel()
	user, initial, err := client.LoadMessagesPage(ctx)
	if err != nil {
		h.fail(req.ID, loadError(err))
		return
	}
	h.client = client
	h.self = user.GetFBID()
	h.rememberCookies(false)

	// The first page already lists the newest conversations; send them before the live connection starts.
	h.onTable(initial, true)

	h.diag("start: page loaded")
	if err := client.Connect(h.ctx); err != nil {
		h.diag("start: socket connect failed: " + err.Error())
		h.reply(req.ID, map[string]any{"userId": strconv.FormatInt(h.self, 10), "name": user.GetName(), "connected": false})
		return
	}
	h.reply(req.ID, map[string]any{"userId": strconv.FormatInt(h.self, 10), "name": user.GetName(), "connected": true})
	go h.fetchOlderThreads(client)
}

// threadPages is how many further pages of the conversation list the helper asks for, per kind of chat.
const threadPages = 30

// fetchOlderThreads brings the conversations beyond the first page, as the Meta bridge does: ordinary chats (sync
// group 1) and end-to-end encrypted ones (sync group 95). Messenger lists only the newest ones at first.
func (h *helper) fetchOlderThreads(client *messagix.Client) {
	// Connect only starts the socket; a page asked for before it is open fails ("socket is not open") and the list
	// stayed at the first page.
	if err := client.WaitUntilCanSendMessages(h.ctx, 2*time.Minute); err != nil {
		return
	}
	for _, group := range []int64{1, 95} {
		wait, cancel := context.WithTimeout(h.ctx, 30*time.Second)
		err := client.WaitForInitialThreadRange(wait, group)
		cancel()
		if h.ctx.Err() != nil {
			return
		}
		// The range may have come with the first page already; then the wait ends without news and the key store
		// says whether there is more.
		_ = err
		var lastKey int64
		for page := 0; page < threadPages; page++ {
			store := client.GetSyncGroupKeyStore(group)
			if store == nil || !store.HasMoreBefore || (page > 0 && store.MinThreadKey == lastKey) {
				break
			}
			lastKey = store.MinThreadKey
			gen := client.ThreadRangeGeneration(group)
			ctx, cancel := context.WithTimeout(h.ctx, 50*time.Second)
			_, tbl, err := client.FetchMoreThreads(ctx, group)
			if err == nil && tbl != nil {
				h.onTable(tbl, true)
				if group == 95 { // the encrypted list's range comes over the socket, after the answer
					err = client.WaitForThreadRange(ctx, group, gen)
				}
			}
			cancel()
			if err != nil || tbl == nil {
				break
			}
			select {
			case <-time.After(time.Second):
			case <-h.ctx.Done():
				return
			}
		}
	}
	// The whole list is in: the older history of the secure ones, when the backup is unlocked.
	h.requestBackfill()
}

// loadError turns the reason a session could not be opened into a code AstraChat explains to the owner.
func loadError(err error) string {
	switch {
	case errors.Is(err, httpclient.ErrTokenInvalidated), errors.Is(err, httpclient.ErrUserIDIsZero):
		return "BAD_COOKIES"
	case errors.Is(err, httpclient.ErrCheckpointRequired), errors.Is(err, httpclient.ErrChallengeRequired),
		errors.Is(err, httpclient.ErrConsentRequired):
		return "CHECKPOINT"
	case errors.Is(err, httpclient.ErrAccountSuspended):
		return "SUSPENDED"
	case errors.Is(err, httpclient.ErrRateLimited):
		return "RATE_LIMITED"
	case errors.Is(err, httpclient.ErrRequestFailed), errors.Is(err, context.DeadlineExceeded):
		return "NO_NETWORK"
	default:
		return "CONNECT_FAILED"
	}
}

// rememberCookies tells AstraChat when Facebook has refreshed the session, so the secret store holds the current one.
func (h *helper) rememberCookies(announce bool) {
	if h.client == nil {
		return
	}
	all := h.client.GetCookies().GetAll()
	values := make(map[string]string, len(all))
	for name, value := range all {
		if value != "" {
			values[string(name)] = value
		}
	}
	raw, _ := json.Marshal(values) // map keys are sorted, so equal sessions give equal text
	h.stateLock.Lock()
	changed := string(raw) != h.lastCookies
	h.lastCookies = string(raw)
	h.stateLock.Unlock()
	if changed && announce {
		h.event("cookies", map[string]any{"cookies": values})
	}
}

func (h *helper) logout(req request) {
	h.e2eeLock.Lock()
	if h.e2ee != nil {
		h.e2ee.Disconnect()
		if h.e2ee.Store != nil && h.e2ee.Store.ID != nil {
			_ = h.e2ee.Store.Delete(h.ctx)
		}
		h.e2ee = nil
	}
	h.e2eeLock.Unlock()
	h.forgetHistory()
	if h.client != nil {
		h.client.Disconnect()
	}
	// The facebook.com session itself ends when AstraChat clears the panel's browser data.
	h.reply(req.ID, nil)
}

// ---- Secure (end-to-end encrypted) chats ----

func (h *helper) connectE2EE() {
	h.e2eeLock.Lock()
	defer h.e2eeLock.Unlock()
	if h.e2ee != nil || h.client == nil || h.container == nil || h.self == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(h.ctx, 60*time.Second)
	defer cancel()

	var device *store.Device
	h.diag("e2ee: connecting")
	devices, err := h.container.GetAllDevices(ctx)
	if err != nil {
		h.diag("e2ee: devices: " + err.Error())
		h.event("problem", map[string]any{"reason": "SECURE_FAILED"})
		return
	}
	self := strconv.FormatInt(h.self, 10)
	for _, d := range devices {
		if d.ID != nil && d.ID.User == self && d.ID.Server == waTypes.MessengerServer {
			device = d
			break
		}
	}
	isNew := device == nil
	if isNew {
		device = h.container.NewDevice()
	}
	h.client.SetDevice(device)
	if isNew {
		if err := h.client.RegisterE2EE(ctx, h.self); err != nil {
			h.diag("e2ee: register: " + err.Error())
			h.event("problem", map[string]any{"reason": "SECURE_FAILED"})
			return
		}
		if err := device.Save(ctx); err != nil {
			h.diag("e2ee: save: " + err.Error())
			h.event("problem", map[string]any{"reason": "SECURE_FAILED"})
			return
		}
	}
	cli, err := h.client.PrepareE2EEClient()
	if err != nil {
		h.diag("e2ee: prepare: " + err.Error())
		h.event("problem", map[string]any{"reason": "SECURE_FAILED"})
		return
	}
	cli.SynchronousAck = true
	cli.EnableDecryptedEventBuffer = true
	cli.AddEventHandler(h.onE2EEEvent)
	if err := cli.Connect(); err != nil {
		h.diag("e2ee: connect: " + err.Error())
		h.event("problem", map[string]any{"reason": "SECURE_FAILED"})
		return
	}
	h.e2ee = cli
	h.diag("e2ee: connected (new device: " + strconv.FormatBool(isNew) + ")")
	go h.historyCheck()
}

func (h *helper) secureClient() *whatsmeow.Client {
	h.e2eeLock.Lock()
	defer h.e2eeLock.Unlock()
	return h.e2ee
}

func (h *helper) onE2EEEvent(evt any) {
	switch e := evt.(type) {
	case *events.FBMessage:
		h.emitSecureMessage(e)
	case *events.UndecryptableMessage:
		if e.DecryptFailMode == events.DecryptFailHide {
			return
		}
		h.event("message", map[string]any{
			"thread":    e.Info.Chat.User,
			"isGroup":   e.Info.Chat.Server == waTypes.GroupServer,
			"messageId": e.Info.ID,
			"sender":    e.Info.Sender.ToNonAD().String(),
			"fromMe":    e.Info.IsFromMe,
			"time":      e.Info.Timestamp.UnixMilli(),
			"text":      "",
			"kind":      "undecryptable",
		})
	case *events.FBCallEvent:
		h.emitSecureCall(e)
	case *events.LoggedOut:
		h.event("problem", map[string]any{"reason": "SECURE_LOGGED_OUT"})
	case *events.CATRefreshError:
		h.event("problem", map[string]any{"reason": "SECURE_FAILED"})
	}
}

// emitSecureCall: a call in a secure one-to-one chat started, ended or was missed. Messenger tells only that much
// to a linked device (no sound), and only in secure chats. The owner's own calls are not shown.
func (h *helper) emitSecureCall(e *events.FBCallEvent) {
	if e.Chat.Server != waTypes.MessengerServer || e.Chat.User == "" || len(e.Chat.User) > 20 {
		return
	}
	if _, err := strconv.ParseInt(e.Chat.User, 10, 64); err != nil {
		return
	}
	id := cmp.Or(e.ParentID, e.ID)
	if id == "" || len(id) > 128 {
		return
	}
	state := "ringing"
	switch e.EventType {
	case "missed":
		state = "missed"
	case "ended":
		state = "ended"
	default:
		if e.Actor.User == strconv.FormatInt(h.self, 10) {
			return // the owner calls someone
		}
	}
	h.event("call", map[string]any{
		"thread": e.Chat.User,
		"callId": id,
		"video":  e.CallType == "video",
		"state":  state,
	})
}

func (h *helper) emitSecureMessage(e *events.FBMessage) {
	if consumer, ok := e.Message.(*waConsumerApplication.ConsumerApplication); ok {
		if r := consumer.GetPayload().GetContent().GetReactionMessage(); r != nil {
			if target := r.GetKey().GetID(); target != "" && len(target) <= 128 {
				h.event("reaction", map[string]any{
					"thread":    e.Info.Chat.User,
					"isGroup":   e.Info.Chat.Server == waTypes.GroupServer,
					"messageId": target,
					"actor":     e.Info.Sender.ToNonAD().String(),
					"fromMe":    e.Info.IsFromMe,
					"emoji":     variationselector.FullyQualify(r.GetText()),
				})
			}
			return
		}
	}
	h.rememberSender(e.Info.ID, e.Info.Sender)
	fields := h.secureFields(e)
	if fields == nil {
		return
	}
	thread, _ := strconv.ParseInt(e.Info.Chat.User, 10, 64)
	threadType := table.ENCRYPTED_OVER_WA_ONE_TO_ONE
	if e.Info.Chat.Server == waTypes.GroupServer {
		threadType = table.ENCRYPTED_OVER_WA_GROUP
	}
	h.stateLock.Lock()
	h.threadTypes[thread] = threadType
	h.stateLock.Unlock()
	h.event("message", fields)
}

// secureFields describes an encrypted message for AstraChat; nil for what is not shown (receipts, reactions, edits).
func (h *helper) secureFields(e *events.FBMessage) map[string]any {
	consumer, ok := e.Message.(*waConsumerApplication.ConsumerApplication)
	if !ok {
		return nil // receipts, metadata and other application messages are not shown
	}
	text, kind := secureContent(consumer.GetPayload().GetContent())
	if kind == "" {
		return nil
	}
	chat := e.Info.Chat
	thread, err := strconv.ParseInt(chat.User, 10, 64)
	if err != nil {
		return nil
	}

	senderName := ""
	if !e.Info.IsFromMe {
		if id, err := strconv.ParseInt(e.Info.Sender.User, 10, 64); err == nil {
			senderName = h.name(id)
		}
		if senderName == "" {
			senderName = e.Info.PushName
		}
	}
	fields := map[string]any{
		"thread":     chat.User,
		"chatName":   h.threadName(thread, ""),
		"isGroup":    chat.Server == waTypes.GroupServer,
		"secure":     true,
		"messageId":  e.Info.ID,
		"sender":     e.Info.Sender.ToNonAD().String(),
		"senderName": senderName,
		"fromMe":     e.Info.IsFromMe,
		"time":       e.Info.Timestamp.UnixMilli(),
		"text":       text,
		"kind":       kind,
	}
	if media := secureMedia(consumer.GetPayload().GetContent()); media != nil {
		fields["media"] = media
	}
	if quoted := e.FBApplication.GetMetadata().GetQuotedMessage().GetStanzaID(); quoted != "" && len(quoted) <= 128 {
		fields["replyTo"] = quoted
	}
	return fields
}

// secureContent gives the text and kind of an encrypted message; kind "" for what is not shown (reactions, edits).
func secureContent(c *waConsumerApplication.ConsumerApplication_Content) (string, string) {
	switch {
	case c == nil:
		return "", ""
	case c.GetMessageText() != nil:
		return c.GetMessageText().GetText(), "text"
	case c.GetExtendedTextMessage() != nil:
		return c.GetExtendedTextMessage().GetText().GetText(), "text"
	case c.GetImageMessage() != nil:
		return c.GetImageMessage().GetCaption().GetText(), "image"
	case c.GetVideoMessage() != nil:
		return c.GetVideoMessage().GetCaption().GetText(), "video"
	case c.GetAudioMessage() != nil:
		return "", "audio"
	case c.GetDocumentMessage() != nil:
		return "", "file" // the file name is the attachment's
	case c.GetStickerMessage() != nil:
		return "", "sticker"
	case c.GetLocationMessage() != nil, c.GetLiveLocationMessage() != nil:
		return "", "location"
	case c.GetContactMessage() != nil, c.GetContactsArrayMessage() != nil:
		return "", "contact"
	case c.GetViewOnceMessage() != nil:
		return "", "image"
	default:
		return "", ""
	}
}

// ---- Sending ----

func (h *helper) threadKey(id, raw string) (int64, table.ThreadType, bool) {
	if h.client == nil {
		h.fail(id, "NOT_LOGGED_IN")
		return 0, 0, false
	}
	key, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || key <= 0 {
		h.fail(id, "BAD_REQUEST")
		return 0, 0, false
	}
	h.stateLock.Lock()
	tt := h.threadTypes[key]
	h.stateLock.Unlock()
	return key, tt, true
}

// ---- Profile photos ----

// maxAvatar: Facebook's small profile pictures are a few kilobytes; anything far larger is not what we asked for.
const maxAvatar = 256 * 1024

var errBadAvatar = errors.New("bad avatar")

// avatarClient fetches only from Facebook's picture servers over HTTPS, redirects included. No cookies: the URLs are
// signed by Facebook and open on their own.
var avatarClient = &http.Client{
	Timeout: 20 * time.Second,
	CheckRedirect: func(r *http.Request, via []*http.Request) error {
		if len(via) >= 3 || !isPictureURL(r.URL) {
			return errBadAvatar
		}
		return nil
	},
}

func isPictureURL(u *url.URL) bool {
	host := strings.ToLower(u.Hostname())
	return u.Scheme == "https" && (strings.HasSuffix(host, ".fbcdn.net") || strings.HasSuffix(host, ".fbsbx.com"))
}

// avatar answers with the conversation's photo: a group's own picture, else the other person's. Its id is a digest of
// the address without the signature, which stays the same while the picture does.
func (h *helper) avatar(req request) {
	key, tt, ok := h.threadKey(req.ID, req.Thread)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(h.ctx, 30*time.Second)
	defer cancel()
	oneToOne := tt == 0 || tt.IsOneToOne()
	h.stateLock.Lock()
	raw := h.threadPictures[key]
	if raw == "" {
		raw = h.pictures[key] // a one-to-one thread has the key of the other person
	}
	h.stateLock.Unlock()
	asked := false
	if raw == "" && oneToOne {
		// Facebook sends the people of the first page only: ask for this one person, as the Meta bridge does.
		raw, asked = h.contactPicture(ctx, key), true
	}
	u, err := url.Parse(raw)
	if raw == "" || err != nil || !isPictureURL(u) {
		h.reply(req.ID, map[string]any{"state": "none"})
		return
	}
	id := pictureID(u)
	if req.Known == id {
		h.reply(req.ID, map[string]any{"state": "unchanged"})
		return
	}
	data, err := downloadAvatar(ctx, u)
	if errors.Is(err, errBadAvatar) && oneToOne && !asked {
		// The signed address ran out: a fresh one from Facebook.
		if fresh := h.contactPicture(ctx, key); fresh != "" && fresh != raw {
			if fu, ferr := url.Parse(fresh); ferr == nil && isPictureURL(fu) {
				u, id = fu, pictureID(fu)
				data, err = downloadAvatar(ctx, u)
			}
		}
	}
	if err != nil {
		h.fail(req.ID, "NO_NETWORK")
		return
	}
	h.reply(req.ID, map[string]any{"state": "photo", "id": id, "data": base64.StdEncoding.EncodeToString(data)})
}

// pictureID is a digest of the address without the signature, which stays the same while the picture does.
func pictureID(u *url.URL) string {
	digest := sha256.Sum256([]byte(strings.ToLower(u.Hostname()) + u.EscapedPath()))
	return hex.EncodeToString(digest[:16])
}

// contactPicture asks Facebook for one person's details and keeps their name and picture address; "" when it has none.
func (h *helper) contactPicture(ctx context.Context, contact int64) string {
	resp, err := h.client.ExecuteTasks(ctx, &socket.GetContactsFullTask{ContactID: contact})
	if err != nil || resp == nil {
		return ""
	}
	found := ""
	h.stateLock.Lock()
	defer h.stateLock.Unlock()
	for _, c := range resp.LSDeleteThenInsertContact {
		if c.Id == 0 {
			continue
		}
		if c.Name != "" {
			h.names[c.Id] = c.Name
		}
		if c.ProfilePictureUrl != "" {
			h.pictures[c.Id] = c.ProfilePictureUrl
			if c.Id == contact {
				found = c.ProfilePictureUrl
			}
		}
	}
	return found
}

func downloadAvatar(ctx context.Context, u *url.URL) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	resp, err := avatarClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, errBadAvatar
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxAvatar+1))
	if err != nil || len(data) == 0 || len(data) > maxAvatar {
		return nil, errBadAvatar
	}
	return data, nil
}

func secureJID(key int64, tt table.ThreadType) waTypes.JID {
	server := waTypes.MessengerServer
	if tt == table.ENCRYPTED_OVER_WA_GROUP {
		server = waTypes.GroupServer
	}
	return waTypes.JID{User: strconv.FormatInt(key, 10), Server: server}
}

func (h *helper) send(req request) {
	key, tt, ok := h.threadKey(req.ID, req.Thread)
	if !ok {
		return
	}
	if strings.TrimSpace(req.Text) == "" || len(req.Text) > 20000 {
		h.fail(req.ID, "BAD_REQUEST")
		return
	}
	ctx, cancel := context.WithTimeout(h.ctx, 45*time.Second)
	defer cancel()
	otid := methods.GenerateEpochID()

	if tt.IsWhatsApp() {
		cli := h.secureClient()
		if cli == nil {
			h.fail(req.ID, "SECURE_NOT_READY")
			return
		}
		text := req.Text
		msg := &waConsumerApplication.ConsumerApplication{
			Payload: &waConsumerApplication.ConsumerApplication_Payload{
				Payload: &waConsumerApplication.ConsumerApplication_Payload_Content{
					Content: &waConsumerApplication.ConsumerApplication_Content{
						Content: &waConsumerApplication.ConsumerApplication_Content_MessageText{
							MessageText: &waCommon.MessageText{Text: &text},
						},
					},
				},
			},
		}
		resp, err := cli.SendFBMessage(ctx, secureJID(key, tt), msg, h.secureMeta(req, key, tt),
			whatsmeow.SendRequestExtra{ID: strconv.FormatInt(otid, 10)})
		if err != nil {
			h.fail(req.ID, sendError(err))
			return
		}
		h.reply(req.ID, map[string]any{"messageId": resp.ID, "time": resp.Timestamp.UnixMilli()})
		return
	}

	resp, err := h.client.ExecuteTasks(ctx, &socket.SendMessageTask{
		ThreadId:         key,
		Otid:             otid,
		Source:           table.MESSENGER_INBOX_IN_THREAD,
		InitiatingSource: table.FACEBOOK_INBOX,
		SendType:         table.TEXT,
		SyncGroup:        1,
		Text:             req.Text,
		ReplyMetaData:    plainReply(req),
	})
	if err != nil {
		h.fail(req.ID, sendError(err))
		return
	}
	messageID := ""
	otidText := strconv.FormatInt(otid, 10)
	if resp != nil {
		for _, r := range resp.LSReplaceOptimsiticMessage {
			if r.OfflineThreadingId == otidText {
				messageID = r.MessageId
				break
			}
		}
	}
	if messageID == "" {
		h.fail(req.ID, "SEND_FAILED")
		return
	}
	h.reply(req.ID, map[string]any{"messageId": messageID, "time": time.Now().UnixMilli()})
}

// plainMessage: an id of an ordinary (not end-to-end encrypted) chat. A chat Facebook moved to encryption keeps its
// older messages under such ids; they are answered and reacted to the ordinary way.
func plainMessage(id string) bool { return strings.HasPrefix(id, "mid.") }

// plainReply makes an ordinary chat's message an answer to req.ReplyTo; nil when it answers nothing (or a secure one).
func plainReply(req request) *socket.ReplyMetaData {
	if !plainMessage(req.ReplyTo) {
		return nil
	}
	return &socket.ReplyMetaData{ReplyMessageId: req.ReplyTo, ReplySourceType: 1, ReplyType: 0}
}

// secureMeta makes a secure chat's message an answer to req.ReplyTo, as the Meta bridge does. Without the quoted
// message's sender (a group's message from before this run) it goes as a plain message.
func (h *helper) secureMeta(req request, key int64, tt table.ThreadType) *waMsgApplication.MessageApplication_Metadata {
	meta := &waMsgApplication.MessageApplication_Metadata{}
	if req.ReplyTo == "" || plainMessage(req.ReplyTo) || len(req.ReplyTo) > 128 {
		return meta
	}
	if sender := h.secureSender(req.ReplyTo, key, tt, req.FromMe); !sender.IsEmpty() {
		meta.QuotedMessage = &waMsgApplication.MessageApplication_Metadata_QuotedMessage{
			StanzaID:    proto.String(req.ReplyTo),
			Participant: proto.String(sender.String()),
		}
	}
	return meta
}

// rememberSender keeps who wrote a secure message, for answering and reacting to it later in this run.
func (h *helper) rememberSender(id string, sender waTypes.JID) {
	h.stateLock.Lock()
	defer h.stateLock.Unlock()
	if len(h.senders) >= 20000 {
		clear(h.senders)
	}
	h.senders[id] = sender.ToNonAD().String()
}

// secureSender: who wrote a secure message. Known from this run, else the owner (fromMe) or, in a one-to-one chat, the
// other person; empty in a group for a message not seen in this run.
func (h *helper) secureSender(id string, key int64, tt table.ThreadType, fromMe bool) waTypes.JID {
	h.stateLock.Lock()
	known := h.senders[id]
	h.stateLock.Unlock()
	if known != "" {
		if jid, err := waTypes.ParseJID(known); err == nil {
			return jid
		}
	}
	if fromMe {
		if cli := h.secureClient(); cli != nil && cli.Store.ID != nil {
			return cli.Store.ID.ToNonAD()
		}
		return waTypes.JID{User: strconv.FormatInt(h.self, 10), Server: waTypes.MessengerServer}
	}
	if tt != table.ENCRYPTED_OVER_WA_GROUP {
		return waTypes.JID{User: strconv.FormatInt(key, 10), Server: waTypes.MessengerServer}
	}
	return waTypes.JID{}
}

// plainThread: the ordinary thread key a conversation had before Facebook moved it to encryption (its older
// messages live there); the key itself when it was never moved.
func (h *helper) plainThread(key int64) int64 {
	h.stateLock.Lock()
	defer h.stateLock.Unlock()
	for plain, secure := range h.secureKeys {
		if secure == key {
			return plain
		}
	}
	return key
}

// react gives the owner's reaction to a message, or takes it away (emoji "").
func (h *helper) react(req request) {
	key, tt, ok := h.threadKey(req.ID, req.Thread)
	if !ok {
		return
	}
	if req.Emoji == nil || len(*req.Emoji) > 64 || req.Message == "" || len(req.Message) > 128 {
		h.fail(req.ID, "BAD_REQUEST")
		return
	}
	emoji := variationselector.Remove(*req.Emoji) // as Messenger's apps send them (the Meta bridge does the same)
	ctx, cancel := context.WithTimeout(h.ctx, 45*time.Second)
	defer cancel()

	if plainMessage(req.Message) {
		_, err := h.client.ExecuteTasks(ctx, &socket.SendReactionTask{
			ThreadKey:       h.plainThread(key),
			TimestampMs:     time.Now().UnixMilli(),
			MessageID:       req.Message,
			ActorID:         h.self,
			Reaction:        emoji,
			SyncGroup:       1,
			SendAttribution: table.MESSENGER_INBOX_IN_THREAD,
		})
		if err != nil {
			h.fail(req.ID, sendError(err))
			return
		}
		h.reply(req.ID, nil)
		return
	}

	cli := h.secureClient()
	if cli == nil {
		h.fail(req.ID, "SECURE_NOT_READY")
		return
	}
	chat := secureJID(key, tt)
	if tt == 0 || !tt.IsWhatsApp() {
		chat = secureJID(key, table.ENCRYPTED_OVER_WA_ONE_TO_ONE)
	}
	msgKey := &waCommon.MessageKey{RemoteJID: proto.String(chat.String()), ID: proto.String(req.Message)}
	if req.FromMe {
		msgKey.FromMe = proto.Bool(true)
	}
	if tt == table.ENCRYPTED_OVER_WA_GROUP {
		sender := h.secureSender(req.Message, key, tt, req.FromMe)
		if sender.IsEmpty() {
			h.fail(req.ID, "UNKNOWN_SENDER")
			return
		}
		msgKey.Participant = proto.String(sender.String())
	}
	msg := &waConsumerApplication.ConsumerApplication{
		Payload: &waConsumerApplication.ConsumerApplication_Payload{
			Payload: &waConsumerApplication.ConsumerApplication_Payload_Content{
				Content: &waConsumerApplication.ConsumerApplication_Content{
					Content: &waConsumerApplication.ConsumerApplication_Content_ReactionMessage{
						ReactionMessage: &waConsumerApplication.ConsumerApplication_ReactionMessage{
							Key:               msgKey,
							Text:              proto.String(emoji),
							SenderTimestampMS: proto.Int64(time.Now().UnixMilli()),
						},
					},
				},
			},
		},
	}
	if _, err := cli.SendFBMessage(ctx, chat, msg, nil,
		whatsmeow.SendRequestExtra{ID: strconv.FormatInt(methods.GenerateEpochID(), 10)}); err != nil {
		h.fail(req.ID, sendError(err))
		return
	}
	h.reply(req.ID, nil)
}

// unsend deletes one of the owner's messages for everyone in the thread.
func (h *helper) unsend(req request) {
	key, tt, ok := h.threadKey(req.ID, req.Thread)
	if !ok {
		return
	}
	if req.Message == "" || len(req.Message) > 128 {
		h.fail(req.ID, "BAD_REQUEST")
		return
	}
	ctx, cancel := context.WithTimeout(h.ctx, 45*time.Second)
	defer cancel()

	if plainMessage(req.Message) {
		if _, err := h.client.ExecuteTasks(ctx, &socket.DeleteMessageTask{MessageId: req.Message}); err != nil {
			h.fail(req.ID, sendError(err))
			return
		}
		h.reply(req.ID, nil)
		return
	}

	cli := h.secureClient()
	if cli == nil {
		h.fail(req.ID, "SECURE_NOT_READY")
		return
	}
	chat := secureJID(key, tt)
	if tt == 0 || !tt.IsWhatsApp() {
		chat = secureJID(key, table.ENCRYPTED_OVER_WA_ONE_TO_ONE)
	}
	msgKey := &waCommon.MessageKey{RemoteJID: proto.String(chat.String()), ID: proto.String(req.Message), FromMe: proto.Bool(true)}
	if tt == table.ENCRYPTED_OVER_WA_GROUP {
		sender := h.secureSender(req.Message, key, tt, true)
		if sender.IsEmpty() {
			h.fail(req.ID, "UNKNOWN_SENDER")
			return
		}
		msgKey.Participant = proto.String(sender.String())
	}
	msg := &waConsumerApplication.ConsumerApplication{
		Payload: &waConsumerApplication.ConsumerApplication_Payload{
			Payload: &waConsumerApplication.ConsumerApplication_Payload_ApplicationData{
				ApplicationData: &waConsumerApplication.ConsumerApplication_ApplicationData{
					ApplicationContent: &waConsumerApplication.ConsumerApplication_ApplicationData_Revoke{
						Revoke: &waConsumerApplication.ConsumerApplication_RevokeMessage{Key: msgKey},
					},
				},
			},
		},
	}
	if _, err := cli.SendFBMessage(ctx, chat, msg, nil,
		whatsmeow.SendRequestExtra{ID: strconv.FormatInt(methods.GenerateEpochID(), 10)}); err != nil {
		h.fail(req.ID, sendError(err))
		return
	}
	h.reply(req.ID, nil)
}

func sendError(err error) string {
	switch {
	case errors.Is(err, whatsmeow.ErrNotLoggedIn):
		return "NOT_LOGGED_IN"
	case errors.Is(err, whatsmeow.ErrNotConnected), errors.Is(err, context.DeadlineExceeded),
		errors.Is(err, httpclient.ErrRequestFailed):
		return "NO_NETWORK"
	default:
		return "SEND_FAILED"
	}
}

// sendMedia sends one photo (JPEG, PNG, WebP) or file (anything else, films included: a film as a film needs a
// thumbnail made with ffmpeg, which the helper does not carry). Secure chats get it end-to-end encrypted as WhatsApp
// media; plain chats upload it to Messenger first and send its id.
func (h *helper) sendMedia(req request) {
	key, tt, ok := h.threadKey(req.ID, req.Thread)
	if !ok {
		return
	}
	data, err := base64.StdEncoding.DecodeString(req.Data)
	name := strings.TrimSpace(req.Name)
	if err != nil || len(data) == 0 || len(data) > maxMedia || name == "" || len(name) > 255 ||
		strings.ContainsAny(name, "/\\\x00") || !validMime(req.Mime) {
		h.fail(req.ID, "BAD_REQUEST")
		return
	}
	mime := req.Mime
	photo := mime == "image/jpeg" || mime == "image/png" || mime == "image/webp"
	ctx, cancel := context.WithTimeout(h.ctx, 4*time.Minute)
	defer cancel()
	otid := methods.GenerateEpochID()

	if tt.IsWhatsApp() {
		cli := h.secureClient()
		if cli == nil {
			h.fail(req.ID, "SECURE_NOT_READY")
			return
		}
		kind := whatsmeow.MediaDocument
		if photo {
			kind = whatsmeow.MediaImage
		}
		up, err := cli.Upload(ctx, data, kind)
		if err != nil {
			h.fail(req.ID, sendError(err))
			return
		}
		width, height := 0, 0
		if photo {
			if cfg, _, err := image.DecodeConfig(bytes.NewReader(data)); err == nil {
				width, height = cfg.Width, cfg.Height
			}
		}
		thumbW, thumbH := fitIn(width, height, 400)
		transport := &waMediaTransport.WAMediaTransport{
			Integral: &waMediaTransport.WAMediaTransport_Integral{
				FileSHA256:        up.FileSHA256,
				MediaKey:          up.MediaKey,
				FileEncSHA256:     up.FileEncSHA256,
				DirectPath:        &up.DirectPath,
				MediaKeyTimestamp: proto.Int64(time.Now().Unix()),
			},
			Ancillary: &waMediaTransport.WAMediaTransport_Ancillary{
				FileLength: proto.Uint64(uint64(len(data))),
				Mimetype:   &mime,
				// Messenger's own apps do not show media without this (and iOS not without a size).
				Thumbnail: &waMediaTransport.WAMediaTransport_Ancillary_Thumbnail{
					ThumbnailWidth:  proto.Uint32(uint32(thumbW)),
					ThumbnailHeight: proto.Uint32(uint32(thumbH)),
				},
				ObjectID: &up.ObjectID,
			},
		}
		content := &waConsumerApplication.ConsumerApplication_Content{}
		if photo {
			msg := &waConsumerApplication.ConsumerApplication_ImageMessage{}
			err = msg.Set(&waMediaTransport.ImageTransport{
				Integral:  &waMediaTransport.ImageTransport_Integral{Transport: transport},
				Ancillary: &waMediaTransport.ImageTransport_Ancillary{Width: proto.Uint32(uint32(width)), Height: proto.Uint32(uint32(height))},
			})
			content.Content = &waConsumerApplication.ConsumerApplication_Content_ImageMessage{ImageMessage: msg}
		} else {
			msg := &waConsumerApplication.ConsumerApplication_DocumentMessage{FileName: &name}
			err = msg.Set(&waMediaTransport.DocumentTransport{
				Integral:  &waMediaTransport.DocumentTransport_Integral{Transport: transport},
				Ancillary: &waMediaTransport.DocumentTransport_Ancillary{},
			})
			content.Content = &waConsumerApplication.ConsumerApplication_Content_DocumentMessage{DocumentMessage: msg}
		}
		if err != nil {
			h.fail(req.ID, "SEND_FAILED")
			return
		}
		app := &waConsumerApplication.ConsumerApplication{
			Payload: &waConsumerApplication.ConsumerApplication_Payload{
				Payload: &waConsumerApplication.ConsumerApplication_Payload_Content{Content: content},
			},
		}
		resp, err := cli.SendFBMessage(ctx, secureJID(key, tt), app, h.secureMeta(req, key, tt),
			whatsmeow.SendRequestExtra{ID: strconv.FormatInt(otid, 10)})
		if err != nil {
			h.fail(req.ID, sendError(err))
			return
		}
		h.reply(req.ID, map[string]any{"messageId": resp.ID, "time": resp.Timestamp.UnixMilli()})
		return
	}

	uploaded, err := h.client.GetHTTP().SendMercuryUploadRequest(ctx, key, &httpclient.MercuryUploadMedia{
		Filename:  name,
		MimeType:  mime,
		MediaData: data,
	})
	if err != nil {
		h.fail(req.ID, sendError(err))
		return
	}
	fbid := uploaded.Payload.RealMetadata.GetFbId()
	if fbid == 0 {
		h.fail(req.ID, "SEND_FAILED")
		return
	}
	resp, err := h.client.ExecuteTasks(ctx, &socket.SendMessageTask{
		ThreadId:         key,
		Otid:             otid,
		Source:           table.MESSENGER_INBOX_IN_THREAD,
		InitiatingSource: table.FACEBOOK_INBOX,
		SendType:         table.MEDIA,
		SyncGroup:        1,
		AttachmentFBIds:  []int64{fbid},
		ReplyMetaData:    plainReply(req),
	})
	if err != nil {
		h.fail(req.ID, sendError(err))
		return
	}
	messageID := ""
	otidText := strconv.FormatInt(otid, 10)
	if resp != nil {
		for _, r := range resp.LSReplaceOptimsiticMessage {
			if r.OfflineThreadingId == otidText {
				messageID = r.MessageId
				break
			}
		}
	}
	if messageID == "" {
		h.fail(req.ID, "SEND_FAILED")
		return
	}
	h.reply(req.ID, map[string]any{"messageId": messageID, "time": time.Now().UnixMilli()})
}

// fitIn: a picture's size made to fit a square of the given side, keeping its shape; a square when unknown.
func fitIn(width, height, side int) (int, int) {
	if width <= 0 || height <= 0 {
		return side, side
	}
	if width <= side && height <= side {
		return width, height
	}
	if width >= height {
		return side, max(1, height*side/width)
	}
	return max(1, width*side/height), side
}

// validMime: a plain type/subtype as AstraChat names it, nothing that could carry more.
func validMime(mime string) bool {
	if len(mime) < 3 || len(mime) > 100 || strings.Count(mime, "/") != 1 {
		return false
	}
	for _, c := range mime {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '/' || c == '.' || c == '-' || c == '+') {
			return false
		}
	}
	return true
}

func (h *helper) markRead(req request) {
	key, tt, ok := h.threadKey(req.ID, req.Thread)
	if !ok {
		return
	}
	at := req.Time
	if at <= 0 {
		at = time.Now().UnixMilli()
	}
	ctx, cancel := context.WithTimeout(h.ctx, 20*time.Second)
	defer cancel()

	if tt.IsWhatsApp() {
		if len(req.IDs) > 500 {
			h.fail(req.ID, "BAD_REQUEST")
			return
		}
		// Facebook keeps a secure chat's unread mark on the plain thread it grew out of (or on the same key, for a
		// one-to-one chat moved over): that thread is marked read too, else the chat comes back unread at every start.
		plainDone := h.markPlainRead(ctx, key, at)
		if len(req.IDs) == 0 {
			if plainDone {
				h.reply(req.ID, nil)
			} else {
				h.fail(req.ID, "SEND_FAILED")
			}
			return
		}
		cli := h.secureClient()
		if cli == nil {
			h.fail(req.ID, "SECURE_NOT_READY")
			return
		}
		sender := waTypes.EmptyJID
		if req.Sender != "" {
			parsed, err := waTypes.ParseJID(req.Sender)
			if err != nil {
				h.fail(req.ID, "BAD_REQUEST")
				return
			}
			sender = parsed
		}
		ids := make([]waTypes.MessageID, len(req.IDs))
		copy(ids, req.IDs)
		if err := cli.MarkRead(ctx, ids, time.UnixMilli(at), secureJID(key, tt), sender); err != nil {
			h.fail(req.ID, sendError(err))
			return
		}
		h.reply(req.ID, nil)
		return
	}

	if _, err := h.client.ExecuteTasks(ctx, &socket.ThreadMarkReadTask{ThreadId: key, LastReadWatermarkTs: at, SyncGroup: 1}); err != nil {
		h.fail(req.ID, sendError(err))
		return
	}
	h.reply(req.ID, nil)
}

// markPlainRead marks read, up to at, the plain threads behind a secure chat: those linked to it and its own key.
// It tells whether Facebook took at least one of them.
func (h *helper) markPlainRead(ctx context.Context, key, at int64) bool {
	h.stateLock.Lock()
	keys := []int64{key}
	for open, secure := range h.secureKeys {
		if secure == key && open != key {
			keys = append(keys, open)
		}
	}
	h.stateLock.Unlock()

	done := false
	for _, k := range keys {
		if _, err := h.client.ExecuteTasks(ctx, &socket.ThreadMarkReadTask{ThreadId: k, LastReadWatermarkTs: at, SyncGroup: 1}); err == nil {
			done = true
		}
	}
	return done
}

// ---- What Messenger sends ----

func (h *helper) onMetaEvent(_ context.Context, evt any) {
	switch e := evt.(type) {
	case *table.LSTable:
		h.onTable(e, false)
		h.rememberCookies(true)
	case *messagix.ConnectedEvent:
		h.diag("socket: connected")
		h.event("connected", nil)
		h.rememberCookies(true)
		go h.connectE2EE()
	case *messagix.ReconnectedEvent:
		h.event("connected", nil)
		go h.connectE2EE()
	case *messagix.TransientDisconnectEvent:
		h.event("disconnected", nil)
	case *messagix.PermanentErrorEvent:
		h.diag("socket: permanent error: " + e.Err.Error())
		h.event("problem", map[string]any{"reason": "SESSION_ENDED"})
	}
}

// historyMessages is how many messages of a conversation the first page brings to AstraChat at most.
const historyMessages = 40

func (h *helper) onTable(tbl *table.LSTable, initial bool) {
	if tbl == nil {
		return
	}
	h.stateLock.Lock()
	for _, c := range tbl.LSVerifyContactRowExists {
		if c.ContactId != 0 && c.Name != "" {
			h.names[c.ContactId] = c.Name
		}
		if c.ContactId != 0 && c.ProfilePictureUrl != "" {
			h.pictures[c.ContactId] = c.ProfilePictureUrl
		}
	}
	for _, c := range tbl.LSDeleteThenInsertContact {
		if c.Id != 0 && c.Name != "" {
			h.names[c.Id] = c.Name
		}
		if c.Id != 0 && c.ProfilePictureUrl != "" {
			h.pictures[c.Id] = c.ProfilePictureUrl
		}
	}
	for _, m := range tbl.LSUpdateThreadAuthorityAndMappingWithOTIDFromJID {
		if m.ThreadKey > 0 && m.ThreadJID > 0 {
			h.secureKeys[m.ThreadKey] = m.ThreadJID
		}
	}
	for _, m := range tbl.LSVerifyHybridThreadExists {
		if m.ThreadKey > 0 && m.ThreadJID > 0 {
			h.secureKeys[m.ThreadKey] = m.ThreadJID
		}
	}
	for _, c := range tbl.LSCreateOpenToE2EEThreadLink {
		if c.OpenThreadID > 0 && c.ArmadilloThreadID > 0 {
			h.secureKeys[c.OpenThreadID] = c.ArmadilloThreadID // the old chat goes on, encrypted, under this key
		}
	}
	threads := listedThreads(tbl)
	for _, t := range threads {
		key, tt := h.effectiveThread(t)
		h.threadTypes[key] = tt
		if inboxThread(t) && t.LastActivityTimestampMs > h.threadTimes[key] {
			h.threadTimes[key] = t.LastActivityTimestampMs
		}
		if t.ThreadPictureUrl != "" {
			h.threadPictures[key] = t.ThreadPictureUrl
		}
	}
	for _, t := range tbl.LSSetThreadImageURL {
		if t.ThreadKey != 0 && t.ImageURL != "" {
			key := t.ThreadKey
			if secure, ok := h.secureKeys[key]; ok {
				key = secure
			}
			h.threadPictures[key] = t.ImageURL
		}
	}
	h.stateLock.Unlock()

	upserts, inserts := tbl.WrapMessages()
	byThread := map[int64][]*table.WrappedMessage{}
	for _, u := range upserts {
		for _, m := range u.Messages {
			byThread[m.ThreadKey] = append(byThread[m.ThreadKey], m)
		}
	}

	for _, t := range threads {
		if !inboxThread(t) {
			continue
		}
		h.stateLock.Lock()
		key, tt := h.effectiveThread(t)
		h.stateLock.Unlock()
		messages := []map[string]any{}
		if initial {
			list := byThread[t.ThreadKey]
			for _, m := range inserts {
				if m.ThreadKey == t.ThreadKey {
					list = append(list, m)
				}
			}
			sort.Slice(list, func(i, j int) bool { return list[i].TimestampMs > list[j].TimestampMs })
			for _, m := range list {
				if len(messages) >= historyMessages {
					break
				}
				if f := h.messageFields(m); f != nil {
					messages = append(messages, f)
				}
			}
		}
		if key != t.ThreadKey {
			// The older, unencrypted messages stay under Facebook's key; the conversation is the secure one now.
			for _, m := range messages {
				m["thread"] = strconv.FormatInt(key, 10)
			}
		}
		h.event("chat", map[string]any{
			"thread":   strconv.FormatInt(key, 10),
			"name":     h.threadName(key, h.threadName(t.ThreadKey, t.ThreadName)),
			"isGroup":  !tt.IsOneToOne(),
			"secure":   tt.IsWhatsApp(),
			"unread":   t.LastActivityTimestampMs > t.LastReadWatermarkTimestampMs,
			"time":     t.LastActivityTimestampMs,
			"snippet":  t.Snippet,
			"messages": messages,
		})
	}

	if !initial {
		live := inserts
		for _, list := range byThread {
			live = append(live, list...)
		}
		for _, m := range live {
			f := h.messageFields(m)
			if f == nil {
				continue
			}
			h.stateLock.Lock()
			key := m.ThreadKey
			if secure, ok := h.secureKeys[key]; ok {
				key = secure
				f["thread"] = strconv.FormatInt(key, 10)
			}
			tt := h.threadTypes[key]
			h.stateLock.Unlock()
			f["chatName"] = h.threadName(key, "")
			f["isGroup"] = tt != 0 && !tt.IsOneToOne()
			h.event("message", f)
		}
	}

	// Reactions of ordinary chats (also of the older messages of a chat moved to encryption: under its secure key).
	plainReaction := func(thread int64, message string, actor int64, emoji string) {
		if thread == 0 || message == "" || len(message) > 128 || actor == 0 {
			return
		}
		h.stateLock.Lock()
		if secure, ok := h.secureKeys[thread]; ok {
			thread = secure
		}
		tt := h.threadTypes[thread]
		h.stateLock.Unlock()
		h.event("reaction", map[string]any{
			"thread":    strconv.FormatInt(thread, 10),
			"isGroup":   tt != 0 && !tt.IsOneToOne(),
			"messageId": message,
			"actor":     strconv.FormatInt(actor, 10),
			"fromMe":    actor == h.self,
			"emoji":     variationselector.FullyQualify(emoji),
		})
	}
	for _, r := range tbl.LSUpsertReaction {
		plainReaction(r.ThreadKey, r.MessageId, r.ActorId, r.Reaction)
	}
	for _, r := range tbl.LSDeleteReaction {
		plainReaction(r.ThreadKey, r.MessageId, r.ActorId, "")
	}

	for _, r := range tbl.LSUpdateReadReceipt {
		if r.ContactId == h.self && r.ThreadKey != 0 {
			key := r.ThreadKey
			h.stateLock.Lock()
			if secure, ok := h.secureKeys[key]; ok {
				key = secure
			}
			h.stateLock.Unlock()
			h.event("read", map[string]any{"thread": strconv.FormatInt(key, 10), "time": r.ReadWatermarkTimestampMs})
		}
	}
}

// listedThreads gives every conversation a page carries. Messenger sends the ordinary ones whole
// (LSDeleteThenInsertThread) and the end-to-end encrypted ones - since 2024 all new private chats, so the newest of
// the list - only as LSUpdateOrInsertThread; the Meta bridge reads both the same way. A thread in both is taken once.
func listedThreads(tbl *table.LSTable) []*table.LSDeleteThenInsertThread {
	threads := make([]*table.LSDeleteThenInsertThread, 0, len(tbl.LSDeleteThenInsertThread)+len(tbl.LSUpdateOrInsertThread))
	seen := make(map[int64]bool, cap(threads))
	for _, t := range tbl.LSDeleteThenInsertThread {
		seen[t.ThreadKey] = true
		threads = append(threads, t)
	}
	for _, u := range tbl.LSUpdateOrInsertThread {
		if u == nil || seen[u.ThreadKey] {
			continue
		}
		seen[u.ThreadKey] = true
		threads = append(threads, &table.LSDeleteThenInsertThread{
			LastActivityTimestampMs:      u.LastActivityTimestampMs,
			LastReadWatermarkTimestampMs: u.LastReadWatermarkTimestampMs,
			Snippet:                      u.Snippet,
			ThreadName:                   u.ThreadName,
			ThreadPictureUrl:             u.ThreadPictureUrl,
			ThreadKey:                    u.ThreadKey,
			ThreadType:                   u.ThreadType,
			FolderName:                   u.FolderName,
			ParentThreadKey:              u.ParentThreadKey,
		})
	}
	return threads
}

// inboxThread keeps the conversations of the owner's inbox: not spam, not community sub-threads.
func inboxThread(t *table.LSDeleteThenInsertThread) bool {
	if t.ThreadKey <= 0 || t.ParentThreadKey != 0 {
		return false
	}
	switch t.ThreadType {
	case table.ONE_TO_ONE, table.GROUP_THREAD, table.ENCRYPTED_OVER_WA_ONE_TO_ONE, table.ENCRYPTED_OVER_WA_GROUP:
	default:
		return false
	}
	// "e2ee_cutover": an ordinary chat Facebook has moved to end-to-end encryption (since 2024 the default for
	// private chats, so most of the newest ones). It is in the inbox like any other. Message requests, spam,
	// archived and the like stay out, in both forms.
	return t.FolderName == "" || t.FolderName == "inbox" || t.FolderName == folderCutover
}

const folderCutover = "e2ee_cutover"

// effectiveThread gives the key and type under which a conversation is shown and written to: the secure one for a
// chat Facebook has moved to encryption, as the Meta bridge does. The caller holds stateLock.
func (h *helper) effectiveThread(t *table.LSDeleteThenInsertThread) (int64, table.ThreadType) {
	key, tt := t.ThreadKey, t.ThreadType
	if secure, ok := h.secureKeys[key]; ok {
		key = secure
		if !tt.IsWhatsApp() {
			if tt.IsOneToOne() {
				tt = table.ENCRYPTED_OVER_WA_ONE_TO_ONE
			} else {
				tt = table.ENCRYPTED_OVER_WA_GROUP
			}
		}
	}
	if strings.HasPrefix(t.FolderName, folderCutover) && tt == table.ONE_TO_ONE {
		tt = table.ENCRYPTED_OVER_WA_ONE_TO_ONE // a one-to-one chat keeps its key: the other person's
	}
	return key, tt
}

func (h *helper) name(id int64) string {
	h.stateLock.Lock()
	defer h.stateLock.Unlock()
	return h.names[id]
}

func (h *helper) threadName(key int64, given string) string {
	if given != "" {
		return given
	}
	return h.name(key) // a one-to-one thread has the key of the other person
}

// messageFields describes a message for AstraChat; nil for what is not shown (unsent messages, empty rows).
func (h *helper) messageFields(m *table.WrappedMessage) map[string]any {
	if m == nil || m.LSInsertMessage == nil || m.IsUnsent || m.MessageId == "" {
		return nil
	}
	kind := "text"
	text := m.Text
	switch {
	case len(m.Stickers) > 0:
		kind = "sticker"
	case len(m.BlobAttachments) > 0:
		kind = attachmentKind(m.BlobAttachments[0].AttachmentType)
		if text == "" && kind == "file" {
			text = m.BlobAttachments[0].Filename
		}
	case len(m.Attachments) > 0:
		kind = attachmentKind(m.Attachments[0].AttachmentType)
	case len(m.XMAAttachments) > 0:
		kind = "link"
	}
	if kind == "text" && strings.TrimSpace(text) == "" {
		return nil
	}
	fromMe := m.SenderId == h.self
	senderName := ""
	if !fromMe {
		senderName = h.name(m.SenderId)
	}
	fields := map[string]any{
		"thread":     strconv.FormatInt(m.ThreadKey, 10),
		"messageId":  m.MessageId,
		"sender":     strconv.FormatInt(m.SenderId, 10),
		"senderName": senderName,
		"fromMe":     fromMe,
		"time":       m.TimestampMs,
		"text":       text,
		"kind":       kind,
	}
	if media := plainMedia(m, kind); media != nil {
		fields["media"] = media
		if kind == "file" && text == media["name"] {
			fields["text"] = "" // the name is the attachment's
		}
	}
	if m.ReplySourceId != "" && len(m.ReplySourceId) <= 128 {
		fields["replyTo"] = m.ReplySourceId
	}
	return fields
}

// ---- Photos and files ----

// maxMedia is the largest file the helper fetches, as AstraChat keeps no larger ones.
const maxMedia = 25 << 20

// maxRef keeps refs within what AstraChat stores with an attachment; Facebook's signed addresses are well below.
const maxRef = 3000

// A ref is base64url of: 'u' and a signed address on Facebook's servers (ordinary chats), or for secure chats a
// letter for the media type and the WhatsApp-style transport (keys, hashes, path) the file is fetched with.
const (
	refURL      = 'u'
	refImage    = 'i'
	refVideo    = 'v'
	refAudio    = 'a'
	refDocument = 'd'
)

func media(name, mime string, size int64, payload []byte) map[string]any {
	ref := base64.RawURLEncoding.EncodeToString(payload)
	if len(ref) > maxRef {
		return nil
	}
	if size < 0 {
		size = 0
	}
	return map[string]any{"name": name, "mime": mime, "size": size, "ref": ref}
}

// plainMedia describes the first photo, film, voice message, file or sticker of an ordinary message.
func plainMedia(m *table.WrappedMessage, kind string) map[string]any {
	var name, mime, playable, playableMime, preview, previewMime string
	var size int64
	switch {
	case len(m.BlobAttachments) > 0:
		a := m.BlobAttachments[0]
		name, mime, size = a.Filename, a.AttachmentMimeType, a.Filesize
		playable, playableMime, preview, previewMime = a.PlayableUrl, a.PlayableUrlMimeType, a.PreviewUrl, a.PreviewUrlMimeType
	case len(m.Attachments) > 0:
		a := m.Attachments[0]
		name, mime, size = a.Filename, a.AttachmentMimeType, a.Filesize
		playable, playableMime, preview, previewMime = a.PlayableUrl, a.PlayableUrlMimeType, a.PreviewUrl, a.PreviewUrlMimeType
	case len(m.Stickers) > 0:
		a := m.Stickers[0]
		playable, playableMime, preview, previewMime = a.PlayableUrl, a.PlayableUrlMimeType, a.PreviewUrl, a.PreviewUrlMimeType
	default:
		return nil
	}
	address, addressMime := playable, playableMime
	if address == "" {
		address, addressMime = preview, previewMime
	}
	u, err := url.Parse(address)
	if address == "" || err != nil || !isPictureURL(u) {
		return nil
	}
	if mime == "" {
		mime = addressMime
	}
	if name == "" {
		name = defaultName(kind, mime)
	}
	return media(name, mime, size, append([]byte{refURL}, address...))
}

// secureMedia describes the photo, film, voice message, file or sticker of a secure message.
func secureMedia(c *waConsumerApplication.ConsumerApplication_Content) map[string]any {
	var transport *waMediaTransport.WAMediaTransport
	var letter byte
	var name, kind string
	switch {
	case c.GetImageMessage() != nil:
		t, err := c.GetImageMessage().Decode()
		if err != nil {
			return nil
		}
		transport, letter, kind = t.GetIntegral().GetTransport(), refImage, "image"
	case c.GetVideoMessage() != nil:
		t, err := c.GetVideoMessage().Decode()
		if err != nil {
			return nil
		}
		transport, letter, kind = t.GetIntegral().GetTransport(), refVideo, "video"
	case c.GetAudioMessage() != nil:
		t, err := c.GetAudioMessage().Decode()
		if err != nil {
			return nil
		}
		transport, letter, kind = t.GetIntegral().GetTransport(), refAudio, "audio"
	case c.GetDocumentMessage() != nil:
		t, err := c.GetDocumentMessage().Decode()
		if err != nil {
			return nil
		}
		transport, letter, kind = t.GetIntegral().GetTransport(), refDocument, "file"
		name = c.GetDocumentMessage().GetFileName()
	case c.GetStickerMessage() != nil:
		t, err := c.GetStickerMessage().Decode()
		if err != nil {
			return nil
		}
		transport, letter, kind = t.GetIntegral().GetTransport(), refImage, "sticker"
	default:
		return nil
	}
	integral := transport.GetIntegral()
	if integral.GetDirectPath() == "" || len(integral.GetMediaKey()) == 0 {
		return nil
	}
	payload, err := proto.MarshalOptions{Deterministic: true}.Marshal(&waMediaTransport.WAMediaTransport_Integral{
		FileSHA256:        integral.GetFileSHA256(),
		MediaKey:          integral.GetMediaKey(),
		FileEncSHA256:     integral.GetFileEncSHA256(),
		DirectPath:        integral.DirectPath,
		MediaKeyTimestamp: integral.MediaKeyTimestamp,
	})
	if err != nil {
		return nil
	}
	mime := transport.GetAncillary().GetMimetype()
	if name == "" {
		name = defaultName(kind, mime)
	}
	size := int64(transport.GetAncillary().GetFileLength())
	return media(name, mime, size, append([]byte{letter}, payload...))
}

func defaultName(kind, mime string) string {
	base := map[string]string{"image": "zdjecie", "video": "film", "audio": "nagranie", "sticker": "naklejka"}[kind]
	if base == "" {
		base = "plik"
	}
	ext := extFor(mime)
	if ext == "" {
		// No type given: the usual one of the kind, so AstraChat offers a player (it reads the content itself).
		ext = map[string]string{"audio": ".m4a", "video": ".mp4"}[kind]
	}
	return base + ext
}

func extFor(mime string) string {
	switch strings.ToLower(strings.TrimSpace(strings.Split(mime, ";")[0])) {
	case "image/jpeg":
		return ".jpg"
	case "image/png":
		return ".png"
	case "image/gif":
		return ".gif"
	case "image/webp":
		return ".webp"
	case "video/mp4":
		return ".mp4"
	case "audio/mpeg":
		return ".mp3"
	case "audio/mp4", "audio/aac", "audio/x-m4a":
		return ".m4a"
	case "audio/ogg", "audio/opus":
		return ".ogg"
	case "audio/wav", "audio/x-wav":
		return ".wav"
	case "video/quicktime":
		return ".mov"
	case "video/webm", "audio/webm":
		return ".webm"
	case "application/pdf":
		return ".pdf"
	default:
		return ""
	}
}

var errBadMedia = errors.New("bad media")

// mediaClient fetches only from Facebook's servers over HTTPS, redirects included. No cookies: the addresses are
// signed by Facebook and open on their own.
var mediaClient = &http.Client{
	Timeout: 4 * time.Minute,
	CheckRedirect: func(r *http.Request, via []*http.Request) error {
		if len(via) >= 3 || !isPictureURL(r.URL) {
			return errBadMedia
		}
		return nil
	},
}

func (h *helper) download(req request) {
	if h.client == nil {
		h.fail(req.ID, "NOT_LOGGED_IN")
		return
	}
	payload, err := base64.RawURLEncoding.DecodeString(req.Ref)
	if err != nil || len(req.Ref) > maxRef || len(payload) < 2 {
		h.fail(req.ID, "BAD_REQUEST")
		return
	}
	ctx, cancel := context.WithTimeout(h.ctx, 4*time.Minute)
	defer cancel()

	var data []byte
	switch payload[0] {
	case refURL:
		u, err := url.Parse(string(payload[1:]))
		if err != nil || !isPictureURL(u) {
			h.fail(req.ID, "BAD_REQUEST")
			return
		}
		data, err = downloadMedia(ctx, u)
		if err != nil {
			h.fail(req.ID, mediaError(err))
			return
		}
	case refImage, refVideo, refAudio, refDocument:
		var integral waMediaTransport.WAMediaTransport_Integral
		if proto.Unmarshal(payload[1:], &integral) != nil || integral.GetDirectPath() == "" {
			h.fail(req.ID, "BAD_REQUEST")
			return
		}
		cli := h.secureClient()
		if cli == nil {
			h.fail(req.ID, "SECURE_NOT_READY")
			return
		}
		mediaType := map[byte]whatsmeow.MediaType{
			refImage: whatsmeow.MediaImage, refVideo: whatsmeow.MediaVideo,
			refAudio: whatsmeow.MediaAudio, refDocument: whatsmeow.MediaDocument,
		}[payload[0]]
		data, err = cli.DownloadFB(ctx, &integral, mediaType)
		if err != nil {
			h.fail(req.ID, mediaError(err))
			return
		}
		if len(data) > maxMedia {
			h.fail(req.ID, "TOO_LARGE")
			return
		}
	default:
		h.fail(req.ID, "BAD_REQUEST")
		return
	}
	h.reply(req.ID, map[string]any{"data": base64.StdEncoding.EncodeToString(data)})
}

var errMediaGone = errors.New("media gone")
var errTooLarge = errors.New("too large")

func downloadMedia(ctx context.Context, u *url.URL) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	resp, err := mediaClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusForbidden, resp.StatusCode == http.StatusNotFound, resp.StatusCode == http.StatusGone:
		return nil, errMediaGone // the signed address expired, or the file is gone
	case resp.StatusCode != http.StatusOK:
		return nil, errBadMedia
	case resp.ContentLength > maxMedia:
		return nil, errTooLarge
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxMedia+1))
	switch {
	case err != nil:
		return nil, err
	case len(data) > maxMedia:
		return nil, errTooLarge
	case len(data) == 0:
		return nil, errBadMedia
	}
	return data, nil
}

func mediaError(err error) string {
	switch {
	case errors.Is(err, errTooLarge):
		return "TOO_LARGE"
	case errors.Is(err, errMediaGone), errors.Is(err, whatsmeow.ErrMediaDownloadFailedWith404),
		errors.Is(err, whatsmeow.ErrMediaDownloadFailedWith410), errors.Is(err, whatsmeow.ErrMediaDownloadFailedWith403):
		return "GONE"
	case errors.Is(err, context.DeadlineExceeded):
		return "NO_NETWORK"
	default:
		return "DOWNLOAD_FAILED"
	}
}

func attachmentKind(t table.AttachmentType) string {
	switch t {
	case table.AttachmentTypeImage, table.AttachmentTypeAnimatedImage, table.AttachmentTypeEphemeralImage:
		return "image"
	case table.AttachmentTypeVideo, table.AttachmentTypeEphemeralVideo:
		return "video"
	case table.AttachmentTypeAudio, table.AttachmentTypeSoundBite:
		return "audio"
	case table.AttachmentTypeSticker, table.AttachmentTypeSelfieSticker, table.AttachmentTypeThirdPartySticker:
		return "sticker"
	case table.AttachmentTypeXMA:
		return "link"
	default:
		return "file"
	}
}

// ---- Android ----

// useDNS points name lookups at the servers AstraChat read from the phone's network. Android has no
// /etc/resolv.conf, so without this Go asks 127.0.0.1:53, where nothing answers. Only IP addresses are taken;
// on Windows the list is empty and the system resolver stays.
func useDNS(servers []string) {
	var addrs []string
	for _, s := range servers {
		if ip := net.ParseIP(strings.TrimSpace(s)); ip != nil && !ip.IsUnspecified() && len(addrs) < 4 {
			addrs = append(addrs, net.JoinHostPort(ip.String(), "53"))
		}
	}
	if len(addrs) == 0 {
		return
	}
	var next uint32
	net.DefaultResolver = &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			var last error
			for range addrs {
				addr := addrs[atomic.AddUint32(&next, 1)%uint32(len(addrs))]
				conn, err := d.DialContext(ctx, network, addr)
				if err == nil {
					return conn, nil
				}
				last = err
			}
			return nil, last
		},
	}
}
