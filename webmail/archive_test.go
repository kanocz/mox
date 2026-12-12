package webmail

import (
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mjl-/bstore"

	"github.com/mjl-/mox/config"
	"github.com/mjl-/mox/mlog"
	"github.com/mjl-/mox/mox-"
	"github.com/mjl-/mox/mtastsdb"
	"github.com/mjl-/mox/queue"
	"github.com/mjl-/mox/store"
)

// tmailbox returns the messages in a mailbox of an account.
func tmailbox(t *testing.T, account, mailbox string) (msgs []string) {
	t.Helper()
	acc, err := store.OpenAccount(pkglog, account, false)
	tcheck(t, err, "open account")
	defer func() {
		err := acc.Close()
		tcheck(t, err, "close account")
	}()
	mb, err := bstore.QueryDB[store.Mailbox](ctxbg, acc.DB).FilterNonzero(store.Mailbox{Name: mailbox}).FilterEqual("Expunged", false).Get()
	if err == bstore.ErrAbsent {
		return nil
	}
	tcheck(t, err, "get mailbox")
	l, err := bstore.QueryDB[store.Message](ctxbg, acc.DB).FilterNonzero(store.Message{MailboxID: mb.ID}).FilterEqual("Expunged", false).SortAsc("UID").List()
	tcheck(t, err, "list messages")
	for _, m := range l {
		f, err := os.Open(acc.MessagePath(m.ID))
		tcheck(t, err, "open message")
		buf, err := io.ReadAll(store.FileMsgReader(m.MsgPrefix, f))
		tcheck(t, err, "read message")
		f.Close()
		msgs = append(msgs, string(buf))
	}
	return msgs
}

// MessageSubmit with a mail archive for the From domain: one copy per submit,
// that names the Bcc recipient. The Sent mailbox is as without archive.
func TestArchiveSubmit(t *testing.T) {
	mox.LimitersInit()
	os.RemoveAll("../testdata/webmail/data")
	mox.Context = ctxbg
	mox.ConfigStaticPath = filepath.FromSlash("../testdata/webmail/mox.conf")
	mox.ConfigDynamicPath = filepath.FromSlash("../testdata/webmail/domains.conf")
	mox.MustLoadConfig(true, false)
	err := store.Init(ctxbg)
	tcheck(t, err, "store init")
	defer func() {
		err := store.Close()
		tcheck(t, err, "store close")
	}()
	defer store.Switchboard()()
	err = mtastsdb.Init(false)
	tcheck(t, err, "mtastsdb init")
	defer func() {
		err := mtastsdb.Close()
		tcheck(t, err, "mtastsdb close")
	}()
	err = queue.Init()
	tcheck(t, err, "queue init")
	defer queue.Shutdown()

	log := mlog.New("webmail", nil)
	acc, err := store.OpenAccount(log, "mjl", false)
	tcheck(t, err, "open account")
	defer func() {
		err := acc.Close()
		pkglog.Check(err, "closing account")
		acc.WaitClosed()
	}()

	dom := mox.Conf.Dynamic.Domains["mox.example"]
	dom.MailArchive = &config.MailArchive{Account: "other", IncomingMailbox: "Incoming", OutgoingMailbox: "Outgoing"}
	mox.Conf.Dynamic.Domains["mox.example"] = dom

	api := Webmail{maxMessageSize: 1024 * 1024, cookiePath: "/webmail/"}
	reqInfo := requestInfo{log, "mjl@mox.example", acc, "", nil, &http.Request{RemoteAddr: "127.0.0.1:1234"}}
	ctx := context.WithValue(ctxbg, requestInfoCtxKey, reqInfo)

	msg := SubmitMessage{
		From:      "mjl <mjl@mox.example>",
		To:        []string{"to@remote.example"},
		Cc:        []string{"cc@remote.example"},
		Bcc:       []string{"bcc@remote.example"},
		Subject:   "test email",
		TextBody:  "this is the content\n",
		UserAgent: "moxwebmail/dev",
	}
	api.MessageSubmit(ctx, msg)

	msgs := tmailbox(t, "other", "Outgoing")
	tcompare(t, len(msgs), 1)
	_, fields, ok := queue.ParseArchiveHeaders([]byte(msgs[0]))
	tcompare(t, ok, true)
	exp := []queue.ArchiveField{
		{"Direction", "outgoing"},
		{"Via", "webmail"},
		{"Account", "mjl"},
		{"Login", "mjl@mox.example"},
		{"Msg-From", "mjl@mox.example"},
		{"Rcpt", "to@remote.example"},
		{"Rcpt", "cc@remote.example"},
		{"Rcpt", "bcc@remote.example"},
	}
	tcompare(t, fields, exp)
	// The copy is the message as sent: DKIM-signed, without Bcc header. The copy in
	// Sent has the Bcc header as before, and no archive headers.
	tcompare(t, strings.Contains(msgs[0], "\r\nDKIM-Signature: "), true)
	tcompare(t, strings.Contains(msgs[0], "\r\nBcc: "), false)
	sent := tmailbox(t, "mjl", "Sent")
	tcompare(t, len(sent), 1)
	tcompare(t, strings.Contains(sent[0], "Bcc: <bcc@remote.example>\r\n"), true)
	tcompare(t, strings.Contains(sent[0], "X-Mox-Archive"), false)
	n, err := queue.Count(ctxbg)
	tcheck(t, err, "queue count")
	tcompare(t, n, 3)

	// Delayed delivery: archived at submit, with the planned time.
	later := time.Now().Add(time.Hour).Round(time.Second)
	msg.FutureRelease = &later
	api.MessageSubmit(ctx, msg)
	msgs = tmailbox(t, "other", "Outgoing")
	tcompare(t, len(msgs), 2)
	_, fields, _ = queue.ParseArchiveHeaders([]byte(msgs[1]))
	tcompare(t, fields, append(exp, queue.ArchiveField{"Deliver-After", later.UTC().Format(time.RFC3339)}))
	msg.FutureRelease = nil

	// From address of the same account at a domain without archive: no copy.
	msg.From = "mox@other.example"
	api.MessageSubmit(ctx, msg)
	tcompare(t, len(tmailbox(t, "other", "Outgoing")), 2)
	tcompare(t, len(tmailbox(t, "mjl", "Sent")), 3)
}
