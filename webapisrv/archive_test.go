package webapisrv

import (
	"io"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mjl-/bstore"

	"github.com/mjl-/mox/config"
	"github.com/mjl-/mox/mlog"
	"github.com/mjl-/mox/mox-"
	"github.com/mjl-/mox/queue"
	"github.com/mjl-/mox/store"
	"github.com/mjl-/mox/webapi"
)

// tmailbox returns the messages in a mailbox of an account.
func tmailbox(t *testing.T, account, mailbox string) (msgs []string) {
	t.Helper()
	acc, err := store.OpenAccount(mlog.New("webapisrv", nil), account, false)
	tcheckf(t, err, "open account")
	defer func() {
		err := acc.Close()
		tcheckf(t, err, "close account")
	}()
	mb, err := bstore.QueryDB[store.Mailbox](ctxbg, acc.DB).FilterNonzero(store.Mailbox{Name: mailbox}).FilterEqual("Expunged", false).Get()
	if err == bstore.ErrAbsent {
		return nil
	}
	tcheckf(t, err, "get mailbox")
	l, err := bstore.QueryDB[store.Message](ctxbg, acc.DB).FilterNonzero(store.Message{MailboxID: mb.ID}).FilterEqual("Expunged", false).SortAsc("UID").List()
	tcheckf(t, err, "list messages")
	for _, m := range l {
		f, err := os.Open(acc.MessagePath(m.ID))
		tcheckf(t, err, "open message")
		buf, err := io.ReadAll(store.FileMsgReader(m.MsgPrefix, f))
		tcheckf(t, err, "read message")
		f.Close()
		msgs = append(msgs, string(buf))
	}
	return msgs
}

// Send with a mail archive for the From domain: one copy per call, with and
// without SaveSent, and for delayed delivery. Results and the Sent mailbox are
// as without archive.
func TestArchiveSend(t *testing.T) {
	mox.LimitersInit()
	os.RemoveAll("../testdata/webapisrv/data")
	mox.Context = ctxbg
	mox.ConfigStaticPath = filepath.FromSlash("../testdata/webapisrv/mox.conf")
	mox.MustLoadConfig(true, false)
	err := store.Init(ctxbg)
	tcheckf(t, err, "store init")
	defer func() {
		err := store.Close()
		tcheckf(t, err, "store close")
	}()
	defer store.Switchboard()()
	err = queue.Init()
	tcheckf(t, err, "queue init")
	defer queue.Shutdown()

	log := mlog.New("webapisrv", nil)
	acc, err := store.OpenAccount(log, "mjl", false)
	tcheckf(t, err, "open account")
	const pw = "test1234"
	err = acc.SetPassword(log, pw)
	tcheckf(t, err, "set password")
	defer func() {
		err := acc.Close()
		log.Check(err, "closing account")
		acc.WaitClosed()
	}()

	dom := mox.Conf.Dynamic.Domains["mox.example"]
	dom.MailArchive = &config.MailArchive{Account: "other", IncomingMailbox: "Incoming", OutgoingMailbox: "Outgoing"}
	mox.Conf.Dynamic.Domains["mox.example"] = dom

	s := NewServer(100*1024, "/webapi/", false).(server)
	hs := httptest.NewServer(s)
	defer hs.Close()
	client := webapi.Client{BaseURL: hs.URL + "/v0/", Username: "mjl@mox.example", Password: pw}

	req := webapi.SendRequest{
		Message: webapi.Message{
			From:      []webapi.NameAddress{{Name: "mjl", Address: "mjl@mox.example"}},
			To:        []webapi.NameAddress{{Address: "to@remote.example"}},
			CC:        []webapi.NameAddress{{Address: "cc@remote.example"}},
			BCC:       []webapi.NameAddress{{Address: "bcc@remote.example"}},
			MessageID: "<same@mox.example>",
			Subject:   "test",
			Text:      "hi\n",
		},
	}
	check := func(n int, login string, extra ...queue.ArchiveField) {
		t.Helper()
		msgs := tmailbox(t, "other", "Outgoing")
		tcompare(t, len(msgs), n)
		_, fields, ok := queue.ParseArchiveHeaders([]byte(msgs[n-1]))
		tcompare(t, ok, true)
		exp := []queue.ArchiveField{
			{"Direction", "outgoing"},
			{"Via", "webapi"},
			{"Account", "mjl"},
			{"Login", login},
			{"Msg-From", "mjl@mox.example"},
			{"Rcpt", "to@remote.example"},
			{"Rcpt", "cc@remote.example"},
			{"Rcpt", "bcc@remote.example"},
		}
		tcompare(t, fields, append(exp, extra...))
		// The message that is sent has no Bcc header. The archive block has the address.
		tcompare(t, strings.Count(msgs[n-1], "bcc@remote.example"), 1)
		tcompare(t, strings.Contains(strings.ToLower(msgs[n-1]), "message-id: <same@mox.example>\r\n"), true)
	}

	// Without SaveSent.
	resp, err := client.Send(ctxbg, req)
	tcheckf(t, err, "send")
	tcompare(t, resp.MessageID, "<same@mox.example>")
	tcompare(t, len(resp.Submissions), 3)
	check(1, "mjl@mox.example")
	tcompare(t, len(tmailbox(t, "mjl", "Sent")), 0)

	// With SaveSent: same Message-ID again, a second copy. Sent gets its usual copy.
	req.SaveSent = true
	_, err = client.Send(ctxbg, req)
	tcheckf(t, err, "send")
	check(2, "mjl@mox.example")
	sent := tmailbox(t, "mjl", "Sent")
	tcompare(t, len(sent), 1)
	tcompare(t, strings.Contains(sent[0], "X-Mox-Archive"), false)

	// Delayed delivery: archived now, with the planned time.
	later := time.Now().Add(time.Hour).Round(time.Second)
	req.FutureRelease = &later
	_, err = client.Send(ctxbg, req)
	tcheckf(t, err, "send")
	check(3, "mjl@mox.example", queue.ArchiveField{"Deliver-After", later.UTC().Format(time.RFC3339)})
	req.FutureRelease = nil

	// Login address with a unique fromid per recipient: still one copy.
	client.Username = "mjl+fromid@mox.example"
	req.Message.From[0].Address = "mjl@mox.example"
	resp, err = client.Send(ctxbg, req)
	tcheckf(t, err, "send")
	tcompare(t, resp.Submissions[0].FromID != "" && resp.Submissions[0].FromID != resp.Submissions[1].FromID, true)
	check(4, "mjl+fromid@mox.example")

	// Nothing waits for a retry.
	n, err := bstore.QueryDB[queue.ArchiveJob](ctxbg, queue.DB).Count()
	tcheckf(t, err, "count archive jobs")
	tcompare(t, n, 0)
}
