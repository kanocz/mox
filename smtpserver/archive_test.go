package smtpserver

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net"
	"net/mail"
	"net/textproto"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mjl-/bstore"

	"github.com/mjl-/mox/dns"
	"github.com/mjl-/mox/imapclient"
	"github.com/mjl-/mox/imapserver"
	"github.com/mjl-/mox/mox-"
	"github.com/mjl-/mox/queue"
	"github.com/mjl-/mox/smtp"
	"github.com/mjl-/mox/smtpclient"
	"github.com/mjl-/mox/srs"
	"github.com/mjl-/mox/store"
)

// Config ../testdata/smtp/archive/domains.conf: work.example has a mail archive
// that stores spam, strict.example has one that does not, both in account
// "archive". sub.work.example, notwork.example and private.example have none.
// alice and bob are the employees, carol only has a private address.

func archiveResolver() *dns.MockResolver {
	return &dns.MockResolver{
		A: map[string][]string{
			"example.org.":      {"127.0.0.1"},  // For mx check.
			"mail.example.org.": {"127.0.0.10"}, // For iprev pass.
		},
		TXT: map[string][]string{
			"example.org.":        {"v=spf1 ip4:127.0.0.10 -all"},
			"_dmarc.example.org.": {"v=DMARC1;p=reject; rua=mailto:dmarcrpt@example.org"},
		},
		PTR: map[string][]string{
			"127.0.0.10": {"mail.example.org."}, // For iprev pass.
		},
	}
}

func newArchiveTestServer(t *testing.T) *testserver {
	ts := newTestServer(t, filepath.FromSlash("../testdata/smtp/archive/mox.conf"), archiveResolver())
	for _, name := range []string{"alice", "bob", "carol"} {
		acc, err := store.OpenAccount(pkglog, name, false)
		tcheck(t, err, "open account")
		err = acc.SetPassword(pkglog, password0)
		tcheck(t, err, "set password")
		err = acc.Close()
		tcheck(t, err, "close account")
		acc.WaitClosed()
	}
	return ts
}

// tmailbox returns the messages in a mailbox of an account, as an IMAP client
// would fetch them. A mailbox that does not exist has no messages.
func tmailbox(t *testing.T, account, mailbox string) (msgs []string, l []store.Message) {
	t.Helper()
	acc, err := store.OpenAccount(pkglog, account, false)
	tcheck(t, err, "open account")
	defer func() {
		err := acc.Close()
		tcheck(t, err, "close account")
		acc.WaitClosed()
	}()
	mb, err := bstore.QueryDB[store.Mailbox](ctxbg, acc.DB).FilterNonzero(store.Mailbox{Name: mailbox}).FilterEqual("Expunged", false).Get()
	if err == bstore.ErrAbsent {
		return nil, nil
	}
	tcheck(t, err, "get mailbox")
	l, err = bstore.QueryDB[store.Message](ctxbg, acc.DB).FilterNonzero(store.Message{MailboxID: mb.ID}).FilterEqual("Expunged", false).SortAsc("UID").List()
	tcheck(t, err, "list messages")
	for _, m := range l {
		f, err := os.Open(acc.MessagePath(m.ID))
		tcheck(t, err, "open message")
		buf, err := io.ReadAll(store.FileMsgReader(m.MsgPrefix, f))
		tcheck(t, err, "read message")
		f.Close()
		tcompare(t, int64(len(buf)), m.Size)
		msgs = append(msgs, string(buf))
	}
	return msgs, l
}

func tcount(t *testing.T, account, mailbox string, exp int) {
	t.Helper()
	msgs, _ := tmailbox(t, account, mailbox)
	if len(msgs) != exp {
		t.Fatalf("account %s, mailbox %s: %d messages, expected %d", account, mailbox, len(msgs), exp)
	}
}

// tarchive returns the fields of the archive block of the last message in an
// archive mailbox, the message after the block, and the message record.
func tarchive(t *testing.T, mailbox string, expCount int) (fields []queue.ArchiveField, rest string, m store.Message) {
	t.Helper()
	msgs, l := tmailbox(t, "archive", mailbox)
	if len(msgs) != expCount {
		t.Fatalf("archive mailbox %s: %d messages, expected %d", mailbox, len(msgs), expCount)
	}
	msg := msgs[len(msgs)-1]
	id, fields, ok := queue.ParseArchiveHeaders([]byte(msg))
	if !ok {
		t.Fatalf("no valid archive block in message:\n%s", msg)
	}
	_, rest, _ = strings.Cut(msg, "X-Mox-Archive-End: "+id+"\r\n")
	return fields, rest, l[len(l)-1]
}

func tfield(fields []queue.ArchiveField, name string) (l []string) {
	for _, f := range fields {
		if f[0] == name {
			l = append(l, f[1])
		}
	}
	return l
}

// tqueued returns the recipients of messages in the queue, and empties the queue.
func tqueued(t *testing.T) (rcpts []string) {
	t.Helper()
	l, err := queue.List(ctxbg, queue.Filter{}, queue.Sort{})
	tcheck(t, err, "list queue")
	for _, qm := range l {
		rcpts = append(rcpts, qm.Recipient().String())
	}
	_, err = queue.Drop(ctxbg, pkglog, queue.Filter{})
	tcheck(t, err, "drop queue")
	return rcpts
}

// tjunkReputation makes an account treat mail from remote@example.org as junk,
// by adding three junk messages from that sender to its Inbox.
func tjunkReputation(t *testing.T, account string) {
	t.Helper()
	acc, err := store.OpenAccount(pkglog, account, false)
	tcheck(t, err, "open account")
	defer func() {
		err := acc.Close()
		tcheck(t, err, "close account")
		acc.WaitClosed()
	}()
	for range 3 {
		m := store.Message{
			RemoteIP:          "127.0.0.10",
			RemoteIPMasked1:   "127.0.0.10",
			RemoteIPMasked2:   "127.0.0.0",
			RemoteIPMasked3:   "127.0.0.0",
			MailFrom:          "remote@example.org",
			MailFromLocalpart: smtp.Localpart("remote"),
			MailFromDomain:    "example.org",
			RcptToLocalpart:   smtp.Localpart(account),
			RcptToDomain:      "work.example",
			MsgFromLocalpart:  smtp.Localpart("remote"),
			MsgFromDomain:     "example.org",
			MsgFromOrgDomain:  "example.org",
			MsgFromValidated:  true,
			MsgFromValidation: store.ValidationStrict,
			Flags:             store.Flags{Seen: true, Junk: true},
			Size:              int64(len(deliverMessage)),
		}
		tinsertmsg(t, acc, "Inbox", &m, deliverMessage)
	}
}

func archiveMessage(id, to string) string {
	return strings.ReplaceAll(`From: <remote@example.org>
To: <`+to+`>
Subject: test
Message-Id: <`+id+`@example.org>

test email `+id+`
`, "\n", "\r\n")
}

// tdeliver sends a message in one transaction and returns the error for the
// transaction, as the sending server sees it.
func (ts *testserver) tdeliver(mailFrom string, rcptTo []string, msg string) (rerr error) {
	ts.t.Helper()
	ts.run(func(client *smtpclient.Client) {
		ts.t.Helper()
		resps, err := client.DeliverMultiple(ctxbg, mailFrom, rcptTo, int64(len(msg)), strings.NewReader(msg), true, true, false)
		rerr = err
		for _, r := range resps {
			if rerr == nil && r.Code != smtp.C250Completed {
				rerr = smtpclient.Error(r)
			}
		}
	})
	return rerr
}

func TestArchiveIncoming(t *testing.T) {
	ts := newArchiveTestServer(t)
	defer ts.close()

	const from = "remote@example.org"

	// Direct address at the archived domain.
	msg := archiveMessage("direct", "alice@work.example")
	err := ts.tdeliver(from, []string{"alice@work.example"}, msg)
	tcheck(t, err, "deliver")
	tcount(t, "alice", "Inbox", 1)
	fields, rest, m := tarchive(t, "Incoming", 1)
	tcompare(t, fields, []queue.ArchiveField{
		{"Direction", "incoming"},
		{"Delivery", "accepted"},
		{"Mail-From", "remote@example.org"},
		{"Rcpt", "alice@work.example"},
		{"Remote-IP", "127.0.0.10"},
		{"SPF", "pass"},
		{"DMARC", "pass"},
		{"IPRev", "pass"},
		{"From-Validated", "yes"},
	})
	// Headers added at reception, then the message exactly as received. No header
	// that names an account or mailbox of the recipient.
	tcompare(t, strings.HasPrefix(rest, "Return-Path: <remote@example.org>\r\nAuthentication-Results: mox.example;"), true)
	tcompare(t, strings.HasSuffix(rest, msg), true)
	tcompare(t, strings.Contains(rest, "Delivered-To"), false)
	// No flags or keywords, although the archive account has automatic junk flags.
	tcompare(t, m.Flags, store.Flags{})
	tcompare(t, len(m.Keywords), 0)

	// Address variants (case, catchall separator) select the archive by the domain
	// of the address as given.
	err = ts.tdeliver(from, []string{"Alice+orders@WORK.example"}, archiveMessage("variant", "alice@work.example"))
	tcheck(t, err, "deliver")
	fields, _, _ = tarchive(t, "Incoming", 2)
	tcompare(t, tfield(fields, "Rcpt"), []string{"Alice+orders@work.example"})

	// Alias, an explicit member and another employee in one transaction: one copy.
	// The members of the alias are not named.
	err = ts.tdeliver(from, []string{"team@work.example", "alice@work.example", "bob@work.example"}, archiveMessage("alias", "team@work.example"))
	tcheck(t, err, "deliver")
	tcount(t, "alice", "Inbox", 3)
	tcount(t, "bob", "Inbox", 1)
	fields, rest, _ = tarchive(t, "Incoming", 3)
	tcompare(t, tfield(fields, "Rcpt"), []string{"alice@work.example", "bob@work.example", "team@work.example"})
	tcompare(t, strings.Contains(rest, "for <"), false)

	// Bcc: the archived domain is not in any header. Still archived.
	err = ts.tdeliver(from, []string{"bob@work.example"}, archiveMessage("bcc", "someone@other.example"))
	tcheck(t, err, "deliver")
	fields, _, _ = tarchive(t, "Incoming", 4)
	tcompare(t, tfield(fields, "Rcpt"), []string{"bob@work.example"})

	// Recipients at different domains in one transaction. Each archive gets one copy
	// that names only its own recipients, private addresses are in neither.
	err = ts.tdeliver(from, []string{"alice@work.example", "alice@private.example", "alice@strict.example", "carol@private.example"}, archiveMessage("mixed", "alice@work.example"))
	tcheck(t, err, "deliver")
	tcount(t, "carol", "Inbox", 1)
	fields, _, _ = tarchive(t, "Incoming", 5)
	tcompare(t, tfield(fields, "Rcpt"), []string{"alice@work.example"})
	fields, _, _ = tarchive(t, "Strict/Incoming", 1)
	tcompare(t, tfield(fields, "Rcpt"), []string{"alice@strict.example"})

	// Private mail, a subdomain and a lookalike domain are not archived. Neither is
	// mail that only claims the archived domain in its To and From headers.
	forged := strings.ReplaceAll(archiveMessage("forged", "alice@work.example"), "From: <remote@example.org>", "From: <alice@work.example>")
	for _, rcpt := range []string{"carol@private.example", "alice@private.example", "alice@sub.work.example", "alice@notwork.example"} {
		err = ts.tdeliver(from, []string{rcpt}, forged)
		tcheck(t, err, "deliver")
	}
	tcount(t, "carol", "Inbox", 2)
	tcount(t, "archive", "Incoming", 5)
	tcount(t, "archive", "Strict/Incoming", 1)
	tcount(t, "archive", "Outgoing", 0)

	// A bounce has an empty MAIL FROM. The copy has "<>".
	bounce := strings.Replace(archiveMessage("bounce", "bob@work.example"), "remote@example.org", "mailer-daemon@bounce.example", 1)
	err = ts.tdeliver("", []string{"bob@work.example"}, bounce)
	tcheck(t, err, "deliver")
	fields, _, _ = tarchive(t, "Incoming", 6)
	tcompare(t, tfield(fields, "Mail-From"), []string{"<>"})

	// Mail to the archive account itself is delivered as usual and not copied. An
	// address of the account can be closed for SMTP.
	err = ts.tdeliver(from, []string{"archive@work.example"}, archiveMessage("toarchive", "archive@work.example"))
	tcheck(t, err, "deliver")
	tcount(t, "archive", "Inbox", 1)
	tcount(t, "archive", "Incoming", 6)
	err = ts.tdeliver(from, []string{"archive-closed@work.example"}, archiveMessage("closed", "archive-closed@work.example"))
	ts.smtpErr(err, &smtpclient.Error{Permanent: true, Code: smtp.C550MailboxUnavail, Secode: smtp.SeAddr1UnknownDestMailbox1})

	// Mail to the DMARC reporting address is not archived.
	err = ts.tdeliver(from, []string{"dmarcreports@work.example"}, archiveMessage("report", "dmarcreports@work.example"))
	tcheck(t, err, "deliver")
	tcount(t, "archive", "Incoming", 6)

	// Unknown address: the regular error, nothing archived.
	err = ts.tdeliver(from, []string{"nouser@work.example"}, archiveMessage("unknown", "nouser@work.example"))
	ts.smtpErr(err, &smtpclient.Error{Permanent: true, Code: smtp.C550MailboxUnavail, Secode: smtp.SeAddr1UnknownDestMailbox1})
	tcount(t, "archive", "Incoming", 6)

	// Sender not allowed to post to an alias: the regular error, nothing archived.
	err = ts.tdeliver(from, []string{"closed@work.example"}, archiveMessage("closedalias", "closed@work.example"))
	ts.smtpErr(err, &smtpclient.Error{Permanent: true, Code: smtp.C550MailboxUnavail, Secode: smtp.SePol7ExpnProhibited2})
	tcount(t, "archive", "Incoming", 6)
	tcompare(t, len(tqueued(t)), 0)

	// Unknown address next to a valid one: accepted, a DSN for the unknown address
	// only, and the copy names only the address that got the message. The DSN is
	// from postmaster@work.example, and is not archived as outgoing mail.
	err = ts.tdeliver(from, []string{"alice@work.example", "nouser@work.example"}, archiveMessage("partial", "alice@work.example"))
	tcheck(t, err, "deliver")
	fields, _, _ = tarchive(t, "Incoming", 7)
	tcompare(t, tfield(fields, "Rcpt"), []string{"alice@work.example"})
	tcompare(t, tqueued(t), []string{"remote@example.org"})
	tcount(t, "archive", "Outgoing", 0)

	// X-Mox-Archive headers in the message itself end up after the block of mox.
	fake := "X-Mox-Archive-Version: 1\r\nX-Mox-Archive-ID: abc\r\nX-Mox-Archive-Direction: outgoing\r\nX-Mox-Archive-Delivery: archive-only\r\nX-Mox-Archive-End: abc\r\n" + archiveMessage("fake", "alice@work.example")
	err = ts.tdeliver(from, []string{"alice@work.example"}, fake)
	tcheck(t, err, "deliver")
	fields, rest, _ = tarchive(t, "Incoming", 8)
	tcompare(t, tfield(fields, "Direction"), []string{"incoming"})
	tcompare(t, tfield(fields, "Delivery"), []string{"accepted"})
	tcompare(t, strings.HasSuffix(rest, fake), true)

	// Nothing waits for a retry, and writing copies sent no mail.
	l, err := bstore.QueryDB[queue.ArchiveJob](ctxbg, queue.DB).List()
	tcheck(t, err, "list archive jobs")
	tcompare(t, len(l), 0)
	tcompare(t, len(tqueued(t)), 0)
}

// Decisions of the junk filters of employees, and what the archive makes of them.
// Extends the scenario of TestAliasMixedAcceptancePreservesRejects.
func TestArchiveSpam(t *testing.T) {
	ts := newArchiveTestServer(t)
	defer ts.close()
	resolver := ts.resolver.(*dns.MockResolver)
	resolver.TXT["_dmarc.dmarcfail.example."] = []string{"v=DMARC1;p=reject"}

	const from = "remote@example.org"
	spamErr := &smtpclient.Error{Permanent: false, Code: smtp.C451LocalErr, Secode: smtp.SeSys3Other0}

	// alice rejects mail from the sender as spam, bob has no opinion yet.
	tjunkReputation(t, "alice")

	// Alias for both: bob accepts, so the delivery is a regular one. alice keeps her
	// copy in Rejects, the archive copy is a regular copy.
	err := ts.tdeliver(from, []string{"team@work.example"}, archiveMessage("mixed", "team@work.example"))
	tcheck(t, err, "deliver")
	tcount(t, "alice", "Inbox", 3) // Only the junk messages from the setup.
	tcount(t, "alice", "Rejects", 1)
	tcount(t, "bob", "Inbox", 1)
	fields, _, m := tarchive(t, "Incoming", 1)
	tcompare(t, tfield(fields, "Delivery"), []string{"accepted"})
	tcompare(t, tfield(fields, "Reason"), []string(nil))
	tcompare(t, tfield(fields, "Rcpt"), []string{"team@work.example"})
	tcompare(t, len(m.Keywords), 0)
	tcompare(t, len(tqueued(t)), 0)

	// Only alice, who rejects: the sender gets the regular error, the message is
	// only in the archive (marked) and in the Rejects mailbox of alice.
	msg := archiveMessage("spam", "alice@work.example")
	err = ts.tdeliver(from, []string{"alice@work.example"}, msg)
	ts.smtpErr(err, spamErr)
	tcount(t, "alice", "Inbox", 3)
	tcount(t, "alice", "Rejects", 2)
	fields, rest, m := tarchive(t, "Incoming", 2)
	tcompare(t, tfield(fields, "Delivery"), []string{"archive-only"})
	tcompare(t, tfield(fields, "Reason"), []string{"msgfromfull"})
	tcompare(t, tfield(fields, "Rcpt"), []string{"alice@work.example"})
	tcompare(t, tfield(fields, "From-Validated"), []string{"yes"})
	tcompare(t, m.Keywords, []string{queue.ArchiveOnlyKeyword})
	tcompare(t, m.Flags, store.Flags{})
	tcompare(t, strings.HasSuffix(rest, msg), true)
	tcompare(t, len(tqueued(t)), 0)

	// The sender tries again after the temporary error: rejected again, and no
	// second copy in the archive or in Rejects.
	err = ts.tdeliver(from, []string{"alice@work.example"}, msg)
	ts.smtpErr(err, spamErr)
	tcount(t, "alice", "Rejects", 2)
	tcount(t, "archive", "Incoming", 2)
	// The same message for bob, who accepts: a regular copy next to the marked one.
	err = ts.tdeliver(from, []string{"bob@work.example"}, msg)
	tcheck(t, err, "deliver")
	tcount(t, "bob", "Inbox", 2)
	fields, _, m = tarchive(t, "Incoming", 3)
	tcompare(t, tfield(fields, "Delivery"), []string{"accepted"})
	tcompare(t, len(m.Keywords), 0)

	// alice and bob as separate recipients: bob accepts, so the copy is a regular one
	// that names bob. alice keeps her regular rejection, reported with a DSN.
	err = ts.tdeliver(from, []string{"alice@work.example", "bob@work.example"}, archiveMessage("both", "alice@work.example"))
	tcheck(t, err, "deliver")
	tcount(t, "bob", "Inbox", 3)
	fields, _, m = tarchive(t, "Incoming", 4)
	tcompare(t, tfield(fields, "Delivery"), []string{"accepted"})
	tcompare(t, tfield(fields, "Rcpt"), []string{"bob@work.example"})
	tcompare(t, len(m.Keywords), 0)
	tcompare(t, tqueued(t), []string{from})

	// alice rejects as spam, the other address does not exist: the transaction
	// fails, the archive has a marked copy that names alice only.
	err = ts.tdeliver(from, []string{"alice@work.example", "nouser@work.example"}, archiveMessage("spamunknown", "alice@work.example"))
	if err == nil {
		t.Fatalf("delivery to a rejecting and an unknown recipient succeeded")
	}
	fields, _, _ = tarchive(t, "Incoming", 5)
	tcompare(t, tfield(fields, "Delivery"), []string{"archive-only"})
	tcompare(t, tfield(fields, "Rcpt"), []string{"alice@work.example"})
	tcompare(t, len(tqueued(t)), 0)

	// The archive cannot take a copy (its spool directory is not usable).
	spool := mox.DataDirPath("mailarchive")
	err = os.RemoveAll(spool)
	tcheck(t, err, "remove mail archive spool")
	err = os.WriteFile(spool, nil, 0660)
	tcheck(t, err, "block mail archive spool")
	// Delivered to bob: still accepted, the sender must not send again.
	err = ts.tdeliver(from, []string{"bob@work.example"}, archiveMessage("noarchive", "bob@work.example"))
	tcheck(t, err, "deliver")
	tcount(t, "bob", "Inbox", 4)
	// Rejected by alice: the regular error. The next attempt of the sender, with
	// the archive working again, gets the copy.
	msg = archiveMessage("retry", "alice@work.example")
	err = ts.tdeliver(from, []string{"alice@work.example"}, msg)
	ts.smtpErr(err, spamErr)
	tcount(t, "archive", "Incoming", 5)
	err = os.Remove(spool)
	tcheck(t, err, "unblock mail archive spool")
	err = ts.tdeliver(from, []string{"alice@work.example"}, msg)
	ts.smtpErr(err, spamErr)
	tcount(t, "archive", "Incoming", 6)
	tcompare(t, len(tqueued(t)), 0)

	// Now bob rejects the sender too: everyone behind the alias rejects as spam.
	tjunkReputation(t, "bob")
	err = ts.tdeliver(from, []string{"team@work.example"}, archiveMessage("allspam", "team@work.example"))
	ts.smtpErr(err, spamErr)
	tcount(t, "alice", "Inbox", 3)
	tcount(t, "bob", "Inbox", 7) // Four delivered before, three junk messages from the setup.
	fields, _, m = tarchive(t, "Incoming", 7)
	tcompare(t, tfield(fields, "Delivery"), []string{"archive-only"})
	tcompare(t, tfield(fields, "Rcpt"), []string{"team@work.example"})
	tcompare(t, m.Keywords, []string{queue.ArchiveOnlyKeyword})
	tcompare(t, len(tqueued(t)), 0)

	// Archive that does not take spam: the regular rejection, no copy.
	err = ts.tdeliver(from, []string{"alice@strict.example"}, archiveMessage("strict", "alice@strict.example"))
	ts.smtpErr(err, spamErr)
	tcount(t, "archive", "Strict/Incoming", 0)
	// Both kinds in one transaction: each archive decides for its own recipients.
	err = ts.tdeliver(from, []string{"alice@work.example", "bob@strict.example"}, archiveMessage("twoarchives", "alice@work.example"))
	ts.smtpErr(err, spamErr)
	tcount(t, "archive", "Incoming", 8)
	tcount(t, "archive", "Strict/Incoming", 0)
	tcompare(t, len(tqueued(t)), 0)

	// Rejections that are not a spam verdict stay errors, also with an archive that
	// stores spam. DMARC policy of the From domain:
	dmarcfail := strings.ReplaceAll(archiveMessage("dmarcfail", "alice@work.example"), "From: <remote@example.org>", "From: <someone@dmarcfail.example>")
	err = ts.tdeliver(from, []string{"alice@work.example"}, dmarcfail)
	ts.smtpErr(err, &smtpclient.Error{Permanent: true, Code: smtp.C550MailboxUnavail, Secode: smtp.SePol7MultiAuthFails26})
	// Destination that requires an authenticated From:
	unaligned := strings.ReplaceAll(archiveMessage("unaligned", "authreq@work.example"), "From: <remote@example.org>", "From: <someone@unaligned.example>")
	err = ts.tdeliver(from, []string{"authreq@work.example"}, unaligned)
	ts.smtpErr(err, &smtpclient.Error{Permanent: true, Code: smtp.C550MailboxUnavail, Secode: smtp.SePol7MultiAuthFails26})
	tcount(t, "archive", "Incoming", 8)

	// Archive account over quota: the copy is on disk as a job and follows when
	// there is room (retries: queue.TestArchive).
	acc := mox.Conf.Dynamic.Accounts["archive"]
	acc.QuotaMessageSize = 1
	mox.Conf.Dynamic.Accounts["archive"] = acc
	err = ts.tdeliver(from, []string{"alice@work.example"}, archiveMessage("quota", "alice@work.example"))
	ts.smtpErr(err, spamErr)
	tcount(t, "archive", "Incoming", 8)
	jobs, err := bstore.QueryDB[queue.ArchiveJob](ctxbg, queue.DB).List()
	tcheck(t, err, "list archive jobs")
	tcompare(t, len(jobs), 1)
	tcompare(t, jobs[0].ArchiveOnly, true)
	tcompare(t, strings.Contains(jobs[0].LastError, "quota"), true)
	_, err = os.Stat(filepath.Join(spool, fmt.Sprint(jobs[0].ID)))
	tcheck(t, err, "stat job file")
}

// tsubmit submits a message as an authenticated user.
func (ts *testserver) tsubmit(user, mailFrom string, rcptTo []string, msg string) error {
	ts.t.Helper()
	ts.submission = true
	ts.user = user
	ts.pass = password0
	defer func() {
		ts.submission = false
		ts.user = ""
	}()
	return ts.tdeliver(mailFrom, rcptTo, msg)
}

func submitArchiveMessage(from, id string) string {
	return strings.ReplaceAll(`From: <`+from+`>
To: <to@remote.example>
Cc: <cc@remote.example>
Subject: test
Message-Id: <`+id+`@work.example>

test email `+id+`
`, "\n", "\r\n")
}

func TestArchiveSubmission(t *testing.T) {
	ts := newArchiveTestServer(t)
	defer ts.close()

	// From at the archived domain, envelope sender at a private domain, three
	// recipients of which one is only in the envelope (Bcc). The message has no
	// Message-Id and Date, mox adds them.
	msg := strings.ReplaceAll(`From: Alice <alice@work.example>
To: <to@remote.example>
Cc: <cc@remote.example>
Subject: test

test email
`, "\n", "\r\n")
	rcpts := []string{"to@remote.example", "cc@remote.example", "bcc@remote.example"}
	err := ts.tsubmit("alice@work.example", "alice@private.example", rcpts, msg)
	tcheck(t, err, "submit")
	fields, rest, m := tarchive(t, "Outgoing", 1)
	tcompare(t, fields, []queue.ArchiveField{
		{"Direction", "outgoing"},
		{"Via", "smtp"},
		{"Account", "alice"},
		{"Login", "alice@work.example"},
		{"Msg-From", "alice@work.example"},
		{"Rcpt", "to@remote.example"},
		{"Rcpt", "cc@remote.example"},
		{"Rcpt", "bcc@remote.example"},
	})
	tcompare(t, m.Flags, store.Flags{})
	tcompare(t, strings.Contains(rest, "\r\nMessage-Id: <"), true)
	tcompare(t, strings.Contains(rest, "\r\nDate: "), true)
	tcompare(t, strings.HasSuffix(rest, msg), true)

	// One queued message per recipient. What they get is the archive copy without
	// its block: no archive headers, no Bcc address.
	qml, err := queue.List(ctxbg, queue.Filter{}, queue.Sort{})
	tcheck(t, err, "list queue")
	tcompare(t, len(qml), 3)
	for _, qm := range qml {
		mr, err := queue.OpenMessage(ctxbg, qm.ID)
		tcheck(t, err, "open queued message")
		buf, err := io.ReadAll(mr)
		tcheck(t, err, "read queued message")
		mr.Close()
		sent := string(buf) // Includes qm.MsgPrefix.
		tcompare(t, sent, rest)
		tcompare(t, strings.Contains(sent, "X-Mox-Archive"), false)
		tcompare(t, strings.Contains(sent, "bcc@remote.example"), false)
		tcompare(t, qm.Sender().String(), "alice@private.example")
	}
	tqueued(t)
	// Nothing was added to mailboxes of alice.
	tcount(t, "alice", "Sent", 0)
	tcount(t, "alice", "Inbox", 0)

	// From at a private domain with the envelope sender at the archived domain, and
	// with Sender and Reply-To at the archived domain: not archived.
	private := strings.ReplaceAll(submitArchiveMessage("alice@private.example", "private"), "Subject:", "Sender: <alice@work.example>\r\nReply-To: Work <team@work.example>\r\nSubject:")
	err = ts.tsubmit("alice@work.example", "alice@work.example", rcpts, private)
	tcheck(t, err, "submit")
	// Subdomain and lookalike domain: not archived.
	for _, from := range []string{"alice@sub.work.example", "alice@notwork.example"} {
		err = ts.tsubmit("alice@work.example", "alice@work.example", rcpts, submitArchiveMessage(from, "other"))
		tcheck(t, err, "submit")
	}
	// Employee without address at the archived domain: not archived.
	err = ts.tsubmit("carol@private.example", "carol@private.example", rcpts, submitArchiveMessage("carol@private.example", "carol"))
	tcheck(t, err, "submit")
	tcount(t, "archive", "Outgoing", 1)

	// Case of the From address does not matter.
	err = ts.tsubmit("alice@private.example", "alice@private.example", rcpts[:1], submitArchiveMessage("Alice@WORK.Example", "case"))
	tcheck(t, err, "submit")
	fields, _, _ = tarchive(t, "Outgoing", 2)
	tcompare(t, tfield(fields, "Login"), []string{"alice@private.example"})
	tcompare(t, tfield(fields, "Msg-From"), []string{"Alice@work.example"})

	// Shared From address (alias) used by two employees: both archived, the login
	// tells them apart.
	for i, user := range []string{"alice", "bob"} {
		err = ts.tsubmit(user+"@work.example", user+"@work.example", rcpts[:1], submitArchiveMessage("team@work.example", "shared"))
		tcheck(t, err, "submit")
		fields, _, _ = tarchive(t, "Outgoing", 3+i)
		tcompare(t, tfield(fields, "Account"), []string{user})
		tcompare(t, tfield(fields, "Login"), []string{user + "@work.example"})
		tcompare(t, tfield(fields, "Msg-From"), []string{"team@work.example"})
	}
	// These were two submissions with the same Message-ID: two copies, own IDs.
	msgs, _ := tmailbox(t, "archive", "Outgoing")
	id3, _, _ := queue.ParseArchiveHeaders([]byte(msgs[2]))
	id4, _, _ := queue.ParseArchiveHeaders([]byte(msgs[3]))
	tcompare(t, id3 != id4, true)

	// Each domain has its own mailbox.
	err = ts.tsubmit("alice@work.example", "alice@work.example", rcpts[:1], submitArchiveMessage("alice@strict.example", "strict"))
	tcheck(t, err, "submit")
	tarchive(t, "Strict/Outgoing", 1)
	tcount(t, "archive", "Outgoing", 4)

	// A From address the user may not use is refused before queueing: no copy.
	tqueued(t)
	err = ts.tsubmit("alice@work.example", "alice@work.example", rcpts[:1], submitArchiveMessage("bob@work.example", "notallowed"))
	ts.smtpErr(err, &smtpclient.Error{Permanent: true, Code: smtp.C550MailboxUnavail, Secode: smtp.SePol7DeliveryUnauth1})
	tcount(t, "archive", "Outgoing", 4)
	tcompare(t, len(tqueued(t)), 0)

	// Mail from outside that claims a From at the archived domain is incoming mail
	// (here for a private address: not archived at all), never an outgoing copy.
	err = ts.tdeliver("remote@example.org", []string{"carol@private.example"}, submitArchiveMessage("alice@work.example", "spoof"))
	tcheck(t, err, "deliver")
	tcount(t, "archive", "Outgoing", 4)
	tcount(t, "archive", "Incoming", 0)
}

var archiveAttachment = func() []byte {
	// Deterministic bytes that are not text.
	buf := make([]byte, 0, 4096)
	sum := sha256.Sum256([]byte("attachment"))
	for len(buf) < 4000 {
		buf = append(buf, sum[:]...)
		sum = sha256.Sum256(sum[:])
	}
	return buf
}()

func b64lines(buf []byte) string {
	s := base64.StdEncoding.EncodeToString(buf)
	var b strings.Builder
	for len(s) > 76 {
		b.WriteString(s[:76] + "\n")
		s = s[76:]
	}
	b.WriteString(s)
	return b.String()
}

// mimeParts returns the leaf parts of a message: content-type to decoded body
// for parts without filename, filename to decoded body for parts with one.
func mimeParts(t *testing.T, header textproto.MIMEHeader, body io.Reader, parts map[string][]byte) {
	t.Helper()
	ct := header.Get("Content-Type")
	if ct == "" {
		ct = "text/plain"
	}
	mt, params, err := mime.ParseMediaType(ct)
	tcheck(t, err, "parse content-type")
	if strings.HasPrefix(mt, "multipart/") {
		mr := multipart.NewReader(body, params["boundary"])
		for {
			p, err := mr.NextRawPart()
			if err == io.EOF {
				return
			}
			tcheck(t, err, "next part")
			mimeParts(t, p.Header, p, parts)
		}
	}
	buf, err := io.ReadAll(body)
	tcheck(t, err, "read part")
	if strings.EqualFold(header.Get("Content-Transfer-Encoding"), "base64") {
		buf, err = base64.StdEncoding.DecodeString(strings.NewReplacer("\r", "", "\n", "").Replace(string(buf)))
		tcheck(t, err, "decode base64")
	}
	key := mt
	if _, dparams, err := mime.ParseMediaType(header.Get("Content-Disposition")); err == nil && dparams["filename"] != "" {
		key = dparams["filename"]
	}
	parts[key] = buf
}

// What an IMAP client logged in to the archive account gets for an order and its
// answer.
func TestArchiveIMAP(t *testing.T) {
	ts := newArchiveTestServer(t)
	defer ts.close()

	logo := archiveAttachment[:300]
	incoming := strings.ReplaceAll(`From: Client <remote@example.org>
To: <alice@work.example>
Cc: <bob@work.example>
Subject: order 42
Date: Sat, 12 Dec 2026 10:00:00 +0100
Message-Id: <order42@example.org>
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="mix"

--mix
Content-Type: multipart/related; boundary="rel"

--rel
Content-Type: multipart/alternative; boundary="alt"

--alt
Content-Type: text/plain; charset=utf-8

Please see the drawing.
--alt
Content-Type: text/html; charset=utf-8

<p>Please see the <img src="cid:logo@example.org"> drawing.</p>
--alt--
--rel
Content-Type: image/png
Content-ID: <logo@example.org>
Content-Disposition: inline; filename="logo.png"
Content-Transfer-Encoding: base64

`+b64lines(logo)+`
--rel--
--mix
Content-Type: application/pdf
Content-Disposition: attachment; filename="drawing.pdf"
Content-Transfer-Encoding: base64

`+b64lines(archiveAttachment)+`
--mix--
`, "\n", "\r\n")
	quote := archiveAttachment[1000:3000]
	reply := strings.ReplaceAll(`From: Alice <alice@work.example>
To: Client <remote@example.org>
Subject: Re: order 42
Date: Sat, 12 Dec 2026 11:00:00 +0100
Message-Id: <reply42@work.example>
In-Reply-To: <order42@example.org>
References: <order42@example.org>
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="mix"

--mix
Content-Type: text/plain; charset=utf-8

The quote is attached.
--mix
Content-Type: application/pdf
Content-Disposition: attachment; filename="quote.pdf"
Content-Transfer-Encoding: base64

`+b64lines(quote)+`
--mix--
`, "\n", "\r\n")

	err := ts.tdeliver("remote@example.org", []string{"alice@work.example", "bob@work.example"}, incoming)
	tcheck(t, err, "deliver")
	err = ts.tsubmit("alice@work.example", "alice@work.example", []string{"remote@example.org", "bob@work.example"}, reply)
	tcheck(t, err, "submit")
	// A second message that alice rejects as spam, for the archive only.
	tjunkReputation(t, "alice")
	err = ts.tdeliver("remote@example.org", []string{"alice@work.example"}, archiveMessage("spam", "alice@work.example"))
	ts.smtpErr(err, &smtpclient.Error{Permanent: false, Code: smtp.C451LocalErr, Secode: smtp.SeSys3Other0})

	// IMAP session for the archive account.
	serverConn, clientConn := net.Pipe()
	done := make(chan struct{})
	go func() {
		imapserver.ServeConnPreauth("test", 1000, serverConn, "archive@work.example")
		close(done)
	}()
	client, err := imapclient.New(clientConn, &imapclient.Opts{Error: func(err error) { panic(err) }})
	tcheck(t, err, "imap client")
	defer func() {
		client.Logout()
		client.Close()
		<-done
	}()

	type imapMsg struct {
		uid   uint32
		flags []string
		date  time.Time
		msg   *mail.Message
		raw   string
		parts map[string][]byte
	}
	fetch := func(mailbox string) (l []imapMsg) {
		t.Helper()
		_, err := client.Select(mailbox)
		tcheck(t, err, "select")
		err = client.WriteCommandf("", "uid fetch 1:* (uid flags internaldate body.peek[])")
		tcheck(t, err, "write fetch")
		resp, err := client.ReadResponse()
		tcheck(t, err, "read fetch response")
		for _, u := range resp.Untagged {
			f, ok := u.(imapclient.UntaggedFetch)
			if !ok {
				continue
			}
			var im imapMsg
			for _, a := range f.Attrs {
				switch a := a.(type) {
				case imapclient.FetchUID:
					im.uid = uint32(a)
				case imapclient.FetchFlags:
					im.flags = a
				case imapclient.FetchInternalDate:
					im.date = a.Date
				case imapclient.FetchBody:
					im.raw = a.Body
				}
			}
			im.msg, err = mail.ReadMessage(strings.NewReader(im.raw))
			tcheck(t, err, "parse message")
			im.parts = map[string][]byte{}
			mimeParts(t, textproto.MIMEHeader(im.msg.Header), im.msg.Body, im.parts)
			l = append(l, im)
		}
		return l
	}
	sum := func(buf []byte) string {
		return fmt.Sprintf("%x", sha256.Sum256(buf))
	}

	in := fetch("Incoming")
	tcompare(t, len(in), 2)
	out := fetch("Outgoing")
	tcompare(t, len(out), 1)

	// The order, as received.
	order := in[0]
	tcompare(t, strings.HasSuffix(order.raw, incoming), true)
	h := order.msg.Header
	tcompare(t, h.Get("Message-Id"), "<order42@example.org>")
	tcompare(t, h.Get("From"), "Client <remote@example.org>")
	tcompare(t, h.Get("To"), "<alice@work.example>")
	tcompare(t, h.Get("Cc"), "<bob@work.example>")
	tcompare(t, h.Get("Date"), "Sat, 12 Dec 2026 10:00:00 +0100")
	tcompare(t, sum(order.parts["drawing.pdf"]), sum(archiveAttachment))
	tcompare(t, sum(order.parts["logo.png"]), sum(logo))
	tcompare(t, string(order.parts["text/plain"]), "Please see the drawing.")
	tcompare(t, strings.Contains(string(order.parts["text/html"]), `<img src="cid:logo@example.org">`), true)
	tcompare(t, h["X-Mox-Archive-Rcpt"], []string{"alice@work.example", "bob@work.example"})
	tcompare(t, h.Get("X-Mox-Archive-Delivery"), "accepted")
	tcompare(t, slices.Contains(order.flags, queue.ArchiveOnlyKeyword), false)
	tcompare(t, time.Since(order.date) < time.Minute, true)

	// The answer refers to the order. The copy names all recipients, also the one
	// that is in no header.
	answer := out[0]
	tcompare(t, strings.HasSuffix(answer.raw, reply), true)
	h = answer.msg.Header
	tcompare(t, h.Get("Message-Id"), "<reply42@work.example>")
	tcompare(t, h.Get("In-Reply-To"), order.msg.Header.Get("Message-Id"))
	tcompare(t, h.Get("References"), order.msg.Header.Get("Message-Id"))
	tcompare(t, sum(answer.parts["quote.pdf"]), sum(quote))
	tcompare(t, h.Get("X-Mox-Archive-Login"), "alice@work.example")
	tcompare(t, h["X-Mox-Archive-Rcpt"], []string{"remote@example.org", "bob@work.example"})

	// The message that only the archive has: marked with a keyword and a header.
	spam := in[1]
	tcompare(t, slices.Contains(spam.flags, queue.ArchiveOnlyKeyword), true)
	tcompare(t, spam.msg.Header.Get("X-Mox-Archive-Delivery"), "archive-only")
	tcompare(t, spam.msg.Header.Get("X-Mox-Archive-Reason"), "msgfromfull")
	_, err = client.Select("Incoming")
	tcheck(t, err, "select")
	err = client.WriteCommandf("", "uid search keyword %s", queue.ArchiveOnlyKeyword)
	tcheck(t, err, "write search")
	resp, err := client.ReadResponse()
	tcheck(t, err, "read search response")
	tcompare(t, resp.Untagged, []imapclient.Untagged{imapclient.UntaggedSearch{spam.uid}})
}

// Mail that mox sends on its own for an employee (Sieve redirect, vacation
// response, relayed SRS bounce) is not a submission, and Sieve scripts do not
// apply to archive copies.
func TestArchiveSieveSRS(t *testing.T) {
	ts := newArchiveTestServer(t)
	defer ts.close()

	enableServerSieve(t)
	cfg := enableServerSRS(t)
	cfg.Domain = dns.Domain{ASCII: "work.example"}
	mox.Conf.Static.SRS.DNSDomain = cfg.Domain

	script := func(account, content string) {
		t.Helper()
		acc, err := store.OpenAccount(pkglog, account, false)
		tcheck(t, err, "open account")
		installActiveScript(t, acc, "test", content)
		err = acc.Close()
		tcheck(t, err, "close account")
		acc.WaitClosed()
	}
	// If Sieve ran for archive copies, this script would drop them all.
	script("archive", "discard;\n")
	script("alice", "redirect \"external@remote.example\";\n")
	script("bob", "require [\"vacation\"];\nvacation \"away until monday\";\n")

	const from = "remote@example.org"

	// Redirect without keep: the forward is queued with an SRS sender at the
	// archived domain. One incoming copy, no outgoing copy.
	err := ts.tdeliver(from, []string{"alice@work.example"}, archiveMessage("redirect", "alice@work.example"))
	tcheck(t, err, "deliver")
	tcount(t, "alice", "Inbox", 0)
	tcompare(t, tqueued(t), []string{"external@remote.example"})
	fields, _, _ := tarchive(t, "Incoming", 1)
	tcompare(t, tfield(fields, "Delivery"), []string{"accepted"})
	tcount(t, "archive", "Outgoing", 0)

	// Vacation response from bob@work.example: not an outgoing copy.
	err = ts.tdeliver(from, []string{"bob@work.example"}, archiveMessage("vacation", "bob@work.example"))
	tcheck(t, err, "deliver")
	tcount(t, "bob", "Inbox", 1)
	tcompare(t, tqueued(t), []string{from})
	tcount(t, "archive", "Incoming", 2)
	tcount(t, "archive", "Outgoing", 0)

	// Bounce to an SRS address at the archived domain: relayed, not archived.
	srsAddr, err := srs.Forward(smtp.Address{Localpart: "client", Domain: dns.Domain{ASCII: "sender.example"}}, cfg)
	tcheck(t, err, "mint srs address")
	err = ts.tdeliver("mailer-daemon@example.org", []string{srsAddr.String()}, archiveMessage("bounce", srsAddr.String()))
	tcheck(t, err, "deliver")
	tcompare(t, tqueued(t), []string{"client@sender.example"})
	tcount(t, "archive", "Incoming", 2)
	tcount(t, "archive", "Outgoing", 0)

	// Explicit Sieve reject by the employee stays a rejection, nothing archived.
	script("alice", "require [\"reject\"];\nreject \"no thanks\";\n")
	err = ts.tdeliver(from, []string{"alice@work.example"}, archiveMessage("reject", "alice@work.example"))
	ts.smtpErr(err, &smtpclient.Error{Permanent: true, Code: smtp.C550MailboxUnavail, Secode: smtp.SePol7DeliveryUnauth1})
	tcount(t, "archive", "Incoming", 2)

	// Sieve discard by the employee: the message was accepted, the archive has it.
	script("alice", "discard;\n")
	err = ts.tdeliver(from, []string{"alice@work.example"}, archiveMessage("discard", "alice@work.example"))
	tcheck(t, err, "deliver")
	tcount(t, "alice", "Inbox", 0)
	tcount(t, "archive", "Incoming", 3)
	tcount(t, "archive", "Inbox", 0)
	tcompare(t, len(tqueued(t)), 0)
}
