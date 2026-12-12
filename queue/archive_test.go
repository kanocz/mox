package queue

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mjl-/bstore"

	"github.com/mjl-/mox/config"
	"github.com/mjl-/mox/dns"
	"github.com/mjl-/mox/mox-"
	"github.com/mjl-/mox/smtp"
	"github.com/mjl-/mox/store"
)

// archiveCopies returns the messages in a mailbox of an account, as an IMAP
// client would fetch them.
func archiveCopies(t *testing.T, account, mailbox string) (msgs []string, l []store.Message) {
	t.Helper()
	acc, err := store.OpenAccount(pkglog, account, false)
	tcheck(t, err, "open archive account")
	defer func() {
		err := acc.Close()
		tcheck(t, err, "close archive account")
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

func archiveJobs(t *testing.T) []ArchiveJob {
	t.Helper()
	l, err := bstore.QueryDB[ArchiveJob](ctxbg, DB).List()
	tcheck(t, err, "list archive jobs")
	return l
}

func archiveFiles(t *testing.T) int {
	t.Helper()
	l, err := os.ReadDir(mox.DataDirPath("mailarchive"))
	if err != nil && !os.IsNotExist(err) {
		t.Fatalf("reading mailarchive dir: %v", err)
	}
	return len(l)
}

func TestArchive(t *testing.T) {
	_, cleanup := setup(t)
	defer cleanup()

	// Account "hook" has webhooks configured, so the test also shows that writing a
	// copy does not queue webhook calls.
	dom := mox.Conf.Dynamic.Domains["mox.example"]
	dom.MailArchive = &config.MailArchive{Account: "hook", IncomingMailbox: "Incoming", OutgoingMailbox: "Archive/Outgoing"}
	mox.Conf.Dynamic.Domains["mox.example"] = dom
	setQuota := func(size int64) {
		acc := mox.Conf.Dynamic.Accounts["hook"]
		acc.QuotaMessageSize = size
		mox.Conf.Dynamic.Accounts["hook"] = acc
	}
	defer setQuota(0)

	path := func(lp, domain string) smtp.Path {
		return smtp.Path{Localpart: smtp.Localpart(lp), IPDomain: dns.IPDomain{Domain: dns.Domain{ASCII: domain}}}
	}
	addr := func(lp, domain string) smtp.Address {
		return smtp.NewAddress(smtp.Localpart(lp), dns.Domain{ASCII: domain})
	}
	prefix := []byte("Message-Id: <generated@mox.example>\r\nDate: Sat, 12 Dec 2026 10:00:00 +0000\r\n")
	mkmsgs := func(fromIDs ...string) []Msg {
		var qml []Msg
		for i, fromID := range fromIDs {
			sender := path("mjl", "mox.example")
			if fromID != "" {
				sender.Localpart += smtp.Localpart("+" + fromID)
			}
			rcpt := path(string(rune('a'+i)), "remote.example")
			qm := MakeMsg(sender, rcpt, false, false, int64(len(prefix)+len(testmsg)), "<generated@mox.example>", prefix, nil, time.Now().Add(time.Hour), "test")
			qm.FromID = fromID
			qml = append(qml, qm)
		}
		return qml
	}
	sub := Submission{MsgFrom: addr("mjl", "mox.example"), LoginAddress: "mjl@mox.example", Via: "smtp"}
	const outgoing = "Archive/Outgoing"

	mf := prepareFile(t)
	defer os.Remove(mf.Name())
	defer mf.Close()

	// A submission for three recipients, each with their own fromid: one copy.
	err := AddSubmission(ctxbg, pkglog, "mjl", mf, sub, mkmsgs("id1", "id2", "id3")...)
	tcheck(t, err, "add submission")
	n, err := Count(ctxbg)
	tcheck(t, err, "count")
	tcompare(t, n, 3)
	msgs, l := archiveCopies(t, "hook", outgoing)
	tcompare(t, len(msgs), 1)
	tcompare(t, len(archiveJobs(t)), 0)
	tcompare(t, archiveFiles(t), 0)
	id1, fields, ok := ParseArchiveHeaders([]byte(msgs[0]))
	tcompare(t, ok, true)
	tcompare(t, fields, []ArchiveField{
		{"Direction", "outgoing"},
		{"Via", "smtp"},
		{"Account", "mjl"},
		{"Login", "mjl@mox.example"},
		{"Msg-From", "mjl@mox.example"},
		{"Rcpt", "a@remote.example"},
		{"Rcpt", "b@remote.example"},
		{"Rcpt", "c@remote.example"},
	})
	// After the block: the headers mox added for sending, then the message as submitted.
	_, after, _ := strings.Cut(msgs[0], "X-Mox-Archive-End: "+id1+"\r\n")
	tcompare(t, after, string(prefix)+testmsg)
	// No junk flags, no keywords, and no webhooks for the archive account.
	tcompare(t, l[0].Flags, store.Flags{})
	tcompare(t, len(l[0].Keywords), 0)
	nhooks, err := HookQueueSize(ctxbg)
	tcheck(t, err, "hook queue size")
	tcompare(t, nhooks, 0)
	// What goes to recipients is unchanged.
	qml, err := List(ctxbg, Filter{}, Sort{})
	tcheck(t, err, "list")
	for _, qm := range qml {
		tcompare(t, string(qm.MsgPrefix), string(prefix))
		tcompare(t, qm.Size, int64(len(prefix)+len(testmsg)))
	}

	// A failed delivery attempt leaves the message in the queue for a retry. The
	// queue does not write another copy for it.
	_, err = NextAttemptSet(ctxbg, Filter{}, time.Now())
	tcheck(t, err, "set next attempt")
	nlaunched := launchWork(pkglog, dns.MockResolver{}, map[string]struct{}{})
	tcompare(t, nlaunched > 0, true)
	for range nlaunched {
		<-deliveryResults
	}
	qml, err = List(ctxbg, Filter{}, Sort{})
	tcheck(t, err, "list")
	tcompare(t, len(qml), 3)
	var attempts int
	for _, qm := range qml {
		attempts += qm.Attempts
	}
	tcompare(t, attempts > 0, true)
	msgs, _ = archiveCopies(t, "hook", outgoing)
	tcompare(t, len(msgs), 1)
	tcompare(t, len(archiveJobs(t)), 0)

	// A second submission of the same message, same Message-ID: a second copy.
	err = AddSubmission(ctxbg, pkglog, "mjl", mf, sub, mkmsgs("")...)
	tcheck(t, err, "add submission")
	msgs, _ = archiveCopies(t, "hook", outgoing)
	tcompare(t, len(msgs), 2)
	id2, _, ok := ParseArchiveHeaders([]byte(msgs[1]))
	tcompare(t, ok, true)
	tcompare(t, id1 != id2, true)

	// Messages mox queues itself (DSNs, reports, Sieve redirects, SRS relays) use
	// Add: no copy, whatever the From address.
	err = Add(ctxbg, pkglog, "mjl", mf, mkmsgs("")...)
	tcheck(t, err, "add")
	// The From domain must be the archive domain exactly.
	for _, d := range []string{"sub.mox.example", "notmox.example", "other.example"} {
		xsub := sub
		xsub.MsgFrom = addr("mjl", d)
		err = AddSubmission(ctxbg, pkglog, "mjl", mf, xsub, mkmsgs("")...)
		tcheck(t, err, "add submission")
	}
	msgs, _ = archiveCopies(t, "hook", outgoing)
	tcompare(t, len(msgs), 2)

	// Queueing fails (fromid already used): no job, no file, no copy.
	err = AddSubmission(ctxbg, pkglog, "mjl", mf, sub, mkmsgs("id1")...)
	if err == nil {
		t.Fatalf("add with duplicate fromid succeeded")
	}
	tcompare(t, len(archiveJobs(t)), 0)
	tcompare(t, archiveFiles(t), 0)
	msgs, _ = archiveCopies(t, "hook", outgoing)
	tcompare(t, len(msgs), 2)

	// A delayed message is archived when it is queued, with the planned time.
	qml = mkmsgs("")
	qml[0].FutureReleaseRequest = "until;" + qml[0].NextAttempt.Format(time.RFC3339)
	err = AddSubmission(ctxbg, pkglog, "mjl", mf, sub, qml...)
	tcheck(t, err, "add delayed submission")
	msgs, _ = archiveCopies(t, "hook", outgoing)
	tcompare(t, len(msgs), 3)
	_, fields, _ = ParseArchiveHeaders([]byte(msgs[2]))
	tcompare(t, fields[len(fields)-1], ArchiveField{"Deliver-After", qml[0].NextAttempt.UTC().Format(time.RFC3339)})

	// Archive account over quota: the submission is still queued, the copy waits.
	setQuota(1)
	err = AddSubmission(ctxbg, pkglog, "mjl", mf, sub, mkmsgs("")...)
	tcheck(t, err, "add submission with archive over quota")
	jobs := archiveJobs(t)
	tcompare(t, len(jobs), 1)
	tcompare(t, jobs[0].Attempts, 1)
	tcompare(t, strings.Contains(jobs[0].LastError, "quota"), true)
	tcompare(t, jobs[0].NextAttempt.After(time.Now()), true)
	tcompare(t, archiveFiles(t), 1)
	msgs, _ = archiveCopies(t, "hook", outgoing)
	tcompare(t, len(msgs), 3)

	// Not due yet: nothing happens. The temporary file of the submission is gone
	// by now, the job has its own file.
	err = os.Remove(mf.Name())
	tcheck(t, err, "remove temp message file")
	archiveWork(pkglog)
	tcompare(t, len(archiveJobs(t)), 1)

	// Restart with the job on disk. Still over quota: next attempt fails again.
	Shutdown()
	err = Init()
	tcheck(t, err, "queue init")
	due := func() {
		t.Helper()
		_, err := bstore.QueryDB[ArchiveJob](ctxbg, DB).UpdateNonzero(ArchiveJob{NextAttempt: time.Now().Add(-time.Second)})
		tcheck(t, err, "make archive jobs due")
	}
	due()
	archiveWork(pkglog)
	jobs = archiveJobs(t)
	tcompare(t, len(jobs), 1)
	tcompare(t, jobs[0].Attempts, 2)

	// Space again: the copy is written once, job and file are removed.
	setQuota(0)
	due()
	archiveWork(pkglog)
	tcompare(t, len(archiveJobs(t)), 0)
	tcompare(t, archiveFiles(t), 0)
	msgs, l = archiveCopies(t, "hook", outgoing)
	tcompare(t, len(msgs), 4)
	tcompare(t, strings.HasSuffix(msgs[3], string(prefix)+testmsg), true)
	// Internal date is the time the message was accepted, not the time of the retry.
	tcompare(t, l[3].Received.Equal(jobs[0].Created), true)

	// A crash after the copy was committed but before the job was removed leaves
	// the job. The next attempt recognizes the copy and does not add another.
	job := jobs[0]
	job.ID = 0
	err = DB.Insert(ctxbg, &job)
	tcheck(t, err, "reinsert job")
	os.MkdirAll(filepath.Dir(job.path()), 0770)
	err = os.WriteFile(job.path(), []byte(testmsg), 0660)
	tcheck(t, err, "write job file")
	due()
	archiveWork(pkglog)
	tcompare(t, len(archiveJobs(t)), 0)
	tcompare(t, archiveFiles(t), 0)
	msgs, _ = archiveCopies(t, "hook", outgoing)
	tcompare(t, len(msgs), 4)

	// Values cannot add header lines to the block.
	hdrs := string(archiveHeaders("tok", time.Now(), []ArchiveField{{"Rcpt", "a@b.example\r\nX-Mox-Archive-Delivery: accepted"}}))
	tcompare(t, strings.Count(hdrs, "\r\n"), 5)

	// A message that brings its own X-Mox-Archive headers: only the block of mox counts.
	forged := "X-Mox-Archive-Version: 1\r\nX-Mox-Archive-ID: x\r\nX-Mox-Archive-Direction: incoming\r\nX-Mox-Archive-End: x\r\n" + testmsg
	ff, err := store.CreateMessageTemp(pkglog, "queue")
	tcheck(t, err, "temp file")
	defer os.Remove(ff.Name())
	defer ff.Close()
	_, err = ff.Write([]byte(forged))
	tcheck(t, err, "write")
	err = AddSubmission(ctxbg, pkglog, "mjl", ff, sub, mkmsgs("")...)
	tcheck(t, err, "add submission")
	msgs, _ = archiveCopies(t, "hook", outgoing)
	tcompare(t, len(msgs), 5)
	id, fields, ok := ParseArchiveHeaders([]byte(msgs[4]))
	tcompare(t, ok, true)
	tcompare(t, id != "x", true)
	tcompare(t, fields[0], ArchiveField{"Direction", "outgoing"})
}
