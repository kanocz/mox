package queue

import (
	"bytes"
	"context"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"

	"github.com/mjl-/bstore"

	"github.com/mjl-/mox/metrics"
	"github.com/mjl-/mox/mlog"
	"github.com/mjl-/mox/mox-"
	"github.com/mjl-/mox/moxio"
	"github.com/mjl-/mox/smtp"
	"github.com/mjl-/mox/store"
)

// Mail archive: per-domain copies of sent and received messages, written into
// mailboxes of a local account (config.MailArchive).
//
// Each copy starts as an ArchiveJob in the queue database plus a message file
// in data/mailarchive/. For a submission the job is inserted in the same
// transaction that adds the message to the queue, so a copy exists if and only
// if the message was accepted for sending. The copy is written to the archive
// account right after the job is committed. If that fails (e.g. account over
// quota), the job stays and is retried with backoff, also after a restart.
//
// A copy is added to the account storage directly. It does not go through SMTP,
// junk filtering, rulesets, Sieve or webhooks.
//
// # Headers of a copy
//
// A copy is the message with a block of X-Mox-Archive-* headers before it. The
// block starts at the first byte of the copy with "X-Mox-Archive-Version: 1" and
// ends with X-Mox-Archive-End, which repeats the value of X-Mox-Archive-ID. One
// header per line, "Name: value", no folding. Only this block comes from mox:
// headers with these names after X-Mox-Archive-End were in the message as it was
// received or submitted. ParseArchiveHeaders reads the block. After the block
// follow the headers a regular delivery or submission gets (Return-Path,
// Authentication-Results, Received-SPF, Received, or the Message-ID and Date
// added on submission), then the message.
//
// In every copy, in this order: Version ("1"), ID (32 hex characters, random,
// unique per copy), Time (RFC 3339, UTC, when mox accepted the message), then the
// fields below, then End.
//
// Outgoing copy, one per accepted submission:
//
//	Direction: outgoing
//	Via: smtp, webmail or webapi
//	Account: name of the account that submitted the message
//	Login: address the user authenticated with
//	Msg-From: address in the message From header
//	Rcpt: SMTP recipient, repeated for each recipient, including Bcc
//	Deliver-After: RFC 3339 UTC, only for a delayed submission
//
// Incoming copy, one per SMTP transaction and archive mailbox:
//
//	Direction: incoming
//	Delivery: accepted, or archive-only if all recipients rejected the message
//	  as spam: the sender got an SMTP error and no regular mailbox has it
//	Reason: only with archive-only, why recipients rejected, comma-separated:
//	  junk-content, junk-content-strict, dns-blocklisted, iprev, spf-policy,
//	  give-subjectpass, or the reputation that classified the sender as junk:
//	  msgfromfull, msgtofull, msgfromdomain, msgfromorgdomain, msgtodomain,
//	  msgtoorgdomain, dkimspf, ip1, ip2, ip3
//	Mail-From: SMTP MAIL FROM, "<>" for a bounce
//	Rcpt: address as given in RCPT TO, repeated for each recipient at domains
//	  of this archive that accepted the message (for archive-only: that
//	  rejected it as spam). Members of an alias are not listed.
//	Remote-IP: address of the sending server
//	SPF: none, neutral, pass, fail, softfail, temperror or permerror
//	DKIM: domain with a verified signature, repeated, absent without any
//	DMARC: none, pass, fail, temperror or permerror
//	IPRev: pass, fail, temperror or permerror
//	From-Validated: yes if the From domain is verified by SPF/DKIM alignment
//	  or DMARC, otherwise no
//
// An archive-only copy also has the IMAP keyword archive-only. A rejected
// message that is sent again gets no second copy, see archiveStore.

var (
	metricArchiveCopies = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "mox_mailarchive_copies_total",
			Help: "Attempts to write a mail archive copy to the archive account.",
		},
		[]string{
			"result", // "ok", "duplicate" (written by an earlier attempt), "repeat" (rejected message sent again), "error"
		},
	)
	metricArchivePending = promauto.NewGauge(
		prometheus.GaugeOpts{
			Name: "mox_mailarchive_pending",
			Help: "Mail archive copies not yet written to the archive account. Stays above zero while writes fail.",
		},
	)
)

// ArchiveOnlyKeyword is the IMAP keyword set on archive copies of incoming
// messages that were not delivered to any regular mailbox.
const ArchiveOnlyKeyword = "archive-only"

// ArchiveJob is a copy of a message that must be written to a mail archive
// mailbox. Its message file is at ArchiveJob.path().
type ArchiveJob struct {
	ID          int64
	Token       string    `bstore:"nonzero,unique"` // Random, value of X-Mox-Archive-ID. For recognizing a copy that was already written.
	Created     time.Time `bstore:"nonzero"`        // Time of acceptance, becomes the IMAP internal date.
	Account     string    `bstore:"nonzero"`
	Mailbox     string    `bstore:"nonzero"`
	ArchiveOnly bool
	Headers     []byte // X-Mox-Archive-* header block, stored before MsgPrefix.
	MsgPrefix   []byte // Headers added by mox that are not in the message file.
	Size        int64  // Of message file, without Headers and MsgPrefix.
	Attempts    int
	NextAttempt time.Time `bstore:"nonzero,index"`
	LastError   string
}

func (j ArchiveJob) path() string {
	return mox.DataDirPath(filepath.Join("mailarchive", strconv.FormatInt(j.ID, 10)))
}

// Submission describes a message submitted for sending by an authenticated user,
// as opposed to messages mox queues on its own (DSNs, reports, Sieve redirects
// and vacation responses, relayed SRS bounces).
type Submission struct {
	MsgFrom      smtp.Address // From message header, already checked with mox.AllowMsgFrom.
	LoginAddress string       // Address the user authenticated with.
	Via          string       // "smtp", "webmail" or "webapi".
}

// ArchiveField is a header for the X-Mox-Archive-* block, without the prefix,
// e.g. {"Rcpt", "user@example.org"}.
type ArchiveField [2]string

// archiveHeaders returns the header block for an archive copy. Control
// characters in values are replaced, so a value cannot start a new header line.
func archiveHeaders(token string, created time.Time, fields []ArchiveField) []byte {
	clean := func(s string) string {
		return strings.Map(func(r rune) rune {
			if r < ' ' || r == 0x7f {
				return ' '
			}
			return r
		}, s)
	}
	var b bytes.Buffer
	add := func(k, v string) {
		fmt.Fprintf(&b, "X-Mox-Archive-%s: %s\r\n", k, clean(v))
	}
	add("Version", "1")
	add("ID", token)
	add("Time", created.UTC().Format(time.RFC3339))
	for _, f := range fields {
		add(f[0], f[1])
	}
	add("End", token)
	return b.Bytes()
}

func newArchiveJob(account, mailbox string, archiveOnly bool, fields []ArchiveField, msgPrefix []byte, size int64) ArchiveJob {
	buf := make([]byte, 16)
	cryptorand.Read(buf) // Never fails.
	token := hex.EncodeToString(buf)
	now := time.Now()
	return ArchiveJob{
		Token:       token,
		Created:     now,
		Account:     account,
		Mailbox:     mailbox,
		ArchiveOnly: archiveOnly,
		Headers:     archiveHeaders(token, now, fields),
		MsgPrefix:   msgPrefix,
		Size:        size,
		NextAttempt: now,
	}
}

// archiveLink makes the message file for a job durable. On error, the caller
// must roll back the transaction that inserted the job.
func archiveLink(log mlog.Log, job ArchiveJob, msgFile *os.File) error {
	if err := msgFile.Sync(); err != nil {
		return fmt.Errorf("fsync message file: %v", err)
	}
	dst := job.path()
	os.MkdirAll(filepath.Dir(dst), 0770)
	if err := moxio.LinkOrCopy(log, dst, msgFile.Name(), &moxio.AtReader{R: msgFile}, true); err != nil {
		return fmt.Errorf("linking/copying message for mail archive: %v", err)
	}
	if err := moxio.SyncDir(log, filepath.Dir(dst)); err != nil {
		rerr := os.Remove(dst)
		log.Check(rerr, "removing mail archive message file after error")
		return fmt.Errorf("sync mail archive directory: %v", err)
	}
	return nil
}

// archiveSubmission returns a job for the Outgoing mailbox if the domain of the
// message From address has a mail archive.
func archiveSubmission(senderAccount string, sub Submission, msgFile *os.File, qml []Msg) (*ArchiveJob, error) {
	dc, ok := mox.Conf.Domain(sub.MsgFrom.Domain)
	if !ok || dc.MailArchive == nil {
		return nil, nil
	}
	fi, err := msgFile.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat message file for mail archive: %v", err)
	}
	fields := []ArchiveField{
		{"Direction", "outgoing"},
		{"Via", sub.Via},
		{"Account", senderAccount},
		{"Login", sub.LoginAddress},
		{"Msg-From", sub.MsgFrom.String()},
	}
	for _, qm := range qml {
		fields = append(fields, ArchiveField{"Rcpt", qm.Recipient().XString(true)})
	}
	if qml[0].FutureReleaseRequest != "" {
		fields = append(fields, ArchiveField{"Deliver-After", qml[0].NextAttempt.UTC().Format(time.RFC3339)})
	}
	// With multiple recipients the prefix is the same for all messages. For a single
	// recipient, the Received header in the prefix can name that recipient.
	job := newArchiveJob(dc.MailArchive.Account, dc.MailArchive.OutgoingMailbox, false, fields, qml[0].MsgPrefix, fi.Size())
	return &job, nil
}

// AddSubmission is like Add, for a message submitted by an authenticated user.
// If the domain of the message From address has a mail archive, one copy for
// the whole submission is registered in the same transaction that adds the
// messages to the queue.
func AddSubmission(ctx context.Context, log mlog.Log, senderAccount string, msgFile *os.File, sub Submission, qml ...Msg) error {
	return add(ctx, log, senderAccount, msgFile, &sub, qml...)
}

// ArchiveAdd durably registers a copy of the message in msgFile for mailbox in
// account, then tries to write it. When ArchiveAdd returns nil, the copy is
// either in the mailbox or will be written by a later attempt, and the caller can
// remove msgFile.
//
// The X-Mox-Archive-* block is made from fields, followed by msgPrefix and the
// contents of msgFile.
func ArchiveAdd(ctx context.Context, log mlog.Log, account, mailbox string, archiveOnly bool, fields []ArchiveField, msgPrefix []byte, msgFile *os.File) error {
	fi, err := msgFile.Stat()
	if err != nil {
		return fmt.Errorf("stat message file for mail archive: %v", err)
	}
	job := newArchiveJob(account, mailbox, archiveOnly, fields, msgPrefix, fi.Size())
	var linked bool
	err = DB.Write(ctx, func(tx *bstore.Tx) error {
		if err := tx.Insert(&job); err != nil {
			return err
		}
		if err := archiveLink(log, job, msgFile); err != nil {
			return err
		}
		linked = true
		return nil
	})
	if err != nil {
		if linked {
			// Commit failed.
			xerr := os.Remove(job.path())
			log.Check(xerr, "removing mail archive message file after error")
		}
		return fmt.Errorf("registering mail archive copy: %v", err)
	}
	archiveDeliver(log, job.ID)
	return nil
}

// ponytail: one lock for all archive writes. They all go to one or a few archive
// accounts, which serialize writes with their own lock anyway. Use a lock per job
// if archives for many domains must be written concurrently.
var archiveMu sync.Mutex

// archiveDeliver writes the copy for a job to its mailbox and removes the job.
// On failure, the job is scheduled for a next attempt.
func archiveDeliver(log mlog.Log, id int64) {
	archiveMu.Lock()
	defer archiveMu.Unlock()

	ctx := context.Background()
	job := ArchiveJob{ID: id}
	if err := DB.Get(ctx, &job); err == bstore.ErrAbsent {
		return
	} else if err != nil {
		log.Errorx("get mail archive job", err, slog.Int64("job", id))
		return
	}
	log = log.With(
		slog.Int64("job", job.ID),
		slog.String("archiveid", job.Token),
		slog.String("account", job.Account),
		slog.String("mailbox", job.Mailbox))

	result, err := archiveStore(ctx, log, job)
	if err != nil {
		metricArchiveCopies.WithLabelValues("error").Inc()
		// Backoff from 1 minute to at most 1 hour. Jobs are never dropped, the copy
		// was promised when the message was accepted.
		job.Attempts++
		backoff := time.Minute << min(job.Attempts-1, 6)
		job.NextAttempt = time.Now().Add(min(backoff, time.Hour))
		job.LastError = err.Error()
		log.Errorx("writing mail archive copy failed, will retry", err,
			slog.Int("attempts", job.Attempts),
			slog.Time("nextattempt", job.NextAttempt))
		if err := DB.Update(ctx, &job); err != nil {
			log.Errorx("updating mail archive job after failure", err)
		}
		archiveMetricPending(ctx, log)
		archivequeueKick() // Worker must reschedule for the new next attempt.
		return
	}
	metricArchiveCopies.WithLabelValues(result).Inc()
	log.Debug("mail archive job done", slog.String("result", result))
	if err := DB.Delete(ctx, &job); err != nil {
		// A later attempt finds the copy by its token and only removes the job.
		log.Errorx("removing mail archive job after writing copy", err)
		return
	}
	err = os.Remove(job.path())
	log.Check(err, "removing mail archive message file")
	archiveMetricPending(ctx, log)
}

func archiveMetricPending(ctx context.Context, log mlog.Log) {
	n, err := bstore.QueryDB[ArchiveJob](ctx, DB).Count()
	if err != nil {
		log.Errorx("counting mail archive jobs for metric", err)
		return
	}
	metricArchivePending.Set(float64(n))
}

// archiveOnlyRepeat is how long a rejected message that is sent again does not
// get another archive-only copy.
//
// ponytail: fixed window. Sending servers give up after about 5 days. A message
// sent again after the window gets a second copy.
const archiveOnlyRepeat = 7 * 24 * time.Hour

// archiveStore adds the message for job to the archive mailbox and returns "ok".
// Nothing is added in two cases. "duplicate": a message with the token of the job
// is present, because a previous attempt committed the message but could not
// remove the job. "repeat": the job is for a message that all recipients
// rejected, and the mailbox has an archive-only copy with the same contents. The
// sender of a rejected message tries again, typically for days. Accounts
// recognize these in their Rejects mailbox the same way.
func archiveStore(ctx context.Context, log mlog.Log, job ArchiveJob) (result string, rerr error) {
	acc, err := store.OpenAccount(log, job.Account, false)
	if err != nil {
		return "", fmt.Errorf("open archive account: %w", err)
	}
	defer func() {
		err := acc.Close()
		log.Check(err, "closing archive account")
	}()

	f, err := os.Open(job.path())
	if err != nil {
		return "", fmt.Errorf("open message file: %w", err)
	}
	defer func() {
		err := f.Close()
		log.Check(err, "closing mail archive message file")
	}()

	prefix := append(append([]byte{}, job.Headers...), job.MsgPrefix...)
	m := store.Message{
		Received:  job.Created,
		Size:      int64(len(prefix)) + job.Size,
		MsgPrefix: prefix,
	}
	if job.ArchiveOnly {
		m.Keywords = []string{ArchiveOnlyKeyword}
		// Hash of the message as received. The prefix differs per delivery attempt.
		h := sha256.New()
		if _, err := io.Copy(h, &moxio.AtReader{R: f}); err != nil {
			return "", fmt.Errorf("hashing message: %w", err)
		}
		m.MessageHash = h.Sum(nil)
	}
	result = "ok"

	acc.WithWLock(func() {
		var changes []store.Change
		rerr = acc.DB.Write(ctx, func(tx *bstore.Tx) error {
			mb, chl, err := acc.MailboxEnsure(tx, job.Mailbox, true, store.SpecialUse{}, &m.ModSeq)
			if err != nil {
				return fmt.Errorf("ensuring archive mailbox: %w", err)
			}

			q := bstore.QueryTx[store.Message](tx)
			q.FilterNonzero(store.Message{MailboxID: mb.ID})
			q.FilterGreaterEqual("Received", job.Created.Add(-time.Second))
			q.FilterLessEqual("Received", job.Created.Add(time.Second))
			q.FilterFn(func(xm store.Message) bool {
				return bytes.HasPrefix(xm.MsgPrefix, job.Headers)
			})
			if exists, err := q.Exists(); err != nil {
				return fmt.Errorf("checking for earlier copy: %w", err)
			} else if exists {
				result = "duplicate"
				return nil
			}

			if job.ArchiveOnly {
				q := bstore.QueryTx[store.Message](tx)
				q.FilterNonzero(store.Message{MailboxID: mb.ID})
				q.FilterGreaterEqual("Received", job.Created.Add(-archiveOnlyRepeat))
				q.FilterEqual("Expunged", false)
				q.FilterFn(func(xm store.Message) bool {
					return bytes.Equal(xm.MessageHash, m.MessageHash)
				})
				if exists, err := q.Exists(); err != nil {
					return fmt.Errorf("checking for copy of earlier attempt: %w", err)
				} else if exists {
					result = "repeat"
					return nil
				}
			}

			nkeywords := len(mb.Keywords)
			if err := acc.MessageAdd(log, tx, &mb, &m, f, store.AddOpts{SkipTraining: true}); err != nil {
				return err
			}
			// MessageAdd applies AutomaticJunkFlags and the junk special-use of the
			// mailbox. An archive copy carries no junk verdict.
			if m.Junk || m.Notjunk {
				m.Junk, m.Notjunk = false, false
				if err := tx.Update(&m); err != nil {
					return fmt.Errorf("clearing junk flags: %w", err)
				}
			}
			if err := tx.Update(&mb); err != nil {
				return fmt.Errorf("updating archive mailbox: %w", err)
			}
			changes = append(chl, m.ChangeAddUID(mb), mb.ChangeCounts())
			if nkeywords != len(mb.Keywords) {
				changes = append(changes, mb.ChangeKeywords())
			}
			return nil
		})
		if rerr != nil {
			if m.ID != 0 {
				p := acc.MessagePath(m.ID)
				if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
					log.Check(err, "removing archive message file after error", slog.String("path", p))
				}
			}
			return
		}
		store.BroadcastChanges(acc, changes)
	})
	return result, rerr
}

var archivequeue = make(chan struct{}, 1)

func archivequeueKick() {
	select {
	case archivequeue <- struct{}{}:
	default:
	}
}

// startArchiveQueue retries mail archive jobs that could not be written
// immediately, including jobs left from before a restart.
func startArchiveQueue(done chan struct{}) {
	log := mlog.New("queue", nil)

	defer func() {
		x := recover()
		if x != nil {
			log.Error("unhandled panic in startArchiveQueue", slog.Any("x", x))
			debug.PrintStack()
			metrics.PanicInc(metrics.Queue)
		}
	}()

	timer := time.NewTimer(0)
	for {
		select {
		case <-mox.Shutdown.Done():
			done <- struct{}{}
			return
		case <-archivequeue:
		case <-timer.C:
		}
		timer.Reset(archiveWork(log))
	}
}

// archiveWork attempts all jobs that are due and returns the duration until the
// next job is due.
func archiveWork(log mlog.Log) time.Duration {
	var ids []int64
	q := bstore.QueryDB[ArchiveJob](mox.Shutdown, DB)
	q.FilterLessEqual("NextAttempt", time.Now())
	q.SortAsc("NextAttempt")
	if err := q.IDs(&ids); err != nil {
		log.Errorx("listing mail archive jobs", err)
		return time.Minute
	}
	for _, id := range ids {
		archiveDeliver(log, id)
	}

	next, err := bstore.QueryDB[ArchiveJob](mox.Shutdown, DB).SortAsc("NextAttempt").Limit(1).Get()
	if err == bstore.ErrAbsent {
		return 24 * time.Hour
	} else if err != nil {
		log.Errorx("finding next mail archive job", err)
		return time.Minute
	}
	return max(time.Until(next.NextAttempt), time.Second)
}

// ParseArchiveHeaders returns the fields of the X-Mox-Archive-* block of an
// archive copy, without the Version, ID, Time and End fields, and the ID.
//
// Only the block mox wrote is read: it starts at the first byte of the message
// and ends at the X-Mox-Archive-End line. Headers with these names further down
// came with the message itself and say nothing about what mox did.
func ParseArchiveHeaders(msg []byte) (id string, fields []ArchiveField, ok bool) {
	const prefix = "X-Mox-Archive-"
	for i := 0; ; i++ {
		line, rest, found := bytes.Cut(msg, []byte("\r\n"))
		k, v, kv := strings.Cut(string(line), ": ")
		if !found || !kv || !strings.HasPrefix(k, prefix) {
			return "", nil, false
		}
		msg = rest
		switch k = k[len(prefix):]; {
		case i == 0:
			if k != "Version" || v != "1" {
				return "", nil, false
			}
		case i == 1:
			if k != "ID" {
				return "", nil, false
			}
			id = v
		case k == "End":
			return id, fields, v == id
		case k != "Time":
			fields = append(fields, ArchiveField{k, v})
		}
	}
}
