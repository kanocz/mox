package admin

import (
	"context"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/mjl-/mox/config"
	"github.com/mjl-/mox/dns"
	"github.com/mjl-/mox/mox-"
)

// TestMailArchiveConfig checks validation of the MailArchive domain setting, that
// the setting survives a config rewrite by the admin functions, and that a
// changed domains.conf is picked up.
func TestMailArchiveConfig(t *testing.T) {
	ctx := context.Background()

	dir := filepath.Join(t.TempDir(), "config")
	err := os.Mkdir(dir, 0770)
	tcheck(t, err, "mkdir")
	static := filepath.Join(dir, "mox.conf")
	dynamic := filepath.Join(dir, "domains.conf")
	buf, err := os.ReadFile(filepath.FromSlash("../testdata/smtp/archive/mox.conf"))
	tcheck(t, err, "read mox.conf")
	err = os.WriteFile(static, buf, 0660)
	tcheck(t, err, "write mox.conf")
	buf, err = os.ReadFile(filepath.FromSlash("../testdata/smtp/archive/domains.conf"))
	tcheck(t, err, "read domains.conf")
	orig := string(buf)

	// parse writes a domains.conf with one replacement and returns the errors of
	// "mox config test".
	parse := func(old, new string) []error {
		t.Helper()
		if old != "" && !strings.Contains(orig, old) {
			t.Fatalf("test config does not have %q", old)
		}
		err := os.WriteFile(dynamic, []byte(strings.Replace(orig, old, new, 1)), 0660)
		tcheck(t, err, "write domains.conf")
		_, errs := mox.ParseConfig(ctx, pkglog, static, true, false, false)
		return errs
	}

	const block = "\t\tMailArchive:\n\t\t\tAccount: archive\n\t\t\tIncomingMailbox: Incoming\n\t\t\tOutgoingMailbox: Outgoing\n\t\t\tAcceptSpamForArchive: true\n"
	const strictBlock = "\t\tMailArchive:\n\t\t\tAccount: archive\n\t\t\tIncomingMailbox: Strict/Incoming\n\t\t\tOutgoingMailbox: Strict/Outgoing\n"

	if errs := parse("", ""); len(errs) > 0 {
		t.Fatalf("valid config: %v", errs)
	}
	// Without the blocks the config is as valid as before the setting existed.
	if errs := parse(block, "\t\tLocalpartCaseSensitive: false\n"); len(errs) > 0 {
		t.Fatalf("config without archive: %v", errs)
	}
	// AcceptSpamForArchive is optional.
	if errs := parse("\t\t\tAcceptSpamForArchive: true\n", ""); len(errs) > 0 {
		t.Fatalf("config without AcceptSpamForArchive: %v", errs)
	}

	bad := []struct {
		old, new string
		expErr   string
	}{
		{"Account: archive\n\t\t\tIncomingMailbox: Incoming", "Account: absent\n\t\t\tIncomingMailbox: Incoming", `account "absent" does not exist`},
		{"OutgoingMailbox: Outgoing", "OutgoingMailbox: Incoming", "IncomingMailbox and OutgoingMailbox must be different"},
		{"IncomingMailbox: Incoming", "IncomingMailbox: Rejects", "RejectsMailbox"},
		{"IncomingMailbox: Incoming", "IncomingMailbox: /Incoming", `invalid mailbox "/Incoming"`},
		{"IncomingMailbox: Incoming", "IncomingMailbox: a//b", `invalid mailbox "a//b"`},
		{"IncomingMailbox: Incoming", "IncomingMailbox: inbox", "normalized form"},
		{"\t\t\tOutgoingMailbox: Outgoing\n", "", "OutgoingMailbox"},
		{"\t\t\tAccount: archive\n\t\t\tIncomingMailbox: Incoming", "\t\t\tIncomingMailbox: Incoming", "Account"},
		{"AcceptSpamForArchive: true", "AcceptSpamForArchive: true\n\t\t\tUnknown: x", "Unknown"},
	}
	for _, tc := range bad {
		errs := parse(tc.old, tc.new)
		var l []string
		for _, err := range errs {
			l = append(l, err.Error())
		}
		if !strings.Contains(strings.Join(l, "; "), tc.expErr) {
			t.Errorf("replacing %q with %q: got errors %q, expected one with %q", tc.old, tc.new, l, tc.expErr)
		}
	}

	// Load the valid config for real.
	parse("", "")
	mox.ConfigStaticPath = static
	mox.ConfigDynamicPath = dynamic
	if errs := mox.LoadConfig(ctx, pkglog, false, false); len(errs) > 0 {
		t.Fatalf("load config: %v", errs)
	}
	archive := func(domain string) *config.MailArchive {
		t.Helper()
		dom, ok := mox.Conf.Domain(dns.Domain{ASCII: domain})
		if !ok {
			t.Fatalf("domain %s absent", domain)
		}
		return dom.MailArchive
	}
	work := config.MailArchive{Account: "archive", IncomingMailbox: "Incoming", OutgoingMailbox: "Outgoing", AcceptSpamForArchive: true}
	strict := config.MailArchive{Account: "archive", IncomingMailbox: "Strict/Incoming", OutgoingMailbox: "Strict/Outgoing"}
	tcompare(t, archive("work.example"), &work)
	tcompare(t, archive("strict.example"), &strict)
	tcompare(t, archive("private.example"), (*config.MailArchive)(nil))

	// A change to another setting through the admin functions rewrites
	// domains.conf. The archive blocks must come out unchanged.
	err = DomainSave(ctx, "work.example", func(d *config.Domain) error {
		d.Description = "changed"
		return nil
	})
	tcheck(t, err, "save domain")
	buf, err = os.ReadFile(dynamic)
	tcheck(t, err, "read domains.conf")
	for _, s := range []string{"Description: changed\n", block, strictBlock} {
		if !strings.Contains(string(buf), s) {
			t.Fatalf("rewritten domains.conf does not have %q:\n%s", s, buf)
		}
	}
	c, errs := mox.ParseConfig(ctx, pkglog, static, true, false, false)
	if len(errs) > 0 {
		t.Fatalf("parse rewritten config: %v", errs)
	}
	tcompare(t, c.Dynamic.Domains["work.example"].MailArchive, &work)
	tcompare(t, c.Dynamic.Domains["strict.example"].MailArchive, &strict)

	// The admin functions refuse changes that break an archive: an invalid setting,
	// and removal of the account that an archive writes to.
	err = DomainSave(ctx, "private.example", func(d *config.Domain) error {
		d.MailArchive = &config.MailArchive{Account: "archive", IncomingMailbox: "Same", OutgoingMailbox: "Same"}
		return nil
	})
	if err == nil || !strings.Contains(err.Error(), "must be different") {
		t.Fatalf("saving invalid archive: got %v, expected error", err)
	}
	err = ConfigSave(ctx, func(c *config.Dynamic) {
		c.Accounts = maps.Clone(c.Accounts)
		delete(c.Accounts, "archive")
	})
	if err == nil || !strings.Contains(err.Error(), `mail archive: account "archive" does not exist`) {
		t.Fatalf("removing archive account: got %v, expected error", err)
	}
	tcompare(t, archive("private.example"), (*config.MailArchive)(nil))
	tcompare(t, archive("work.example"), &work)

	// Enabling and disabling through the admin functions takes effect at once.
	err = DomainSave(ctx, "private.example", func(d *config.Domain) error {
		d.MailArchive = &config.MailArchive{Account: "archive", IncomingMailbox: "Private/In", OutgoingMailbox: "Private/Out"}
		return nil
	})
	tcheck(t, err, "enable archive")
	tcompare(t, archive("private.example"), &config.MailArchive{Account: "archive", IncomingMailbox: "Private/In", OutgoingMailbox: "Private/Out"})
	err = DomainSave(ctx, "private.example", func(d *config.Domain) error {
		d.MailArchive = nil
		return nil
	})
	tcheck(t, err, "disable archive")
	tcompare(t, archive("private.example"), (*config.MailArchive)(nil))

	// A domains.conf edited by hand is read again on the next config access. Only a
	// valid file replaces the active config.
	edit := func(old, new string) {
		t.Helper()
		buf, err := os.ReadFile(dynamic)
		tcheck(t, err, "read domains.conf")
		if !strings.Contains(string(buf), old) {
			t.Fatalf("domains.conf does not have %q", old)
		}
		err = os.WriteFile(dynamic, []byte(strings.Replace(string(buf), old, new, 1)), 0660)
		tcheck(t, err, "write domains.conf")
		// The file is checked at most once per second, by modification time.
		mtime := time.Now().Add(time.Duration(len(new)+1) * time.Hour)
		err = os.Chtimes(dynamic, mtime, mtime)
		tcheck(t, err, "chtimes")
		unlock := mox.Conf.DynamicLockUnlock()
		mox.Conf.DynamicLastCheck = time.Time{}
		unlock()
	}
	edit("OutgoingMailbox: Outgoing", "OutgoingMailbox: Incoming")
	tcompare(t, archive("work.example"), &work)
	edit("OutgoingMailbox: Incoming", "OutgoingMailbox: Sent copies")
	work.OutgoingMailbox = "Sent copies"
	tcompare(t, archive("work.example"), &work)
	edit(strictBlock, "\t\tLocalpartCaseSensitive: false\n")
	tcompare(t, archive("strict.example"), (*config.MailArchive)(nil))
}

func tcheck(t *testing.T, err error, msg string) {
	t.Helper()
	if err != nil {
		t.Fatalf("%s: %s", msg, err)
	}
}

func tcompare(t *testing.T, got, exp any) {
	t.Helper()
	if !reflect.DeepEqual(got, exp) {
		t.Fatalf("got %v, expected %v", got, exp)
	}
}
