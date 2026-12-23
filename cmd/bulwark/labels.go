package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/maethrillian-mysterium/bulwark/internal/configstore"
	"github.com/maethrillian-mysterium/bulwark/internal/store"
)

// labelsDeps lets tests pin the clock.
type labelsDeps struct {
	Now func() time.Time
}

// cmdLabels implements `bulwark labels`, the operator channel for trust
// labels (docker.IsTrustLabel). A trust label on a container is honoured only
// while its value matches what the operator recorded here, because nothing
// on the container proves who set it: Docker copies an image's labels onto
// its containers, and another tool can carry an earlier image's labels onto a
// recreated container.
//
//	list    show the recorded trust labels
//	trust   record trust labels for a container (key=value ...)
//	revoke  remove records for a container (some keys, or all)
func cmdLabels(args []string, stdout, stderr io.Writer) error {
	return cmdLabelsWith(args, stdout, stderr, labelsDeps{})
}

func cmdLabelsWith(args []string, stdout, stderr io.Writer, deps labelsDeps) error {
	if len(args) == 0 {
		printLabelsUsage(stderr)
		return errUsage
	}
	switch args[0] {
	case "-h", "--help", "help":
		printLabelsUsage(stdout)
		return nil
	case "list":
		return cmdLabelsList(args[1:], stdout, stderr)
	case "trust":
		return cmdLabelsTrust(args[1:], stdout, stderr, deps)
	case "revoke":
		return cmdLabelsRevoke(args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "unknown labels subcommand: %s\n\n", args[0])
		printLabelsUsage(stderr)
		return errUsage
	}
}

func printLabelsUsage(w io.Writer) {
	fmt.Fprintln(w, `Usage: bulwark labels <subcommand> [flags]

Trust labels (bulwark.enable, bulwark.hook.*, bulwark.snapshot.*,
bulwark.verify.break-glass and bulwark.verify.break-glass-expires) are
honoured only while the container's value matches what you recorded here.
A trust label that is not recorded is ignored and its container is held
from auto-apply until you record or remove it.

Subcommands:
  list                                    show recorded trust labels
  trust <container> key=value [...]       record labels you set on <container>
  revoke <container> [key ...]            remove records (all when no key given)

Check the value on the container first (docker inspect <container>) and
record exactly what you set. The daemon picks records up at its next scan.

Flags:
  --data-dir DIR   bulwark's data directory (default $BULWARK_DATA_DIR)
  --json           (list) print JSON`)
}

// labelsStore opens the daemon's existing config store. It refuses a data dir
// with no config.key (a typo'd --data-dir would otherwise get a fresh store
// the daemon never reads, and "recorded" would be a lie), and one whose key
// belongs to another user (a root-run CLI would leave root-owned files the
// daemon then cannot read or lock, holding every container). Run it as the
// daemon's user, e.g. "docker exec bulwark bulwark labels ...".
func labelsStore(dataDir string) (*configstore.Store, error) {
	if dataDir == "" {
		return nil, errors.New("labels: --data-dir (or BULWARK_DATA_DIR) is required: the record lives in bulwark's config store")
	}
	keyPath := filepath.Join(dataDir, configstore.KeyFileName)
	fi, err := os.Stat(keyPath) // #nosec G703 -- the operator names their own data dir; we only stat bulwark's key file in it
	if err != nil {
		return nil, fmt.Errorf("labels: no config store in %s (%v); point --data-dir at the daemon's data directory, or start the daemon once first", dataDir, err)
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && int(st.Uid) != os.Geteuid() {
		return nil, fmt.Errorf("labels: %s belongs to uid %d but this runs as uid %d; run as the daemon's user (docker exec bulwark bulwark labels ...)", keyPath, st.Uid, os.Geteuid())
	}
	return configstore.Open(dataDir)
}

// labelsAudit appends to the audit log when the data dir holds one. Best
// effort, like every other audit write: the record itself is already saved.
func labelsAudit(dataDir string, ev store.AuditEvent) {
	st, err := store.Open(dataDir)
	if err != nil {
		return
	}
	defer func() { _ = st.Close() }()
	st.Audit(ev)
}

func cmdLabelsList(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("labels list", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dataDir := fs.String("data-dir", os.Getenv("BULWARK_DATA_DIR"), "bulwark's data directory")
	asJSON := fs.Bool("json", false, "print JSON")
	if err := fs.Parse(args); err != nil {
		return errUsage
	}
	if fs.NArg() != 0 {
		return errors.New("labels list: takes no arguments")
	}
	cs, err := labelsStore(*dataDir)
	if err != nil {
		return err
	}
	all := cs.AllTrustedLabels()
	if *asJSON {
		if all == nil {
			all = map[string]map[string]configstore.TrustedLabel{}
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(all)
	}
	if len(all) == 0 {
		fmt.Fprintln(stdout, "No trust labels recorded. Every bulwark.enable, bulwark.hook.*, bulwark.snapshot.* and break-glass label is ignored.")
		return nil
	}
	tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "CONTAINER\tLABEL\tVALUE\tRECORDED")
	for _, name := range configstore.SortedTrustedNames(all) {
		rec := all[name]
		keys := make([]string, 0, len(rec))
		for k := range rec {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", name, k, rec[k].Value, rec[k].RecordedAt.Format(time.RFC3339))
		}
	}
	return tw.Flush()
}

func cmdLabelsTrust(args []string, stdout, stderr io.Writer, deps labelsDeps) error {
	fs := flag.NewFlagSet("labels trust", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dataDir := fs.String("data-dir", os.Getenv("BULWARK_DATA_DIR"), "bulwark's data directory")
	if err := fs.Parse(args); err != nil {
		return errUsage
	}
	if fs.NArg() < 2 {
		return errors.New("labels trust: expected <container> key=value [key=value ...]")
	}
	name := fs.Arg(0)
	kv := make(map[string]string, fs.NArg()-1)
	for _, a := range fs.Args()[1:] {
		k, v, ok := strings.Cut(a, "=")
		if !ok || k == "" {
			return fmt.Errorf("labels trust: %q is not key=value", a)
		}
		if _, dup := kv[k]; dup {
			return fmt.Errorf("labels trust: %s given twice", k)
		}
		kv[k] = v
	}
	cs, err := labelsStore(*dataDir)
	if err != nil {
		return err
	}
	now := time.Now
	if deps.Now != nil {
		now = deps.Now
	}
	if err := cs.TrustLabels(name, kv, now()); err != nil {
		return fmt.Errorf("labels trust: %w", err)
	}
	keys := make([]string, 0, len(kv))
	for k := range kv {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	pairs := make([]string, 0, len(keys))
	for _, k := range keys {
		pairs = append(pairs, k+"="+kv[k])
	}
	labelsAudit(*dataDir, store.AuditEvent{
		Action:    store.ActionLabelsTrusted,
		Container: name,
		Detail:    strings.Join(pairs, " "),
	})
	fmt.Fprintf(stdout, "recorded for %s: %s\n", name, strings.Join(keys, ", "))
	return nil
}

func cmdLabelsRevoke(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("labels revoke", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dataDir := fs.String("data-dir", os.Getenv("BULWARK_DATA_DIR"), "bulwark's data directory")
	if err := fs.Parse(args); err != nil {
		return errUsage
	}
	if fs.NArg() < 1 {
		return errors.New("labels revoke: expected <container> [key ...]")
	}
	name := fs.Arg(0)
	keys := fs.Args()[1:]
	cs, err := labelsStore(*dataDir)
	if err != nil {
		return err
	}
	if err := cs.RevokeLabels(name, keys); err != nil {
		return fmt.Errorf("labels revoke: %w", err)
	}
	what := "all records"
	if len(keys) > 0 {
		what = strings.Join(keys, ", ")
	}
	labelsAudit(*dataDir, store.AuditEvent{
		Action:    store.ActionLabelsRevoked,
		Container: name,
		Detail:    what,
	})
	fmt.Fprintf(stdout, "revoked for %s: %s\n", name, what)
	return nil
}
