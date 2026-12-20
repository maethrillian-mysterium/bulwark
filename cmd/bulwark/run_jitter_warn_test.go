package main

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/maethrillian-mysterium/bulwark/internal/scheduler"
)

func TestWarnJitterPastWindow(t *testing.T) {
	w, err := scheduler.ParseWindow("02:00", "04:00", nil)
	if err != nil {
		t.Fatal(err)
	}
	from := time.Date(2026, 1, 5, 0, 0, 0, 0, time.UTC)
	run := func(expr string, jitter time.Duration) string {
		c, err := scheduler.ParseCron(expr)
		if err != nil {
			t.Fatal(err)
		}
		var buf bytes.Buffer
		warnJitterPastWindow(slog.New(slog.NewTextHandler(&buf, nil)), c, jitter, []scheduler.Window{w}, from)
		return buf.String()
	}
	if out := run("30 3 * * *", 45*time.Minute); !strings.Contains(out, "level=WARN") || !strings.Contains(out, "maintenance window") {
		t.Fatalf("expected a WARN, got %q", out)
	}
	if out := run("0 2 * * *", 30*time.Minute); out != "" {
		t.Fatalf("cron at window start must not warn, got %q", out)
	}
}
