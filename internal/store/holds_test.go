package store

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestStackHolds_UpdateClearAndMatch(t *testing.T) {
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if got, err := st.StackHoldsForContainer("a-id", "a", ""); err != nil || len(got) != 0 {
		t.Fatalf("no file = nothing held, got %v %v", got, err)
	}
	t0 := time.Now().UTC()
	if err := st.UpdateStackHolds([]StackHoldRecord{
		{ContainerID: "a-id", ContainerName: "a", Reason: "gate", HeldAt: t0},
		{ContainerID: "b-id", ContainerName: "b", Reason: "snapshot", HeldAt: t0},
	}, nil, time.Time{}); err != nil {
		t.Fatal(err)
	}
	// Matched by name (recreated, new ID) or by ID (renamed).
	if got, _ := st.StackHoldsForContainer("a-new", "a", ""); len(got) != 1 || got[0].Reason != "gate" {
		t.Fatalf("by name: %v", got)
	}
	if got, _ := st.StackHoldsForContainer("b-id", "b-renamed", ""); len(got) != 1 {
		t.Fatalf("by ID: %v", got)
	}
	// A re-hold replaces; a clear removes; an unnamed container keeps its record.
	if err := st.UpdateStackHolds([]StackHoldRecord{{ContainerID: "a-id", ContainerName: "a", Reason: "labels"}},
		[]StackHoldRef{{ContainerID: "b-id", ContainerName: "b"}, {}}, time.Now().UTC().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if got, _ := st.StackHoldsForContainer("a-id", "a", ""); len(got) != 1 || got[0].Reason != "labels" || got[0].HeldAt.IsZero() {
		t.Fatalf("re-hold must replace and stamp time: %v", got)
	}
	if got, _ := st.StackHoldsForContainer("b-id", "b", ""); len(got) != 0 {
		t.Fatalf("cleared: %v", got)
	}
	// Same name in another project is another container.
	if got, _ := st.StackHoldsForContainer("other-id", "a", "elsewhere"); len(got) != 0 {
		t.Fatalf("name in another project must not match: %v", got)
	}
	// A clear with no evaluation time drops nothing.
	if err := st.UpdateStackHolds(nil, []StackHoldRef{{ContainerName: "a"}}, time.Time{}); err != nil {
		t.Fatal(err)
	}
	if got, _ := st.StackHoldsForContainer("", "a", ""); len(got) != 1 {
		t.Fatalf("zero clearBefore must keep the hold: %v", got)
	}
	if err := st.UpdateStackHolds([]StackHoldRecord{{Reason: "x"}}, nil, time.Time{}); err == nil {
		t.Fatal("a hold without ID or name must be refused")
	}
}

func TestStackHolds_DamagedFailsClosedAndIsKept(t *testing.T) {
	for name, body := range map[string]string{"corrupt": "{", "empty": "", "version": `{"version":9}`} {
		t.Run(name, func(t *testing.T) {
			st, err := Open(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			p := filepath.Join(st.DataDir, "stack-holds.json")
			if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := st.StackHoldsForContainer("a-id", "a", ""); err == nil {
				t.Fatal("damaged memory must be an error")
			}
			if err := st.UpdateStackHolds(nil, []StackHoldRef{{ContainerName: "a"}}, time.Now()); err == nil {
				t.Fatal("update over damaged memory must fail")
			}
			if got, _ := os.ReadFile(p); string(got) != body {
				t.Fatalf("damaged memory must not be overwritten, got %q", got)
			}
		})
	}
}

func TestStackHolds_NilStore(t *testing.T) {
	var st *Store
	if err := st.UpdateStackHolds([]StackHoldRecord{{ContainerName: "a"}}, nil, time.Time{}); err != nil {
		t.Fatal(err)
	}
	if got, err := st.StackHoldsForContainer("", "a", ""); err != nil || got != nil {
		t.Fatalf("%v %v", got, err)
	}
}
