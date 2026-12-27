package configstore

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
	"time"
)

func TestReadOnly_MethodSet(t *testing.T) {
	typ := reflect.TypeFor[*ReadOnly]()
	var got []string
	for i := range typ.NumMethod() {
		got = append(got, typ.Method(i).Name)
	}
	if want := []string{"Settings", "TrustedLabels"}; !slices.Equal(got, want) {
		t.Errorf("methods = %v, want %v", got, want)
	}
}

func TestOpenReadOnly(t *testing.T) {
	if _, err := OpenReadOnly(""); err == nil {
		t.Error("empty path accepted")
	}
	dir := t.TempDir()
	if _, err := OpenReadOnly(dir); !errors.Is(err, ErrNoStore) {
		t.Errorf("fresh directory: %v, want ErrNoStore", err)
	}
	if left, _ := os.ReadDir(dir); len(left) != 0 {
		t.Errorf("opening created %v", left)
	}

	w, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.TrustLabels("web", map[string]string{"bulwark.enable": "false"}, time.Now()); err != nil {
		t.Fatal(err)
	}
	r, err := OpenReadOnly(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := r.TrustedLabels("web"); got["bulwark.enable"] != "false" {
		t.Errorf("trusted labels = %v", got)
	}
	if !reflect.DeepEqual(r.Settings(), w.Settings()) {
		t.Error("settings differ from the writable store's")
	}

	// Damage is an error, never an empty store.
	key := filepath.Join(dir, KeyFileName)
	good, err := os.ReadFile(key)
	if err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string][]byte{"short key": good[:5], "wrong key": make([]byte, KeyLen)} {
		if err := os.WriteFile(key, content, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := OpenReadOnly(dir); err == nil || errors.Is(err, ErrNoStore) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := os.Remove(key); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenReadOnly(dir); err == nil || errors.Is(err, ErrNoStore) {
		t.Errorf("settings without their key: %v", err)
	}
}
