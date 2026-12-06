package local

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/sullom101/pquantproxy/internal/keys"
)

// secretLike lays out a key folder the way a Kubernetes Secret volume
// does: the files live in a hidden timestamped folder, are reached through
// symlinks, and are readable by a group.
func secretLike(t *testing.T) string {
	t.Helper()
	keysDir := filepath.Join(t.TempDir(), "keys")
	if _, err := Generate(keysDir, keys.MLDSA44); err != nil {
		t.Fatal(err)
	}
	vol := t.TempDir()
	data := filepath.Join(vol, "..2026_12_05_00_00_00.1")
	if err := os.Mkdir(data, 0o750); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(keysDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		b, err := os.ReadFile(filepath.Join(keysDir, e.Name())) //nolint:gosec // test temp folder
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(data, e.Name()), b, 0o600); err != nil { //nolint:gosec // test temp folder
			t.Fatal(err)
		}
		if err := os.Chmod(filepath.Join(data, e.Name()), 0o640); err != nil { //nolint:gosec // imitating a Secret volume
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join("..data", e.Name()), filepath.Join(vol, e.Name())); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(filepath.Base(data), filepath.Join(vol, "..data")); err != nil {
		t.Fatal(err)
	}
	return vol
}

func TestCopyFromSecretVolume(t *testing.T) {
	vol := secretLike(t)
	if _, err := Load(vol); err == nil {
		t.Fatal("expected the group-readable folder to be refused")
	}
	dst := filepath.Join(t.TempDir(), "private")
	n, err := Copy(vol, dst)
	if err != nil {
		t.Fatal(err)
	}
	if n < 2 {
		t.Fatalf("copied %d files", n)
	}
	entries, err := os.ReadDir(dst)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		fi, err := os.Lstat(filepath.Join(dst, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if !fi.Mode().IsRegular() || fi.Mode().Perm() != 0o600 || e.Name()[0] == '.' {
			t.Errorf("%s: mode %v", e.Name(), fi.Mode())
		}
	}
	st, err := Load(dst)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Signer(); err != nil {
		t.Fatal(err)
	}
	// Copying again over the first copy works.
	if _, err := Copy(vol, dst); err != nil {
		t.Fatal(err)
	}
}

func TestCopyErrors(t *testing.T) {
	if _, err := Copy(filepath.Join(t.TempDir(), "missing"), t.TempDir()); err == nil {
		t.Error("no error for a missing folder")
	}
	src := t.TempDir()
	if err := os.WriteFile(filepath.Join(src, "notes.txt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Copy(src, filepath.Join(t.TempDir(), "out")); err == nil {
		t.Error("no error for a folder without keys")
	}
	big := t.TempDir()
	if err := os.WriteFile(filepath.Join(big, "huge.pub"), make([]byte, maxKeyFile+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Copy(big, filepath.Join(t.TempDir(), "out")); err == nil {
		t.Error("no error for an oversized file")
	}
	// A subfolder is skipped, not copied.
	sub := secretLike(t)
	if err := os.Mkdir(filepath.Join(sub, "nested"), 0o750); err != nil {
		t.Fatal(err)
	}
	if _, err := Copy(sub, filepath.Join(t.TempDir(), "out")); err != nil {
		t.Fatal(err)
	}
	// The target cannot be created.
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Copy(secretLike(t), filepath.Join(file, "x")); err == nil {
		t.Error("no error when the target folder cannot be made")
	}
}
