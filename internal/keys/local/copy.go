package local

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// maxKeyFile bounds the size of one file Copy reads: key folders hold
// small seed, public key and status files.
const maxKeyFile = 1 << 20

// Copy copies the key folder from (for example a Kubernetes Secret volume,
// whose files are group-readable and reached through symlinks) to dir,
// writing every file readable by its owner only, and checks that the copy
// loads. Hidden entries (the Secret volume's ..data links) are skipped.
// It returns how many files were copied.
func Copy(from, dir string) (int, error) {
	entries, err := os.ReadDir(from)
	if err != nil {
		return 0, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return 0, err
	}
	n := 0
	for _, e := range entries {
		name := e.Name()
		if strings.HasPrefix(name, ".") {
			continue
		}
		src := filepath.Join(from, name)
		fi, err := os.Stat(src) // follows the Secret volume's symlinks
		if err != nil {
			return n, err
		}
		if !fi.Mode().IsRegular() {
			continue
		}
		if fi.Size() > maxKeyFile {
			return n, fmt.Errorf("%s is %d bytes, too large for a key folder file", src, fi.Size())
		}
		b, err := os.ReadFile(filepath.Clean(src))
		if err != nil {
			return n, err
		}
		if err := writePrivate(filepath.Join(dir, name), b); err != nil {
			return n, err
		}
		n++
	}
	if _, err := Load(dir); err != nil {
		return n, fmt.Errorf("the copied folder does not load: %w", err)
	}
	return n, nil
}

func writePrivate(path string, b []byte) error {
	f, err := os.OpenFile(filepath.Clean(path), os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	// O_CREATE keeps the mode of a file that already existed.
	return os.Chmod(path, 0o600)
}
