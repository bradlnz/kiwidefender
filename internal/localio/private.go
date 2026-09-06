// Package localio contains Linux private-file checks. Parent directories must be
// trusted; these functions reject unsafe leaf files, not hostile mount namespaces.
package localio

import (
	"errors"
	"io"
	"os"
	"strings"
	"syscall"
)

func Owned(info os.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && st.Uid == uint32(os.Geteuid())
}
func CheckDir(path string, private bool) error {
	st, err := os.Lstat(path)
	if err != nil {
		return err
	}
	mask := os.FileMode(0022)
	if private {
		mask = 0077
	}
	if !st.IsDir() || !Owned(st) || st.Mode().Perm()&mask != 0 {
		return errors.New("directory must be owned by the service user and have safe permissions")
	}
	return nil
}
func OpenPrivate(path string, flags int) (*os.File, error) {
	// O_NONBLOCK avoids hanging on a malicious FIFO before we can fstat it.
	f, err := os.OpenFile(path, flags|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0600)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	raw, ok := st.Sys().(*syscall.Stat_t)
	if !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 || !Owned(st) || !ok || raw.Nlink != 1 {
		f.Close()
		return nil, errors.New("file must be a private, single-link regular file owned by the service user")
	}
	return f, nil
}
func Token(path string) (string, error) {
	f, err := OpenPrivate(path, os.O_RDONLY)
	if err != nil {
		return "", err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 258))
	if err != nil {
		return "", err
	}
	if len(b) > 257 {
		return "", errors.New("token file too large")
	}
	token := strings.TrimSuffix(strings.TrimSuffix(string(b), "\n"), "\r")
	if !ValidToken(token) {
		return "", errors.New("token must be 32..256 printable non-space ASCII characters")
	}
	return token, nil
}
func ValidToken(token string) bool {
	if len(token) < 32 || len(token) > 256 {
		return false
	}
	for _, c := range token {
		if c < 33 || c > 126 {
			return false
		}
	}
	return true
}
