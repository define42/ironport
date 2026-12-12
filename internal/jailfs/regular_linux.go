//go:build linux

package jailfs

import (
	"errors"
	"os"
	"strconv"
	"syscall"

	"golang.org/x/sys/unix"
)

// FileID identifies an inode across names and jail roots on this host.
type FileID struct {
	dev uint64
	ino uint64
}

func fileID(st *unix.Stat_t) FileID {
	return FileID{dev: uint64(st.Dev), ino: uint64(st.Ino)}
}

// RegularID returns the identity of a regular file without opening it for I/O.
func (j *FS) RegularID(clientPath string) (FileID, bool, error) {
	info, err := j.Stat(clientPath)
	if err != nil || !info.Mode().IsRegular() {
		return FileID{}, false, err
	}
	return fileID(info.Sys().(*unix.Stat_t)), true, nil
}

// PinnedFile owns either a newly created file or an O_PATH descriptor.
// Open consumes the pin, including on failure.
type PinnedFile struct {
	ID      FileID
	path    string
	fd      int
	flags   int
	created bool
}

func (j *FS) openRegular(clientPath string, flags int, perm os.FileMode) (*os.File, error) {
	pin, err := j.PinRegular(clientPath, flags, perm)
	if err != nil {
		return nil, err
	}
	return pin.Open()
}

// PinRegular separates pathname resolution from opening an existing file for
// I/O. Uploads can register the inode before allowing a concurrent rename,
// without holding up other requests during a potentially blocking lease wait.
func (j *FS) PinRegular(clientPath string, flags int, perm os.FileMode) (*PinnedFile, error) {
	rel := CleanPath(clientPath)
	fd, created, err := j.pinRegularFD(rel, flags, perm)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: clientPath, Err: err}
	}
	id, err := checkedFileID(fd, false)
	if err != nil {
		_ = unix.Close(fd)
		return nil, &os.PathError{Op: "open", Path: clientPath, Err: err}
	}
	return &PinnedFile{ID: id, path: clientPath, fd: fd, flags: flags, created: created}, nil
}

func (j *FS) pinRegularFD(rel string, flags int, perm os.FileMode) (int, bool, error) {
	if flags&os.O_CREATE == 0 {
		fd, err := j.openat(rel, unix.O_PATH, 0)
		return fd, false, err
	}
	// O_PATH cannot create files. Exclusive creation is safe without a type
	// check first: it either creates a new regular inode or fails without
	// opening any existing inode. Never drop the caller's exclusive intent.
	const maxCreateAttempts = 8
	for range maxCreateAttempts {
		fd, err := j.openat(rel, (flags&^os.O_TRUNC)|os.O_EXCL|unix.O_NOCTTY, perm)
		if err == nil || !errors.Is(err, syscall.EEXIST) || flags&os.O_EXCL != 0 {
			return fd, true, err
		}
		fd, err = j.openat(rel, unix.O_PATH, 0)
		if !errors.Is(err, syscall.ENOENT) {
			return fd, false, err
		}
		// The existing entry disappeared before it could be pinned. Retry
		// creation, but bound work if another process keeps replacing it.
	}
	return -1, false, syscall.EAGAIN
}

func checkedFileID(fd int, allowDirectory bool) (FileID, error) {
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return FileID{}, err
	}
	kind := st.Mode & unix.S_IFMT
	if kind != unix.S_IFREG && !(allowDirectory && kind == unix.S_IFDIR) {
		return FileID{}, syscall.EINVAL
	}
	return fileID(&st), nil
}

func reopenCheckedFile(pathFD int, flags int, allowDirectory bool) (int, error) {
	if _, err := checkedFileID(pathFD, allowDirectory); err != nil {
		return -1, err
	}
	return reopenPinnedFile(pathFD, flags)
}

// Keep pathFD alive until this call returns. The original openat2 lookup
// enforced the jail and no-symlink policy. Reopen that same checked inode
// through trusted procfs, preserving access and append flags.
func reopenPinnedFile(pathFD int, flags int) (int, error) {
	flags &^= os.O_CREATE | os.O_EXCL | os.O_TRUNC | unix.O_NOFOLLOW
	return unix.Open("/proc/self/fd/"+strconv.Itoa(pathFD), flags|unix.O_CLOEXEC|unix.O_NOCTTY, 0)
}

// Open preserves normal lease waits and truncates only after a successful
// open. A newly created descriptor is already open with the requested access.
func (p *PinnedFile) Open() (*os.File, error) {
	if p.fd < 0 || p.path == "" {
		return nil, os.ErrClosed
	}
	fd := p.fd
	p.fd = -1
	if !p.created {
		var err error
		fd, err = p.reopen(fd)
		if err != nil {
			return nil, &os.PathError{Op: "open", Path: p.path, Err: err}
		}
	}
	if p.flags&os.O_TRUNC != 0 {
		if err := unix.Ftruncate(fd, 0); err != nil {
			_ = unix.Close(fd)
			return nil, &os.PathError{Op: "open", Path: p.path, Err: err}
		}
	}
	// A rename can make the original path stale even before Open returns.
	// Keep descriptor diagnostics independent of the client-supplied name.
	// The protocol handlers retain their own paths for upload events.
	return os.NewFile(uintptr(fd), "<jailed file>"), nil
}

func (p *PinnedFile) reopen(pin int) (int, error) {
	defer func() { _ = unix.Close(pin) }()
	fd, err := reopenPinnedFile(pin, p.flags)
	if err != nil {
		return -1, err
	}
	id, err := checkedFileID(fd, false)
	if err == nil && id != p.ID {
		err = syscall.ESTALE
	}
	if err != nil {
		_ = unix.Close(fd)
		return -1, err
	}
	return fd, nil
}
