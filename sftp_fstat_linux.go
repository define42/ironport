//go:build linux

package ironport

import (
	"os"
	"strconv"
	"sync"

	"github.com/pkg/sftp"
)

// pkg/sftp v1.13.13 retains the OPEN/OPENDIR request but passes only its
// cleaned Filepath to Filelist for FSTAT. After opening, replace that field
// with a key that survives path cleaning and cannot name a Linux file.
// Pathname STAT and LSTAT have a cancellable context and never use this map.
//
// Each subsystem has its own table. Entries borrow the open descriptor and
// live exactly as long as its handle permit, including on disconnect.
type sftpHandleStats struct {
	mu   sync.Mutex
	next uint64
	open map[string]func() (os.FileInfo, error)
}

func (h *sftpHandleStats) bind(r *sftp.Request, stat func() (os.FileInfo, error), release func()) func() {
	if h == nil { // Standalone handlers without a request server.
		return release
	}
	h.mu.Lock()
	h.next++
	key := "/\x00fstat/" + strconv.FormatUint(h.next, 10)
	if h.open == nil {
		h.open = make(map[string]func() (os.FileInfo, error))
	}
	h.open[key] = stat
	h.mu.Unlock()
	r.Filepath = key
	return func() {
		h.mu.Lock()
		delete(h.open, key)
		h.mu.Unlock()
		release()
	}
}

func (j jail) stat(r *sftp.Request) (os.FileInfo, error) {
	if r.Method != "Stat" || r.Context().Done() != nil {
		return j.fs.Stat(r.Filepath)
	}
	// A missing binding must never fall back to resolving a saved pathname.
	h := j.stats
	if h == nil {
		return nil, errSFTPRequestFailed
	}
	h.mu.Lock()
	stat := h.open[r.Filepath]
	h.mu.Unlock()
	if stat == nil {
		return nil, errSFTPRequestFailed
	}
	info, err := stat()
	if err != nil {
		return nil, err
	}
	return sftpHandleInfo{info}, nil
}

// Match jailfs.Stat's wire attributes. Passing os.File.Stat's native
// syscall.Stat_t through to pkg/sftp would additionally expose UID and GID.
type sftpHandleInfo struct{ os.FileInfo }

func (sftpHandleInfo) Sys() any { return nil }
