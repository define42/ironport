//go:build linux

package ironport

import (
	"errors"
	"os"
	"sync"

	"github.com/define42/ironport/internal/jailfs"
)

var errUploadBusy = errors.New("file busy")

// uploadTracker counts writers across all sessions and protocols on one Server.
// A rename must see every writer that has pinned its source, including writers
// using another hard link or waiting for a file lease.
type uploadTracker struct {
	// names excludes renames while resolving a name and registering its inode.
	// mu protects the counts so unrelated opens can proceed in parallel.
	names   sync.RWMutex
	changes uint64 // guarded by names, incremented on rename or unlink
	mu      sync.Mutex
	active  map[jailfs.FileID]int
}

type activeUpload struct {
	tracker *uploadTracker
	fs      *jailfs.FS
	id      jailfs.FileID
	changes uint64
}

func (t *uploadTracker) open(fs *jailfs.FS, name string, flags int, perm os.FileMode) (*os.File, *activeUpload, error) {
	if t == nil { // Standalone handlers without a Server.
		f, err := fs.OpenWrite(name, flags, perm)
		return f, nil, err
	}
	pin, upload, err := t.pin(fs, name, flags, perm)
	if err != nil {
		return nil, nil, err
	}
	// Reopening the pinned inode may wait on a lease. Neither this wait
	// nor the transfer holds a tracker lock.
	f, err := pin.Open()
	if err != nil {
		upload.release()
		return nil, nil, err
	}
	return f, upload, nil
}

func (t *uploadTracker) pin(fs *jailfs.FS, name string, flags int, perm os.FileMode) (*jailfs.PinnedFile, *activeUpload, error) {
	t.names.RLock()
	defer t.names.RUnlock()
	pin, err := fs.PinRegular(name, flags, perm)
	if err != nil {
		return nil, nil, err
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.active == nil {
		t.active = make(map[jailfs.FileID]int)
	}
	t.active[pin.ID]++
	return pin, &activeUpload{tracker: t, fs: fs, id: pin.ID, changes: t.changes}, nil
}

// release runs once per writer after its descriptor closes, even on failure.
// A rejected rename leaves no pending event or other state to clean up.
func (a *activeUpload) release() {
	if a == nil {
		return
	}
	t := a.tracker
	t.mu.Lock()
	defer t.mu.Unlock()
	t.active[a.id]--
	if t.active[a.id] == 0 {
		delete(t.active, a.id)
	}
}

// closeFile closes a writer and retires its registration on every outcome.
// A nil queue means the transfer failed or was interrupted. In either case
// a later explicit rename is independent of this close.
func (a *activeUpload) closeFile(f *os.File, uploads chan<- CompletedUpload, tempExts []string, evt CompletedUpload) error {
	defer a.release()
	if uploads == nil || shouldDeferCompletion(evt.FilePath, tempExts) {
		return f.Close()
	}
	dropped, err := a.closeAndPublish(f, uploads, evt)
	if dropped {
		logDroppedUpload(evt.FilePath)
	}
	return err
}

// Validate the name while the live descriptor still prevents inode reuse.
// Order the close and nonblocking queue send with renames and unlinks. The
// usual case, with no intervening name change, needs no extra stat.
func (a *activeUpload) closeAndPublish(f *os.File, uploads chan<- CompletedUpload, evt CompletedUpload) (bool, error) {
	if a != nil {
		t := a.tracker
		t.names.RLock()
		defer t.names.RUnlock()
		if a.changes != t.changes && !a.matches(evt.FilePath) {
			return false, f.Close()
		}
	}
	if err := f.Close(); err != nil {
		return false, err
	}
	return !tryPublishUpload(uploads, evt), nil
}

func (a *activeUpload) matches(name string) bool {
	id, regular, err := a.fs.RegularID(name)
	return err == nil && regular && id == a.id
}

func (t *uploadTracker) busy(id jailfs.FileID) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.active[id] > 0
}

func (t *uploadTracker) remove(fs *jailfs.FS, name string) error {
	if t == nil {
		return fs.Remove(name)
	}
	t.names.Lock()
	defer t.names.Unlock()
	if err := fs.Remove(name); err != nil {
		return err
	}
	t.changes++
	return nil
}

func (t *uploadTracker) rename(fs *jailfs.FS, uploads chan<- CompletedUpload, tempExts []string, oldPath string, evt CompletedUpload) error {
	if t == nil {
		t = &uploadTracker{}
	}
	dropped, err := t.renameFile(fs, uploads, tempExts, oldPath, evt)
	if dropped {
		logDroppedUpload(evt.FilePath)
	}
	return err
}

func (t *uploadTracker) renameFile(fs *jailfs.FS, uploads chan<- CompletedUpload, tempExts []string, oldPath string, evt CompletedUpload) (bool, error) {
	t.names.Lock()
	defer t.names.Unlock()
	announce := shouldDeferCompletion(oldPath, tempExts) && !shouldDeferCompletion(evt.FilePath, tempExts)
	if announce {
		// Check before changing either name. A failed lookup must never be
		// interpreted as an idle source. Directories do not complete uploads.
		id, regular, err := fs.RegularID(oldPath)
		if err != nil {
			return false, err
		}
		if regular && t.busy(id) {
			return false, errUploadBusy
		}
		announce = regular
	}
	if err := fs.Rename(oldPath, evt.FilePath); err != nil {
		return false, err
	}
	t.changes++
	return announce && !tryPublishUpload(uploads, evt), nil
}
