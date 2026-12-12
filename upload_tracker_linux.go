//go:build linux

package ironport

import (
	"os"
	"sync"

	"github.com/define42/ironport/internal/jailfs"
)

// uploadTracker is shared by all sessions and protocols on one Server.
// A rename must see every writer that has pinned its source, even if an
// open is waiting for a file lease or the writer used a hard link.
type uploadTracker struct {
	// Renames exclude both pin-and-register and completion. Concurrent
	// opens and closes share the read lock and use mu for the map.
	names  sync.RWMutex
	mu     sync.Mutex
	active map[jailfs.FileID]*activeUpload
}

type activeUpload struct {
	tracker *uploadTracker
	id      jailfs.FileID
	writers int
	failed  bool
	pending *pendingRename
}

// A rename can outlive the session that issued it. Keep the renamer's
// authenticated root for revalidation, never reopen a reporting path.
type pendingRename struct {
	root    *jailfs.FS
	uploads chan<- CompletedUpload
	event   CompletedUpload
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
		upload.finish(false)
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
		t.active = make(map[jailfs.FileID]*activeUpload)
	}
	a := t.active[pin.ID]
	if a == nil {
		a = &activeUpload{tracker: t, id: pin.ID}
		t.active[pin.ID] = a
	}
	a.writers++
	return pin, a, nil
}

// finish retires one writer after close and protocol validation. It returns
// whether the caller should apply its ordinary close notification policy.
// A pending rename replaces that policy for all writers of the same inode.
func (a *activeUpload) finish(success bool) bool {
	if a == nil {
		return success
	}
	ordinary, dropped := a.retire(success)
	if dropped != "" {
		logDroppedUpload(dropped)
	}
	return ordinary
}

func (a *activeUpload) retire(success bool) (ordinary bool, dropped string) {
	t := a.tracker
	t.names.RLock()
	defer t.names.RUnlock()
	t.mu.Lock()
	defer t.mu.Unlock()
	a.failed = a.failed || !success
	a.writers--
	if a.writers == 0 {
		delete(t.active, a.id)
		dropped = a.completeRename()
	}
	return success && a.pending == nil, dropped
}

func (a *activeUpload) completeRename() string {
	p := a.pending
	if p == nil || p.root == nil {
		return ""
	}
	defer func() { _ = p.root.Close() }()
	if !a.failed && p.matches(a.id) && !tryPublishUpload(p.uploads, p.event) {
		return p.event.FilePath
	}
	return ""
}

func (p *pendingRename) matches(id jailfs.FileID) bool {
	current, ok := p.root.RegularID(p.event.FilePath)
	return ok && current == id
}

// remove serializes unlink with the destination checks in rename and finish.
func (t *uploadTracker) remove(fs *jailfs.FS, name string) error {
	if t != nil {
		t.names.Lock()
		defer t.names.Unlock()
	}
	return fs.Remove(name)
}

// rename preserves immediate notifications for closed temporary files.
// For an active upload, a further rename can change or withdraw the pending
// destination. A removed or replaced destination fails revalidation on close.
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
	if err := fs.Rename(oldPath, evt.FilePath); err != nil {
		return false, err
	}
	id, ok := fs.RegularID(evt.FilePath)
	if !ok {
		return false, nil
	}
	fromTemp := shouldDeferCompletion(oldPath, tempExts)
	toTemp := shouldDeferCompletion(evt.FilePath, tempExts)
	if a := t.active[id]; a != nil {
		a.renamed(fs, uploads, evt, fromTemp, toTemp)
		return false, nil
	}
	if !fromTemp || toTemp {
		return false, nil
	}
	return !tryPublishUpload(uploads, evt), nil
}

func (a *activeUpload) renamed(fs *jailfs.FS, uploads chan<- CompletedUpload, evt CompletedUpload, fromTemp, toTemp bool) {
	if p := a.pending; p != nil && p.root != nil {
		// Moving a different hard link does not move the pending name.
		if p.matches(a.id) {
			return
		}
		_ = p.root.Close()
	} else if !fromTemp && !toTemp {
		return
	}
	p := &pendingRename{uploads: uploads, event: evt}
	a.pending = p
	if !toTemp {
		// Suppress the event if the root cannot be retained.
		p.root, _ = fs.Clone()
	}
}
