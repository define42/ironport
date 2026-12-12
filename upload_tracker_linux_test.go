//go:build linux

package ironport

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/pkg/sftp"
	"golang.org/x/sys/unix"
)

func openTrackedWriter(t *testing.T, j jail, name string) *budgetWriter {
	t.Helper()
	req := sftp.NewRequest("Put", name)
	req.Flags = 2 | 8 // WRITE | CREAT
	w, err := j.openWriter(req, os.O_WRONLY)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = w.Close() })
	return w
}

func TestUploadRenameWriterLifetime(t *testing.T) {
	for _, outcome := range []string{"success", "write error", "disconnect", "close error"} {
		t.Run(outcome, func(t *testing.T) {
			checkUploadRenameLifetime(t, outcome)
		})
	}
}

func checkUploadRenameLifetime(t *testing.T, outcome string) {
	t.Helper()
	j := handleTestJail(t, t.TempDir(), nil)
	events := make(chan CompletedUpload, 1)
	j.tracker, j.uploads = &uploadTracker{}, events
	w := openTrackedWriter(t, j, "/.upload")
	req := sftp.NewRequest("Rename", "/.upload")
	req.Target = "/final"
	if err := j.Filecmd(req); !errors.Is(err, errUploadBusy) {
		t.Fatalf("rename = %v, want file busy", err)
	}
	switch outcome {
	case "write error":
		if _, err := w.WriteAt([]byte("bad offset"), -1); err == nil {
			t.Fatal("negative offset accepted")
		}
	case "disconnect":
		w.TransferError(io.ErrUnexpectedEOF)
	case "close error":
		if err := w.File.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); (err != nil) != (outcome == "close error") {
		t.Fatalf("close = %v", err)
	}
	if len(j.tracker.active) != 0 {
		t.Fatal("close leaked a writer")
	}
	assertNoFTPUploadCompletion(t, events)
}

func TestUploadCloseRenameRace(t *testing.T) {
	root := t.TempDir()
	events := make(chan CompletedUpload, 2)
	j := handleTestJail(t, root, nil)
	j.tracker, j.uploads = &uploadTracker{}, events
	for range 32 {
		w := openTrackedWriter(t, j, "/.upload")
		req := sftp.NewRequest("Rename", "/.upload")
		req.Target = "/final"
		start := make(chan struct{})
		closed := make(chan error, 1)
		go func() { <-start; closed <- w.Close() }()
		close(start)
		err := j.Filecmd(req)
		if closeErr := <-closed; closeErr != nil {
			t.Fatal(closeErr)
		}
		if errors.Is(err, errUploadBusy) {
			assertNoFTPUploadCompletion(t, events)
			err = j.Filecmd(req)
		}
		if err != nil {
			t.Fatal(err)
		}
		assertWriterCompletedUpload(t, events, "/final", filepath.Join(root, "final"))
		assertNoFTPUploadCompletion(t, events)
	}
}

func TestUploadFailedReopenReleasesWriter(t *testing.T) {
	root := t.TempDir()
	j := handleTestJail(t, root, nil)
	events := make(chan CompletedUpload, 1)
	j.tracker, j.uploads = &uploadTracker{}, events
	w := openTrackedWriter(t, j, "/.upload")
	// O_DIRECTORY forces an open failure after registration. It must
	// release just that attempt, leaving the original writer registered.
	f, _, err := j.tracker.open(j.fs, "/.upload", os.O_WRONLY|unix.O_DIRECTORY, 0)
	if err == nil {
		_ = f.Close()
		t.Fatal("expected a failed reopen")
	}
	req := sftp.NewRequest("Rename", "/.upload")
	req.Target = "/final"
	if err := j.Filecmd(req); !errors.Is(err, errUploadBusy) {
		t.Fatalf("rename = %v, want file busy", err)
	}
	closeHandle(t, w)
	if err := j.Filecmd(req); err != nil {
		t.Fatal(err)
	}
	assertWriterCompletedUpload(t, events, "/final", filepath.Join(root, "final"))
}

func TestClosedTemporaryRenameWithFullQueue(t *testing.T) {
	root := t.TempDir()
	j := handleTestJail(t, root, nil)
	events := make(chan CompletedUpload, 1)
	events <- CompletedUpload{FilePath: "/earlier"}
	j.uploads = events
	if err := os.WriteFile(filepath.Join(root, ".upload"), []byte("complete"), 0o600); err != nil {
		t.Fatal(err)
	}
	req := sftp.NewRequest("Rename", "/.upload")
	req.Target = "/final"
	if err := j.Filecmd(req); err != nil {
		t.Fatal(err)
	}
	assertFTPUploadContents(t, root, "final", "complete")
	if len(events) != 1 || (<-events).FilePath != "/earlier" {
		t.Fatal("a full queue lost its existing event")
	}
}

func TestTemporaryRenameWithReaderAndFailedAttempts(t *testing.T) {
	root := t.TempDir()
	j := handleTestJail(t, root, nil)
	events := make(chan CompletedUpload, 1)
	j.tracker, j.uploads = &uploadTracker{}, events
	req := sftp.NewRequest("Rename", "/.upload")
	req.Target = "/final"
	if err := j.Filecmd(req); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("rename of missing source = %v", err)
	}
	if err := os.WriteFile(filepath.Join(root, ".upload"), []byte("complete"), 0o600); err != nil {
		t.Fatal(err)
	}
	reader, err := j.Fileread(sftp.NewRequest("Get", "/.upload"))
	if err != nil {
		t.Fatal(err)
	}
	defer closeHandle(t, reader)
	req.Target = "/missing/final"
	if err := j.Filecmd(req); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("rename into missing directory = %v", err)
	}
	assertNoFTPUploadCompletion(t, events)
	req.Target = "/final"
	if err := j.Filecmd(req); err != nil {
		t.Fatal(err)
	}
	assertWriterCompletedUpload(t, events, "/final", filepath.Join(root, "final"))
}

// An unlinked inode can be reused as soon as the last descriptor closes.
// Its old owner must never publish an event at the replacement's name.
func TestUploadRemovedWriterDoesNotAnnounceReplacement(t *testing.T) {
	j := handleTestJail(t, t.TempDir(), nil)
	events := make(chan CompletedUpload, 2)
	j.tracker, j.uploads, j.username = &uploadTracker{}, events, "old"
	old := openTrackedWriter(t, j, "/final")
	if err := j.Filecmd(sftp.NewRequest("Remove", "/final")); err != nil {
		t.Fatal(err)
	}
	closeHandle(t, old)
	j.username = "new"
	replacement := openTrackedWriter(t, j, "/final")
	closeHandle(t, replacement)
	select {
	case event := <-events:
		if event.Username != "new" || event.FilePath != "/final" {
			t.Fatalf("unexpected owner of replacement: %+v", event)
		}
	default:
		t.Fatal("missing replacement completion")
	}
	assertNoFTPUploadCompletion(t, events)
}
