//go:build linux

package ironport

import (
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/pkg/sftp"
	"golang.org/x/sys/unix"
)

// Use separate authenticated roots so the renamer can disconnect before
// either writer closes. An earlier failure must survive a later clean close.
func TestUploadRenameWriterLifetime(t *testing.T) {
	for _, outcome := range []string{"success", "write error", "disconnect", "close error", "full queue"} {
		t.Run(outcome, func(t *testing.T) {
			checkUploadRenameLifetime(t, outcome)
		})
	}
}

func checkUploadRenameLifetime(t *testing.T, outcome string) {
	t.Helper()
	root := t.TempDir()
	events := make(chan CompletedUpload, 1)
	writer := handleTestJail(t, root, nil)
	writer.tracker = &uploadTracker{}
	writer.uploads = events
	before := countRetainedJailDescriptors(t, root)
	first := openTrackedWriter(t, writer, "/.upload")
	renamer := handleTestJail(t, root, nil)
	renamer.username, renamer.tracker, renamer.uploads = "renamer", writer.tracker, events
	req := sftp.NewRequest("Rename", "/.upload")
	req.Target = "/final"
	if err := renamer.Filecmd(req); err != nil {
		t.Fatal(err)
	}
	if err := renamer.fs.Close(); err != nil {
		t.Fatal(err)
	}
	// A second writer opens the final name after the rename.
	last := openTrackedWriter(t, writer, "/final")
	switch outcome {
	case "write error":
		if _, err := first.WriteAt([]byte("bad offset"), -1); err == nil {
			t.Fatal("negative offset accepted")
		}
	case "disconnect":
		first.TransferError(io.ErrUnexpectedEOF)
	case "close error":
		if err := first.File.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if err := first.Close(); (err != nil) != (outcome == "close error") {
		t.Fatalf("first close = %v", err)
	}
	assertNoFTPUploadCompletion(t, events)
	if outcome == "full queue" {
		events <- CompletedUpload{FilePath: "/earlier"}
	}
	closeHandle(t, last)
	if len(writer.tracker.active) != 0 || countRetainedJailDescriptors(t, root) != before {
		t.Fatal("last close leaked a writer or retained jail root")
	}
	checkTrackedEvent(t, events, outcome, root)
}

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

func checkTrackedEvent(t *testing.T, events <-chan CompletedUpload, outcome, root string) {
	t.Helper()
	switch outcome {
	case "success":
		assertWriterCompletedUpload(t, events, "/final", filepath.Join(root, "final"))
	case "full queue":
		if len(events) != 1 || (<-events).FilePath != "/earlier" {
			t.Fatal("a full queue lost its existing event")
		}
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
		done := make(chan error, 2)
		go func() { <-start; done <- w.Close() }()
		go func() { <-start; done <- j.Filecmd(req) }()
		close(start)
		for range 2 {
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		}
		assertWriterCompletedUpload(t, events, "/final", filepath.Join(root, "final"))
		assertNoFTPUploadCompletion(t, events)
	}
}

func TestUploadFailedReopenReleasesWriter(t *testing.T) {
	root := t.TempDir()
	fs := handleTestJail(t, root, nil).fs
	if err := os.WriteFile(filepath.Join(root, ".upload"), []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	var tracker uploadTracker
	// Opening the pinned regular file with O_DIRECTORY fails after registration.
	f, _, err := tracker.open(fs, "/.upload", os.O_WRONLY|unix.O_DIRECTORY, 0)
	if err == nil {
		_ = f.Close()
		t.Fatal("expected a failed reopen")
	}
	if len(tracker.active) != 0 {
		t.Fatal("failed reopen retained its writer")
	}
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
	checkTrackedEvent(t, events, "full queue", root)
}
