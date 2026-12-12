//go:build linux

package ironport

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/pkg/sftp"
)

func TestSFTPRenameOpenTemp(t *testing.T) {
	t.Run("rename", func(t *testing.T) { checkSFTPRenameRetry(t, false) })
	t.Run("posix overwrite", func(t *testing.T) { checkSFTPRenameRetry(t, true) })
}

func checkSFTPRenameRetry(t *testing.T, overwrite bool) {
	t.Helper()
	srv, client, root, _ := startSFTPRenameTest(t)
	rename := client.Rename
	final := filepath.Join(root, "final")
	if overwrite {
		rename = client.PosixRename
		if err := os.WriteFile(final, []byte("old contents"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	f, err := client.Create("/.upload")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write([]byte("prefix")); err != nil {
		t.Fatal(err)
	}
	requireSFTPRenameBusy(t, rename("/.upload", "/final"))
	assertFTPUploadContents(t, root, ".upload", "prefix")
	if overwrite {
		assertFTPUploadContents(t, root, "final", "old contents")
	} else if _, err := os.Stat(final); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("rejected rename created destination: %v", err)
	}
	requireNoRenameUpload(t, srv)
	if _, err := f.Write([]byte(" and suffix")); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	requireNoRenameUpload(t, srv)
	if err := rename("/.upload", "/final"); err != nil {
		t.Fatal(err)
	}
	assertFTPUploadContents(t, root, "final", "prefix and suffix")
	assertWriterCompletedUpload(t, srv.CompletedUploads(), "/final", final)
	requireNoRenameUpload(t, srv)
}

func TestSFTPRenameOpenTempWaitsForAllWriters(t *testing.T) {
	srv, client, root, addr := startSFTPRenameTest(t)
	other := dialSFTP(t, addr, "bob", "pw")
	first, err := client.Create("/.upload")
	if err != nil {
		t.Fatal(err)
	}
	// A temporary-to-temporary rename remains legal while writing.
	if err := client.Rename("/.upload", "/item.TMP"); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(filepath.Join(root, "item.TMP"), filepath.Join(root, "alias")); err != nil {
		t.Fatal(err)
	}
	last, err := other.OpenFile("/alias", os.O_WRONLY)
	if err != nil {
		t.Fatal(err)
	}
	requireSFTPRenameBusy(t, client.Rename("/item.TMP", "/final"))
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	// Only the other session's writer on an ordinary hard link remains.
	requireSFTPRenameBusy(t, client.Rename("/item.TMP", "/final"))
	if err := client.Rename("/item.TMP", "/.staged"); err != nil {
		t.Fatal(err)
	}
	requireNoRenameUpload(t, srv)
	if _, err := last.Write([]byte("last writer")); err != nil {
		t.Fatal(err)
	}
	if err := last.Close(); err != nil {
		t.Fatal(err)
	}
	// A rejected finalization must not consume the alias's own close event.
	assertWriterCompletedUpload(t, srv.CompletedUploads(), "/alias", filepath.Join(root, "alias"))
	requireNoRenameUpload(t, srv)
	if err := client.Rename("/.staged", "/final"); err != nil {
		t.Fatal(err)
	}
	assertFTPUploadContents(t, root, "final", "last writer")
	assertWriterCompletedUpload(t, srv.CompletedUploads(), "/final", filepath.Join(root, "final"))
	requireNoRenameUpload(t, srv)
}

func requireSFTPRenameBusy(t *testing.T, err error) {
	t.Helper()
	status, ok := errors.AsType[*sftp.StatusError](err)
	if !ok || status.FxCode() != sftp.ErrSSHFxFailure {
		t.Fatalf("rename of open temporary file = %v, want SSH_FX_FAILURE", err)
	}
}

func startSFTPRenameTest(t *testing.T) (*Server, *sftp.Client, string, string) {
	t.Helper()
	root := t.TempDir()
	users := map[string]UserInfo{
		"alice": {Password: "pw", Root: root, CanWrite: true},
		"bob":   {Password: "pw", Root: root, CanWrite: true},
	}
	cfg := newTestConfig("", "", "", users, testSigner(t), 8)
	cfg.TempExtensions = []string{".tmp"}
	srv, addr, stop := startTestServerWithConfig(t, cfg)
	t.Cleanup(stop)
	return srv, dialSFTP(t, addr, "alice", "pw"), root, addr
}

func requireNoRenameUpload(t *testing.T, srv *Server) {
	t.Helper()
	// Completion is queued synchronously before the SFTP reply.
	select {
	case event := <-srv.CompletedUploads():
		t.Fatalf("unexpected completion: %+v", event)
	default:
	}
}

// A client can keep a descriptor to the old destination open even after
// another client successfully retries a POSIX rename over it.
func TestSFTPRenameOpenTempDisplacedWriter(t *testing.T) {
	srv, client, root, addr := startSFTPRenameTest(t)
	other := dialSFTP(t, addr, "bob", "pw")
	old, err := other.Create("/final")
	if err != nil {
		t.Fatal(err)
	}
	f, err := client.Create("/.upload")
	if err != nil {
		t.Fatal(err)
	}
	requireSFTPRenameBusy(t, client.PosixRename("/.upload", "/final"))
	if _, err := f.Write([]byte("complete")); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	requireNoRenameUpload(t, srv)
	if err := client.PosixRename("/.upload", "/final"); err != nil {
		t.Fatal(err)
	}
	assertWriterCompletedUpload(t, srv.CompletedUploads(), "/final", filepath.Join(root, "final"))
	if _, err := old.Write([]byte("old file")); err != nil {
		t.Fatal(err)
	}
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}
	assertFTPUploadContents(t, root, "final", "complete")
	requireNoRenameUpload(t, srv)
}
