//go:build linux

package ironport

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/pkg/sftp"
)

func TestSFTPRenameOpenTemp(t *testing.T) {
	srv, client, root, _ := startSFTPRenameTest(t)
	f, err := client.Create("/.upload")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write([]byte("prefix")); err != nil {
		t.Fatal(err)
	}
	if err := client.Rename("/.upload", "/final"); err != nil {
		t.Fatal(err)
	}
	requireNoRenameUpload(t, srv)
	if _, err := f.Write([]byte(" and suffix")); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	assertWriterCompletedUpload(t, srv.CompletedUploads(), "/final", filepath.Join(root, "final"))
	requireNoRenameUpload(t, srv)
	got, err := os.ReadFile(filepath.Join(root, "final")) //nolint:gosec // path under t.TempDir()
	if err != nil || string(got) != "prefix and suffix" {
		t.Fatalf("completed file = %q, %v", got, err)
	}
}

func TestSFTPRenameOpenTempWaitsForAllWriters(t *testing.T) {
	srv, client, root, addr := startSFTPRenameTest(t)
	other := dialSFTP(t, addr, "bob", "pw")
	first, err := client.Create("/item.TMP")
	if err != nil {
		t.Fatal(err)
	}
	// The second session opens the same inode through another name.
	if err := os.Link(filepath.Join(root, "item.TMP"), filepath.Join(root, ".alias")); err != nil {
		t.Fatal(err)
	}
	last, err := other.OpenFile("/.alias", os.O_WRONLY)
	if err != nil {
		t.Fatal(err)
	}
	if err := client.Rename("/item.TMP", "/ready"); err != nil {
		t.Fatal(err)
	}
	if err := client.Rename("/ready", "/final"); err != nil {
		t.Fatal(err)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	requireNoRenameUpload(t, srv)
	if _, err := last.Write([]byte("last writer")); err != nil {
		t.Fatal(err)
	}
	if err := last.Close(); err != nil {
		t.Fatal(err)
	}
	assertWriterCompletedUpload(t, srv.CompletedUploads(), "/final", filepath.Join(root, "final"))
	requireNoRenameUpload(t, srv)
}

func TestSFTPRenameOpenTempInvalidatesPendingPath(t *testing.T) {
	for _, action := range []string{"back to temporary", "replacement"} {
		t.Run(action, func(t *testing.T) {
			srv, client, root, _ := startSFTPRenameTest(t)
			f, err := client.Create("/.upload")
			if err != nil {
				t.Fatal(err)
			}
			if err := client.Rename("/.upload", "/final"); err != nil {
				t.Fatal(err)
			}
			if action == "replacement" {
				replaceSFTPRenameTarget(t, client, root)
			} else if err := client.Rename("/final", "/again.tmp"); err != nil {
				t.Fatal(err)
			}
			if err := f.Close(); err != nil {
				t.Fatal(err)
			}
			requireNoRenameUpload(t, srv)
		})
	}
}

func replaceSFTPRenameTarget(t *testing.T, client *sftp.Client, root string) {
	t.Helper()
	if err := client.Remove("/final"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "final"), []byte("other file"), 0o600); err != nil {
		t.Fatal(err)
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

// A different hard link shares the writer count, but renaming the link
// must not redirect a pending event away from the original final name.
func TestSFTPRenameOpenTempOtherLink(t *testing.T) {
	srv, client, root, _ := startSFTPRenameTest(t)
	f, err := client.Create("/.upload")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Link(filepath.Join(root, ".upload"), filepath.Join(root, "alias")); err != nil {
		t.Fatal(err)
	}
	if err := client.Rename("/.upload", "/final"); err != nil {
		t.Fatal(err)
	}
	if err := client.Rename("/alias", "/other"); err != nil {
		t.Fatal(err)
	}
	requireNoRenameUpload(t, srv)
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	assertWriterCompletedUpload(t, srv.CompletedUploads(), "/final", filepath.Join(root, "final"))
	requireNoRenameUpload(t, srv)
}
