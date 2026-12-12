//go:build linux

package ironport

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func newProtocolRenameServer(t *testing.T) (*Server, string, string) {
	t.Helper()
	root := t.TempDir()
	srv, addr, stop := startTestFTPServer(t, map[string]UserInfo{
		"writer":  {Password: "pw", Root: root, CanWrite: true},
		"renamer": {Password: "pw", Root: root, CanWrite: true},
	}, "")
	t.Cleanup(stop)
	return srv, addr, root
}

func TestFTPUploadRenamedBySFTP(t *testing.T) {
	for _, outcome := range []string{"complete", "abort", "size mismatch"} {
		t.Run(outcome, func(t *testing.T) {
			checkFTPUploadRename(t, outcome)
		})
	}
}

func checkFTPUploadRename(t *testing.T, outcome string) {
	t.Helper()
	srv, addr, root := newProtocolRenameServer(t)
	renamer := dialSFTP(t, srv.ListeningAddr().String(), "renamer", "pw")
	writer := dialFTP(t, addr)
	writer.login("writer", "pw")
	if outcome == "size mismatch" {
		writer.command(200, "ALLO 999")
	}
	data, _ := writer.passiveConn()
	defer func() { _ = data.Close() }()
	writer.command(150, "STOR .upload")
	if _, err := io.WriteString(data, "prefix"); err != nil {
		t.Fatal(err)
	}
	waitForRenamePrefix(t, root)
	requireSFTPRenameBusy(t, renamer.Rename("/.upload", "/final"))
	requireTemporaryUpload(t, srv, root, "prefix")
	if outcome == "abort" {
		writer.command(426, "ABOR")
		writer.read(226)
		writer.command(200, "NOOP")
		requireTemporaryUpload(t, srv, root, "prefix")
		return
	}
	if _, err := io.WriteString(data, "suffix"); err != nil {
		t.Fatal(err)
	}
	_ = data.Close()
	if outcome == "size mismatch" {
		writer.read(551)
		writer.command(200, "NOOP")
		requireTemporaryUpload(t, srv, root, "prefixsuffix")
		return
	}
	writer.read(226)
	requireTemporaryUpload(t, srv, root, "prefixsuffix")
	if err := renamer.Rename("/.upload", "/final"); err != nil {
		t.Fatal(err)
	}
	requireProtocolRename(t, srv, root, CompletedUploadProtocolSFTP)
}

// A 150 reply alone doesn't guarantee that the server has opened the file.
func waitForRenamePrefix(t *testing.T, root string) {
	t.Helper()
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); {
		info, err := os.Stat(filepath.Join(root, ".upload"))
		if err == nil && info.Size() == int64(len("prefix")) {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("FTP writer did not store the prefix")
}

func TestHTTPUploadRenamedByFTP(t *testing.T) {
	srv, addr, root := newProtocolRenameServer(t)
	renamer := dialFTP(t, addr)
	renamer.login("renamer", "pw")

	// Trigger the rename when the multipart parser requests the second
	// chunk. The writer has copied the prefix but cannot read the suffix yet.
	body, contentType := buildMultipartUpload(t, "file", ".upload", []byte("prefixsuffix"))
	split := bytes.Index(body.Bytes(), []byte("suffix"))
	rename := renameUploadReader(func() {
		renamer.command(350, "RNFR .upload")
		if msg := renamer.command(450, "RNTO final"); msg != "file busy" {
			t.Fatalf("RNTO reply = %q, want file busy", msg)
		}
		requireTemporaryUpload(t, srv, root, "prefix")
	})
	src := io.MultiReader(bytes.NewReader(body.Bytes()[:split]), rename, bytes.NewReader(body.Bytes()[split:]))
	req := httptest.NewRequest(http.MethodPost, "/upload", src)
	req.Header.Set("Content-Type", contentType)
	req.SetBasicAuth("writer", "pw")
	rec := httptest.NewRecorder()
	srv.HttpIngest()(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("HTTP upload = %d, want 201", rec.Code)
	}
	requireTemporaryUpload(t, srv, root, "prefixsuffix")
	renamer.command(350, "RNFR .upload")
	renamer.command(250, "RNTO final")
	requireProtocolRename(t, srv, root, CompletedUploadProtocolFTP)
}

type renameUploadReader func()

func (r renameUploadReader) Read([]byte) (int, error) {
	r()
	return 0, io.EOF
}

func requireTemporaryUpload(t *testing.T, srv *Server, root, content string) {
	t.Helper()
	assertFTPUploadContents(t, root, ".upload", content)
	if _, err := os.Stat(filepath.Join(root, "final")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unexpected final path before retry: %v", err)
	}
	assertNoFTPUploadCompletion(t, srv.CompletedUploads())
}

func requireProtocolRename(t *testing.T, srv *Server, root, protocol string) {
	t.Helper()
	assertFTPUploadContents(t, root, "final", "prefixsuffix")
	want := CompletedUpload{
		Username: "renamer", FilePath: "/final", FullFilePath: filepath.Join(root, "final"),
		ClientIP: "127.0.0.1", Protocol: protocol,
	}
	select {
	case got := <-srv.CompletedUploads():
		if got != want {
			t.Fatalf("rename event = %+v, want %+v", got, want)
		}
	default:
		t.Fatal("successful rename retry did not publish completion")
	}
	assertNoFTPUploadCompletion(t, srv.CompletedUploads())
}
