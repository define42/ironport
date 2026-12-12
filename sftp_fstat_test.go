//go:build linux

package ironport

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/pkg/sftp"
)

func TestSFTPFstatFollowsOpenFile(t *testing.T) {
	root := t.TempDir()
	_, addr, stop := startTestServer(t, map[string]UserInfo{
		"alice": {Password: "pw", Root: root, CanRead: true, CanWrite: true},
	})
	t.Cleanup(stop)
	client := dialSFTP(t, addr, "alice", "pw")

	const original = "123456789"
	path := filepath.Join(root, "item")
	if err := os.WriteFile(path, []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}
	reader := openFstatFile(t, client, os.O_RDONLY)
	writer := openFstatFile(t, client, os.O_WRONLY)
	both := openFstatFile(t, client, os.O_RDWR)

	if err := client.Rename("/item", "/moved"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	replacement := openFstatFile(t, client, os.O_RDONLY)
	for _, stat := range []func(string) (os.FileInfo, error){client.Stat, client.Lstat} {
		st, err := stat("/item")
		if err != nil || st.Size() != 1 {
			t.Fatalf("pathname stat = %v, %v; want the one-byte replacement", st, err)
		}
	}

	// SeekEnd issues FSTAT. Resolving the old path would overwrite byte 1.
	pos, err := both.Seek(0, io.SeekEnd)
	if err != nil || pos != int64(len(original)) {
		t.Fatalf("SeekEnd = %d, %v; want %d", pos, err, len(original))
	}
	if _, err := both.Write([]byte("!")); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(root, "moved")) //nolint:gosec // path under t.TempDir()
	if err != nil || string(got) != original+"!" {
		t.Fatalf("moved contents = %q, %v; want %q", got, err, original+"!")
	}
	if err := client.Remove("/moved"); err != nil {
		t.Fatal(err)
	}
	// All three descriptors still refer to the unlinked file and must see
	// its updated size, even with another handle open at the original path.
	for _, f := range []*sftp.File{reader, writer, both} {
		requireFstatSize(t, f, int64(len(original)+1))
	}
	requireFstatSize(t, replacement, 1)
}

func TestSFTPFstatRequiresReadPermission(t *testing.T) {
	_, addr, stop := startTestServer(t, map[string]UserInfo{
		"writer": {Password: "pw", Root: t.TempDir(), CanWrite: true},
	})
	t.Cleanup(stop)
	client := dialSFTP(t, addr, "writer", "pw")
	f := openFstatFile(t, client, os.O_CREATE|os.O_WRONLY)
	// pkg/sftp translates the existing read denial to SSH_FX_FAILURE.
	_, err := f.Stat()
	status, ok := errors.AsType[*sftp.StatusError](err)
	if !errors.Is(err, os.ErrPermission) && (!ok || status.FxCode() != sftp.ErrSSHFxFailure) {
		t.Fatalf("FSTAT error = %v; want permission denied or failure", err)
	}
	if _, err := f.Write([]byte("still writable")); err != nil {
		t.Fatalf("write after rejected FSTAT: %v", err)
	}
}

func openFstatFile(t *testing.T, client *sftp.Client, flags int) *sftp.File {
	t.Helper()
	f, err := client.OpenFile("/item", flags)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	return f
}

func requireFstatSize(t *testing.T, f *sftp.File, want int64) {
	t.Helper()
	st, err := f.Stat()
	if err != nil || st.Size() != want {
		t.Fatalf("FSTAT = %v, %v; want size %d", st, err, want)
	}
}

func TestSFTPFstatBindingLifetime(t *testing.T) {
	j := handleTestJail(t, t.TempDir(), nil)
	j.stats = &sftpHandleStats{}
	open := sftp.NewRequest("List", "/")
	dir, err := j.Filelist(open)
	if err != nil {
		t.Fatal(err)
	}
	defer closeHandle(t, dir)
	fstat := sftp.NewRequest("Stat", open.Filepath)
	info, err := j.stat(fstat)
	if err != nil || !info.IsDir() || info.Sys() != nil {
		t.Fatalf("directory FSTAT = %v, %v", info, err)
	}
	// A client-supplied path must never be treated as a handle key.
	for _, method := range []string{"Stat", "Lstat"} {
		path := sftp.NewRequest(method, open.Filepath).WithContext(t.Context())
		if _, err := j.Filelist(path); err == nil {
			t.Fatalf("%s resolved a private handle key", method)
		}
	}
	closeHandle(t, dir)
	if len(j.stats.open) != 0 {
		t.Fatal("CLOSE retained the directory binding")
	}
	if _, err := j.Filelist(fstat); !errors.Is(err, errSFTPRequestFailed) {
		t.Fatalf("closed FSTAT = %v", err)
	}
}

func TestSFTPFstatNeverFallsBackToPath(t *testing.T) {
	j := handleTestJail(t, t.TempDir(), nil)
	// A contextless Stat is the dependency's handle request. Even if the
	// supplied path exists, a missing binding must fail.
	req := sftp.NewRequest("Stat", "/")
	if _, err := j.Filelist(req); !errors.Is(err, errSFTPRequestFailed) {
		t.Fatalf("unbound FSTAT = %v", err)
	}
	j.stats = &sftpHandleStats{}
	if _, err := j.Filelist(req); !errors.Is(err, errSFTPRequestFailed) {
		t.Fatalf("unknown FSTAT = %v", err)
	}
	release := j.stats.bind(req, func() (os.FileInfo, error) {
		return nil, &os.PathError{Op: "stat", Path: "/private/path", Err: os.ErrClosed}
	}, func() {})
	defer release()
	if _, err := j.Filelist(req); !errors.Is(err, errSFTPRequestFailed) {
		t.Fatalf("unsanitized FSTAT error = %v", err)
	}
}
