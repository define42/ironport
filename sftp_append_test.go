//go:build linux

package ironport

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"

	"github.com/pkg/sftp"
)

func TestSFTPAppendPipelinedWrites(t *testing.T) {
	root := t.TempDir()
	users := map[string]UserInfo{
		"writer": {Password: "pw", Root: root, CanRead: true, CanWrite: true},
	}
	srv, addr, stop := startTestServer(t, users)
	t.Cleanup(stop)
	client := dialSFTP(t, addr, "writer", "pw")

	// ReadFromWithConcurrency sends numbered 32 KiB writes in order without
	// waiting for each reply. A correct byte count alone misses reordered blocks.
	const block = 32 * 1024
	data := make([]byte, 128*block)
	for i := range data {
		data[i] = byte(i / block)
	}
	for _, tc := range []struct {
		name string
		mode int
	}{
		{"write-only", os.O_WRONLY},
		{"read-write", os.O_RDWR},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checkPipelinedAppend(t, client, srv, root, tc.name, tc.mode, data)
		})
	}
}

func checkPipelinedAppend(t *testing.T, client *sftp.Client, srv *Server, root, name string, mode int, data []byte) {
	t.Helper()
	full := filepath.Join(root, name)
	prefix := []byte("existing")
	if err := os.WriteFile(full, prefix, 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := client.OpenFile("/"+name, mode|os.O_APPEND)
	if err != nil {
		t.Fatal(err)
	}
	n, err := f.ReadFromWithConcurrency(bytes.NewReader(data), 32)
	closeErr := f.Close()
	if err != nil || n != int64(len(data)) || closeErr != nil {
		t.Fatalf("append wrote %d bytes, err=%v, close=%v", n, err, closeErr)
	}
	assertWriterCompletedUpload(t, srv.CompletedUploads(), "/"+name, full)
	got, err := os.ReadFile(full) //nolint:gosec // path under t.TempDir()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(got, prefix) || len(got) != len(prefix)+len(data) {
		t.Fatalf("append changed prefix or length (%d bytes)", len(got))
	}
	if !bytes.Equal(got[len(prefix):], data) {
		t.Fatal("pipelined append changed the order of the file contents")
	}
}

// Use a fixed schedule so the ordering check also runs on a single CPU.
// These are just the packet prefixes inspected by the adapter.
func TestAppendConnOrdering(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newAppendConn(&stubConn{})
		defer func() { _ = c.Close() }()
		open := []byte{fxpOpen, 0, 0, 0, 9, 0, 0, 0, 1, 'f', 0, 0, 0, fxfAppend}
		write := []byte{fxpWrite, 0, 0, 0, 2, 0, 0, 0, 1, 'a'}
		if err := c.admit(open); err != nil {
			t.Fatal(err)
		}
		c.reply([]byte{fxpHandle, 0, 0, 0, 9, 0, 0, 0, 1, 'a'})

		// A READ and a write on another handle can remain outstanding.
		for _, p := range [][]byte{
			{5}, // READ
			{fxpWrite, 0, 0, 0, 8, 0, 0, 0, 1, 'b'},
			write,
		} {
			if err := c.admit(p); err != nil {
				t.Fatal(err)
			}
		}
		done := make(chan error, 1)
		go func() { done <- c.admit(write) }()
		sendEarlierReplies(t, c)
		synctest.Wait()
		select {
		case err := <-done:
			t.Fatalf("second append admitted before first finished: %v", err)
		default:
		}
		c.reply([]byte{101, 0, 0, 0, 2})
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		write[0] = fxpClose
		if err := c.admit(write); err != nil {
			t.Fatal(err)
		}
		if len(c.lastWrite) != 0 {
			t.Fatal("closed handle retained")
		}
	})
}

func TestAppendConnCloseReleasesWaiter(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newAppendConn(&stubConn{})
		c.lastWrite["a"] = 1
		done := make(chan error, 1)
		go func() { done <- c.admit([]byte{fxpWrite, 0, 0, 0, 2, 0, 0, 0, 1, 'a'}) }()
		synctest.Wait()
		if err := c.Close(); err != nil {
			t.Fatal(err)
		}
		if err := <-done; !errors.Is(err, io.ErrClosedPipe) {
			t.Fatalf("pending write returned %v", err)
		}
	})
}

func sendEarlierReplies(t *testing.T, c *appendConn) {
	t.Helper()
	// DATA is split into a header and payload. The payload must not
	// count as another reply and release the pending append early.
	for _, p := range [][]byte{
		{0, 0, 0, 10, 103, 0, 0, 0, 1, 0, 0, 0, 1},
		{'x'},
		{0, 0, 0, 5, 101, 0, 0, 0, 8}, // STATUS
	} {
		if _, err := c.Write(p); err != nil {
			t.Fatal(err)
		}
	}
}
