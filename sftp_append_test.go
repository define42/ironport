//go:build linux

package ironport

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"testing/iotest"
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

func TestAppendConnPendingOpen(t *testing.T) {
	// A rejected OPEN must release the next request without inventing a
	// handle. An incomplete HANDLE cannot be used to order later writes.
	for _, tc := range []struct {
		name  string
		reply []byte
		want  error
	}{
		{"rejected", []byte{101, 0, 0, 0, 1, 0, 0, 0, 3}, nil}, // STATUS: permission denied
		{"missing length", []byte{fxpHandle, 0, 0, 0, 1}, errSFTPFraming},
		{"short handle", []byte{fxpHandle, 0, 0, 0, 1, 0, 0, 0, 2, 'a'}, errSFTPFraming},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				checkPendingAppendOpen(t, tc.reply, tc.want)
			})
		})
	}
}

func checkPendingAppendOpen(t *testing.T, reply []byte, want error) {
	t.Helper()
	second := [...]byte{fxpOpen, 0, 0, 0, 2, 0, 0, 0, 1, 'g', 0, 0, 0, 1, 0, 0, 0, 0}
	input := bytes.NewReader(append([]byte{0, 0, 0, byte(len(second))}, second[:]...))
	c := newAppendConn(struct {
		io.ReadCloser
		io.Writer
	}{io.NopCloser(iotest.OneByteReader(input)), io.Discard})
	defer func() { _ = c.Close() }()
	first := []byte{fxpOpen, 0, 0, 0, 1, 0, 0, 0, 1, 'f', 0, 0, 0, fxfAppend}
	if err := c.admit(first); err != nil {
		t.Fatal(err)
	}
	if n, err := c.Read(make([]byte, 4)); n != 4 || err != nil {
		t.Fatalf("read length = %d, %v", n, err)
	}

	buf := make([]byte, len(second))
	type readResult struct {
		n   int
		err error
	}
	done := make(chan readResult, 1)
	go func() {
		n, err := c.Read(buf)
		done <- readResult{n, err}
	}()
	synctest.Wait()
	select {
	case <-done:
		t.Fatal("second OPEN returned before the first reply")
	default:
	}
	c.reply(reply)
	got := <-done
	if !errors.Is(got.err, want) {
		t.Fatalf("second OPEN error = %v, want %v", got.err, want)
	}
	if want == nil && !bytes.Equal(buf[:got.n], second[:]) {
		t.Fatal("second OPEN was not forwarded intact")
	}
	if want != nil && got.n != 0 {
		t.Fatalf("forwarded %d bytes after malformed HANDLE", got.n)
	}
	if c.opening != 0 || len(c.lastWrite) != 0 {
		t.Fatal("unsuccessful OPEN retained append state")
	}
}

func TestAppendConnReadFraming(t *testing.T) {
	c := newAppendConn(&stubConn{readErr: io.EOF})
	if n, err := c.Read(nil); n != 0 || err != nil {
		t.Fatalf("empty read = %d, %v", n, err)
	}
	if n, err := c.Read(make([]byte, 3)); n != 0 || !errors.Is(err, errSFTPFraming) {
		t.Fatalf("short length buffer = %d, %v", n, err)
	}
}

type shortAppendConn struct{ stubConn }

func (c *shortAppendConn) Write(p []byte) (int, error) { return len(p) - 1, nil }

func TestAppendConnReplyFailureReleasesWaiter(t *testing.T) {
	for _, tc := range []struct {
		name  string
		frame []byte
		wantN int
		want  error
	}{
		{"invalid frame", []byte{0, 0, 0, 1, 101, 0}, 0, errSFTPFraming},
		{"short write", []byte{0, 0, 0, 5, 101, 0, 0, 0, 1}, 8, io.ErrShortWrite},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				// The failed reply precedes the write the reader is waiting for.
				// Its sequence number alone must not release that write.
				c := newAppendConn(&shortAppendConn{})
				c.request = 2
				c.lastWrite["a"] = 2
				done := make(chan error, 1)
				go func() { done <- c.admit([]byte{fxpWrite, 0, 0, 0, 3, 0, 0, 0, 1, 'a'}) }()
				synctest.Wait()
				select {
				case <-done:
					t.Fatal("append returned before the failed reply")
				default:
				}
				if n, err := c.Write(tc.frame); n != tc.wantN || !errors.Is(err, tc.want) {
					t.Errorf("Write = %d, %v, want %d, %v", n, err, tc.wantN, tc.want)
				}
				if err := <-done; !errors.Is(err, tc.want) {
					t.Errorf("blocked append returned %v, want %v", err, tc.want)
				}
			})
		})
	}
}
