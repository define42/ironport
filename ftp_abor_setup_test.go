//go:build linux

package ironport

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/define42/ironport/internal/netconn"
)

func TestFTPAborDuringPassiveAccept(t *testing.T) {
	root := t.TempDir()
	resetFTPUploadSafetyDestinations(t, root)
	srv, addr, stop := startTestFTPServer(t, map[string]UserInfo{
		"alice": {Password: "pw", Root: root, CanWrite: true},
	}, "")
	t.Cleanup(stop)
	client := dialFTP(t, addr)
	client.login("alice", "pw")

	for _, command := range []string{"STOR existing.txt", "APPE new.txt"} {
		client.command(227, "PASV")
		client.command(150, "%s", command)
		// Never connect the data socket. ABOR must interrupt Accept well
		// before the passive listener's 30-second timeout.
		_ = client.conn.SetDeadline(time.Now().Add(2 * time.Second))
		client.command(503, "NOOP")
		client.command(426, "ABOR")
		client.read(226)
		_ = client.conn.SetDeadline(time.Time{})
		waitFTPPassiveRelease(t, srv)
		assertFTPUploadDestinationsUntouched(t, root)
		assertNoFTPUploadCompletion(t, srv.CompletedUploads())
	}
	completeFTPUploadSafetyRecovery(t, client, srv, root, "recovered.txt", "recovered")
}

func TestFTPSAborDuringDataHandshake(t *testing.T) {
	root := t.TempDir()
	resetFTPUploadSafetyDestinations(t, root)
	cfg, pool := newTestFTPSConfig(t, map[string]UserInfo{
		"alice": {Password: "pw", Root: root, CanWrite: true},
	}, true)
	cfg.FtpAllowActiveMode = true
	srv, addr, stop := startTestFTPServerWithConfig(t, cfg)
	t.Cleanup(stop)
	for _, mode := range []string{"passive", "active"} {
		t.Run(mode, func(t *testing.T) {
			// A failed handshake can evict the cached resumption ticket.
			// Give each case its own authenticated control connection.
			client := dialFTPS(t, addr, pool)
			client.authTLS()
			client.login("alice", "pw")
			client.command(200, "PBSZ 0")
			client.command(200, "PROT P")

			var raw net.Conn
			if mode == "passive" {
				raw = client.passiveDial()
				client.command(150, "STOR existing.txt")
			} else {
				ln := listenFTPActiveData(t)
				defer func() { _ = ln.Close() }()
				client.command(200, "EPRT |1|127.0.0.1|%d|", ln.Addr().(*net.TCPAddr).Port)
				client.command(150, "STOR existing.txt")
				raw = acceptFTPActiveData(t, ln)
			}
			abortFTPSHandshake(t, client, raw)
			waitFTPPassiveRelease(t, srv)
			assertFTPUploadDestinationsUntouched(t, root)
			assertNoFTPUploadCompletion(t, srv.CompletedUploads())
			client.command(200, "NOOP")
		})
	}
}

func abortFTPSHandshake(t *testing.T, client *ftpsTestClient, raw net.Conn) {
	t.Helper()
	defer func() { _ = raw.Close() }()
	_ = raw.SetDeadline(time.Now().Add(5 * time.Second))
	dataConfig := client.tlsCfg.Clone()
	aborted := errors.New("client stopped the data handshake")
	dataConfig.VerifyConnection = func(state tls.ConnectionState) error {
		if !state.DidResume {
			return errors.New("data handshake did not resume the control session")
		}
		// The server accepted the data socket and sent its TLS handshake
		// messages. Withhold the client's Finished until ABOR is acknowledged.
		_ = client.conn.SetDeadline(time.Now().Add(2 * time.Second))
		client.command(426, "ABOR")
		client.read(226)
		_ = client.conn.SetDeadline(time.Time{})
		return aborted
	}
	if err := tls.Client(raw, dataConfig).HandshakeContext(t.Context()); !errors.Is(err, aborted) {
		t.Fatalf("data handshake = %v, want interruption by ABOR", err)
	}
}

// A successful Accept can return a peer even as ABOR closes the listener.
// Delay its return until the watcher has cancelled setup.
func TestFTPAborLatePassivePeer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		peer := newFTPRetryPeer("192.0.2.1")
		ln := newFTPRetryListener(peer)
		ln.acceptDelay = time.Second
		var replies bytes.Buffer
		f := &ftpSession{
			server: NewServer(&Config{}), dataLn: ln, w: bufio.NewWriter(&replies),
			ctlMsg: make(chan ftpCtlMsg, 1),
		}
		go func() {
			<-ln.accepting
			f.ctlMsg <- ftpCtlMsg{line: "ABOR\r\n"}
			<-ln.closed
		}()
		if dc := f.startTransfer(); dc != nil {
			t.Fatal("late connection handed to transfer")
		}
		if peer.closed.Load() != 1 || f.dataConn != nil || f.dataLn != nil || f.dataCancel != nil || f.cancelled {
			t.Fatal("abort retained setup state or revoked the session")
		}
		const want = "150 opening data connection\r\n426 transfer aborted\r\n226 abort successful\r\n"
		if replies.String() != want {
			t.Fatalf("replies = %q, want %q", replies.String(), want)
		}
	})
}

// Release of the passive reservation occurs after a successful Accept, just
// before setup returns. Inject cancellation at this boundary without sleeps.
func TestFTPSetupHandoff(t *testing.T) {
	for _, tc := range []struct {
		name      string
		interrupt func(*ftpSession)
	}{
		{"queued ABOR", func(f *ftpSession) {
			f.ctlMsg <- ftpCtlMsg{line: "NOOP\r\n"}
			f.ctlMsg <- ftpCtlMsg{line: "abor\r\n"}
			f.ctlMsg <- ftpCtlMsg{line: "PWD\r\n"}
		}},
		{"control EOF", (*ftpSession).controlReaderClosed},
		{"reader error", func(f *ftpSession) { f.ctlMsg <- ftpCtlMsg{err: io.EOF} }},
		{"channel closed", func(f *ftpSession) { close(f.ctlMsg) }},
		{"revocation", (*ftpSession).cancelDataOperations},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var replies bytes.Buffer
			peer := newFTPRetryPeer("192.0.2.1")
			f := &ftpSession{
				server: NewServer(&Config{}), w: bufio.NewWriter(&replies),
				ctlMsg: make(chan ftpCtlMsg, 3),
			}
			f.dataLn = netconn.NewExpiringListener(newFTPRetryListener(peer), time.Minute, func() {
				tc.interrupt(f)
			})
			if dc := f.startTransfer(); dc != nil {
				t.Fatal("cancelled setup returned a connection")
			}
			if peer.closed.Load() == 0 || f.dataConn != nil {
				t.Fatal("cancelled setup retained the accepted socket")
			}
			if tc.name == "queued ABOR" {
				requireQueuedFTPAbort(t, f, replies.String())
			} else if replies.String() != "150 opening data connection\r\n" {
				t.Fatalf("unexpected abort acknowledgment on disconnect: %q", replies.String())
			}
		})
	}
}

func requireQueuedFTPAbort(t *testing.T, f *ftpSession, replies string) {
	t.Helper()
	const want = "150 opening data connection\r\n503 transfer in progress\r\n426 transfer aborted\r\n226 abort successful\r\n"
	if replies != want {
		t.Fatalf("replies = %q, want %q", replies, want)
	}
	if len(f.ctlMsg) != 1 || (<-f.ctlMsg).line != "PWD\r\n" {
		t.Fatal("abort consumed a subsequent command")
	}
}
