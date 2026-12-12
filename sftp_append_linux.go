//go:build linux

package ironport

import (
	"encoding/binary"
	"errors"
	"io"
	"sync"
)

// SFTP v3 packet types and OPEN flag.
const (
	fxpOpen   = 3
	fxpClose  = 4
	fxpWrite  = 6
	fxpHandle = 102
	fxfAppend = 0x04
)

// appendConn orders writes before pkg/sftp distributes them to workers.
// O_APPEND makes each write atomic, but the workers can reach WriteAt in
// any order. The pinned request server emits replies in request order, so
// the previous write's reply proves that its syscall has finished. Use
// packet positions because request IDs and append offsets can repeat or
// decrease. The handle budget bounds the size of lastWrite.
//
// This adapter depends on pkg/sftp v1.13.13's recvPacket and sendPacket
// framing. Keep the pipelined protocol tests when updating that dependency.
type appendConn struct {
	io.ReadWriteCloser

	bodyLen uint32 // owned by recvPacket
	payload int64  // owned by sendPacket

	mu                sync.Mutex
	ready             *sync.Cond
	request, response uint64
	opening           uint64
	lastWrite         map[string]uint64
	err               error
}

func newAppendConn(ch io.ReadWriteCloser) *appendConn {
	c := &appendConn{ReadWriteCloser: ch, lastWrite: make(map[string]uint64)}
	c.ready = sync.NewCond(&c.mu)
	return c
}

var errSFTPFraming = errors.New("unexpected SFTP packet framing")

// recvPacket reads the four-byte length and the validated body separately.
// Fill its own buffers even when SSH fragments a packet. Never allocate from
// the peer's length or copy the write payload.
func (c *appendConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	want := c.bodyLen
	if want == 0 {
		want = 4 // length prefix
	}
	if int64(len(p)) != int64(want) {
		return 0, errSFTPFraming
	}
	n, err := io.ReadFull(c.ReadWriteCloser, p)
	if err != nil {
		return n, err
	}
	if c.bodyLen == 0 {
		c.bodyLen = binary.BigEndian.Uint32(p)
		return n, nil
	}
	c.bodyLen = 0
	if err := c.admit(p); err != nil {
		return 0, err
	}
	return n, nil
}

// OPEN, WRITE, CLOSE and HANDLE all begin with type, ID and an SFTP
// string (path or handle). Leave malformed requests to pkg/sftp.
func sftpFirstString(p []byte) (value, rest []byte) {
	if len(p) < 9 {
		return nil, nil
	}
	n := binary.BigEndian.Uint32(p[5:9])
	if int64(n) > int64(len(p)-9) {
		return nil, nil
	}
	return p[9 : 9+n], p[9+n:]
}

func (c *appendConn) admit(p []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.request++
	if p[0] != fxpOpen && p[0] != fxpWrite && p[0] != fxpClose {
		return c.err
	}
	// Resolve an append OPEN before inspecting its handle. At most one
	// pending OPEN needs tracking, even if a client pipelines requests.
	for c.opening != 0 && c.err == nil {
		c.ready.Wait()
	}
	if c.err != nil {
		return c.err
	}
	name, rest := sftpFirstString(p)
	switch p[0] {
	case fxpOpen:
		if len(rest) >= 4 && binary.BigEndian.Uint32(rest)&fxfAppend != 0 {
			c.opening = c.request
		}
	case fxpClose:
		delete(c.lastWrite, string(name))
	case fxpWrite:
		if prev, ok := c.lastWrite[string(name)]; ok {
			for c.response < prev && c.err == nil {
				c.ready.Wait()
			}
			c.lastWrite[string(name)] = c.request
		}
	}
	return c.err
}

// sendPacket writes a full header, then an optional separate payload
// (e.g. DATA or NAME). Count each reply once, before network I/O.
func (c *appendConn) Write(p []byte) (int, error) {
	header := c.payload == 0
	if header && len(p) >= 5 {
		c.payload = 4 + int64(binary.BigEndian.Uint32(p))
	}
	if len(p) == 0 || int64(len(p)) > c.payload {
		c.fail(errSFTPFraming)
		return 0, errSFTPFraming
	}
	c.payload -= int64(len(p))
	if header {
		c.reply(p[4:])
	}
	n, err := c.ReadWriteCloser.Write(p)
	if err == nil && n != len(p) {
		err = io.ErrShortWrite
	}
	if err != nil {
		c.fail(err)
	}
	return n, err
}

func (c *appendConn) reply(p []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	defer c.ready.Signal()
	c.response++
	if c.response != c.opening {
		return
	}
	c.opening = 0
	if p[0] != fxpHandle {
		return // OPEN failed, so there is no handle to track.
	}
	handle, _ := sftpFirstString(p)
	if handle == nil {
		c.err = errSFTPFraming
		return
	}
	c.lastWrite[string(handle)] = 0
}

// pkg/sftp ignores send errors. Wake any reader waiting for a later reply.
func (c *appendConn) fail(err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.err = err
	c.ready.Signal()
}

func (c *appendConn) Close() error {
	c.fail(io.ErrClosedPipe)
	return c.ReadWriteCloser.Close()
}
