// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package transport

import (
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/aplane-algo/aplane/internal/protocol"
)

// IPCClient is a Unix socket client for Signer connections.
type IPCClient struct {
	mu         sync.Mutex
	writeMu    sync.Mutex
	conn       net.Conn
	socketPath string
	reader     *protocol.FrameReader
	dispatcher *dispatcher
}

// NewIPC creates a new IPC client (not yet connected).
func NewIPC(socketPath string) *IPCClient {
	return &IPCClient{
		socketPath: socketPath,
	}
}

// Dial connects to the Signer Unix socket.
func (c *IPCClient) Dial() error {
	conn, err := net.Dial("unix", c.socketPath)
	if err != nil {
		return fmt.Errorf("failed to connect to IPC socket: %w", err)
	}
	c.mu.Lock()
	c.conn = conn
	c.reader = protocol.NewFrameReader(conn)
	c.dispatcher = nil
	c.mu.Unlock()
	return nil
}

// Close closes the IPC connection.
func (c *IPCClient) Close() {
	c.mu.Lock()
	conn := c.conn
	c.conn = nil
	c.reader = nil
	c.dispatcher = nil
	c.mu.Unlock()

	if conn != nil {
		_ = conn.Close()
	}
}

// SetReadDeadline sets a deadline for read operations.
func (c *IPCClient) SetReadDeadline(d time.Duration) {
	c.mu.Lock()
	conn := c.conn
	c.mu.Unlock()
	if conn != nil {
		_ = conn.SetReadDeadline(time.Now().Add(d))
	}
}

// ClearReadDeadline removes any read deadline.
func (c *IPCClient) ClearReadDeadline() {
	c.mu.Lock()
	conn := c.conn
	c.mu.Unlock()
	if conn != nil {
		_ = conn.SetReadDeadline(time.Time{})
	}
}

// WriteJSON sends a JSON message over the socket.
// Each message is a single line terminated by newline.
func (c *IPCClient) WriteJSON(v interface{}) error {
	c.mu.Lock()
	conn := c.conn
	c.mu.Unlock()
	if conn == nil {
		return fmt.Errorf("not connected")
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	return writeAdminFrame(conn, v)
}

// ReadMessage reads a line-delimited JSON message from the socket.
func (c *IPCClient) ReadMessage() ([]byte, error) {
	c.mu.Lock()
	reader := c.reader
	c.mu.Unlock()
	if reader == nil {
		return nil, fmt.Errorf("not connected")
	}
	return reader.ReadFrame()
}

// SendAndReceive sends a JSON message and waits for a response.
func (c *IPCClient) SendAndReceive(msg interface{}, timeout time.Duration) ([]byte, error) {
	return c.adminDispatcher().request(msg, timeout)
}

func (c *IPCClient) Notifications() <-chan Notification {
	return c.adminDispatcher().notificationsChan()
}

func (c *IPCClient) LifecycleEvents() <-chan LifecycleEvent {
	return c.adminDispatcher().lifecycleChan()
}

// DroppedNotifications reports how many notifications this connection discarded
// because the notification buffer was full.
func (c *IPCClient) DroppedNotifications() uint64 {
	return c.adminDispatcher().DroppedNotifications()
}

// NotificationDrops signals that DroppedNotifications may have changed.
func (c *IPCClient) NotificationDrops() <-chan struct{} {
	return c.adminDispatcher().notificationDropsChan()
}

func (c *IPCClient) adminDispatcher() *dispatcher {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.dispatcher == nil {
		c.dispatcher = newDispatcher(c)
	}
	return c.dispatcher
}

// WaitForStatus waits for the initial status message from the server.
func (c *IPCClient) WaitForStatus(timeout time.Duration) (*protocol.StatusMessage, error) {
	return waitForStatus(c, timeout)
}

// Authenticate handles the IPC authentication handshake.
// It reads the auth_required message, sends the auth message with passphrase,
// and waits for the auth_result, reporting whether this owning login unlocked
// a locked signer. The caller zeroes passphrase.
func (c *IPCClient) Authenticate(passphrase []byte, timeout time.Duration) (unlockedAtLogin bool, err error) {
	return authenticateWithMode(c, passphrase, timeout, false)
}

// AuthenticateOnly verifies and binds the admin session without transitioning
// a locked identity to unlocked. It creates a server-enforced, non-owning
// observer session: public reads, a rotating recovery grant's start or
// cancel, which must outlive the session, and a lock.
func (c *IPCClient) AuthenticateOnly(passphrase []byte, timeout time.Duration) error {
	_, err := authenticateWithMode(c, passphrase, timeout, true)
	return err
}

// Unlock sends an unlock request and waits for the result. The caller zeroes
// passphrase.
func (c *IPCClient) Unlock(passphrase []byte, timeout time.Duration) (*protocol.UnlockResultMessage, error) {
	return unlockWithDispatcher(c.adminDispatcher(), passphrase, timeout)
}
