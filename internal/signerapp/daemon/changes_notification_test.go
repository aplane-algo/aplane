// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package daemon

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/protocol"
	"github.com/aplane-algo/aplane/internal/signerapp/adminserver"
)

// Every change to the queue marks a notification due, whatever made it: a
// filing, a rejection, an approval. A request that changes nothing marks
// nothing.
func TestChangeQueueUpdatesMarkANotification(t *testing.T) {
	server, _, agent := routeTestSigner(t)
	useTestAuditLog(t, server)
	app := server.adminServices().adminApp()
	base := policyBase(t, server, agent)
	mine := generateAs(t, server, agent, auth.RoleAgent, "mine")

	notified := func(step string, changed bool) {
		t.Helper()
		select {
		case <-server.changes.pending():
			if !changed {
				t.Fatalf("%s: a notification is due", step)
			}
		default:
			if changed {
				t.Fatalf("%s: no notification is due", step)
			}
		}
	}
	notified("before", false)
	first := fileAs(t, server, agent, proposal(base, "r1", keyDocument(mine, `{"max_fee_microalgos":"5000"}`)), http.StatusCreated)
	notified("filing", true)
	fileAs(t, server, agent, proposal(base, "r1", keyDocument(mine, `{"max_fee_microalgos":"5000"}`)), http.StatusOK)
	notified("a replayed filing", false)
	if rejected := app.RejectChange(context.Background(), adminproto.RejectChangeRequest{ID: first.ID, Principal: "operator"}); !rejected.Success {
		t.Fatalf("reject = %+v", rejected)
	}
	notified("rejection", true)
	if again := app.RejectChange(context.Background(), adminproto.RejectChangeRequest{ID: first.ID, Principal: "operator"}); again.Success {
		t.Fatalf("a second rejection = %+v", again)
	}
	notified("a refused rejection", false)
	second := fileAs(t, server, agent, proposal(base, "r2", keyDocument(mine, `{"max_fee_microalgos":"6000"}`)), http.StatusCreated)
	notified("second filing", true)
	if approved := approve(server, second); !approved.Success {
		t.Fatalf("approval = %+v", approved)
	}
	notified("approval", true)
}

// Marks made while none is sent make one notification; the worker sends
// one for each mark it takes, and stops with its context.
func TestChangesNotifierCoalescesMarks(t *testing.T) {
	var n changesNotifier
	for range 5 {
		n.mark()
	}
	sends := make(chan struct{}, 10)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		n.run(ctx, func() { sends <- struct{}{} })
	}()
	waitForSends(t, sends, 1)
	n.mark()
	waitForSends(t, sends, 1)
	cancel()
	<-done
	if len(sends) != 0 {
		t.Fatalf("%d more notifications sent", len(sends))
	}
}

func waitForSends(t *testing.T, sends chan struct{}, want int) {
	t.Helper()
	for range want {
		select {
		case <-sends:
		case <-time.After(ipcDisconnectTestTimeout):
			t.Fatal("no notification sent")
		}
	}
	select {
	case <-sends:
		t.Fatal("a mark sent more than one notification")
	case <-time.After(50 * time.Millisecond):
	}
}

// An agent's filing never waits on the admin session: with the owner not
// reading its socket, the filing returns and the store mutation lock is
// free, and the owner reads changes_changed when it reads again.
func TestAFilingDoesNotWaitOnTheOwnersSocket(t *testing.T) {
	server, _, agent := routeTestSigner(t)
	ipcServer := ipcServerFor(server)
	base := policyBase(t, server, agent)
	mine := generateAs(t, server, agent, auth.RoleAgent, "mine")
	serverConn, ownerConn := net.Pipe() // unbuffered: a write waits for a read
	t.Cleanup(func() { _ = ownerConn.Close(); _ = serverConn.Close() })
	makeActive(t, server, ipcServer, adminserver.NewSession(adminproto.NewUnixAdminConn(serverConn), server.adminSessionDeps(), adminserver.OriginLocal))
	runChangesNotifier(t, server)

	filed := make(chan struct{})
	go func() {
		defer close(filed)
		fileAs(t, server, agent, proposal(base, "", keyDocument(mine, `{"max_fee_microalgos":"5000"}`)), http.StatusCreated)
	}()
	select {
	case <-filed:
	case <-time.After(ipcDisconnectTestTimeout):
		t.Fatal("the filing waits on the owner's socket")
	}
	if err := server.tryWithStoreInspection(func() error { return nil }); err != nil {
		t.Fatalf("the store mutation lock is held after the filing: %v", err)
	}
	if err := ownerConn.SetReadDeadline(time.Now().Add(ipcDisconnectTestTimeout)); err != nil {
		t.Fatal(err)
	}
	line, err := bufio.NewReader(ownerConn).ReadBytes('\n')
	if err != nil {
		t.Fatal(err)
	}
	if b, err := protocol.ParseAdminBaseMessage(line); err != nil || b.Type != protocol.MsgTypeChangesChanged {
		t.Fatalf("the owner read %s (%v), want changes_changed", line, err)
	}
}

// Notifications, sent from the notifier's goroutine, race session
// promotion and displacement without a data race, and never reach a
// session that was never active.
func TestChangesChangedRacesDisplacement(t *testing.T) {
	server, _, _ := routeTestSigner(t)
	ipcServer := ipcServerFor(server)
	deps := server.adminSessionDeps()
	observerConn := &ipcJSONRecorderConn{}
	observer := adminserver.NewSession(adminproto.NewUnixAdminConn(observerConn), deps, adminserver.OriginLocal)
	observer.Bind(auth.NewProductIdentity("observer"), server.productRuntime())

	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
				ipcServer.NotifyChangesChanged()
			}
		}
	}()
	for range 300 {
		owner := adminserver.NewSession(adminproto.NewUnixAdminConn(&ipcJSONRecorderConn{}), deps, adminserver.OriginLocal)
		if !ipcServer.manager.RegisterPreAuthPending(owner) {
			t.Fatal("RegisterPreAuthPending = false")
		}
		owner.Bind(auth.NewProductIdentity("owner"), server.productRuntime())
		if _, ok := ipcServer.manager.BindPreAuthPending(owner); !ok {
			t.Fatal("BindPreAuthPending = false")
		}
		adminserver.DisplaceSession(ipcServer.manager.PromoteToActive(owner))
	}
	close(stop)
	wg.Wait()
	if sent := changesChangedSent(t, observerConn); len(sent) != 0 {
		t.Fatalf("a never-active session was sent changes_changed %d times", len(sent))
	}
}

// changes_changed goes to the active admin session only: an auth_only
// observer, which may not read the queue, is never sent it.
func TestChangesChangedReachesTheOwnerNotAnObserver(t *testing.T) {
	server, _, agent := routeTestSigner(t)
	ipcServer := ipcServerFor(server)
	ownerConn := &ipcJSONRecorderConn{}
	makeActive(t, server, ipcServer, adminserver.NewSession(adminproto.NewUnixAdminConn(ownerConn), server.adminSessionDeps(), adminserver.OriginLocal))
	runChangesNotifier(t, server)

	serverConn, observerConn := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		ipcServer.acceptAdminSession(adminproto.NewUnixAdminConn(serverConn))
	}()
	t.Cleanup(func() {
		_ = observerConn.Close()
		<-done
	})
	reader := bufio.NewReader(observerConn)
	readAdminMessageType(t, observerConn, reader, protocol.MsgTypeClientExists)
	writeAdminMessage(t, observerConn, protocol.DisplaceConfirmMessage{
		BaseMessage: protocol.BaseMessage{Kind: protocol.MessageKindRequest, Type: protocol.MsgTypeDisplaceConfirm},
	})
	readAdminMessageType(t, observerConn, reader, protocol.MsgTypeAuthRequired)
	writeAdminMessage(t, observerConn, protocol.AuthMessage{
		BaseMessage:     protocol.BaseMessage{Kind: protocol.MessageKindRequest, Type: protocol.MsgTypeAuthOnly},
		Passphrase:      protocol.NewSensitiveBytes(string(testPassphrase)),
		ProtocolVersion: protocol.AdminProtocolVersion,
	})
	var authResult protocol.AuthResultMessage
	if err := json.Unmarshal(readAdminMessageType(t, observerConn, reader, protocol.MsgTypeAuthResult), &authResult); err != nil || !authResult.Success {
		t.Fatalf("auth_only = %+v, %v", authResult, err)
	}

	fileAs(t, server, agent, proposal(policyBase(t, server, agent), "", keyDocument(generateAs(t, server, agent, auth.RoleAgent, "mine"), `{"max_fee_microalgos":"5000"}`)), http.StatusCreated)

	deadline := time.Now().Add(ipcDisconnectTestTimeout)
	for len(changesChangedSent(t, ownerConn)) == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if sent := changesChangedSent(t, ownerConn); len(sent) != 1 || sent[0] != string(protocol.MessageKindNotification) {
		t.Fatalf("the owner was sent changes_changed as %v, want one notification", sent)
	}
	// The observer's next message answers its own request: nothing was
	// queued for it before.
	writeAdminMessage(t, observerConn, protocol.GetAdminSettingsMessage{
		BaseMessage: protocol.BaseMessage{Kind: protocol.MessageKindRequest, Type: protocol.MsgTypeGetAdminSettings, ID: "read-1"},
	})
	if err := observerConn.SetReadDeadline(time.Now().Add(ipcDisconnectTestTimeout)); err != nil {
		t.Fatal(err)
	}
	line, err := reader.ReadBytes('\n')
	if err != nil {
		t.Fatal(err)
	}
	if base, err := protocol.ParseAdminBaseMessage(line); err != nil || base.Type != protocol.MsgTypeAdminSettings {
		t.Fatalf("the observer read %s (%v), want its admin_settings", line, err)
	}
}

// ipcServerFor is server's IPC server, and its admin hub.
func ipcServerFor(server *Signer) *IPCServer {
	ipcServer := &IPCServer{signer: server, manager: adminserver.NewSessionManager()}
	server.ipcServer = ipcServer
	server.hub = ipcServer
	return ipcServer
}

// makeActive binds owner and makes it the active session.
func makeActive(t *testing.T, server *Signer, ipcServer *IPCServer, owner *adminserver.Session) {
	t.Helper()
	owner.Bind(auth.NewProductIdentity("test-owner"), server.productRuntime())
	if !registerPendingSession(ipcServer.manager, owner) {
		t.Fatal("registerPendingSession(owner) = false, want true")
	}
	ipcServer.manager.PromoteToActive(owner)
}

// runChangesNotifier runs server's change queue notifier until the test
// ends.
func runChangesNotifier(t *testing.T, server *Signer) {
	t.Helper()
	svc := changesNotifierService(server)
	if err := svc.Start(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := svc.Stop(ctx); err != nil {
			t.Errorf("stop the notifier: %v", err)
		}
	})
}

// changesChangedSent is the kind of every changes_changed message conn was
// sent.
func changesChangedSent(t *testing.T, conn *ipcJSONRecorderConn) []string {
	t.Helper()
	var sent []string
	for _, msg := range conn.messages(t) {
		if msg["type"] == protocol.MsgTypeChangesChanged {
			sent = append(sent, msg["kind"].(string))
		}
	}
	return sent
}
