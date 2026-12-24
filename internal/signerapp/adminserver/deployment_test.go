// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package adminserver

import (
	"fmt"
	"reflect"
	"testing"

	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/protocol"
	"github.com/aplane-algo/aplane/internal/signerapp/productruntime"
)

// The clients, and an inspection that names one, take keys.view, policy.view
// and clients.view; an inspection of keys named takes the first two. A
// denial of any is audited and never reaches the service. A session without
// cosigners.view is answered, with the service told to leave the library
// out, and an auth_only session reads neither.
func TestInspectionAuthorization(t *testing.T) {
	ir := productruntime.New(productruntime.Config{})
	const client = "SHA256:client"
	for _, tc := range []struct {
		name  string
		msg   any
		needs []auth.Action
	}{
		{"clients", protocol.ListDeploymentClientsMessage{BaseMessage: protocol.BaseMessage{Type: protocol.MsgTypeListDeploymentClients, ID: "r"}},
			[]auth.Action{auth.ActionKeysView, auth.ActionPolicyView, auth.ActionClientsView}},
		{"a client", protocol.InspectDeploymentMessage{BaseMessage: protocol.BaseMessage{Type: protocol.MsgTypeInspectDeployment, ID: "r"}, Client: client},
			[]auth.Action{auth.ActionKeysView, auth.ActionPolicyView, auth.ActionClientsView}},
		{"keys", protocol.InspectDeploymentMessage{BaseMessage: protocol.BaseMessage{Type: protocol.MsgTypeInspectDeployment, ID: "r"}, Selectors: []string{"A"}},
			[]auth.Action{auth.ActionKeysView, auth.ActionPolicyView}},
	} {
		ask := func(deny auth.Action, authOnly bool) (adminProtoWrite, *stubServices, int) {
			svc := &stubServices{deploymentClients: adminproto.ListDeploymentClientsResult{Success: true}, inspection: adminproto.DeploymentInspection{Success: true}}
			audit, conn := &recordingAuthorizationAudit{}, &queueConn{}
			session := NewSession(conn, SessionDeps{Settings: svc, Authorizer: &actionDenier{deny: deny}, Audit: audit}, OriginLocal)
			session.authenticatedOnly = authOnly
			session.Bind(&auth.Identity{ID: "admin-principal", Type: "human", Method: "test"}, ir)
			dispatchAdminMessage(t, session, tc.msg)
			writes := decodeAdminProtoWrites(t, conn)
			if len(writes) != 1 {
				t.Fatalf("%s: %d replies", tc.name, len(writes))
			}
			return writes[0], svc, audit.calls
		}
		for _, action := range tc.needs {
			if reply, svc, audited := ask(action, false); reply.Code != protocol.ErrCodeAuthorizationDenied || audited != 1 || svc.lastInspection != nil {
				t.Errorf("%s without %s = %+v, audited %d", tc.name, action, reply, audited)
			}
		}
		if reply, _, _ := ask("", true); reply.Code != protocol.ErrCodeAuthorizationDenied {
			t.Errorf("%s for an auth_only session = %+v", tc.name, reply)
		}
		unneeded := []auth.Action{"", auth.ActionCosignersView}
		if len(tc.needs) == 2 {
			unneeded = append(unneeded, auth.ActionClientsView)
		}
		for _, deny := range unneeded {
			reply, svc, audited := ask(deny, false)
			if !reply.Success || audited != 0 {
				t.Errorf("%s denied only %q = %+v, audited %d", tc.name, deny, reply, audited)
			}
			if req := svc.lastInspection; req != nil && req.ReferencesReadable != (deny != auth.ActionCosignersView) {
				t.Errorf("%s denied %q: references readable %v", tc.name, deny, req.ReferencesReadable)
			}
		}
	}
}

// fill sets every field of v, at any depth, to a value no other field has;
// only a bool has none to spare. A slice gets one element.
func fill(v reflect.Value, next *int) {
	*next++
	switch v.Kind() {
	case reflect.Pointer:
		v.Set(reflect.New(v.Type().Elem()))
		fill(v.Elem(), next)
	case reflect.Struct:
		for i := range v.NumField() {
			fill(v.Field(i), next)
		}
	case reflect.Slice:
		v.Set(reflect.MakeSlice(v.Type(), 1, 1))
		fill(v.Index(0), next)
	case reflect.String:
		v.SetString(fmt.Sprintf("value-%d", *next))
	case reflect.Int:
		v.SetInt(int64(*next))
	case reflect.Uint64:
		v.SetUint(uint64(*next))
	case reflect.Bool:
		v.SetBool(true)
	}
}

// requireSameFields fails for each field of want, at any depth, that got does
// not hold under the same name, and for each field of got that want has none
// for.
func requireSameFields(t *testing.T, path string, want, got reflect.Value) {
	t.Helper()
	switch want.Kind() {
	case reflect.Pointer:
		if got.IsNil() {
			t.Errorf("%s is lost", path)
			return
		}
		requireSameFields(t, path, want.Elem(), got.Elem())
	case reflect.Struct:
		for i := range want.NumField() {
			name := want.Type().Field(i).Name
			field := got.FieldByName(name)
			if !field.IsValid() {
				t.Errorf("%s.%s has no field in the reply", path, name)
				continue
			}
			requireSameFields(t, path+"."+name, want.Field(i), field)
		}
		for i := range got.NumField() {
			if name := got.Type().Field(i).Name; name != "BaseMessage" && !want.FieldByName(name).IsValid() {
				t.Errorf("%s.%s is in the reply alone", path, name)
			}
		}
	case reflect.Slice:
		if got.Len() != want.Len() {
			t.Errorf("%s has %d of %d", path, got.Len(), want.Len())
			return
		}
		for i := range want.Len() {
			requireSameFields(t, fmt.Sprintf("%s[%d]", path, i), want.Index(i), got.Index(i))
		}
	default:
		if !want.Equal(got) {
			t.Errorf("%s = %v, want %v", path, got, want)
		}
	}
}

// Every field the service sets reaches the client under its own name, and
// every field of a request the service. Each bool is also sent as the only
// one set, since all of them set alike would hide a swap.
func TestInspectionRepliesCarryEveryField(t *testing.T) {
	svc := &stubServices{}
	next := 0
	fill(reflect.ValueOf(&svc.deploymentClients).Elem(), &next)
	fill(reflect.ValueOf(&svc.inspection).Elem(), &next)
	conn := &queueConn{}
	session := NewSession(conn, SessionDeps{Settings: svc}, OriginLocal)
	session.Bind(nil, productruntime.New(productruntime.Config{}))
	check := func(which string) {
		t.Helper()
		conn.writes = nil
		session.HandleListDeploymentClients("r")
		var clients protocol.DeploymentClientsMessage
		if err := decodeSingleWrite(conn, &clients); err != nil {
			t.Fatal(err)
		}
		requireSameFields(t, which+" clients", reflect.ValueOf(svc.deploymentClients), reflect.ValueOf(clients))
		conn.writes = nil
		session.HandleInspectDeployment(&protocol.InspectDeploymentMessage{
			BaseMessage: protocol.BaseMessage{Type: protocol.MsgTypeInspectDeployment, ID: "r"}, Client: "a client", Selectors: []string{"a key"}, Cursor: "a cursor", State: "a state"})
		var inspection protocol.DeploymentInspectionMessage
		if err := decodeSingleWrite(conn, &inspection); err != nil {
			t.Fatal(err)
		}
		requireSameFields(t, which+" inspection", reflect.ValueOf(svc.inspection), reflect.ValueOf(inspection))
	}
	check("all set:")
	want := adminproto.InspectDeploymentRequest{Client: "a client", Selectors: []string{"a key"}, Cursor: "a cursor", State: "a state", ReferencesReadable: true}
	if !reflect.DeepEqual(*svc.lastInspection, want) {
		t.Errorf("request = %+v, want %+v", *svc.lastInspection, want)
	}

	var bools []reflect.Value
	var collect func(v reflect.Value)
	collect = func(v reflect.Value) {
		switch v.Kind() {
		case reflect.Pointer:
			collect(v.Elem())
		case reflect.Struct:
			for i := range v.NumField() {
				collect(v.Field(i))
			}
		case reflect.Slice:
			collect(v.Index(0))
		case reflect.Bool:
			bools = append(bools, v)
		}
	}
	collect(reflect.ValueOf(&svc.deploymentClients))
	collect(reflect.ValueOf(&svc.inspection))
	for i := range bools {
		for j, v := range bools {
			v.SetBool(i == j)
		}
		check(fmt.Sprintf("bool %d:", i))
	}
}
