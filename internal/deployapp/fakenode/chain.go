// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package fakenode

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/algorand/go-algorand-sdk/v2/client/v2/algod"
	"github.com/algorand/go-algorand-sdk/v2/client/v2/common/models"
	"github.com/algorand/go-algorand-sdk/v2/crypto"
	"github.com/algorand/go-algorand-sdk/v2/encoding/msgpack"
	"github.com/algorand/go-algorand-sdk/v2/protocol"
	"github.com/algorand/go-algorand-sdk/v2/types"

	"github.com/aplane-algo/aplane/internal/txnutil"
	"github.com/aplane-algo/aplane/pkg/signerapi"
)

// Chain is the algod of one of a node's networks, as a client reads it and
// submits to it. A rekey it confirms is the authorizer the node reads.
type Chain struct {
	node    *Node
	network string
	// Client reaches it.
	Client *algod.Client
	// Balances are what accounts hold; one it lacks can't be read.
	Balances map[string]uint64
	// Unconfirmed keeps what is submitted out of every block.
	Unconfirmed bool
	lost        bool
	rekeyed     []string
	round       uint64
}

// ChainMinBalance is every account's minimum balance.
const ChainMinBalance = 100_000

// Chain serves the algod of network until t ends.
func (n *Node) Chain(t testing.TB, network string) *Chain {
	t.Helper()
	c := &Chain{node: n, network: network, Balances: map[string]uint64{}, round: 100}
	server := httptest.NewServer(c)
	t.Cleanup(server.Close)
	client, err := algod.MakeClient(server.URL, "")
	if err != nil {
		t.Fatal(err)
	}
	c.Client = client
	return c
}

// SetLost sets whether the connection of a submission ends once it is carried
// out.
func (c *Chain) SetLost(lost bool) {
	c.node.mu.Lock()
	defer c.node.mu.Unlock()
	c.lost = lost
}

// Rekeyed lists the accounts it was sent rekeys of, in order.
func (c *Chain) Rekeyed() []string {
	c.node.mu.Lock()
	defer c.node.mu.Unlock()
	return slices.Clone(c.rekeyed)
}

func (c *Chain) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	c.node.mu.Lock()
	defer c.node.mu.Unlock()
	path := r.URL.Path
	switch {
	case path == "/v2/transactions/params":
		genesis, _ := base64.StdEncoding.DecodeString(c.node.networks[c.network])
		writeJSON(w, models.TransactionParametersResponse{
			ConsensusVersion: string(protocol.ConsensusV43), MinFee: 1000, LastRound: c.round, GenesisId: c.network + "-v1.0", GenesisHash: genesis,
		})
	case strings.HasPrefix(path, "/v2/accounts/"):
		account := strings.TrimPrefix(path, "/v2/accounts/")
		balance, ok := c.Balances[account]
		if !ok {
			http.Error(w, `{"message":"account not read"}`, http.StatusServiceUnavailable)
			return
		}
		writeJSON(w, models.Account{
			Address: account, Amount: balance, MinBalance: ChainMinBalance, AuthAddr: c.node.authorizers[accountKey{c.network, account}], Status: "Offline",
		})
	case path == "/v2/status":
		writeJSON(w, models.NodeStatus{LastRound: c.round})
	case strings.HasPrefix(path, "/v2/status/wait-for-block-after/"):
		c.round++
		writeJSON(w, models.NodeStatus{LastRound: c.round})
	case r.Method == http.MethodPost && path == "/v2/transactions":
		c.submit(w, r)
	case strings.HasPrefix(path, "/v2/transactions/pending/"):
		var info models.PendingTransactionInfoResponse
		if !c.Unconfirmed {
			info.ConfirmedRound = c.round
		}
		w.Header().Set("Content-Type", "application/msgpack")
		_, _ = w.Write(msgpack.Encode(info))
	default:
		http.NotFound(w, r)
	}
}

// submit takes the first transaction of what it is sent.
func (c *Chain) submit(w http.ResponseWriter, r *http.Request) {
	data, err := io.ReadAll(r.Body)
	var signed types.SignedTxn
	if err == nil {
		err = msgpack.NewLenientDecoder(strings.NewReader(string(data))).Decode(&signed)
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if signed.Txn.RekeyTo != (types.Address{}) {
		account := signed.Txn.Sender.String()
		c.rekeyed = append(c.rekeyed, account)
		if !c.Unconfirmed {
			c.node.authorizers[accountKey{c.network, account}] = signed.Txn.RekeyTo.String()
		}
	}
	if c.lost {
		panic(http.ErrAbortHandler)
	}
	writeJSON(w, map[string]string{"txId": crypto.GetTxID(signed.Txn)})
}

// serveSign signs what a client sends as a node whose policy and operator
// allow it: with an empty signature, which its Chain does not check.
func (n *Node) serveSign(w http.ResponseWriter, r *http.Request) {
	var req signerapi.GroupSignRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, signerapi.ErrCodeBadRequest)
		return
	}
	var response signerapi.GroupSignResponse
	for _, item := range req.Requests {
		txn, err := txnutil.DecodePrefixedHex(item.TxnBytesHex)
		if err != nil {
			writeError(w, http.StatusBadRequest, signerapi.ErrCodeBadRequest)
			return
		}
		response.Signed = append(response.Signed, hex.EncodeToString(msgpack.Encode(types.SignedTxn{Sig: types.Signature{1}, Txn: txn})))
	}
	writeJSON(w, response)
}
