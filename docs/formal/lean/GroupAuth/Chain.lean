import GroupAuth.Mask
import GroupAuth.Scan

/-!
# The chain and the programs

`Env` holds the chain and the cryptography as abstract functions. Nothing here
constrains them: the assumptions are named in `GroupAuth.Soundness`, and each
theorem states which ones it uses. Messages are an abstract type, `Env.Msg`,
so the hash functions can be modelled symbolically.

`Env.accepts` is Algorand's acceptance of an atomic group:

* a group of more than one transaction carries a group ID
  (`data/transactions/checks.go`, `checkTxnGroupID`);
* no transaction appears twice: a TxID already in the block is refused;
* every position's LogicSig program, or native signature, accepts it;
* its authorizer is its sender's authorizer in the state the group's earlier
  transactions leave (`ledger/eval/eval.go`).

The programs are a key's v1 and v2 programs, each the plain program or a
composed host (`lsig/plainhost`, `lsig/composeddsa`): the signature check,
then the host's own rules (overlays, bounds, a cosigner). The plain program is
a host with no rules. The v2 check is `internal/groupauth`'s.
-/

namespace GroupAuth

/-- LogicSig programs. `host` names a composed host's rules: its overlays,
bounds and cosigner, or none for the plain program. It is a number so that
`Prog` keeps decidable equality; what the rules accept is `Env.hostOk`. -/
inductive Prog where
  /-- A key's v1 program: a signature over the transaction's own TxID, then the host's rules. -/
  | v1 (K : Key) (host : Nat)
  /-- A key's v2 program: `internal/groupauth`'s leader and follower checks, then the host's rules. -/
  | v2 (K : Key) (host : Nat)
  /-- Any other program, which may accept anything. -/
  | other (id : Nat)
  deriving DecidableEq

/-- How a position is authorized. -/
inductive Auth where
  /-- A LogicSig: its program and its signature arguments. -/
  | lsig (p : Prog) (arg : Nat)
  /-- Anything that authorizes by the address that signs: a signature, a
  multisig, or a delegated LogicSig. A state proof transaction fits too: it is
  unsigned, from a special address, and alone in its group. -/
  | native (signer : Addr)

/-- The chain and the cryptography, as abstract functions. -/
structure Env where
  /-- Ledger state. -/
  State : Type
  /-- An account's authorizer in a state: its `AuthAddr`, or the account itself when unset. -/
  auth : State → Addr → Addr
  /-- The state after position `j` of `G` applies, its inner transactions included. -/
  step : State → Group → Nat → State
  /-- Whether an address is an application's account: the address of any
  application ID, created or not. An account rekeyed to an application's
  address before its creation call follows that application from then on. -/
  isApp : Addr → Prop
  /-- Whether an address can authorize as `.native`: a valid signature, multisig
  or delegated LogicSig by it can be made. -/
  nativeOk : Addr → Prop
  /-- Signed messages and digests. -/
  Msg : Type
  /-- Position `i`'s TxID. The model's `Txn` leaves out the `Group` field:
  `txid G i` is the TxID of position `i` with that field set from `G`, the
  group's ID when `G.grouped`, zero otherwise. The chain recomputes a submitted
  group's ID from its transactions (`checkTxnGroupID`), so a group the chain
  accepts agrees with it. -/
  txid : Group → Nat → Msg
  /-- `SHA512/256("APLANE_GROUP_AUTH_V1" || txid || uint64_be(mask))`. -/
  groupMsg : Msg → UInt64 → Msg
  /-- A program's address: `SHA512/256("Program" || bytecode)`. -/
  progAddr : Prog → Addr
  /-- The TEAL signature verifier, the same for v1 and v2: does `sig` verify as
  key `K`'s signature over `m`. -/
  verify : Key → Msg → Nat → Bool
  /-- A composed host's rules accept position `i` of `G` with its arguments
  `arg`. A bounded host reads its recipient and rekey-to list proofs from them. -/
  hostOk : Nat → Group → Nat → Nat → Prop

/-- The largest group a v2 leader accepts: `groupauth.MaxGroupSize`. -/
def maxGroupV2 : Nat := 16

namespace Env

variable (E : Env)

/-- The address that must equal the sender's authorizer. -/
def authorizer : Auth → Addr
  | .lsig p _ => E.progAddr p
  | .native a => a

/-- The state before position `i`: the group's earlier positions applied in order. -/
def stateAt (s0 : E.State) (G : Group) : Nat → E.State
  | 0 => s0
  | i + 1 => E.step (stateAt s0 G i) G i

/-- v1's signature check: the arguments verify over the transaction's own TxID. -/
def v1Accepts (K : Key) (G : Group) (i : Nat) (arg : Nat) : Prop :=
  E.verify K (E.txid G i) arg = true

/-- v2's check, as `internal/groupauth`'s `VerifyTEAL` renders it: the scan
loop (`scan`), which faults (`none`) on an earlier transaction from the sender
that rekeys or closes. A follower, whose loop found an earlier transaction from
the sender, accepts. The leader refuses a group of more than `maxGroupV2`, then
verifies its arguments over its TxID and the mask it computes, which faults
(`none`) for a leader at position 63 or later. -/
def v2Accepts (K : Key) (G : Group) (i : Nat) (arg : Nat) : Prop :=
  scan G i = some true ∨
    (scan G i = some false ∧ G.size ≤ maxGroupV2 ∧
      ∃ m, chainMaskU64 G i = some m ∧ E.verify K (E.groupMsg (E.txid G i) m) arg = true)

/-- v2's check, with the scan loop replaced by what it computes
(`scan_branch`): every earlier transaction from the sender has neither
`RekeyTo` nor `CloseRemainderTo` set, and either there is one, or the leader's
check passes. -/
theorem v2Accepts_iff (K : Key) (G : Group) (i arg : Nat) :
    E.v2Accepts K G i arg ↔
      (∀ j, j < i → G.sender j = G.sender i →
          (G.txn j).rekeys = false ∧ (G.txn j).closes = false) ∧
        ((∃ j, j < i ∧ G.sender j = G.sender i) ∨
          (G.size ≤ maxGroupV2 ∧
            ∃ m, chainMaskU64 G i = some m ∧ E.verify K (E.groupMsg (E.txid G i) m) arg = true)) :=
  scan_branch G i _

/-- Position `i`'s authorization passes. A key's program runs its signature
check, then its host's rules (`ComposedDSA.GenerateTEAL`). Other programs are
left unconstrained. -/
def authAccepts (G : Group) (i : Nat) : Auth → Prop
  | .lsig (.v1 K h) arg => E.v1Accepts K G i arg ∧ E.hostOk h G i arg
  | .lsig (.v2 K h) arg => E.v2Accepts K G i arg ∧ E.hostOk h G i arg
  | .lsig (.other _) _ => True
  | .native a => E.nativeOk a

/-- The chain accepts group `G`, authorized position by position by `L`, from
state `s0`. -/
structure accepts (s0 : E.State) (G : Group) (L : Nat → Auth) : Prop where
  /-- A group of more than one transaction carries a group ID. -/
  grouped : 1 < G.size → G.grouped = true
  /-- No transaction appears twice. -/
  distinct : ∀ i j, i < G.size → j < G.size → G.txn i = G.txn j → i = j
  /-- Each position's authorization passes, and its authorizer is its sender's
  in the state the earlier positions leave. -/
  positions : ∀ i, i < G.size →
    E.authAccepts G i (L i) ∧ E.authorizer (L i) = E.auth (E.stateAt s0 G i) (G.sender i)

end Env

/-- What the signer did with each key. -/
structure Signer (E : Env) where
  /-- The signer judged position `j` of group `G` under key `K`: its policy,
  review and approval passed it. -/
  judged : Key → Group → Nat → Prop
  /-- The signer signed message `m` with key `K`. -/
  signed : Key → E.Msg → Prop

end GroupAuth
