import GroupAuth.Mask

/-!
# The chain and the programs

`Env` holds the chain and the cryptography as abstract functions. Nothing here
constrains them: the assumptions are named in `GroupAuth.Soundness`, and each
theorem states which ones it uses. Messages are an abstract type, `Env.Msg`,
so the hash functions can be modelled symbolically.

`Env.accepts` is Algorand's acceptance of an atomic group:

* no transaction appears twice: a TxID already in the block is refused;
* every position's LogicSig program, or native signature, accepts it;
* its authorizer is its sender's authorizer in the state the group's earlier
  transactions leave (`ledger/eval/eval.go`).

The programs are the v1 plain program, which verifies a signature over its own
TxID, and the v2 plain program of `internal/groupauth`.
-/

namespace GroupAuth

/-- LogicSig programs. -/
inductive Prog where
  /-- A key's v1 plain program: a signature over the transaction's own TxID. -/
  | v1 (K : Key)
  /-- A key's v2 plain program: the leader and follower checks of `internal/groupauth`. -/
  | v2 (K : Key)
  /-- Any other program, which may accept anything. -/
  | other (id : Nat)
  deriving DecidableEq

/-- How a position is authorized. -/
inductive Auth where
  /-- A LogicSig: its program and its argument 0. -/
  | lsig (p : Prog) (arg : Nat)
  /-- A native signature or multisig, by the address that signs. -/
  | native (signer : Addr)

/-- The chain and the cryptography, as abstract functions. -/
structure Env where
  /-- Ledger state. -/
  State : Type
  /-- An account's authorizer in a state: its `AuthAddr`, or the account itself when unset. -/
  auth : State → Addr → Addr
  /-- The state after position `j` of `G` applies, its inner transactions included. -/
  step : State → Group → Nat → State
  /-- Whether an address is an application's account. -/
  isApp : Addr → Prop
  /-- Whether a valid native signature or multisig by an address can be made. -/
  nativeOk : Addr → Prop
  /-- Signed messages and digests. -/
  Msg : Type
  /-- Position `i`'s TxID. Its `Group` field commits to every transaction in `G`. -/
  txid : Group → Nat → Msg
  /-- `SHA512/256("APLANE_GROUP_AUTH_V1" || txid || uint64_be(mask))`. -/
  groupMsg : Msg → Nat → Msg
  /-- A program's address: `SHA512/256("Program" || bytecode)`. -/
  progAddr : Prog → Addr
  /-- The TEAL signature verifier, the same for v1 and v2: does `sig` verify as
  key `K`'s signature over `m`. -/
  verify : Key → Msg → Nat → Bool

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

/-- v1: argument 0 verifies over the transaction's own TxID. -/
def v1Accepts (K : Key) (G : Group) (i : Nat) (arg : Nat) : Prop :=
  E.verify K (E.txid G i) arg = true

/-- v2, as `internal/groupauth`'s `VerifyTEAL` renders it. Every earlier
transaction from the sender has neither `RekeyTo` nor `CloseRemainderTo` set.
A follower, with such an earlier transaction, accepts. The leader verifies
argument 0 over its TxID and the mask it computes. -/
def v2Accepts (K : Key) (G : Group) (i : Nat) (arg : Nat) : Prop :=
  (∀ j, j < i → G.sender j = G.sender i →
      (G.txn j).rekeys = false ∧ (G.txn j).closes = false) ∧
  ((∃ j, j < i ∧ G.sender j = G.sender i) ∨
    E.verify K (E.groupMsg (E.txid G i) (chainMask G i)) arg = true)

/-- Position `i`'s authorization passes. Other programs are left unconstrained. -/
def authAccepts (G : Group) (i : Nat) : Auth → Prop
  | .lsig (.v1 K) arg => E.v1Accepts K G i arg
  | .lsig (.v2 K) arg => E.v2Accepts K G i arg
  | .lsig (.other _) _ => True
  | .native a => E.nativeOk a

/-- The chain accepts group `G`, authorized position by position by `L`, from
state `s0`. -/
def accepts (s0 : E.State) (G : Group) (L : Nat → Auth) : Prop :=
  (∀ i j, i < G.size → j < G.size → G.txn i = G.txn j → i = j) ∧
  ∀ i, i < G.size →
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
