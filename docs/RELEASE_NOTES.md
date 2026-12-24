# Release Notes

Entries are newest first and include pre-release development history. Older
token, setup-file, and protocol-v5 entries describe behavior superseded by the
enrolled-key model and current admin protocol v18; they are not current setup
instructions. See [ARCH_CONTRACTS.md](ARCH_CONTRACTS.md) for current contracts.
Entries below that name `request-enrollment` describe the enrollment command
before it was renamed `enroll`.

## This release is new-install only

- **`chat` talks with a model in apshell.** At the interactive prompt,
  `chat` opens the window `apdeploy chat` uses, with the tools an `ask`
  gives the model and an ask's limits for each turn, and keeps the
  conversation until `/exit`. A command's confirmation, such as `send`'s for
  a lookalike address or a plugin's review, is asked in the window below
  all the command printed, and declining ends the turn. A chat asks only
  yes or no, so no answer given there is a secret: a command that would read
  a line is refused. The window, `apdeploy chat`'s too, takes `y` or `n`,
  then a separate Enter, for its consent and questions, each only after a
  quiet moment: a key before it is dropped and starts the moment again, so
  a message typed straight through a question does not answer it. A question
  taller than the window says how much of it is out of view. The status
  line says when a sign request waits for the signer's decision, and
  Ctrl-C cancels the turn and the request. `/balance` shows the payer and `/save`
  writes the conversation to `chats/` in the data directory. A conversation
  that fills a request takes no more messages until `/clear` empties it, in
  `apdeploy chat` too. `ask` stays the
  one-shot form. The conversation engine `apdeploy chat` ran on moved into
  `internal/modelask`, where both share it. See
  [USER_COMMANDS.md](USER_COMMANDS.md#chat).

- **apdeploy uses apshell's data directory, nodes and host keys.** `-d DIR` or
  `APCLIENT_DATA` names the client data directory, as for apshell. apdeploy's
  own SSH key is in its `apdeploy` directory, and its nodes are apshell's
  endpoints, by alias, with the host keys apshell and apdeploy pin for each
  other. There is no `APDEPLOY_DATA`, `-d` no longer names the credential
  directory itself, and `chat` takes no `-client-data`. `apdeploy node` and
  `nodes.yaml` are gone: add a node in apshell with `endpoints create`, and
  `apdeploy enroll` shows and pins a host key neither tool has seen. To keep
  an agent's key, move its `id_ed25519` and `id_ed25519.pub` into
  `$APCLIENT_DATA/apdeploy`, and give each endpoint the name your deployment
  files use.

- **Describe a network in a few lines.** `apdeploy` reads a file ending in
  `.net` that says in one-line statements which accounts to make on a signer
  and what each may send, to whom, whom it may be rekeyed to and what fee it may
  pay. It also says what a cosigner must sign: every payment, with a limit on
  each, or every rekey. `apdeploy` writes the deployment and the policies itself, the same way each
  time, with no model. `apdeploy show` says what the file means and whether an
  account's program, the signer's policy or the cosigner's holds each rule. `apdeploy edit`
  writes the file with you at a prompt, where Tab shows what may come next and
  each line is checked and explained as you give it. `apdeploy
  export` writes the files, to go on from by hand. Recipients and assets may be
  apshell's aliases, sets and asset names, and `apply` offers to save the new
  accounts as aliases. See
  [USER_APDEPLOY.md](USER_APDEPLOY.md#2-describe-a-network).

- **Shorter `apdeploy` commands.** `apdeploy plan`, `apply` and `status` take
  the file, and replace `deployment plan`, `deployment apply` and `deployment
  status`. What `apdeploy status` printed is now `apdeploy nodes`.

- **Endpoints.** An endpoint URL's host must be a DNS name or an IP address:
  a percent-encoded one could hold any text, and people paste commands with the
  URL in them. An alias no longer changes between a cosigner and another role.
  `endpoints discover-cosigners` reports and skips a cosigner that has not
  enrolled this client, instead of stopping.

- **An endpoint may be another signer.** `role: other-signer` in
  `endpoints.yaml`, from `endpoints create` or `import`, is a further signer
  beside the one `signer` endpoint `connect` and `enroll` use by default. Any
  number are allowed. Through MCP, `endpoints create` makes cosigner endpoints
  only, as before.

- **A deployment plan warns of a recovery key that may free nothing.** An
  account rekeyed to a key is governed by that key's policy. When the policy
  of a key on another's rekey-to list refuses to pay an address outside the file
  from the accounts that recover to it, the plan says so (`recovery_key_shut`), naming the accounts
  and the rules. Before, it tried only the rekey to the recovery key. The
  assistant's manual says not to restrict a recovery key unasked.

- **A plugin's text is marked above a transaction review.** Every line of
  what a plugin says about its group, or about a change a provider asks to
  confirm, now starts with `| `, at the prompt, in `ask` and in `chat`. Only
  a label separated it from APlane's own review, so a plugin could print a review of
  its own followed by a copy of that label.

- **`apdeploy chat` builds networks by talking with a model.** It gives
  the model of a model provider plugin, such as ZeroSignal, the tools
  `apdeploy --mcp` serves, over a workspace, in a chat window or with
  `--plain` line by line. The model writes a network file. Before it is applied,
  `apdeploy` itself shows the file whole, what it means and the plan, and goes on
  only at the person's `y`; it asks the same before anything else the model
  would write on a node. The model acts as the agent and never signs; it
  is offered no plugin's commands, and apdeploy runs no plugin but the
  provider. The person agrees first to what leaves the machine, and again
  when the provider's settings or the nodes change. What its turns spend
  is bounded by the provider's own per-ask and daily caps, which the
  consent shows with the payer's balance; `/balance` shows the balance
  again. The conversation is kept in memory; `/save` writes it to the
  workspace, every turn included, those the conversation sent to the model
  keeps nothing of among them, and with `/balance` still works after a
  failure ends the session.
  apdeploy finds the provider in the data directory it shares with apshell,
  so both use one payer, one at a time. See
  [USER_APDEPLOY.md](USER_APDEPLOY.md#8-talking-to-a-model).

- **With several model provider plugins enabled, `ask` uses the first.**
  It used to refuse. apshell and apdeploy both take the first in
  `plugins.yaml` and warn once, naming the ones they pass over.

- **A plugin's state directory is in `APLANE_PLUGIN_STATE_DIR`.** The
  variable was `APSHELL_PLUGIN_STATE_DIR`; apshell is no longer the only
  client-side program that hosts plugins. The directory itself,
  `$APCLIENT_DATA/plugin-state/<name>`, is unchanged, and the old name is
  no longer set: a plugin that reads it must read the new one. The
  bundled ZeroSignal plugin and the haystack example do. apshell's `ask`
  loop moved into its own package, `internal/modelask`, for apdeploy to
  share.

- **`ask` answers a call with bad arguments instead of ending.** A tool
  call whose arguments do not match the tool's schema now runs nothing and
  is answered with an error giving the reason, counting against the ask's
  calls, so the model can call it again; it used to end the ask. A batch
  that repeats an ID, or has arguments that are not one JSON object, still
  ends it.

- **A reply may make any number of tool calls.** The limit of four calls a
  reply is gone, for `ask` and `apdeploy chat`; each turn keeps its limits
  on rounds and calls. A reply that asks for more calls than the turn has
  left runs none of them and is not kept: the host tells the model how many
  it asked for and how many are left, and the turn goes on.

- **A reply cut off at the output limit no longer ends the turn.** A reply
  with `finish_reason` `length` runs none of its calls and is not kept; the
  host tells the model it was cut off and to write less in one reply, and
  the turn goes on within its rounds. It used to end the ask. A reply not
  kept, cut off or asking for too many calls, stays in the conversation as
  a placeholder followed by the host's note, so the roles still alternate;
  two in a row end the turn. A turn the model never replied to, or whose
  replies were all not kept, leaves nothing in the conversation, the
  message that started it included.

- **Hosts count no spend: the provider's caps bound it.** `ask` and
  `apdeploy chat` no longer count what model turns cost, and show no spend
  after a turn. A metered provider's own per-ask and daily caps bound it,
  and consent shows them. A paid turn must still be billed in the payer's
  asset under a verified receipt, its settlement pending or confirmed, or
  the ask ends. The billing a response carries is narrowed to `asset`,
  `decimals`, `receipt` and `settlement`: `reserved`, `operator_charge`,
  `total_debit` and `network_fee` are gone, and a failure carries none.

- **A model provider may report its payer's balance.** `providerStatus`'s
  payer takes an optional `balance`, in base units, which the host only
  shows: one missing, unreadable or malformed is shown as unknown, and
  never holds up consent or a turn, nor asks for consent again when it
  changes. ZeroSignal reports the payer's USDC, read from mainnet at most
  once a minute and again after each turn. `ask` shows it when it asks you
  to allow asks, and `apdeploy chat` at consent and in `/balance`.

- **`zs model` lists the models ZeroSignal nodes serve, and sets one.**
  With no name it lists each model the nodes serve now that answers in
  text, how many nodes serve it, and the context window and output they
  declare, marking the one set; it says how many answer only in other
  forms, such as images, which an ask cannot use. It lists at most 30, and
  `zs model --find <text>` those whose names contain text.
  `zs model <name>` changes the model through the same confirmation as
  `zs cap`, and asks consent again; it takes only a model a node serves
  now that answers in text, unless `--any` is given, and never a name no
  setting could hold. Each turn now asks for up to 8192 tokens
  of output, from 2048. Both read the nodes with one run of the SDK's node
  discovery, which reads the escrow's operators from mainnet algod and
  probes each node through a relay, bounded to 30 seconds; they open no
  client, so nothing refunds or refreshes behind them.

- **ZeroSignal confirms a turn's settle from what it paid out.** The plugin
  used to read the ticket's box during the turn for the protocol fee rates
  fixed at its open, and missed them when content came before the open
  landed and the receipt after the settle had: the ticket then stayed at
  its ceiling in the plugin's ledger, filling the daily cap with spend that
  never happened. It now reads the settle's inner transactions once it is
  confirmed, and the debit is the ticket's ceiling less the USDC refunded
  to the payer, whenever the open and the settle landed. A settle that
  pays out confirms whether or not it was atomic; one that only recorded
  its half stays pending.

- **`zs status` says frozen USDC cannot be spent,** and `zs recover` on a
  payer `zs withdraw all` closed no longer asks for its pool to be funded.
  `zs status` on such a payer says its account is closed, not what minimum
  balance it would hold, and that its tickets are kept in the ledger until
  their rounds pass, not at their ceiling until settled.

- **apagent is now apdeploy.** The binary and its command are renamed, and
  so are what carry its name: the default enrollment label
  `apdeploy-<hostname>`, the MCP server's name, the guides
  [USER_APDEPLOY.md](USER_APDEPLOY.md) and
  [USER_APDEPLOY_MCP_MANUAL.md](USER_APDEPLOY_MCP_MANUAL.md), and the hash
  domain of a change's request ID, so the same change gets a new ID. Nothing
  else changes: the agent role, `enroll-agent`, the `agent:` principal,
  `agent_changes` and the node's routes keep their names, and the admin
  protocol stays at v18. Entries below name the tool as it was then.

- **apadmin has batch commands for its settings and its lock.** `apadmin
  settings show` prints the settings `set` takes, then the node's role,
  passphrase method, endpoint, SSH host key, connected clients, signer port
  and TEAL compile network, and names any setting in effect but not saved.
  The host key line, `ssh_host_key`, is in the form apagent and apshell show
  a client asked to trust the node; the Settings screen's row is now named
  `SSH host key`. `apadmin settings set SETTING VALUE` changes one setting as
  the screen does, through a login that owns the signer, and warns when that
  login had to unlock a locked signer, which locks again on exit unless
  `lock_on_disconnect` is false. `agent_changes direct` and
  `user_auto_approve true` are shown on the terminal first, `direct` with the
  screen's whole confirmation, and sent only if the answer typed there is yes;
  stdin cannot answer. The Settings screen now asks too before it turns User
  Auto-Approve on, in the same words; turning it off is immediate. `apadmin lock` locks the signer
  from an `auth_only` session, which may now send `lock_identity`, so it
  neither unlocks a locked signer first nor displaces the apadmin that owns
  it; while another apadmin is logging in it waits up to 30 seconds for the
  login slot, which now turns a connection away with code `login_busy`.
  apadmin's batch prompts read a line of stdin a byte at a time, and the
  secrets among them go into a buffer they zero, no longer through a string
  or a read-ahead buffer.

- **apagent reads a node from the command line.** `apagent keys`, `keytypes`
  and `references NODE`, `apagent change list NODE [--cursor C]`, and
  `apagent policy context NODE` and `policy template NODE | --role ROLE` give
  what the MCP tools `list_keys`, `list_keytypes`, `list_references`,
  `list_changes`, `policy_context` and `policy_template` give, from the same
  code: a table or text by default, the tool's result with `--json`.
  `policy template --role` reads no node and needs no credential directory.
  `apagent enroll`'s help now says what it does: the node queues the request
  and answers `pending` at once.
- **apshell scripts can trust a host key they are given.**
  `apshell -script FILE -trust-host-key SHA256:...` (repeatable) trusts and
  pins a host key it has not seen only when its fingerprint is one given; any
  other is refused as before, and a script's error says to get the
  fingerprint from the node's operator and pass it with the flag. There is no
  trust on first use in a script. A listed key is accepted for any host the
  script contacts. The flag is a usage error with `-mcp`, `-e` or `-js`.
- **`endpoints create` takes a signer.** It now needs `--role signer|cosigner`,
  and writes the same profile as `endpoints import` from the URL alone, so a
  client adds its signer without an exported envelope:
  `endpoints create --alias vault --role signer --endpoint ssh://host:port`.
  Scripts that ran `endpoints create` for a cosigner add `--role cosigner`.
  Through MCP, `endpoints create --role signer` is refused: a signer endpoint
  still comes only from `endpoints import`.
- **`endpoints add` no longer says to wait.** Its enrollment request returns at
  once; it no longer says "Leave this shell open", and it gives the
  `endpoints add` command to run again once the cosigner's operator approves.
- **`apadmin inspect` lists recipients.** A bounded account's inspection lists
  the first 8 addresses of its recipient list under the count, each with the
  label of the key the node holds there on its own row, and keeps the whole
  list's digest, as
  apagent's handoff lists them. The admin message gains `recipient_list[]`.
- **Fewer policy warnings on ALGO-only documents.** The advisory
  `policy_overlap:transaction_types:route_unreachable` now names a route only
  when every type it could match is rejected (a clawback route matches only
  `axfer`), or when it names an asset that only a rejected type moves: ALGO
  when `pay` is rejected, an ASA when `axfer` is, an asset set counting only on
  the route's networks. A document that rejects `axfer` to keep to ALGO gets
  no warning for its `*` routes.
- **A plan names each placeholder once.** The `placeholders` line of
  `apagent deployment plan` lists each key once, sorted, however many
  documents name it.
- **New bounded accounts take key registrations by default.** apadmin's four
  presets (Allowlist, Guarded Allowlist, Locked Allowlist and Corridor) now
  take `pay`, `axfer`, `asset_opt_in` and `keyreg`, and Custom bounds starts
  its transfer kinds with all four, so a bounded account made from them is `bounded3`,
  with no fee limit unless you set one, as an ordinary account has none. The
  review's Transfers row reads, for example, "pay, axfer, opt-in, keyreg; no
  fee limit". To make a `bounded2` account, with its per-transaction fee limit,
  take `keyreg` out in Custom bounds or leave it out of a boundary file or the
  `spend_effects` parameter: that account is the same, byte for byte, as
  before. The Corridor profile is now
  [Corridor v2](ARCH_COSIGNED.md#corridor-v2), on `bounded3`; a Corridor v1
  account keeps signing as it did. Existing accounts, their programs and
  fingerprints are unchanged.
- **A `bounded3` account can have a cosigner.** Its key registrations take the
  spend path, so a cosigner required on spends signs each one, and one with
  `cosigner_scope=rekey_only` is never asked. apshell's cosigned flow, and the
  Go, TypeScript and Python SDKs, hold a planned fee to the ceiling for its
  type: `keyreg_max_fee` for a key registration, `max_fee` for any other, and
  no check where the account has none. A `bounded2` account without `max_fee`,
  or with `keyreg_max_fee`, now fails closed. The signer cache's schema is 8,
  so clients rebuild it from `/keys` on first use. In the Go SDK,
  `HostBoundsInfo.MaxFee` is a `*uint64` and `KeyregMaxFee` is new; TypeScript
  and Python read an absent ceiling as `undefined` and `None`, never 0. Every
  shipped cosigner policy rejects a key registration; to let one through, give
  the cosigner key a per-key document, as
  [USER_POLICY.md](USER_POLICY.md#key-registrations-from-a-bounded-account)
  describes.
- **Bounded accounts can register participation keys (`bounded3`).** A plain
  host's bounds take a fourth spend effect, `keyreg`, which makes the account a
  `bounded3` one: it can go online, rotate its participation keys and go
  offline, and a registration that gives up participation for good is always
  refused. Both of its fee limits are optional and have no default: `max_fee`
  caps every transaction but a key registration, and the new
  `keyreg_max_fee` caps a key registration. Set them in a boundary file, in
  apadmin's custom bounds, or as creation parameters. apadmin warns when
  `keyreg_max_fee` can't cover an incentive-eligible registration. `bounded2` accounts, programs and digests are unchanged,
  but each plain host's grammar fingerprint changes with the new shapes, so a
  generation prepared before the upgrade must be prepared again. On the wire,
  `/keys` and the admin protocol's `bounds` gain `keyreg_max_fee`, and leave
  out `max_fee` on a `bounded3` account without one; a `bounded2` account always
  has it. See [ARCH_BOUNDED_DSA.md](ARCH_BOUNDED_DSA.md#the-bounded3-contract).
- **A policy change's review shows what a new route allows.** `apadmin changes
  show`, the Changes screen and `apadmin policy apply` list a route added or
  removed with its networks, sources, assets, destinations and limits, and a
  set added or removed with its members, where they showed only the route's
  id, and a route term that names a set shows its members. A line is marked
  `tightened` only where the change allows no more: removing or narrowing a
  route that capped or refused what it matched, or changing whether a route
  is a clawback route, is now `loosened`, as are such lines in earlier
  documents' diffs that were marked `tightened`. The digest an approval names
  is as before.
- **`apagent policy check|explain|try`** do on the command line what the tools
  `check_policy`, `explain_policy` and `try_policy` do: read a policy file of a
  deployment offline, each `@node.label` standing for its key, which
  `appolicy` cannot. They need no credential directory and read no node.
- **`deployment status` after an account leaves.** `rekey_from_other_address`
  says to take the account's rekey out of the file if it left on purpose, and
  the new warning `still_payable` names the other keys' programs and the
  policies that can still pay it, by its reference or its address. The
  `Fund` step for such an account says not to fund it if it left. The
  `Spender` step lists the `apadmin endpoint export`, `endpoints import`,
  `enroll` and `endpoints add` commands for each node, one apshell for each
  12 cosigners.
- **A guide to apagent by hand.** [USER_APAGENT.md](USER_APDEPLOY.md) sets up
  `apagent` and the nodes, and walks through two networks, each run on
  LocalNet: a cosigned treasury, and three accounts that pay only each other
  and leave only by a rekey their cosigner allows. It says what to do with the
  deployment file after an account has left.
- **A policy try refuses the zero address as a rekey, close or clawback
  address**, which Algorand reads as none: `appolicy try`, saved cases run by
  `appolicy test`, apadmin's policy editor and apagent's `try_policy` all
  refuse it and name the field.
- **Breaking: recovering a rotating account's stage is the operator's alone.**
  apshell's `rotate recover`, the route `POST /admin/rotating/recover` and a
  client's `keys.recover` action are gone. The operator runs
  `apadmin rotate recover` on the signer's machine, with the same options,
  limits and audit entry. The signer still searches on its own, and `/status`
  and `rotate status` still show how that stands. `rotating_stage_unproven` and
  the note on an account the signer cannot place now name the operator's
  commands. A spender on another machine whose account the signer cannot place
  waits for the operator.
- **Breaking: a client deletes only the keys it created over the same
  connection.** apshell's `delete`, `deleteKey()` in scripts and the SDKs'
  delete now work only on a key generated over the SSH connection that asks,
  and only while the key has no policy or source tokens of its own. Anything
  else is refused with 403 and the new code `key_delete_refused`, and the
  operator deletes it, with `apadmin key delete` or in the TUI, which are
  unrestricted as before. The signer keeps a connection's keys in memory and
  forgets them with it, so:
  - delete a temporary key before disconnecting, reconnecting or exiting;
  - `generate` and `delete` in two `apshell -script` runs no longer combine: put
    both in one script;
  - a client that stays connected for weeks can delete what it created in those
    weeks;
  - a generic LogicSig such as an HTLC has an address that follows from its
    parameters, so its connection can delete it only while its file is the one
    that connection wrote. Once it is made again or restored, or the store's
    passphrase changes, only the operator can.

  Deleting still moves no funds and checks nothing on chain, and apshell's
  prompt now says the first. Close the account out before you delete; no command
  takes a key back out of the deleted archive.
- **The last part of the deleted archive is the operator's.** A client's
  deletion that would leave fewer than 64 entries or 16 MiB is refused with 409
  and the new code `deleted_archive_full`, where a full archive used to answer
  500, so clients deleting temporary keys can no longer stop the operator from
  deleting a key. `/health`, `/status` and `apadmin archive list` warn before
  the first such refusal, instead of at the last entry; `apadmin archive prune` makes
  room.
- **`apagent`, a new client, builds signer and cosigner networks from empty
  nodes.** A person runs it from the command line, or an assistant through its
  MCP tools. It reaches a node over SSH alone, with a key of its own that the
  node's operator enrolls in the agent role: it is never an admin, sees no
  private key, and signs and sends nothing. Like the agent role, it is
  experimental.
  - **Setting it up:** `apagent init` makes its credential directory (`-d DIR`
    or `APAGENT_DATA`, no default) and SSH key. `apagent node add NAME URL`
    adds a node once its host key is compared and approved, the only way one is
    trusted; `node remove` forgets both. `apagent enroll NAME` asks the node to
    enroll the key, and its operator approves that in `apadmin`. `apagent
    status` says whether each node is ready.
  - **A deployment is one file** (`aplane.deployment.v1`): the nodes, the keys on
    them with their parameters and policy files, the cosigner references, the
    assets to add to a node's ASA set, and the accounts to rekey. A key is
    named `@node.label` wherever an address or a witness belongs, before it
    exists.
  - **`deployment plan FILE`** compares the file with every node and lists what
    is in place, what would be written, what waits, and what is blocked or in
    conflict, each with a stable code. It writes nothing.
  - **`deployment apply FILE`** generates the missing keys and files references,
    assets and policies as changes, in order. Under `agent_changes: review` the
    nodes' operators approve them and apply is run again; under `direct` one
    run does it. apagent keeps no state, so a run after any failure goes on
    from what the nodes hold, and nothing is written while something is in
    conflict. A plan warns of a key whose policy refuses the rekey its own
    program keeps for recovery, and of a document it files again that an
    operator rejected, with their reason.
  - **`deployment status FILE`** says whether the deployment is `converged`,
    `pending`, `blocked` or in `conflict`, shows what each node holds for its
    operator to compare, and lists what is left to people, with the `apshell`
    commands for each rekey. apagent never rekeys an account: it reads who
    authorizes it from the node's algod. `--write-resolved` writes the file
    with every key pinned, once it is converged.
  - **`change withdraw NODE ID`** ends a pending change of the agent's own.
  - **`apagent --mcp --workspace DIR`** gives an assistant 21 tools over MCP on
    stdin and stdout: the node's public state, the deployment commands, with
    the results `--json` prints, single changes and keys, offline policy
    checks, and reading and writing the deployment files in `DIR`, a directory
    of its own: one that is, holds or is inside a signer's or a client's data
    directory is refused, and `write_files` takes deployment, boundary and
    policy files only. `try_policy` also tries a network that is not built in,
    when the document or the deployment file names it, or the document names
    no network but `*`, as if the node maps it, and says so. `reference` is the manual the assistant
    reads ([USER_AGENT_MANUAL.md](USER_APDEPLOY_MCP_MANUAL.md)), with an example of
    accounts that can pay only each other. No tool makes the key,
    adds or removes a node, trusts a host key or enrolls, and none waits for
    an operator. What an assistant writes to a node in `direct` mode takes
    effect with nobody's review. Before funding or rekeying an account, a person
    runs `apagent deployment status FILE` in their own terminal and follows that,
    not the assistant's copy.
  - **It ships in the release archives** for Linux and macOS, the full and the
    client-only ones, and is installed beside `apshell`; upgrading an install
    adds it. There is none for Windows, whose client-only archive still holds
    `apshell` alone.
- **`appolicy try` says when it assumed the network.** Without `--network` it
  still tries the transaction on testnet, and `assumes` (`assumed:` in the text)
  now lists that.
- **A read-only view of what an agent built.** `v` on apadmin's key list, and
  `apadmin inspect`, show what the node serves and enforces now for the keys
  one agent made, or for the keys listed or named: each key's contract, with
  the count and digest of the recipient list its program enforces, its
  cosigner's whole Witness Key ID and the library names holding it, and the
  digest of the policy that governs it, its own or the node default, with the
  node's role, generation and `agent_changes` mode. Everything shown is of one
  state: a long inspection begins again if the node changes while it is read.
  It claims nothing the node does not record (who wrote a policy or imported a
  reference) and does not read the chain. `apadmin inspect` exits with 1 when
  the node does not serve a key named or has no trace of the agent. New admin
  messages: `list_deployment_agents` and `inspect_deployment`, and the code
  `inspection_moved`.
- **The recipients shown are those of the list the program enforces.** A
  template can keep its recipient list under any parameter name. The review of
  a new account and `/keys` went by the name `recipients`, so for a template
  that keeps its list elsewhere and has a parameter of that name for something
  else they showed the wrong addresses. Both now follow the parameter the
  template names, and apadmin's Key Details shows that list first and says so
  above the parameters. Where it can't be told, because the template is not
  registered as it was when the account was made, apadmin says so and `/keys`
  leaves the list out. `apshell generate`'s summary and the deployment planner
  no longer take a template's own parameter named `rekey_to` or the like for
  the account's setting. Admin protocol v18: a host account's `bounds` and
  `key_details` carry `recipients_parameter`, and where a recipient list is
  enforced without it the list is unknown.

- **An enrollment approval is bound to the label the operator was shown.** A
  key that asks to be enrolled again replaces its waiting request's label,
  so a label could change between the operator's listing and their approval,
  which enrolled the key under one they never saw. The label carries no
  authority and the fingerprint was already bound, but the operator
  recognises who is asking by it. Admin protocol v17: `approve_enrollment`
  carries `shown_label`, required for a request that has a label.
  - An approval of a client or an agent is refused with the new code
    `enrollment_label_changed`, and the request left waiting, unless
    `shown_label` is the label the request carries as the key is enrolled,
    also when `label` replaces it. The result's `waiting` carries the
    request's label, address and time now. Rejecting names no label.
  - apadmin's popup for a client comes back with the label and address the
    request has now, and an agent's confirmation stays open with the new
    label; each says why, shows the label whole, and waits a second before
    it takes an approval. `apapprover` shows the request again under a new
    code.
  - On the Enrolled Clients screen `a` on a client's request opens that
    popup; it used to approve at once. An agent's still opens its
    confirmation.
  - `apadmin clients approve` takes `--shown-label`, which a request that
    has a label now needs; `clients list` prints the argument to add, quoted
    for the shell, and a refusal prints the label and origin now with the
    argument for them.

- **A policy's own text can't pass for Explain's.** Explain, in apadmin,
  apagent and appolicy, printed descriptions, external checks' JSON Pointers
  and assets' unit names as written, so a line break in one added a line that
  read as Explain's own, such as a false fee cap. Agents write policy
  documents, and Explain is where an operator checks what one means. Every
  line now escapes non-printing characters; a description is labelled and
  quoted in ASCII, as a change review quotes it; and a pointer or a check's
  request that is not one word is quoted. What the signer enforces is
  unchanged.

- **`agent_changes: direct` applies an agent's changes at once.** Under
  `direct`, `POST /changes` checks a change as an approval does and applies
  it in the same request, the agent recorded as the one who decided it. An
  asset is read once, by the filing, not again as an approval reads it.
  Admin protocol v16, additions only.
  - **Answers:** `201` with the change `applied` (with `generation_id`,
    none for a reference), `failed` (with `reason`; a refusal after the
    change was filed, before any commit, ends it failed, as no review
    follows), or `applying` while its outcome is read (an uncertain commit
    or import, or an outcome the queue could not record): poll
    `GET /changes/{id}`. A repeated `request_id` returns the receipt. An
    application the queue may not hold durably, with no outcome recorded,
    answers `503 unavailable`; retry with the same `request_id`. A change
    left `applying` is resolved by the next filing hold (a retry or any new
    filing, under either mode), the next approval or the next unlock;
    `GET /changes` and `GET /changes/{id}` only read.
  - **The mode** is read under the store mutation lock, which every
    `agent_changes` update takes, in the hold that admits the agent and
    files the change. An asset filing reads it again after its network
    read; a mode that changed between the two, either way, is refused with
    the new agent code `agent_changes_changed` (`409`), nothing filed.
    Changes filed under `review` stay pending after a switch to `direct`.
  - **Budget:** each policy or asset change applied this way mints a
    generation that copies the node's store, and generations are pruned
    only offline, so each agent may file at most 60 an hour (`429
    rate_limited`, saying so; admin code `direct_change_limit`). Every such
    change the queue files is counted, a failed one included; a filing
    that files nothing (a conflict, or a publish that fails outright) is
    refunded. The count is held in the daemon's memory, in a fixed hour per
    agent from its first charge, and a restart resets it. Each filing also
    counts against the change-write budget of 30 a minute. Reference
    changes mint no generation and are not charged.
  - **Codes a direct filing reaches** now have HTTP mappings:
    `reference_name_held`, `import_failed` and `audit_unavailable` answer
    `503 unavailable`. A daemon that could not open its audit log at
    startup refuses every direct filing so until the operator repairs the
    log and restarts the daemon; a retry alone does not clear it.
  - **Deciders:** a direct change is filed marked `direct` in the queue
    (`pending_changes.json`'s `direct`), and both `decided_by` and the
    audit's mode are read from that mark. Change summaries carry
    `decided_by: agent` for such a change; apadmin's Changes pane and
    `apadmin changes list` print "decided by its agent (direct)". Change
    audit entries of a decided change name the decider
    (`approver_principal`, the agent's own principal under `direct`) and
    the mode (`agent_changes`). A direct change has no `CHANGE_FILED`: its
    entries are `CHANGE_APPLY_INTENT` and then its outcome, or
    `CHANGE_APPLY_FAILED` alone when it is refused before the intent; an
    outcome the queue could not record is entered once a later filing,
    approval or unlock records it. A direct change that failed, or that
    stays `applying`, is also warned in the daemon log with its code and
    cause, and with the receipt's failure when the queue could not record
    it.
  - **While `agent_changes` is not saved** (a switch to `review` whose
    save failed, reported unsaved; `direct` is published only once saved),
    the node acts only on the mode a restart keeps: an agent's enrollment
    approval, and a restore or rollback that gives keys to enrolled
    agents, are refused with the new admin code `agent_changes_unsaved`
    until the operator sets the mode again to save it. A restore or
    rollback checks its delegation digest first, and is refused so once
    the digest matches. A request's listing, the restore preview and a
    rollback's refusal carry `agent_changes_unsaved`; apadmin's enrollment
    popup marks the mode "(not saved)", its confirmation and the Backups
    page's restore and rollback confirmations say "not saved; save it in
    Settings first" as a warning, and `apadmin clients list` and
    `apadmin restore preview` (and a refused rollback) print a line saying
    the signer refuses until it is saved. In recovery, where apadmin opens
    no Settings, the refusal and the confirmations say to restart the
    daemon, which starts under the saved mode, or for a restore to leave
    the agents' keys out. Clients' approvals, and restores that give
    agents nothing, are unaffected.
  - **Formal models:** `change_queue.tla` gains the direct path
    (`CQ11_DirectOnlyUnderDirectMode`, with three negative controls on the
    mode's reads and its lock; `CQ12_DirectChangesNeverWaitForReview`,
    `CQ13_ReservedOnlyWhileUnlocked` and `CQ14_ReservedOnItsBase`, with
    the negative controls `change_queue_negative_directrelease.cfg` and
    `change_queue_negative_admitlocked.cfg`) and the direct
    configurations, `change_queue_direct_gen2.cfg` among them;
    `recovery_binding.tla` gains `RB7_AgentsGivenOnlyUnderSavedMode`, over
    enrollment approvals and restores, with the negative controls
    `recovery_binding_negative_unsaved.cfg` and
    `recovery_binding_negative_restoreunsaved.cfg`.

- **Generation refuses a parameter it would drop.** A key type takes only
  the creation parameters it declares, and any other is now refused as
  invalid input (400 `bad_request` over HTTP) by preparation, generation and
  mnemonic import alike, rather than dropped and echoed back in the reply.
  - `native.ed25519`, `native.falcon1024` and the witness key types take
    none: `generate native.ed25519 network=testnet` is refused, naming the
    parameter. A rotating key type takes only `network`; a LogicSig key type
    those its provider declares, as before.
  - Every key generator now checks its parameters
    (`keygen.Generator.CheckParams`; native and witness generators embed
    `keygen.NoParams`), and preparation runs the same check generation does.
  - An import with a parameter is refused before its recovery phrase is
    decoded, so a wrong phrase beside one is answered with the parameter's
    refusal.
  - An unknown parameter's name is quoted and escaped in the refusal, and of
    several the first in name order is reported.

- **A composed template can't declare `rekey_to_root`.** Key generation sets
  that parameter itself, the root of a rekey-to list, and takes the name out
  of a request before it renders the program. A template declaring it as
  required installed and then failed every generation with "key generation
  failed"; one declaring it optional, with a default, generated accounts
  whose program held the default instead of the requested value. Install now
  refuses both (`composeddsa.GeneratedParameterError`), whatever the
  template's schema or mode. A template already in a store still loads.

- **Agents read who authorizes an account.** `POST /accounts/authorizers`,
  for agents only (`policy.view`, which clients do not hold), reads accounts'
  authorizers through the node's own algod, so apagent can check that a
  deployment's declared rekeys happened. It writes nothing.
  - The request names a `network`, a `key` the agent generated, which admits
    the agent as it does for a key's policy read (404 `not_found` for a key
    the node does not hold, 403 `forbidden` for a client's, another agent's
    or one that records no generator), and 1 to 16 distinct Algorand
    `accounts`. The key does not scope the accounts: an agent may read any
    account's authorizer, which is public chain data. Any other `accounts`,
    a missing `network` or `key`, or a network the node does not map is 400
    `bad_request`.
  - The policy reads' 403 message for a key the agent did not generate is
    now "an agent may name only keys it generated", the authorizer read's
    too; the code is still `forbidden`.
  - The answer has `network`, `genesis_hash`, `round` (the earliest read),
    `accounts[]` with each read account's `address` and `authorizer` (its
    auth address, or the account itself when it has none), and `unread[]`,
    the accounts whose own read failed. It carries no balance. The read
    lasts at most 15 seconds; when no account is read, the answer is 503
    `unavailable` with a fixed message, as for asset lookups.
  - Asset lookups' budget of 20 a minute per principal is now the chain-read
    budget: an asset lookup counts one, an authorizer read one for each
    account. An authorizer read counts once it passes its checks, the
    network's mapping and the key's included, so an unmapped network counts
    nothing. A read the budget has no room for is 429 `rate_limited` and
    counts nothing. The `rate_limited` message names chain reads.
  - Its fixtures are in `test/contracts/agentapi/`; the SDK contract is
    unchanged. `internal/signerclient` adds `AccountAuthorizers`.

- **Every agent's enrollment approval is bound to the `agent_changes`
  mode, a no-key agent included.** Approving an agent enrolls it under the
  node's mode, which decides whether its changes wait for the operator's
  review. An approval that gave no key took no digest, so a switch to
  `direct` after the operator saw an agent's request under `review` let the
  agent's changes apply without review, unconfirmed. Admin protocol v16:
  `approve_enrollment`'s `delegation_digest` is now required for every
  agent, and an agent's listing always carries one.
  - An agent's request, in `pending_enrollments_list` and
    `client_enrollment_request`, carries `agent_changes` and
    `delegation_digest` whether or not any key records the agent; with none
    the digest (`adminproto.ModeAndKeysDigest`) is over the mode and an
    empty key list, `"delegations":[]`, in the `aplane.delegation.v1`
    encoding. A client's request carries neither.
  - The approval of an agent that no key records refuses a missing digest,
    or one taken under the other mode, with
    `enrollment_delegation_mismatch`, reporting the mode and the digest to
    send back. The check runs under the store mutation lock, which every
    `agent_changes` update takes, so no switch lands between it and the
    publish. A client's approval is unchanged and still refuses a digest.
  - apadmin's TUI confirmation shows the mode on the role row with what it
    does with the agent's changes: "Role: agent, changes held for your
    review (agent_changes review)", or under `direct` "changes applied
    without your review", drawn as a warning. It still fits 80x24 under the
    tallest status bar with a label, a refusal and a key. The enrollment
    popup's row shows the mode beside the key count, "no aplane key"
    included. `apadmin clients list` prints the mode and its effect, and
    the digest to approve with, for every agent, and `clients approve
    --role agent` needs `--delegation-digest` for one given no key too.
  - An agent's `CLIENT_ENROLLED` audit record carries the new field
    `agent_changes`: the mode the approval's digest confirmed and the
    agent was enrolled under, with or without keys. A client's carries
    none.
  - `recovery_binding.tla` models the no-key approval's digest
    (`NoKeyApprovalBindsMode`); its negative control,
    `recovery_binding_negative_nokey.cfg`, the code before this change,
    violates `RB6_EnrollmentGivesOnlyWhatWasConfirmed`.

- **Agents compare a key they hold with a generation request.**
  `POST /admin/generate/compare`, for agents only (the new action
  `keys.compare`, which the product admin's allowlist also holds and
  clients do not), takes `/admin/generate`'s request and the `address` of a
  key the agent generated, so apagent can tell whether the key it holds
  under a deployment's label is the one the deployment would create. It
  creates nothing.
  - `address` names the key as the node does, in canonical form: an
    Algorand address on a signer, a Witness Key ID on a cosigner. Any other
    value is 400 `bad_request`. A key the node does not hold is 404
    `not_found`; a client's, another agent's, or one that records no
    generator is 403 `forbidden`, as for the policy reads.
  - The key is read from the store under the mutation lock, never from the
    key index the signer serves, which a reload that failed after a key
    change leaves behind the store. A keys directory with an entry that
    does not read, a damaged key file or a file that is no aplane key, is
    refused with 500 `internal`, as an agent's enrollment approval refuses
    it: what the store records is not known.
  - The request is prepared as `/admin/generate/prepare` prepares it, with
    every check generation makes before it builds the key, so a request
    generation would refuse is refused rather than compared, unless only
    building the key (rendering and compiling its program, writing its
    file) finds the fault. The compared key's own label passes the label
    check; any other held label is still 409 `label_in_use`.
  - The answer is `result`, `match`, `differs` or `unverifiable`, and
    `differences`, the facts behind it: `key_type` (when it differs nothing
    else is compared), `definition` (the definition fingerprint the key
    records; a key type with none, native, rotating or the plain host's
    plain program, has nothing to compare) and `parameter` with its `name`,
    each normalized creation parameter either side has, less the
    `rekey_to_root` that generation derives for a host with a rekey-to
    list. A fact that differs outranks one that can't be established, and
    a fact that can't be established is never a match: against a key that
    records no definition fingerprint while the request would record one,
    the answer is `unverifiable`. A rotating request always is: the network
    it must name is kept only in the key's encrypted payload. A native or
    witness request with a parameter is refused, as its generation is.
  - The answer names facts, never the key's values, but it tells the agent
    whether each value its own key records equals the request's, those
    `/keys` does not list and a rekey-to list's entries, as one list,
    included. Any other key is refused before the request is prepared.
  - `/admin/generate/prepare` now refuses, as generation does, a key type
    with neither a LogicSig provider nor a generator, and checks a rotating
    key type's network: a request generation would refuse, one with no
    network or an unknown one, is refused there too.
  - Its fixtures are in `test/contracts/agentapi/`; the SDK contract is
    unchanged. `internal/signerclient` adds `CompareGeneration`.

- **apadmin says what switching `agent_changes` to `direct` delegates, and
  change summaries name who decided.** The admin protocol stays at v15,
  additions only.
  - The Settings panel's confirmation of the switch to `direct` now says
    what it delegates: every agent enrolled now or later; the node default,
    which governs every key without its own policy, other agents', restored
    and future keys included; assets added to the ASA set; cosigner
    references imported; and that an agent can remove a policy check, or
    add an external lookup that sends transaction facts to a server it
    names, while a source token goes only where the operator set it for.
    Its lists of the enrolled agents and of the keys following the node
    default show as many as the window leaves room for, at least one of
    each with the rest counted. At 80x24 under a status bar of one row the
    effects, the buttons and at least one of each list fit without
    scrolling; under a taller status bar the popup scrolls, as before, and
    each opening starts at its title and effects.
  - A change summary, in `changes_list`, `change_review`,
    `approve_change_result` and `reject_change_result`, carries `decided_by`
    once the change was approved or rejected: `operator`. The node derives
    it when it reads the queue, so the queue file is unchanged. The Changes
    pane's details show it on the row of when the change ended ("Ended:
    <time>, decided by the operator"), and `apadmin changes list` and
    `show` print it.

- **An agent's enrollment approval is bound to the keys it gives.**
  Approving an agent gives it management of every aplane key on the node
  that records it as the generator (`generated_by` `agent:<fingerprint>`):
  a re-enrolled agent's own keys, and any restored while its request
  waited. The operator now confirms them. Admin protocol v15, additions
  only.
  - An agent's request, in `pending_enrollments_list` and
    `client_enrollment_request`, lists those keys in `delegated[]` (selector,
    key type and label, at most 64, with `delegated_omitted` counting the
    rest), the node's `agent_changes` mode, and `delegation_digest` over
    both, read from the published key index while the signer is unlocked.
  - `approve_enrollment` takes an optional `delegation_digest`. Under the
    store mutation lock, before it ends the agent's earlier changes or
    enrolls it, the signer reads the generation the store root selects and
    refuses a missing or different digest with the new code
    `enrollment_delegation_mismatch`, reporting the keys, the mode and the
    digest to send back. Every agent's approval takes a digest, one given no
    key included (over the mode and no key, as the entry above describes); a
    client's takes none. While the published key index, from which the
    agent's management of the keys is read, lists other keys than the store
    (a reload that failed after a key change), the approval is refused with
    the new code `key_index_stale` until a reload catches up. The request
    and its role are checked first, in the queue the signer stands committed
    to (after a queue write that failed and left the file unreadable, the
    queue that write intended, which `list_pending_enrollments` now lists
    too), so an approval with no waiting request, or for another role, is
    `invalid_request` whatever else is wrong. An agent's approval is refused
    with `signer_locked` while the signer is locked and `recovery_blocked`
    in recovery; a client's is unchanged. `approve_enrollment_result` lists
    the keys, and the agent's `CLIENT_ENROLLED` record names them in
    `delegated_keys`.
  - The digest is shared with restore and rollback as
    `adminproto.DelegationDigest`, version `aplane.delegation.v1` (it was
    `aplane.restore-delegation.v1`), so a restore digest taken before this
    release no longer matches.
  - apadmin's TUI confirms every agent approval on its own screen, from the
    popup's APPROVE and from `a` in the Clients pane: the full fingerprint,
    the role and the keys it gives, with Cancel focused, armed as the popups
    are (a key that confirms waits a second after what it shows came into
    view); a refusal for what it gives shows what it gives now, to confirm
    again. It sits over the screen it was opened from as the popups do:
    results that arrive meanwhile update that screen, and closing it shows
    them. One confirmation is open at a time: other requests, signing ones
    included, wait behind it; once its approval is sent, Esc leaves it and
    the reply is reported wherever the operator is. Every enrollment answer
    is settled only by the reply, the untyped error or the failed send that
    names its request ID, and is then reported. `apadmin clients list` prints the keys and the digest under an
    agent's request in place of its generated count, and
    `apadmin clients approve` takes `--delegation-digest`; a refusal prints
    the digest to add. Every key label shown is escaped.
  - `recovery_binding.tla` checks this as RB6, with a negative control that
    skips the digest check.

- **Agents propose cosigner references.** `POST /changes` takes kind
  `reference`, on a signer node only; a cosigner node answers 403.
  - **What it carries:** a `name` and the cosigner's public witness
    document (`aplane.witness-key-public.v1`), as `apadmin cosigner import`
    takes it. The name must already be in canonical reference form, at
    most 64 characters.
  - **Filing refusals:**
    - The same key already under the name, or under another name, is
      `409 no_change`. An agent names a cosigner it already has by its
      Witness Key ID.
    - Anything else under the name is `409` with the new code
      `reference_in_use`.
  - **Staleness:** a reference change goes stale only against its own name
    or Witness Key ID. It mints no generation, and stales no policy or
    asset change, nor they it.
  - **Approval** needs `cosigners.manage` as well as `policy.update`,
    decided under the store mutation lock on the record it applies.
    Rejection needs `policy.update` only.
    - The approval syncs the reference directory and reads the library
      afresh. It reserves the change and writes a durable audit intent,
      imports the reference, then reads the outcome back from the name's
      file.
    - An outcome that can't be read leaves the change `applying` with the
      new code `reference_import_uncertain`. The next approval, reference
      import or removal, unlock or restart resolves it.
  - **The name is held** while its change is `applying`, or while the queue
    holds a change for it and is not yet durable. The operator's import and
    removal of that name are refused with the new code
    `reference_name_held`.
  - **Durability:** loading the queue at startup syncs its directory before
    the queue counts as durable. `apadmin cosigner remove` is durable, and
    every reference import syncs its parent directory.
  - **Review:** shows the reference's name, key type and Witness Key ID.
    The node's other references (`name_key_id`, `same_key_names`) are shown
    only to a session holding `cosigners.view`.
  - `change_queue.tla` adds the reference kind, a process restart, CQ9
    (reference receipts agree with the file) and CQ10 (an approved asset
    stales every pending policy change), with negative controls.

- **Agents propose assets for the ASA set.** `POST /changes` takes kind
  `asset`: a `network` and an `asset_id`, and nothing the agent observed.
  - **Filing:** the node reads the asset from its own algod, outside the
    store mutation lock, and files what it read. The change's content
    digest covers the observation.
    - **Refusals:** an asset already in the set is `409 asset_in_set`.
      One the algod lacks is `404 not_found`. A network remapped while the
      asset was being read is `409 policy_snapshot_changed`.
    - **Limits:** an agent proposes a given asset once at a time
      (`409 change_conflict`), and an asset filing counts against both
      the filing and the asset-lookup budgets.
  - **Approval:** the node reads the asset again first.
    - A field that changed, or a destroyed asset, ends the change `stale`
      and names what moved.
    - A failed read refuses the approval with `lookup_failed` and leaves
      the change pending.
    - Otherwise the asset is added to the ASA set in one generation.
  - **Staleness:** an asset change goes stale only when its own asset
    joins the set. Applying one changes the policy snapshot, so every
    pending policy change goes stale.
  - **Review:** apadmin shows the asset's chain, ID, name, unit, decimals,
    total, URL, creator and control addresses, and flags name and unit
    collisions with the built-in assets, the operator's entries and other
    open proposals, ignoring case. The chain's text is escaped ASCII-only
    wherever it is shown.
  - `change_queue.tla` now models the change kinds with a base per kind,
    and its new negative control drops an asset change's own base check.

- **apadmin has a Changes pane.** `a` on the key list opens it.
  - **Layout:** changes are grouped by agent, with its full fingerprint
    and label, open changes first and ended ones as dimmed receipts.
    The review is the text `apadmin changes show` prints.
  - **Approve:** the operator confirms the change ID and its whole content
    digest. Each approval is its own commit, and at most two changes are
    approved in one run, stopping at the first that is not applied.
  - **Reject:** takes an optional reason of up to 256 bytes, which the
    agent reads.
  - **`changes_changed`:** a new content-free admin notification, sent to
    the owner session whenever the queue changes, keeps the pane current.
    Batch login now skips notifications that arrive before the status.
  - **Escaping:** a change review is ASCII-only in the TUI and in batch
    output, with every agent- or node-supplied string escaped.
    - The policy pagers hard-wrap long words and start continuation rows
      with `| `.
    - Policy diffs (`apadmin policy apply/diff`, the TUI's apply review
      and `appolicy`) quote free-text values ASCII-only.
    - Plain ASCII prints as before.
  - `apadmin changes show` fails, with no approve line, when it cannot
    compare the documents with the node's policy.

- **Agents file policy changes for the operator's review.**
  - **Agent routes:** `POST /changes`, `GET /changes`,
    `GET /changes/{id}` and `DELETE /changes/{id}`, for agents only
    (`changes.propose`).
  - **What a change is:** documents for the node default or for keys the
    agent generated, filed against the policy base the agent read from
    `/policy/context`. A base the node has moved from makes the change
    `stale`.
  - **Effect:** none until the operator approves it, under
    `agent_changes: review`; under `direct` the filing applies it (the
    first entry above). A repeated `request_id` replays the change it
    filed.
  - **New codes:** `policy_invalid`, `no_change`, `change_conflict`,
    `change_queue_full` and `change_not_pending`, in
    `test/contracts/agentapi/`.
  - **The queue** is `identities/default/pending_changes.json`, outside the
    generation tree and never in a backup.
    - **Limits:** 16 changes and 8 MiB open per agent, and 64 and 32 MiB
      per node.
    - **Rate:** 30 filings and withdrawals a minute per agent.
    - **Lapse:** pending changes and receipts lapse after 7 days.
    - **States:** `pending`, `applying`, `applied`, `failed`, `unknown`,
      `rejected`, `withdrawn`, `expired`, `stale` and `revoked`.
  - **Operator commands:** the new admin messages `list_changes`,
    `get_change_review`, `get_change_document`, `approve_change` and
    `reject_change` back `apadmin changes list|show|approve|reject`. The
    admin protocol stays at v15, additions only.
  - **Approval** runs under the store mutation lock. It checks the content
    digest, the agent's enrollment and key ownership, and the base. It then
    reserves the change durably, writes a durable audit intent, and
    commits a generation carrying the operation ID `change-<id>`.
    - Every unlock resolves a change an interrupted approval left
      `applying`, from the store's lineage.
  - **Revocation:** revoking an agent retires its pending changes, and an
    agent key's enrollment approval first retires any left from a lost
    retirement.
  - **An unreadable queue:** it refuses every change request, and every
    agent enrollment, until `apstore changes discard` removes it with the
    daemon stopped. Signing never depends on the queue.
  - `change_queue.tla` models the queue, with eight invariants and their
    negative controls.

- **The SDKs are for spender clients: signing and account inventory.** The
  agent-only routes (`/cosigners`, `/policy/context`, `/policy/default`,
  `/policy/keys/{selector}`, `/assets/lookup`) leave the Go, Python and
  TypeScript SDKs, with the error codes only they answer
  (`policy_snapshot_changed`, `asset_in_set`, `rate_limited`). Their one
  consumer is apagent, which ships from this repository and uses
  `pkg/signerapi` directly. Their contract fixtures and error codes move to
  `test/contracts/agentapi/`, which is tested here and never copied to the
  SDK repository; `test/contracts/signerapi/` stays the contract the SDKs
  mirror. No wire behavior changes.

- **Agents read policy.** Four routes, open to agents only
  (`policy.view`, which clients do not hold over HTTP):
  - `GET /policy/context`: the node role, rules version, networks, ASA
    table, and the context, policy-set and snapshot digests.
  - `GET /policy/default` and `GET /policy/keys/{selector}`: the governing
    document, its `source` (`own` or `default`) and digest. A `snapshot`
    query parameter pins the read; a moved snapshot is refused with 409 and
    the new code `policy_snapshot_changed`. An agent reads the policy only of
    keys it generated: any other is 403 `forbidden`.
  - `POST /assets/lookup`: one observation of an asset the node's ASA set
    could add, through the node's algod, its `total` a decimal string. An
    asset the set already has is refused with 409 and the new code
    `asset_in_set`, one the algod does not have with 404 `not_found`. Each
    principal makes at most 20 lookups a minute, refused ones included;
    past that, 429 and the new code `rate_limited`.
  - `/status` reports the node's `agent_changes` mode.
  - The admin protocol's `lookup_asa` answers `not_found` for an asset the
    node's algod does not have (it was `lookup_failed`), and its read ends
    with the admin session.

- **A restore that gives keys to agents needs the operator's confirmation,
  and the new `agent_changes` setting says how agents' changes take
  effect.** Admin protocol v15.
  - A restore gives a key to an agent when the credential it writes records
    an agent enrolled on the node (`generated_by` `agent:<fingerprint>`) and
    the node has no readable credential for the key recording the same
    agent. `restore_preview` marks each such key (`delegates_to`) and reports
    the node's `agent_changes` mode; `restore_backup` must then carry the
    preview's `delegation_digest`, over those keys and the mode. The signer
    checks it under the store mutation lock before it writes anything and
    refuses a missing or different digest with the new code
    `restore_delegation_mismatch`, naming the keys in `delegated[]`. Every
    outcome after the check, and the restore audit record
    (`delegated_keys`), name the keys.
  - `rollback_restore` is checked the same way, since undoing a restore can
    give a key back to an agent. It takes an optional `delegation_digest`;
    with no preview, its refusal reports the keys, the mode
    (`agent_changes`) and the digest to send back (`delegation_digest`).
    `apadmin restore rollback --delegation-digest`, and the TUI's undo asks
    to confirm them.
  - `apadmin restore preview` takes `--address` and prints the digest of
    that selection; `apadmin restore apply` takes `--delegation-digest`. The
    Backups page flags each such key and confirms them beside the Restore
    button.
  - `agent_changes` (`review` by default, or `direct`) is a writable admin
    setting, saved in `identities/default/config.yaml` and reported in
    `admin_settings`. `review` is the restrictive value. apadmin's Settings
    panel lists the enrolled agents and the keys following the node default
    before it switches to `direct`. Agents cannot file changes yet; the mode
    is in place for when they can.
  - An enrollment approval now publishes under the store mutation lock, so
    no agent appears between a restore's check and its commit, and the
    daemon loads the enrollment registries and queue before its admin
    listener starts. The check counts what the agent registry stands
    committed to, including a failed write's intended registry. The formal
    model `recovery_binding.tla` checks this as RB5, with a negative control
    for each of the three guards.

- **Agents generate under their own rules, and two routes are new.**
  - An agent's `POST /admin/generate` needs a `label`, and names a cosigner
    only by the Witness Key ID of a reference on the node, in the
    `cosigner` parameter: a `cosigner_public_key` or a reference name is
    refused with 400 `bad_request`. Under the store's mutation lock the ID
    resolves to the reference, and the account must embed that reference's
    key and type and no other cosigner, so under `agent_changes: review`
    the operator's reference review covers every cosigner an agent's
    account embeds; under `direct` an agent's own reference change can
    import one. A `cosigner` on a key
    type that takes none is refused, not ignored.
  - Any caller's generation may give a `label`; one another aplane key on
    the node holds is refused with 409 and the new code `label_in_use`.
  - `POST /admin/generate/prepare` previews a generation for clients and
    agents: the normalized parameters, the host contract with a cosigner's
    Witness Key ID, and the warnings, under the caller's rules. It creates
    nothing.
  - `GET /cosigners`, for agents only (`cosigners.view`), lists the imported
    cosigner references by name, type and Witness Key ID, used or not.
  - `/status` carries `role`, the caller's (`client` or `agent`).
  - The SDKs follow in Go, Python and TypeScript: `label` on generation, its
    preparation, the key's `label` and `generated_by`, the status `role` and
    the `label_in_use` code.
- **Breaking: an enrolled key has a role, client or agent.** A key now asks
  to be enrolled in a role, and the registry that holds it decides what it may
  do. Clients are as before, in `authorized_keys`. Agents are new, in
  `agent_keys` beside it: an agent's key reads the node's public inventory
  (`/status`, `/keys`, `/keytypes`, `/cosigners`) and generates aplane keys, recorded as its
  own (`generated_by` `agent:SHA256:…`), and every other route answers it 403.
  An agent never signs, deletes, starts a recovery or administers.
  - A key asks for the agent role with the SSH exec command `enroll-agent
    [<label>]`; apshell's `enroll` asks for the client role, as before. A key
    holds one role at a time: a key another role holds is refused until the
    operator revokes it, and a key whose request for one role waits is refused
    for the other until that request is answered or lapses. No key is in both
    registries, and a start whose registries share a key refuses to serve.
  - The admin protocol is version 14. `approve_enrollment` requires `role`,
    the role the operator approved, and is refused unless it is the request's,
    so an approval never applies to a request that changed since the operator
    saw it. Enrollment requests and enrolled keys carry `role`, and a request
    carries `generated_keys`, how many aplane keys the key has generated on
    the node, absent while the signer is locked.
  - `pending_enrollments.json` is `schema_version: 2`, with a `role` per
    request; a version 1 queue fails to load.
  - apadmin's Enrolled Clients screen lists requests and keys under a heading
    per role, approves a row in its role, and shows a request's generated
    count; an agent's popup says it is one. `apadmin clients approve` takes
    `--role client|agent` (`client` when not given), and `clients list` prints
    each row's role and a request's generated count. apapprover answers client
    requests only and shows an agent's as a line pointing to apadmin.
  - Revocation covers every role, and now also sets a flag on each of the
    key's connections, under the lock key generation and deletion admit
    under: a generation or deletion admitted after the revocation is refused
    with 401 `unauthorized`, even if the key was enrolled again meanwhile.
    A connection is flagged too when it ends, so a generation or deletion
    still in flight when its client disconnects is refused rather than
    completed.
    The audit records each enrollment, rejection, revocation and SSH session
    with its `role`, and the agent's principal is `agent:SHA256:…`.
  - Fixed while modeling the roles: an enrollment checked against another
    role's registry as it stood, not as it was durable, so after a revocation
    from that role that applied but did not sync, a crash could leave both
    registries holding the key. An enrollment now waits for the other
    registries to sync. The enrollment model (`enrollment_queue.tla`) covers
    roles, and a new one, `connection_revocation.tla`, covers what a
    revocation does to live connections.
- **Breaking: every new key records who wrote it, and may carry a label.**
  An aplane key now holds its provenance: `generated_by`, the principal that
  generated or imported it (`system:product-admin` for the admin,
  `client:SHA256:…` for an enrolled client generating over HTTP), and an
  optional `label`, lowercase letters, digits, `-` and `_`, up to 64 bytes,
  starting with a letter. A label locates a key; it grants nothing. Keys
  written before this release have neither, and nothing reads that absence as
  the admin's.
  - Labels are unique per node: generation, import and restore refuse a label
    another key holds with `label_in_use`, naming the keys that hold it. A
    restore is refused when it would leave a label on two keys, whether the
    other key is on the node or in the same restore; a key the restore
    replaces does not count. A duplicate written into the store by hand still
    loads, and the writers go on refusing that label.
  - `/keys` and the admin key list carry `label` and `generated_by`. SDKs
    ignore both until they expose them.
  - A backup, restore or copy carries both fields unchanged.
  - A key is written once. Importing a key the node already holds, or
    generating a LogicSig instance it already holds (same template and
    parameters), is refused with `invalid_request`, and the key keeps its
    record. Before, either rewrote the key file. Delete the key first to
    write it again.
  - The admin protocol is version 13: `generate_key` takes `label` in place
    of the unused `name`, `import_key` takes `label`, and the key list
    carries `label` and `generated_by` in place of `name`.
  - apadmin takes a label: Tab on the Generate form reaches a label field,
    used by every generation the form leads to and shown on the review, and
    the import form has a label field before its button. Key Details show the
    label and who generated the key, and the key list filter matches labels.
    `prepare_generate_key` takes the label too, so a held one is refused
    before the review.
  - A restore preview, in the TUI and `apadmin restore preview`, shows each
    archived key's label and marks one that another key holds, on the node or
    in the archive (`label_held_by` on the wire). A preview with no mark is
    followed by no `label_in_use` unless the node's keys change in between.
- **Breaking: a source token is sent only where it was set for.** A cosigner
  now binds each external source token to its destination: the source's
  `base_url` as written, its `tls_pins`, its token `header` and its
  `prefix`. A policy change that moves any of them leaves the token unsent,
  and the source's checks refuse with `token_not_set` until the token is set
  again for the new destination, or the document moves the source back. So a
  policy change can no longer send a token, which no admin session can
  read, to a server it chose.
  - `apadmin source token set` shows where the source sends its token and
    asks before it reads the token. `--binding` names the destination
    instead, as the binding `apadmin source token list <selector>` prints;
    `--token-stdin` needs it. A set whose source moved since it was shown is
    refused with `source_token_destination_changed`, and one that would
    overfill the selector's file with `source_token_file_full`.
  - A token is set only for a source the selector's own document defines
    with a token: not before the document is applied, and not under a key
    that follows the node default.
  - `apadmin source token list` shows `set for another destination` for a
    token the document has moved away from, and, for one selector, where
    each source sends its token. Destinations print whole and in ASCII, so a
    lookalike host shows escaped. apadmin's token form shows the selected
    source's destination and `token elsewhere`; a destination too long to
    show there whole is set with `apadmin source token set`.
  - A set's audit entries record `token_binding`, and `SOURCE_TOKEN_SET` the
    destination's `external_base_url`.
  - `apadmin policy apply` and `check`, a rescue and `appolicy check` warn of
    a token the document would leave unsent.
  - In the admin protocol, `source_token_set` takes a `binding`, and the
    listing carries each token's binding and each source's destination.
- **Install fresh: source token files and policy exports change format.**
  The token file is `aplane.source-tokens.v2`, with each token's binding.
  A cosigner store from an earlier release that holds source tokens fails
  its unlock into recovery, and a backup from one that carries a key's
  tokens does not restore. A policy export is
  `aplane.policy-node-context.v2`, recording each token's binding, and
  appolicy refuses an export from an earlier release: export the node
  again. A signer node, and a cosigner without source tokens, is not
  affected by the token change.

- **apadmin deletes keys and searches for a rotating account's stage from
  the command line.** `apadmin key delete [--confirm] <address>...` deletes
  keys without the TUI, asking once unless `--confirm` is given.
  `apadmin rotate recover` starts or cancels a rotating account's stage
  search, through the new `rotating_recover` admin message, and prints the
  account's recovery status.
  It neither unlocks nor locks the signer, so the search runs until it ends or
  the signer locks. Its `ROTATING_RECOVERY` entry names the apadmin session.

- **apadmin's backup import chooses the file first.** The first page takes
  the archive's path, typed or chosen with ctrl+o, and checks the file; the
  second shows that file, which can no longer be changed, and takes the
  passphrase. Before, choosing a file in the browser left the cursor on the
  path field, so a passphrase typed next appeared there in plain text. The
  import refuses a file that changed after it was chosen. Both fields now
  take a typed space, which they used to drop, so a passphrase with a space
  can be entered. A refusal now shows in full at 80x24, where it was cut
  below the page before.

- **apadmin's other path and name fields take a typed space too.** The
  backup export directory, the policy file and export paths, the cosigner
  key file, export path and name, the client key file and label, and the
  node preset name dropped it. A preset name still may not contain one: its
  check now says so on enter, where the space used to vanish.

- **apadmin's and appass's text fields take any characters and pasted
  text.** The login and unlock passphrase, the backup
  passphrase and its confirmation, the restore passphrase, appass's
  passphrase, the admin setting being edited, and the key filter took one
  ASCII character a key: they dropped an accented or other non-ASCII
  character, and a paste, so a store passphrase holding one could not be
  typed at apadmin's login. Every text field now drops control characters,
  so a newline or tab a password manager adds to a paste no longer ends up
  in a passphrase, as it could in the backup import, recovery phrase export
  and source token fields. A masked field shows a star for each character,
  where an accented letter showed two, and backspace removes a whole
  character.

- **Group-signing and cosigned leaders refuse a group of more than 16
  transactions.** The leader of an `aplane.slhdsa128s.v2` or
  `aplane.leansphincs-beta.v2` account, and of every cosigned account, computes
  its follower mask, one bit a position, in a uint64, where a follower at
  position 64 or later would drop out. Consensus allows 16 today; the program
  now enforces it too.
  - An existing account keeps the program in its key file and signs as
    before.
  - A new account gets the new program, and so a new address for the same key
    and settings. So does a cosigned Falcon or Ed25519 account made before this
    release and imported again from its mnemonic: only its key file or a
    backup holds the old program and address.
  - apadmin shows a template mismatch (provenance `conflict` in `/keys`) for
    a plain host account made before this release that has a cosigner, or
    has overlays or bounds on a v2 base, as its program lacks the check. A
    plain v2 account and an account from an installed composed template show
    none.

## This release is upgradable from version 0.56.0 and above

- **`help` lists plugin commands.** It listed plugins by name and said to
  type `help <plugin>`, which `help` cannot look up. It now lists each plugin
  command by its usage, as it lists the built-in commands, and the MCP
  `mcp_reference` tool does the same.
- **`install.sh` offers to upgrade a production install.** Run without a mode
  flag or path, it finds an `apsigner.service` unit already in place, shows the
  install, and asks whether to upgrade it, re-running with `sudo` in
  `--systemd` mode. With no production install it asks for a production or a
  local install. `--systemd`, `--client`, a path or `APLANE_INSTALL_ROOT`
  still skips the prompt, and the sudo re-run now keeps `--force`.
  `uninstall.sh` names its modes the same way: production or local.

## This release is new-install only

- **Breaking: native key types are named `native.ed25519` and
  `native.falcon1024`.** They were `ed25519` and `falcon1024`. Every place that
  names a key type takes the new names: apshell and apadmin `generate` and
  `import`, `/keytypes`, `/keys`, key files, backups, and the SDKs. The bare
  names are unknown key types. A native key type is `native.<scheme>`, and
  `native` is a reserved publisher that no template may use. The wire
  `authorization_kind` values (`ed25519`, `native_pq`) and the key file
  categories are unchanged.
- **Install fresh: a store from an earlier release does not open.** Its native
  key files hold the bare names, which this release refuses as an
  incompatible key file, and a store with an unreadable key file enters
  recovery with signing blocked. Move the keys as
  [Moving a signer to v0.56.0](#moving-a-signer-to-v0560) describes.
- **The installer's minimum supported upgrade version is v0.56.0**, so an
  install from v0.55.0 or earlier, or a development build before v0.56.0,
  needs a fresh install root. The release archive's `install_readme.txt`
  says so before the installer does anything else.
- **`aplane.htlc.v1` takes only a 32-byte preimage.** Its program refuses a
  claim whose preimage is not exactly 32 bytes, the size Bitcoin HTLCs
  require. The program is public, so whoever held a swap's secret could
  otherwise claim with a length the swap's other chain refuses, and the
  counterparty could not use the revealed secret there. apshell and the signer
  refuse a preimage of another length, and apadmin no longer offers a typed
  phrase for the hash.
- **A template number with a leading zero is refused.** A generated template
  puts a `uint64` creation parameter into its TEAL as written, and TEAL reads
  `050000000` as octal 10,485,760 while the key would show 50,000,000.
  Generation now refuses such a value in either template mode, and installing
  a template refuses a `uint64` default written that way.

### Moving a signer to v0.56.0

Install this release fresh and move the keys to it. Steps 1 to 3 run on the old
install, so do them before removing it.

1. For each rotating XMSS or WOTS+C account, run `rotate <account>` in apshell,
   wait for it to confirm, and sign nothing more from the account on the old
   install. A spend that is signed and never lands has used its one-time leaf,
   and only the old install's audit log records that; a confirmed rotation
   moves the account to a stage that has signed nothing, so the new install
   needs no history. The rotating SLH-DSA triple keeps no leaf state and needs
   no rotation.
2. Make a backup with apadmin.
3. Export the 25-word phrase of each native key. A native Falcon key from
   before v0.48.0 has no phrase: move its funds with the old install instead.
4. On the new install, restore the backup. Every other key (LogicSig, plain
   host, template, rotating and cosigner keys) comes back with its address and
   its own policy; the native keys are skipped with their reason.
5. Import each phrase as `native.ed25519` or `native.falcon1024`. Addresses
   and signing do not change.
6. Set up again what a backup does not carry: templates and enabled key types,
   the node default policy and its source tokens, cosigner references,
   settings, network configuration, and enrolled clients. Restored template
   keys sign without their template; new keys of a template type need it
   imported again.

## Hash accounts and cosigners sign once per group

- **The SDKs report key generation warnings.** `GenerateResult` carries the
  signer's `warnings` from `/admin/generate` in Go, Python and TypeScript, such
  as a deprecated key type or spends with no bounds or cosigner.
- **v1 SLH-DSA and leanSPHINCS are deprecated for new accounts.**
  Use `aplane.slhdsa128s.v2` and `aplane.leansphincs-beta.v2` instead of
  `aplane.slhdsa128s.v1` and `aplane.leansphincs-beta.v1`: they take the same
  parameters and sign once per group. apadmin labels the v1 types deprecated in
  its generate list and KeyType Library; generating one by name still works,
  with a warning; existing accounts keep signing. `/keytypes` and the admin key
  type lists report `deprecated`.
- **The cosigner signs once per group, for every cosigned account.** Its
  signature covers the transaction ID of the account's first transaction in the
  group, which commits to the group and the account, and the positions of the
  account's later transactions that the cosigner judged (cosigner contract
  `cosigner2`), and only that transaction carries it. A Falcon-cosigned
  account's group of several transactions now carries one cosigner signature, not
  one each. The cosigner judges every one of the account's transactions in the
  group, named or not, and audits each; a request must name the account's first
  transaction in the group. Every transaction from a cosigned account
  in a group must be signed in the same request, through the cosigned flow when
  any needs the cosigner (apshell and the SDKs route them so), a rekey or
  close-out only as its last, and with
  `cosigner_scope=rekey_only` a cosigned rekey alone. The `cosigned2` flow keeps
  its steps. A base component now reports what the signer planned for its target
  (`lsig_resources`), which apshell and the SDKs give the target when they sign
  a mixed group's other positions: upgrade apshell and the SDKs with the signer.
- **Breaking: cosigned accounts made earlier are not signed.** Their programs
  check the cosigner on each transaction (`cosigner1`); the signer now skips their
  key files at scan as an incompatible format and loads the rest of the store.
  Move their funds, or rekey them, with the previous release before upgrading.
- **Group-signing hash accounts.** `aplane.slhdsa128s.v2` and
  `aplane.leansphincs-beta.v2`, opt-in, have v1's keys and signatures but sign
  once per group per account: the account's first transaction in the group
  carries the signature and the rest none. The signature covers that
  transaction's ID and the positions of the account's later transactions that
  the signer judged, and the program checks those positions against the group,
  so a transaction the signer didn't judge can't ride on it. A group can hold up to 16 of the
  account's transactions (15 for an SLH-DSA account with a Merkle recipient list),
  where v1 fits two, and a lone spend costs what it does on v1. The signer refuses a group with a transaction from the account it
  wasn't asked to sign with the same key, and a rekey or close-out before the
  account's last transaction. They take v1's bounds, rekey settings, rekey-to
  list, cosigner and presets. The bounds and overlays are checked on each
  transaction, and the cosigner signs once per group, as for every cosigned
  account.
  See [USER_KEYTYPES.md](USER_KEYTYPES.md#group-signing-accounts).

## This release is upgradable from version 0.53.0 and above

- **The installer upgrades in place from v0.53.0 or newer.** An install from
  v0.52.0 or earlier, or a development build before v0.53.0, needs a fresh
  install root.
- **Upgrade apshell and the SDKs with the signer:** cosigned accounts now
  use the `cosigned2` flow, which earlier clients refuse.

## apadmin: Standard and Standard Cosigned

- **Standard is a new first choice** on apadmin's preset screen for a plain host.
  It generates the plain program at once, with nothing to fill in: the spending
  key alone signs every transaction, rekeys included, the closest to a native
  account. It is what apshell's `generate` makes with no parameters, which
  apadmin could not make before.
- **"No bounds" is now "Standard Cosigned"**, and its cosigner is required. Its
  **Allow rekeys** control starts at "Yes, spending key and cosigner", not "No,
  never", so the account can be rekeyed to another key later; "No, never" is
  still offered, and it is permanent. The form the Cosigners manager opens is
  Standard Cosigned too.
- An account without bounds that has overlays but no cosigner, such as one that
  is never rekeyed, now comes from a boundary file or apshell's `generate`. Bounded choices are
  unchanged: presets start at their own rekey setting and Custom bounds at "No,
  never".

## leanSPHINCS plain host, beta (`aplane.leansphincs-beta.v1`)

- **New key type `aplane.leansphincs-beta.v1`, an opt-in beta.** A fourth
  plain host beside `aplane.falcon1024.v1`, `aplane.ed25519.v1` and
  `aplane.slhdsa128s.v1`, on leanSPHINCS over Ethereum's Keccak-256. With no
  parameters it is the plain program, the signature check of the TxID alone;
  with overlays a `plain1` account; with bounds a `bounded2` shape, the
  Allowlist, Guarded Allowlist, Locked Allowlist and Corridor presets
  included. Enable it like `aplane.slhdsa128s.v1`
  (`apadmin keytype enable aplane.leansphincs-beta.v1` or the KeyType
  Library). It is a valid rekey target, and `require_contained` and
  `require_cosigner` govern it as they do the other plain hosts. A cosigner
  may be Falcon-1024 or Ed25519.
- **Why beta.** It follows the leanVM specification at commit `daa95928`
  (2026-12-02), which calls its parameters "not the definitive parameter
  set". A change to the specification during the beta would ship as
  `aplane.leansphincs-beta.v2`, and a definitive parameter set as its own
  family, such as `aplane.leansphincs.v1`. An account stays on its parameters
  for good, since its address is its program's hash: moving to a later
  version means moving the funds, or rekeying the account to a new key.
- **Conformance.** leanSPHINCS is not a NIST or FIPS standard; the argument
  for it is the leanSPHINCS proof of strong unforgeability. Keys and
  signatures are byte-compatible with EthLib's leanSPHINCS test vectors
  (commit `c4474ed4`), vendored and pinned by tests, so they are valid
  leanSPHINCS on Ethereum too. The key is a 32-byte SK.seed from
  `crypto/rand`; signing is hedged, and every signature is made twice and
  verified under the key's own public key before it leaves the signer, so a
  one-off hardware fault during signing can't release a signature that
  weakens the key. A key must not sign more than 2^30 messages; nothing counts
  them.
- **Cost: eight transactions.** The 7,740-byte signature fills three LogicSig
  arguments, so a plain spend, one with an Ed25519 cosigner, and a listed
  rekey are each one 8-transaction group, for 8 minimum fees (0.008 ALGO)
  plus the signer's charge; a Merkle recipient-list proof makes 9, and a
  Falcon cosigner 10. The verifier costs 91,437 opcodes for every signature,
  so unlike `aplane.slhdsa128s.v1` it needs no cost cap. Signing takes about
  0.4 s.
- **Limits.** Two plain spends from such accounts fit one 16-transaction
  group. The signer never adds dummies to an immutable group, so a
  pre-grouped request must already carry the budget.
- **No mnemonic.** The key has no recovery phrase and no import; back it up
  as an encrypted aplane key file (`apadmin backup create`). It is not a
  base for YAML templates.
- **Its default fee ceiling is 50,000 microAlgos**, as on
  `aplane.slhdsa128s.v1`: five times the 10,000 minimum fee of its costliest
  path's group, when a bounded request names none. The cosigner presets'
  10,000 fee cap binds only Falcon-cosigned accounts, whose spends take 10
  transactions.
- **apshell's alias list shows its accounts in blue**, and the legend says
  "Blue = signable leanSPHINCS (beta)".

## SLH-DSA-SHA2-128s plain host (`aplane.slhdsa128s.v1`)

- **New key type `aplane.slhdsa128s.v1`, opt-in.** A third plain host beside
  `aplane.falcon1024.v1` and `aplane.ed25519.v1`, on the standard
  SLH-DSA-SHA2-128s parameter set. With no parameters it is the plain
  program, the signature check of the TxID alone; with overlays a `plain1`
  account; with bounds a `bounded2` shape, the Allowlist, Guarded Allowlist,
  Locked Allowlist and Corridor presets included. Enable it like
  `aplane.ed25519.v1` (`apadmin keytype enable aplane.slhdsa128s.v1` or the
  KeyType Library). It is a valid rekey target, and `require_contained` and
  `require_cosigner` govern it as they do the other plain hosts. A cosigner
  may be Falcon-1024 or Ed25519; the SLH-DSA spending key is required on
  every path, so an Ed25519 cosigner never lowers the account below SLH-DSA.
- **Conformance.** Implements SLH-DSA-SHA2-128s as specified in FIPS 205
  (pure interface, empty context); checked against the NIST ACVP vectors; not
  CMVP-validated. Keys come from 48 bytes of `crypto/rand` with no KDF;
  signing is hedged, and every signature is made twice and verified under the
  key's own public key before it leaves the signer, so a one-off hardware fault
  during signing can't release a signature that weakens the key. For FIPS
  deployments, run the signer with `GODEBUG=fips140=on`.
- **Cost: eight transactions.** The 7,856-byte signature fills three LogicSig
  arguments, so a plain spend is one 8-transaction group, for 8 minimum fees
  (0.008 ALGO) plus the signer's charge; paths that also carry a list proof
  take 9, and those with a Falcon cosigner 10. A valid signature can cost the
  verifier up to 183,172 opcodes, more than eight transactions pool, so the
  signer releases only signatures within a cost cap and signs again with fresh
  randomness otherwise, which in practice never happens. Signing takes about
  0.7 s.
- **Limits.** The group's other transactions count toward its pooled budget,
  so the signer adds dummies only to make up the rest, and other LogicSigs in
  the group draw on the same budget. Two plain spends from such accounts fit
  one 16-transaction group. The signer never adds dummies to an immutable
  group, so a pre-grouped request must already carry the budget.
- **No mnemonic.** The key has no recovery phrase and no import; back it up
  as an encrypted aplane key file (`apadmin backup create`). It is not a
  base for YAML templates.
- **Its default fee ceiling is 50,000 microAlgos**, five times the 10,000
  minimum fee of its costliest path's group, when a bounded request names none.

## Presets no longer set a fee ceiling

- **The four presets no longer set `max_fee`.** An account made from a preset
  takes its key type's default: 10,000 microAlgos on `aplane.falcon1024.v1`
  and `aplane.ed25519.v1`, so those accounts resolve exactly as before, and
  50,000 on `aplane.slhdsa128s.v1`. A sample boundary file written from a
  preset no longer has a `max_fee` line.
- **A stored account persists `max_fee` only when it differs from its key
  type's default**, so `max_fee=10000` on Falcon-1024 or Ed25519, and
  `max_fee=50000` on SLH-DSA-SHA2-128s, makes the same account as leaving it
  out. The `max_fee` parameter's description names the default for its key
  type.
- **apshell's local boundary-file preview** shows the key type's default
  when the file sets none, such as `50000 (default)`, or "the key type's
  default" when the client doesn't carry the key type.
- **API:** `boundary.DefaultMaxFeeText` is removed. `boundary.DefaultMaxFee`
  (10,000) is the Falcon-1024 and Ed25519 default; each plain host sets its
  own through `plainhost.Base.DefaultMaxFee`, beside `OpcodeCeiling`.

## Rekey-only cosigning (`cosigner_scope: rekey_only`) and `cosigned2`

- **Cosigned signing flow is now `cosigned2` (replacing `cosigned1`); upgrade
  clients and SDKs in lockstep with the signer.** Every cosigned account
  advertises `signing_flow: cosigned2`, and clients route by transaction path
  against `host.cosigner.required_on`: paths outside `required_on` sign directly
  through `/sign` without contacting the cosigner, while paths in `required_on`
  run the `cosigned2` choreography (`/plan`, `/sign/component`,
  `/sign/assemble`). Un-upgraded clients refuse `cosigned2` up front as an
  unknown flow.
  - **Corridor listed rekeys:** because a Corridor account's listed rekey is
    outside `required_on`, clients now send Corridor listed rekeys directly
    through `/sign` (while `cosigned2` still accepts them), and Corridor listed
    rekeys are now admitted in `presign-plan` plugin groups and as mixed-group
    passthroughs. Those listed rekeys now record `/sign` signer audit events
    instead of `cosigned2` component/assemble events, and SDK sends routed
    through `/sign` (Corridor listed rekeys and `rekey_only` spends) return
    `Flow == ""` rather than `"cosigned2"`.
  - **API breaks (no aliases):** `SigningFlowCosigned1` / `SIGNING_FLOW_COSIGNED1`
    is replaced by `SigningFlowCosigned2` / `SIGNING_FLOW_COSIGNED2`, and
    component cosigner-need helpers now take `required_on`:
    `Component.NeedsCosignerFor(requiredOn)` in Go (`pkg/signerapi` and the Go
    SDK), `componentNeedsCosignerFor(component, requiredOn)` in TypeScript, and
    `component_needs_cosigner_for(component, required_on)` in Python (TypeScript
    `CosignedSignTarget.cosignerRequiredOn` is now required).
- **Rekey-only cosigning (`cosigner_scope: rekey_only`).** Plain host accounts
  (`aplane.falcon1024.v1` and `aplane.ed25519.v1`), both bounded (`bounded2`)
  and unbounded (`plain1`), accept `cosigner_scope: rekey_only` beside
  `rekey_authority` `spending_key` or `plus_cosigned`, and schema-v2 composed
  templates accept `required_on: [spending_rekey]` beside `spending_key` or
  `plus_cosigned`. The compiled program omits the cosigner check on spends
  (`required_on: ["spending_rekey"]`), so spends use the spending key alone
  through `/sign` (including in `presign-plan` plugin groups and mixed-group
  passthroughs), while spending-key rekeys require both keys through
  `cosigned2`.
- **Guarded Allowlist preset.** `apadmin` and `boundary.Presets()` add **Guarded
  Allowlist** (`guarded-allowlist`): a bounded recipient allowlist with
  `cosigner_scope: rekey_only` and `rekey_authority: spending_key`, so routine
  spends to allowlisted recipients run with the spending key alone while
  rekeying out requires the cosigner.
- **`rekey-guard` cosigner policy preset.** The cosigner-side companion to a
  rekey-only account: it cosigns no spend and cosigns a rekey (a 0 ALGO
  self-payment) only to an address in `@rekey_targets`, which ships empty so
  the preset refuses every rekey until targets are added.
- **`apadmin` overlay form, review, and warnings.** Selecting or requiring a
  cosigner shows a **Cosigner on** control (**Spends and rekeys** / **Rekeys
  only**). Review screens show `Cosigner: Rekeys only, <keyID>`, `keytypeux`
  labels show `rekey-only cosigner`, and creation warns when `rekey_only` is
  paired with no recipient list (`plain1` or limits-only `bounded2`).
- **`require_cosigner` requires a cosigner on spends.** Renamed in `apadmin`
  Settings to **Require cosigner on spends**; when enabled, it refuses both
  uncosigned and `rekey_only` accounts.

## A node keeps presets of its own

- **`apadmin policy preset list | show | save [--replace] | delete`** saves
  policy documents on the node as presets, beside the built-in ones. A
  preset is starting text only: a policy started from it is a full copy, so
  editing or deleting the preset never changes one.
- **Stored in the generation** as `policy_presets.json` with its own
  integrity sidecar (`aplane.policy-presets.v1`, the `policy-presets`
  domain). Each change mints a generation, audited as
  `POLICY_PRESET_UPDATE_*`. Signing never reads them, so unlock does not, and
  they are not part of `policy_set_sha256`. Backups do not carry them; a
  restore keeps the node's own.
- **Saving** checks that the document is a valid default for the node's
  role. What admission would refuse today is a warning. Names are lowercase
  letters, digits, `-` and `_`, never a built-in preset's; a node holds at
  most 32, and 1 MiB of them.
- **`apadmin policy preset clear`** deletes every preset without reading
  them: the repair if the presets file stops authenticating, which the
  other preset commands and a passphrase change refuse until then (a
  refused passphrase change leaves the signer locked). No other commit
  reads the presets.
- **In apadmin,** Policy Defaults lists them under Node presets: enter
  views one, `e` edits it and `d` deletes it, and `n` starts a new one from
  the node default, any preset, or a key's own policy. Editing a policy
  offers them after the built-in presets.
- **Upgrade boundary:** a generation that holds presets is refused by
  earlier binaries, as one with an ASA set is.

## apadmin: p opens Policy Defaults

- **`p` on the key list opens Policy Defaults** instead of a list of every
  key's policy. It shows the node default, the role's built-in presets, and
  any policy stored for a key the node no longer holds. Enter shows a
  preset's text, and `x` on any document or preset switches to its
  plain-language explanation. `e` edits the node default; `a` (load a file)
  and `x` (export) work as before.
- **A key's own policy is edited from Key Details** (`p`), as before; it is
  no longer listed on the policy screen. The key list marks each key that has
  a policy of its own with "own policy".

## Presets apply as shipped; an address set may be empty

No preset holds a placeholder any more, so every one can be applied as it
stands.

- **An address set may be empty.** In `aplane.policy.v1`, an address set's
  list, flat or for one network, may be `[]`. It matches no address, so a
  route or rekey edge that needs a member of it matches nothing. A network
  map must still name a network. The published JSON Schema says the same.
- **`listed-destinations` starts with an empty `@destinations`,** on both
  roles. Applied unchanged, it rejects every transfer until you add an
  address. It used to hold `REPLACE-WITH-DESTINATION-ADDRESS`, which check
  refused.
- **`capped-any` caps mainnet ALGO transfers at 100 ALGO.** The cap used to
  be a placeholder; change it in the document or the form.
- **No "(fill in placeholders)".** The preset picker no longer adds it to a
  summary, and `apadmin policy template --preset` no longer writes a line
  asking for placeholders in the header.
- **Enter on an address list's name adds an address.** In apadmin's policy
  form, each address set (and each network's list in one) and blocked
  destinations, once the document has them, lead with a row naming the list
  and counting its addresses, with the addresses under it. Enter there asks
  for an address and adds it, and the footer says `enter: Add an address`;
  enter on an address still edits it, and `d` on the name row removes the
  whole list.
- **Removing a network's last limit removes the network.** In the form,
  removing the only limit on a network, on the node or on a route, used to
  leave the network naming no asset, which check refuses, with no row to
  remove it from. It now removes the network too. A network naming no
  asset, a limit setting no threshold, and an address or asset set whose
  network map names no network, each show a row that removes it.

## apadmin's policy editor is a form; appolicy no longer edits

- **apadmin edits policy in a form.** `e` on the node default in Policy
  Defaults, or `p` on a key's Key Details, opens the document as an outline
  beside the fields of a section, checked as you edit against the node's
  networks and ASA set. Choices are limited to what the
  role allows, amounts are typed in display units, and Explain (`x`), Try
  (`t`) and undo (`u`) are on hand. `s` or `ctrl+s` sends the document
  through the same check, review and apply as before.
- **The JSON view is behind `ctrl+g`.** It shows the document's JSON for
  pasting or editing it whole, and `ctrl+g` takes it back to the form as one
  edit that `u` undoes. JSON that does not parse, or that changes the key or
  role, stays in the JSON view with the reason. A document that is not JSON
  opens there.
- **Problems stay until the next check.** The node's check problems are
  shown at their fields in the form, and listed in the JSON view.
- **A limit's asset can be named.** Adding a limit takes `mainnet usdc` as
  well as `mainnet 31566704`: the unit name or name of an asset in the
  node's ASA set, ignoring ASCII case, built-in assets first. A name two
  assets share is refused, and `algo` in any case is the native coin. The
  edit bar shows the asset the name resolves to, and the limit is stored
  under its ID.
- **A key's own policy can be reset to a preset.** Editing a key that has
  its own policy now offers the presets too, after "Edit the current policy".
  The review shows what changes from the key's current policy, and applying
  replaces it.
- **`p` on Key Details edits that key's policy**, and leaving the editor
  returns to Key Details.
- **Comments are removed on entering the form**, as they already were on
  apply. A preset's guidance comments are no longer shown.
- **appolicy no longer edits policy.** `appolicy open` and `appolicy PATH`
  are refused with a pointer to apadmin's editor. `check`, `fmt`, `explain`,
  `try` and `test` are unchanged; the cases `test` runs are now written by
  hand, since the editor that saved them is gone.

## A close-out is critical unless its target is signable

Once the signer has read its node, the approval screen's close-out warning
says whether the account that gets the balance is signable. Every close-out,
ALGO or ASA, is now critical, drawn in red, unless that account is signable.

- **To a signable account.** The warnings read "…send ALL remaining ALGO to
  another signable address." and "…ENTIRE balance of this asset to another
  signable address." Both are warnings, and the close-out arrow is drawn as
  one. Signable here means the node reports an authorizer the signer holds
  an aplane key for, one that can authorize another account: not a rotating
  account's, and a valid rekey target.
- **To a non-signable account.** The node reported the account and the
  signer cannot sign for it: it holds no key for the authorizer, or the
  authorizer is one of its rotating accounts. That includes an account the
  signer holds that was rekeyed to another key. The warnings read "…to a
  non-signable address." and are critical.
- **Otherwise.** The warnings keep "…to another address." and are critical.
  That covers a node that was not read or did not report the account, a
  held rotating account, and an account whose authorizer's key is not a
  valid rekey target, such as a generic LogicSig. The accounts list may
  still call such an account signable.
- **The ASA close-out is critical by default.** It used to be a warning, so
  an ordinary opt-out that closes the asset to its creator is now red.
- **An account rekeyed to a rotating account is not signable.** The signer
  signs with a rotating key only for its own account. The approval screen's
  accounts list and apshell's signable listings now say so.
- **No "[VALIDATION: 0 ALGO self-send]" line.** A 0 ALGO payment to the
  sender itself was labelled a validation even when it closed the account
  out or rekeyed it. The label is gone.
- Nothing else changes: policy, `always_review_warnings` and auto-approval
  never read the node.

## Host account messages no longer say "bounded" for a plain host

Text that named a host account "bounded" when it could be a plain one is
reworded. Error codes and behaviour are unchanged.

- **Approval.** The prompt for a rekey of a host account carried the row
  "Bounded authorization operation: REKEY". It now reads "Authorization
  operation: REKEY".
- **Error messages** from the signer, apshell and key generation name a host
  account, a base component or a cosigned transaction, where they said
  "bounded". Messages about bounds themselves (a declared runtime argument,
  the Merkle allowlist proof, the fee ceiling) keep the word.
- **Audit log.** Two texts changed, and a search for the old phrases finds
  only older entries. The detail of a released base component is "base
  component of a cosigned account released after policy and operator
  approval", where it began "bounded-cosigner base component". The
  `SIGN_FAILED` reason for a failed assembly begins "host lsig assembly
  failed", where it began "bounded lsig assembly failed".
- **Signer log.** The startup lines for `/sign/component` and `/sign/assemble`
  and the console line "[GROUP] Prepared N base component(s) for cosigned
  accounts" are reworded the same way.

## The signer's wire names host accounts `host`; admin protocol 11

The HTTP API, the admin protocol and the client's signer cache now use the
names and the shape the key file took in the entry below. Clients and SDKs
written for the old names need the matching release.

- **`/keys` and `/keytypes` carry `host`**, where it was
  `bounded_authorization`. `spend_effects`, `max_fee` and `layer3_policy` moved
  into `host.bounds`, which a bounded host has and a plain host doesn't.
  Inside it `max_fee` is always present, and `0` is a value. A client refuses
  a host whose `contract` and `bounds` disagree.
- **The `/sign/component` kind is `base`**, where it was `bounded-base`, in
  requests and responses.
- **A `/sign/assemble` target carries `runtime_args`**, where it was
  `bounded_runtime_args`.
- **Two error codes lose their prefix**: `cosigner_required` (was
  `bounded_cosigner_required`) and `rekey_target_not_listed` (was
  `bounded_rekey_target_not_listed`). Both apply to plain hosts too.
- **The forced rekey review's rule ID is `host_rekey_requires_review`**, where
  it was `bounded_rekey_requires_review`. A search of the audit log's
  `policy_rule_id` for the old name finds only older entries.
- **`AdminProtocolVersion` is 11.** `prepare_generate_result` carries `host`,
  where it was `bounded`, with the same nested `bounds` and without
  `contract`: the absence of `bounds` is what marks a plain host there.
  Upgrade apadmin, apapprover and apsigner together.
- **The client's signer cache is schema 5** (`host_max_fees`,
  `host_contracts`). A cache written by an older apshell is discarded and
  refilled from the signer on the next connect.

## Host account key files nest their bounds, and existing ones no longer load

A plain or bounded host account's key file now stores its signing contract in
a `host` object, where it was `bounded_authorization`. A bounded host's spend
effects, fee ceiling and Layer 3 policy sit together in `host.bounds`, and a
plain host has no `bounds` at all, where it used to store them empty. Every
LogicSig key records `signing_metadata_version: 1`; version 2, which marked a
key with the old object, is gone.

**This needs a fresh install.** A host account's key file written before
this change is refused when it is read, and a restore from an older backup
skips those keys and restores the rest. Other key files still load. So move
funds out of plain host, bounded and Corridor accounts with the previous
release first, then create the accounts again. An account created again has a
new key, and so a new address.

An account with a rekey-to list now names its list root `rekey_to_root` in its
parameters, in the key file and on `/keys`, where it was
`bounded_rekey_to_root`. A template may not declare that name. The `/keys` and
`/keytypes` responses are otherwise unchanged in this step.

## A cosigner refuses an unknown network before policy

A cosigner component request for a network the node doesn't know is now
refused before policy with a bad request (400), as `/sign` and the
cosigned user component already refuse one. It used to be a policy
rejection (403, `unknown_genesis_hash`) with a `SIGN_REJECTED` entry for
each target; like a cosigner's other bad requests, it now writes no audit
entry. The planner, the frozen-component validation and
the cosigner share one check of the group's network, bounds and validity
window.

## Audit entries carry their facts in fields

Twenty-two audit events wrote facts into `reason` as text, which a reader
had to parse. They now write them to fields, and `reason` keeps only free
text: a cause, or a recovery grant's budget:

- **Settings:** `SETTING_CHANGE_INTENT`, `SETTING_CHANGED` and
  `SETTING_SAVE_ERROR` carry `setting`, `old_value`, `new_value` and, on the
  last, `in_effect`.
- **Backups:** `BACKUP_CREATED`, `BACKUP_IMPORTED`, `BACKUP_EXPORT_STARTED`,
  `BACKUP_DELETED`, `BACKUP_RESTORE_PREVIEWED` and
  `CREDENTIAL_RESTORE_INTENT` name the backup in `archive`, kept whole up to
  4096 bytes as every name and path now is, and `BACKUP_IMPORTED` its size
  in `byte_count`.
- **`PASSPHRASE_CHANGED`** carries its four counts in `migrated`, the entry's
  one nested object.
- **`COSIGNER_REFERENCE_CHANGED`** carries `cosigner_action` and
  `cosigner_name`; a failure's entry used to name the action only in
  `reason`.
- **Keys:** `KEY_REJECTED` and `KEY_DELETED` carry `key_file`, and
  `KEY_GENERATED`, `KEY_IMPORTED` and `KEY_EXPORTED` the key type in
  `key_type`.
- **Clients:** `CLIENT_ENROLLMENT_REQUESTED`, `CLIENT_ENROLLED`,
  `CLIENT_ENROLLMENT_REJECTED` and `CLIENT_KEY_REVOKED` carry the key in
  `ssh_fingerprint`.
- **`AUTHORIZATION_DENIED`** carries `authorization_action`,
  `resource_type` and `resource_id`.
- **`ROTATING_RECOVERY`** carries `grant_id`. A cancel's entry named the
  grant twice (`grant 1: grant 1 cancelled`), and now says `cancelled`.

A search on the old `reason` text needs the new fields.

## Loose ends: displaced and shutdown session entries, a source token code, a quiet hex error

- **A displaced owner's end is recorded:** `SESSION_DISCONNECTED` with reason
  `displaced`. Another session taking the signer over closed it with no entry.
- **Shutdown ends every admin session and waits for it.** The IPC server closed
  only the owner's session and went on, so its end could miss the audit log, and
  an `auth_only` session's was never written. Now owner, observers and a
  session still logging in are ended within the shutdown deadline, their
  entries written first; one that doesn't end is reported and the log kept open.
  The owner's end at shutdown no longer locks the signer under
  `lock_on_disconnect`: that ran the lock cleanup, whose drain has no
  deadline, beside the shutdown's own teardown, which ends key uses and clears
  the keys with deadlines.
- **A source with no token to remove answers `source_token_not_set`,** not
  `key_not_found`: no key was missing. A new admin error code.
- **The signer's error for a LogicSig argument that isn't hex names the
  argument only.** The decoder's detail quoted the byte it stopped at, and an
  argument is a secret until it is spent.

## auth_only sessions and the disconnect lock are audited, and unenrolled SSH lines are limited

- **An `auth_only` session writes `SESSION_CONNECTED` and
  `SESSION_DISCONNECTED`, with reason `auth_only`.** apadmin's read-only batch
  commands log in this way; they wrote neither.
- **The lock `lock_on_disconnect` makes writes `IDENTITY_LOCKED`,** with reason
  `lock_on_disconnect` and the ending session's principal, when the signer was
  not locked already. It wrote none.
- **What the SSH server prints for connections without an enrolled key is
  limited:** the first 20 lines, then one every 3 seconds, and a count of the
  rest. Anyone who can reach the port can open such connections, and each
  printed its lines. The refused `none` method every client tries first is no
  longer printed, and a queued key asking again no longer prints a daemon line
  of its own.
- **Reopening apadmin's backup import form aborts an upload still running.** A
  recovery keeps an upload going and takes the operator off the form; opening
  it again from the backups page dropped the upload, which stayed open on the
  signer, and its file.
- **A script's LogicSig argument that can't be read is described, not quoted,**
  as the shell already did: a preimage is a secret until it is spent.

## Scripts take LogicSig arguments everywhere, and the console shows config

- **Every script function that sends from one account takes `lsigArgs`:**
  `send()`, `sendAsset()`, `validate()`, `optIn()`, `optOut()`, `keyreg()`
  (online and offline), `rekey()`, `unrekey()`, `appDeploy()`, `appCallRaw()`
  and `appCall()`, as `close()` and `sweep()` did. It goes to every
  transaction the call builds, the payment an app call's `pay` adds included.
  A script can now send from a hashlock account.
- **`atomicSend()` and `atomicSendAsset()` take `lsigArgs` on each payment or
  transfer, for its sender,** so a group can mix a LogicSig account with a
  native one. Two payments from one sender whose arguments differ are
  refused, one that gives none beside one that gives some included, and so is
  `lsigArgs` in the group options, before anything is signed.
- **Stricter options:** `validate()` and an offline `keyreg()` took no options
  and ignored any; they now take `lsigArgs` and refuse anything else. An
  `optOut()` with its options in place of a close-to address refuses a
  further argument, which it dropped.
- **apconsole's `config` shows the configuration.** It printed to the
  process's stdout, which the console discards, so only the read-only note
  appeared. The algod networks are listed in order.

## Rotating release history survives audit log rotation

XMSS and WOTS+C rotating accounts choose each stage's one-time leaf from the
`ROTATING_RELEASE` entries the signer reads back from `audit.log`, `.1` and
`.2` at unlock. A rotation that dropped the file holding them lost them, after
about 27,800 ordinary signatures, and a leaf reused after that went unseen.

- **Each rotation first copies the releases forward.** Every account's
  releases of its newest stage are appended to the file being rotated out,
  with `outcome` `carried`, and `carried_latest` for the newest, written last.
  A copy cut short by a crash or a full disk only repeats what it lists.
- **Up to 64 releases of a stage are copied as they are.** Past that, the
  first release on each leaf, the first reuse and the newest are copied.
- **A copy that fails warns, and the log rotates anyway,** so releases are
  lost only after two failed copies in a row.
- **Unlock reads the release history faster:** 30 MB in 7 to 16 ms, down
  from 140 to 300 ms.

## The admin protocol's `initialize_store` is gone; admin protocol 10

It could never succeed: a daemon with no `node.yaml` exits at startup, and
one that runs has a `node.yaml`, which initialization refuses to overwrite.
It was one of the few requests handled before login, and each attempt wrote
an audit entry.

- **Before login, everything but `auth` and `auth_only` is refused** with
  `expected_auth_message`.
- **The `STORE_INITIALIZE*` audit events are gone** with it.
- **`AdminProtocolVersion` is 10.** Upgrade apadmin, apapprover and apsigner
  together.
- **`apstore initialize` is unchanged,** and remains the way to create a
  store.

## Audit entries that need no authentication are rate limited

An SSH connection as user `enroll` with an unknown key wrote two entries,
without limit, and needed only to reach the SSH port: 2,000 connections
wrote 961 KB in 14 seconds, enough to turn the three 10 MB files over in
minutes.

- **`enroll` connections now get the limit unauthenticated authentication
  failures have:** a burst of 20, then one every 6 seconds. The rest are
  counted in `ENROLL_SESSIONS_SUPPRESSED`.
- **A connection writes both of its session entries or neither.** An
  enrolled key's connections are not limited.
- **The limit is on the rate, not the total:** a flood kept up for days
  still rotates the log. The rotating release history is copied across
  rotation (above).

## Every admin command is recorded

Five kinds of admin command wrote no audit entry. Each now does, best
effort; none is refused for it:

- **`IDENTITY_UNLOCKED`:** how an unlock ended (`unlocked`, `recovery` or
  `failed`), from a login, an `unlock` command or startup. An unlock of an
  unlocked signer changes nothing, so only a refused passphrase is recorded.
- **`ADMIN_LOGIN_FAILED`:** a refused admin login, with a rate limit of its
  own.
- **`BACKUP_DELETED`, `STORE_RECONCILED` and `KEY_TYPE_CHANGED`:** a backup
  deleted, an explicit reconcile, and a template installed, imported or
  removed or a key type activated or deactivated, each also when it fails.

The audit log now opens before the startup passphrase is checked, so a
passphrase the store refuses is recorded before the daemon exits.

## A second signer on a data directory is refused

`apsigner` takes an exclusive lock, `.apsigner.lock`, before it touches the
store, and holds it until it exits. A second one started on the same data
directory exits 1 with `another apsigner is already using <directory>; stop
it first`. It used to find out only at the admin socket, after it had
deleted the first's unfinished backup import and generation staging and
unlocked the store.

- **Nothing is left behind:** the kernel drops the lock with the process.
- **Limits:** the lock relies on `flock` working across machines that share
  storage, and is per data directory. Starting a new signer before the old
  one has exited is now refused.

## `signer_locked` everywhere, and admin protocol 9

- **A policy or ASA set change on a locked signer answers `signer_locked`,**
  as every other admin command does. `identity_locked` is gone, so
  `AdminProtocolVersion` went from 8 to 9 (it is 10 since; see above).
  `apadmin asa add` and `asa remove` on a locked signer exit 3, not 1.
- **`/keys` reads one snapshot.** A reload between its two reads could pair a
  key with another revision's metadata.
- **`/status` shares `/health`'s check of the deleted archive,** reused for
  5 seconds, so its warning can repeat for up to 5 seconds after a prune.
- **An external-check origin has one in-flight limit** however a source
  spells its host, address or default port.

## Store and runtime fixes

- **The key watcher follows the generation in service.** After a policy
  apply, an ASA set change or a passphrase change it kept watching the
  superseded generation. It now moves at the end of every reload, and the
  signer logs `file watcher enabled` each time. A policy apply no longer
  triggers a second reload.
- **Disabling or removing a key type is refused** while any entry in `keys/`
  cannot be read as a credential.
- **An empty backup export passphrase is refused** before anything is read.
- **A failed template install, import or enable undoes its write** through
  the paths it wrote.
- **A rollback that leaves the signer in recovery answers `success: false`
  with `recovery_blocked`,** as a restore already did. A restore that waited
  on the store lock while recovery was entered now applies recovery's rules.
- **An unlock that lost to a lock during a failed reconcile** zeroes the
  keyring it opened, and a reconcile a lock overtook answers
  `signer_locked`.

## apadmin clears every secret on each transition, and shows unused source tokens

- **A lock, a recovery, every end of the admin session and shutdown** clear
  every secret apadmin holds. Each used to clear its own subset: a recovery,
  for one, left the login passphrase and the backup passphrases. A backup
  import under way keeps its passphrase until it commits.
- **Stored source tokens no source uses** are shown as `unused`, and a token
  a key that follows the node default left under its own selector as
  `unused (key)`. They can be removed, not set.

## Plugins are stopped, started and answered within bounds

- **Stopping:** a plugin's stdin is closed and its output read to the end,
  so its last words are kept. It is killed if it hasn't exited within 5
  seconds (1 second after a cancel). A plugin that keeps printing after
  end of input now uses the whole grace.
- **Starting:** a cancel reaches a plugin that hangs in `initialize`.
- **Replies** go through one writer and a queue of 16; the excess is
  dropped.
- **A run follows at most 64 continuations,** and at most 8 in a row with no
  transactions.

## A reserved network name over another chain's algod is refused

`mainnet`, `testnet` and `betanet` name Algorand's networks, but a client
could point them at any algod: a `testnet` pointed at mainnet spends real
funds. apshell now refuses to sign, or to switch to the network, when a
reserved name's algod reports another genesis hash:
`network name "testnet" is reserved for Algorand's testnet, but its algod's
genesis hash is wGHE… (mainnet)`.

- **A config that gives a reserved name to a private chain must rename it.**
  `localnet` and custom names may still stand for any chain.
- **A reserved name whose algod reports no genesis hash** is refused at the
  switch.

## The SSH client side is hardened

- **Enrollment replies** are read up to 4 KiB, and all server text the
  client shows is escaped and capped. A server that lets the client in
  without authenticating its key is refused.
- **A rotated host key replaces its pin:** apconsole rewrites
  `known_hosts` by rename instead of adding a second line, so its directory
  must be writable. Markers, hashed, multi-host and wildcard lines are kept,
  with a warning for each that still accepts another key.
- **A tunnel that drops before it is published is refused,** not installed.

## A lock waits for every signature in progress

A lock now cancels and waits for an in-progress non-rotating signature or
assembly before it clears the session and the keyring, as it did for
rotating accounts. The key use begins after approval, so a lock never waits
on an approval prompt.

- **A lock that lands after the signature is made, before it is returned,**
  withholds it, and a countermanding `SIGN_FAILED` names the transaction.
- **An approved request a lock or recovery cuts** records `SIGN_REJECTED`
  with `session_ended_after_approval`.

## Envelopes accept bounded Argon2id parameters

`store-root.enc` and standalone envelopes open with any `kdf_time` from 2 to 4 and
`kdf_memory` from 64 to 256 MiB, at 4 threads, checked before Argon2id runs.
New envelopes still write 2, 64 MiB and 4, so a later rise in the defaults
needs no new envelope version. An in-range edit of these values in
`store-root.enc` now reports a wrong passphrase, as an edited salt does.

## Rotating SLH-DSA is pinned to height 22

An ordinary build fails to compile at any other height of
`aplane.rotating-triple-slhdsa.v1`. The height-63 evaluation build needs
`-tags testmode`.

## Authenticated SSH connections and channels are capped

An enrolled or compromised client key could open connections and channels
without limit.

- **8 connections per key and 64 in all.** Enrollment connections keep their
  own cap of 8.
- **16 open `direct-tcpip` channels per connection.** apshell and the SDKs
  pool at most 2.
- **A client refused at the cap** is told so, and logs `disconnected: signer
  connection limit reached`.
- **The SSH server no longer prints `SSH key enrolled`** for a key that has
  only asked to be.

## Admin requests are decoded strictly

Every admin request but the displacement reply, `auth` included, is refused
if it carries an unknown field (`invalid_request`, or `invalid_auth_message`
at login) or trailing data (`invalid_message_format`).

## A locked signer answers `locked` on `/sign/assemble`

A passthrough key lookup on a locked signer answered 500 `internal`. It
answers 403 `locked`, as the other signing routes do.

## Admin settings, approvals and SSH sessions are audited

- **A setting change that does not tighten a guard** (turning
  `user_auto_approve` on or a requirement off, changing `passphrase_timeout`
  or `theme`, or saving the value it has) writes a durable
  `SETTING_CHANGE_INTENT` before it is saved. Without an audit log it is
  refused with `audit_unavailable`, or `audit_write_failed` if the write
  fails. A restrictive change never waits on the audit log. Every saved
  change writes `SETTING_CHANGED`.
- **`SIGN_APPROVED` names its `approval_source`:** `human`,
  `user_auto_approve` or `always_approve`. A policy rejection names the
  first rule it violated in `policy_rule_id`.
- **An enrolled key's SSH sessions are attributed to it,** as
  `client:<fingerprint>`. An enroll connection has no principal.
- **`PASSPHRASE_CHANGED` counts policy sidecars and source token files** as
  well as keys and templates.

## Cosigner groups must agree on their network

A cosigner refuses a group whose transactions name different networks or
validity windows that don't overlap (`bad_request`), before any policy or
external check runs. A mixed group could pass a network-scoped external
check that looked only at its first transaction. An external check's
response headers are capped at 16 KiB.

## Plugins get an environment allowlist and read only regular files

- **A plugin gets a base set of runtime variables** plus the ones its
  manifest declares in `env`. Credential, secret and proxy names are kept
  out even when declared. It used to get everything but a denylist.
- **Plugin manifests, checksums, files and `mcp.md`** are read only as
  regular files under a size cap. A symlink, a FIFO or a device is refused.
- **On macOS,** the sandbox no longer allows `mach-register`, and allows
  `mach-lookup` only for the services Go and Node runtimes, DNS and TLS
  need.

## Unlock, startup and a passphrase change build first and publish last

- **An unlock builds the whole view with a keyring opened from the
  passphrase, installs it, keyring included, and then fences** with the
  reading it took at its start. A build that fails installs nothing: an
  unlock begun locked leaves the signer locked with no keyring and registers
  no template, and one begun in recovery leaves recovery its own keyring and
  binding. The keyring the attempt opened is zeroed.
- **A content defect enters recovery's view**, bound to what the build found
  the root selecting and showing the policy it verified, with the keyring
  the attempt opened for an unlock begun locked. A reconcile that fails enters
  recovery's view of what the build found. A role conflict fails the node
  closed, and an unlock whose build finds one installs nothing, unless its
  reconcile had already failed and it enters recovery for that.
- **A failed unlock no longer publishes the policy it verified.** The old
  reload published the new policy before it failed; a locked signer now
  keeps the policy it had, and recovery shows the one its build verified.
- **A passphrase change builds with the new passphrase under store
  maintenance and installs before the maintenance ends.** A build that fails
  installs nothing and leaves the signer locked; the answer still reports
  the root as committed.
- **Every unlock exit audits what its build found**: the LogicSig keys the
  scan rejected are recorded and template notices logged on a failed
  unlock, a failed passphrase change and an unlock that a lock overtook, as
  on a published one. A role conflict found by the build of an unlock whose
  reconcile failed now fails the node closed too.
- **An unlock begun in recovery whose build fails after the root moved, or
  finds the root no longer authenticating, answers `recovery_blocked`**, as a
  reload does, and recovery is bound to what the build found, or to nothing.
  It used to answer `unlock_failed` and leave recovery's binding.
- **A failed unlock sends no keys-changed notification**, and an unlock that
  a lock overtook records no key reload, since no key went into service. A
  passphrase change publishes under maintenance, while the signer counts as
  locked, so it sends none either; the stage table worker picks the new
  keyring up on its next tick.
- **The old reload is gone**: `templates.ReloadService`, its hooks and the
  runtime's reload function. Every reload builds and then publishes.
- **The keystore methods only the old reload used are gone**: `Unlock`,
  `Scan`, `ScanSelection`, `BindStoreRootSelection`, `ClearCache`,
  `GetCache` and `GetScanWarnings`. A build scans with
  `keystore.ScanGeneration`, and a publish installs with `Install`. Tests set
  up a store with `keystoretest`.

## Key, template and watcher reloads build first and publish last too

- **Key generation, import and deletion, every template operation and the
  file watcher now reload the way a commit's reload does**
  (`productruntime.Runtime.Reload`): the whole view is built first, and a
  build that fails changes nothing live. A transient failure, such as a
  `keys/` directory that cannot be read, keeps the view in service, policy
  included; the reload once published the new policy before it failed.
- **A store root that no longer authenticates enters recovery** for these
  reloads too, bound to no generation. It once kept the signer unlocked
  serving its keys with no binding.
- **The answer comes from the reload, not the state.** A change whose reload
  entered recovery answers `recovery_blocked`, for a content defect or a
  root that no longer authenticates; one whose reload kept the view answers
  `reload_failed`, or `internal_error` for a key change. The key change's
  recovery message reads "the reload after it entered recovery".
- **A template activation whose reload fails registers nothing**, and a
  failed template install's rollback no longer unregisters a provider. It
  once unregistered one registered under the same key type before the
  install.

## After a store-root commit and in a reconcile, a reload builds first and publishes last

- **The reload that follows a policy apply, an ASA set change, a restore or
  a rollback, and a reconcile's, builds the whole view before it installs
  any of it** (`startup.Build`, `productruntime.Runtime.reloadView`). A
  build that fails changes nothing live: no provider is registered, no
  policy or token index is published, and the binding does not move.
- **One failure rule, decided by facts.** A role conflict fails the node
  closed; a store in doubt, a root that moved off the bound generation or
  does not authenticate, and a content defect enter recovery; anything else
  keeps the view in service. After a commit every failure enters recovery,
  as before.
- **Recovery publishes no keys and no source tokens** when it is entered
  outside an unlock. Its view keeps the keyring, is bound to the generation the store
  root selects, shows the policy the build verified or none, and stops the
  key session: a request already signing whose next key load comes after the
  entry answers `locked`. In recovery the key count is 0 and every per-key
  policy document shows as not held. An unlock begun in recovery whose load
  fails after reading the token files still leaves the token index that load
  published. A restore or a rollback begun in
  recovery publishes its keys at the reconcile that follows, not before.
  Recovery once kept the key maps and the token index it was entered with,
  and a policy from before a commit stayed visible when the reload failed
  before verifying the new one.
- **An uncertain commit still enters recovery before its build**, so no
  request signs against the generation being replaced while the build runs.
- **A reload that a lock overtook sends no keys-changed notification** and
  does not wake the stage table worker.
- **Every entry into recovery outside an unlock logs its cause and pushes a
  recovery `status` to the admin session**, as a reload's entry for a content
  defect already did.

## A reload registers its templates as one batch

- **Every template is prepared and checked before any is registered**, and
  the ones to activate are registered together under one hold of the
  provider registry's lock (`lsigprovider.RegisterBatchIfAbsent`). A
  template whose provider breaks the provider contract is refused at
  preparation, by install, import and reload alike, where it once panicked
  at registration.
- **The reload and template administration reach the provider registry
  through the runtime** (`productruntime.Runtime.ProviderRegistry`): the
  reload's registrations and lookups, and the unregistration of a removed or
  disabled template. It is still the process-wide registry; the handle is
  what a registry per identity would replace. The key scan's signature-size
  lookups still read the process-wide registry directly.

## The keystore installs its keyring, binding and key cache together

- **`keystore.FileKeyStore.Install` replaces the keyring, the generation it
  is bound to and the key cache in one step**, and returns the keyring it
  replaced to be zeroed once no callback uses it. `ScanSelection` scans the
  selected generation without installing anything, and the key maps and
  signing summaries are built from a scan result (`Contents`). A scan that
  succeeds and a lock use `Install`; an unlock and a scan that fails keep
  the key cache they found.
- **A lock now empties the keystore's key cache with its keyring**, as it
  already empties the runtime's key maps. A locked signer's keystore no
  longer lists keys a lock had left behind.

## One sequence after a store-root commit

- **Policy apply, the ASA set changes, restore and rollback follow a commit
  the same way** (`productruntime.Runtime.FollowCommit`): after one whose
  outcome is uncertain the signer enters recovery and then reloads; after
  one that landed it reloads, and enters recovery if the reload fails.
  Answers and states are unchanged.
- **`genstore.Mint` reports what it left the store root selecting** (not
  committed, committed, or uncertain). The four callers' own read-backs of
  the root are gone: the root commit already reports a replacement it
  cannot settle as uncertain.
- A restore whose commit is uncertain enters recovery after its keyring
  callback returns, still before the store mutation lock is released, as the
  other callers do.

## An unlock runs in one hold of the store mutation lock, and a lock always wins

- **A lock that lands during an unlock request stands.** The request answers
  `unlock_failed` with `signer locked during unlock` and leaves the signer
  locked, whichever way it would have ended. A lock during the passphrase
  check of an unlock of an unlocked signer was once followed by that
  unlock's load and publish, and a lock during an unlock's reconcile that
  then failed was undone by the request's entry into recovery.
- **An unlock request runs wholly under the store mutation lock**, from its
  state read to its publish. A store change that ends in doubt lands before
  or after it, never inside: an unlock begun in recovery no longer publishes
  over a recovery entered after its reconcile, which let the signer sign
  without the reconcile recovery needs. An unlock whose reconcile fails no
  longer ends a session another request published beside it.
- **An unlock that arrives during a passphrase change waits for it**, then
  is refused with the old passphrase and unlocks with the new one.
- **An unlock of a locked signer derives from the passphrase once**, good or
  wrong: the keyring it opens reconciles, builds and is installed. An
  attempt that has lost to a lock loads nothing.

## An address collision on unlock enters recovery; startup unlocks as an admin request does

- **An unlock that finds two key files for one signing address enters
  recovery**, as one that finds a malformed key file does. It answered
  `unlock_failed` and left the signer locked; a headless signer did not
  start. Once the duplicate file is removed, a reconcile lifts recovery.
- **The startup unlock of a headless signer runs the unlock an admin request
  runs**, with the same fence against a lock and the same fall back into
  recovery. It published the unlocked state without the fence.
- **A wrong passphrase ends an unlock at the reconcile that finds it.** It
  went on to an entry into recovery, which opened the store root again
  before it failed.
- Unlock outcomes are decided by error values instead of message text. The
  messages the admin client shows are unchanged.

## A reload that finds a content defect enters recovery

- **A reload that found a generation that fails validation, or an address
  collision,** published no keys and left the signer unlocked. It now
  enters recovery, with signing blocked and the keyring kept for a
  reconcile. That covers the watcher, key and template changes, reconcile
  and the rescan after a restore. A defect no longer heals when the file is
  removed: reconcile or unlock.
- **The operator sees it:** the signer logs `identity is recovery-blocked:
  <cause>` and apadmin opens its recovery screen. Key and template commands
  answer `recovery_blocked` with the defect.
- **An unlock from recovery whose load fails keeps recovery's keyring,** so
  reconcile, restore and rollback still work.
- **Key generation, import and deletion are audited** right after the write,
  also when the reload after it fails.
- **A template whose record drifted is refused when enabled,** with both
  fingerprints and the re-import remedy.

## An unlock of an unlocked signer no longer reloads

- **An unlock request on a signer that is already unlocked checks the
  passphrase and answers with the session's key count.** It no longer
  reconciles the generations, reopens the keyring, or republishes the
  policy, the key indexes or the source token index. A wrong passphrase is
  refused and changes nothing. Unlocks from locked and from recovery work as
  before, and an apadmin login to an unlocked signer already skipped the
  unlock.
- **Why.** The reload replaced the keyring under the session in service, and
  one that then failed closed it again: the unlock answered `unlock_failed`,
  nothing locked or entered recovery, and the signer said unlocked and
  refused to sign. The reload also republished state it had read before a
  concurrent change, so a source token removed on another connection during
  a second unlock could stay in memory and go on being sent, and one just
  set could go missing.
- **Unlocks run one at a time, and an unlock's state check and reload hold
  the store mutation lock.** A second unlock that arrives while the first
  is loading waits for it and then answers from the session it published.
  No reconcile, policy apply, ASA set change, token change or passphrase
  change lands during an unlock's reload. An unlock still never publishes
  over a recovery that a store change entered after it began.
- **An unlock is answered from the session only if the signer stays
  unlocked through its passphrase check.** One that a lock overtakes during
  the check goes on as an unlock of a locked signer. An unlock whose
  reconcile fails after another unlock published answers from that session
  instead of putting it into recovery, and logs what the reconcile found.
- **A reconcile that finds the signer locked once it holds the store
  mutation lock is refused** with `signer_locked` and reloads nothing, as
  restore and rollback already were. It once reloaded, and an unlock still
  in flight could then publish over a reload that had failed.

## Cosigner policy documents can describe external checks

- **A cosigner document can name REST sources and checks over their
  answers.** `external_sources` and `external_checks` say what the cosigner
  looks up for a request and what the JSON answer must hold before it signs.
  Checks only refuse; they never allow what the policy rejects. `apadmin
  policy`, `appolicy` and the schema accept, check, explain and compare the
  two fields.
- **The cosigner makes the lookups** for a request its policy would sign, and
  signs only if every check passes. A lookup that times out, is redirected,
  answers anything but 200, or answers something that is not strict JSON
  refuses the request. The requester is told which check refused; what the
  source answered stays in the cosigner's audit log. A lock ends lookups in
  flight at once.
- **`apadmin source token` keeps a source's token.** `set` prompts for the
  token without echo, or reads it with `--token-stdin`; `remove` deletes it;
  `list` shows, per selector, the sources with a token, when each was set,
  and whether the policy document uses it (`in use`, `unused`, `needed`). No
  command shows a token. A check on a source whose token is not set refuses
  with `external_check:<id>:token_not_set`; `apadmin policy check` and
  `apply` on an unlocked node, and `policy rescue`, warn of it. apadmin's Key
  Details for a cosigner key shows its sources' token state and sets or
  removes a token. Removing a token does not revoke it: earlier generations
  and earlier backups keep a copy.
- **Tokens are kept encrypted in the store with the cosigner key.** Every
  store generation now has `source_tokens/`, which on a cosigner node holds
  one `<selector>.enc` per policy selector with tokens (a Witness Key ID or
  `default`), and `deleted/source_tokens/`, where a deleted key's tokens are
  archived. A passphrase change re-encrypts them with the keys.
- **A backup carries a cosigner key's tokens with the key**, encrypted under
  the export passphrase beside the key and its policy, and restore writes
  them with the key, so its checks can authenticate at once. `restore
  preview` and `apstore verify` name the sources a key has a token for, never
  a token. A destination that holds different tokens for the key is a
  conflict that `--replace-existing` resolves; identical tokens are left
  alone. Rolling the restore back brings back the tokens the key had before,
  also after a passphrase change, and a token set or removed after the
  restore keeps rollback from running, as a key change does. `apstore
  rebuild` writes them too. The node default's tokens are not carried; set
  them again on the new node. An archive may now hold 24,600 entries and an
  8 MiB sealed manifest, enough for a credential, a policy and tokens for
  each of 8,192 keys.
- **`apstore source token discard <selector>`** deletes a token file that no
  longer decrypts, which keeps every unlock in recovery. Run it with the
  daemon stopped; it deletes the file without reading it and archives
  nothing, and the selector's sources then refuse with `token_not_set` until
  their tokens are set again. A recovery-mode restore with
  `--replace-existing` also replaces a damaged token file of a key whose
  backup carries its tokens.
- **`appolicy try` judges external checks offline.** It asks no source: it
  lists the lookups the cosigner would make, as `GET` requests rendered from
  the transaction, and says `conditional_approve` when the policy approves
  and a check that applies has no answer. `--answer CHECK-ID=FILE` judges a
  check on a canned answer with the cosigner's own rules. Every check that
  applies passing makes the outcome `approve`; one refusing makes it
  `reject` with the check's rule ID, and try shows what failed and the
  request, for example `/risk/score = 72, want le 30`. An answer the cosigner
  would not read, such as one over the source's size or with a duplicate
  key, is a failed lookup. A unit that lacks a fact its check uses, such as
  `amount` on a close-out, is refused with `missing_fact` without any answer.
  An answer for a check that does not apply is bad input. The terminal UI's
  try form takes the same answers.
- **Saved cases answer external checks.** A case may give, per check,
  `answers` (one answer for every unit, or one per request path) and
  `failures` (`timeout`, `status`, `not_json`, `pin_mismatch`,
  `token_not_set` and others) to pin the fail-closed outcomes, and may expect
  `conditional_approve`. `appolicy test` runs them through the same code as
  `try --answer`. The cases format keeps its name.
- **An export of a cosigner records which sources have a token**, names
  only, for every key with a token, one that follows the default and has no
  document of its own included, and `appolicy check` warns of a source whose
  token the document's key lacked at the export. Token names are readable
  only at `policy.update`: an export by a session without it records none,
  and `apadmin policy check` gives such a session no missing-token warning.
  A token set after the export does not make the export stale.
- **The admin protocol gains messages; its version stays 8.** It adds `source_token_set`,
  `source_token_remove` and `source_token_list` (whose listing of every
  selector pages with `after`), the source names in a `restore_preview` key
  and a `restore_backup_result`, and `source_token_files_migrated` in a
  `change_store_passphrase_result`.

## This release is new-install only

- **The installer's minimum supported upgrade version is v0.52.0**, so an
  install from v0.51.0 or earlier, or a development build before v0.52.0,
  needs a fresh install root. The release archive's `install_readme.txt`
  says so before the installer does anything else.

## A restore skips a key it cannot use

- **One key no longer blocks a whole restore.** A restore used to check the
  whole selection before writing anything, so one key this release cannot
  use (an older format, an unsupported or role-forbidden key type, a missing
  provider) refused the whole backup. That key is now skipped with its
  policy and reported with the reason, and the rest restore together as
  before. `restore preview`, the restore result, the restore audit record
  (`skipped_keys`) and apadmin's restore screens all list the skipped keys,
  and `apstore rebuild` prints them. A damaged archive is still refused
  whole, as is naming a skipped key with `--address` and a restore with
  nothing left to restore.
- **Import takes such a backup.** `apadmin backup import` accepts a backup
  holding a key a restore would skip, names such keys with the reason, and
  a restore from it restores the rest. The keys are checked for the
  importing node's role. A damaged archive is still refused, and so is one
  with no key this node could restore; a cosigner's backup on a signer is
  refused as "this is a cosigner backup; a signer node cannot restore it".
  apadmin's batch output now escapes terminal controls in what the daemon
  sends.
- **What else changes.** A restore preview now fails whole when a member
  does not read or decrypt; it used to list that key with an error.
  `apstore rebuild --address` no longer examines the members it does not
  select, so a bad unselected key no longer blocks it. `apadmin restore
  preview` exits 0 when some keys are skipped, and non-zero only when
  nothing would restore.
- **Verify still fails.** `apstore verify` answers whether every key would
  restore: it lists every key a restore would skip and exits non-zero. A
  backup this release creates is checked the same way, so it always
  restores whole.
- **Admin protocol.** `restore_preview` replaces `errors[]` and the per-key
  `error` with `skipped[]` (`selector`, `reason`); `restore_backup_result`
  and `commit_backup_import_result` gain `skipped[]`. Each lists at most 64,
  with long reasons cut, and counts the rest in `skipped_omitted`.
  `restore_backup_result` also lists at most 64 restored, identical and
  conflicting keys, with `restored_omitted`, `identical_omitted` and
  `conflicts_omitted`, so a reply always fits one admin frame. An archive
  holding a policy for no credential in it is now refused by restore as
  well as by verify.

## apshell opens no local port to the signer

- **Only apshell can use its connection to the signer.** `connect` used to
  open a port on 127.0.0.1 and forward it over SSH, and any process on the
  client machine could send requests through it under the client's enrolled
  key. apshell now opens an SSH channel for each HTTP connection itself, as
  cosigner connections already did, and nothing listens. Several clients,
  on one machine or many, each still connect with their own key. `connect`
  reports `Signer verified over SSH at <target>`, and its result no longer
  carries a `port`.

## A split send numbers its requests

- **A send to several recipients says which one is up.** Without `atomic`,
  `send` asks for each transaction on its own, and the review now says
  `Single transaction · 1 of 3`. The client gives the place as an optional
  `batch` label on `/sign`, the component and the rotating sign requests; the
  signer shows it as the client's and it decides nothing. The SDKs' request
  types carry it too.

## An unlock waits for a lock to finish

- **An unlock that arrives during a lock waits for the lock's cleanup.** A
  lock wipes the keys once the key users in flight let go: a rotating sign, a
  mnemonic export, the stage table worker. An unlock that arrived before then
  reported the signer unlocked, and the wipe then took its keys, so every
  sign failed until the next lock and unlock. The unlock now waits for the
  cleanup to finish, which takes as long as the slowest of those key users,
  a rotating sign waiting for its approval included. Store maintenance that
  ends during a lock waits the same way.

## Cosigners can hold Ed25519 keys

- **A new cosigner key type, `aplane.witness-ed25519.v1`.** A cosigner node
  generates one beside `aplane.witness-falcon1024.v1`, which its Generate list
  still offers first, and exports, backs up and restores it the same way.
- **Plain host accounts take either cosigner type.** `aplane.falcon1024.v1`
  and `aplane.ed25519.v1`, with or without bounds and in every preset, take
  the type the cosigner's exported file names; the account form needs no
  choice. On a Falcon account an Ed25519 cosigner is a second algorithm beside
  the spending key's, a hedge against a weakness in Falcon, though not against
  a quantum computer; the generation review says the cosigner is classical.
  The account records the type as `cosigner_key_type` when it is not
  Falcon-1024, so every existing account and program is unchanged. Composed
  templates stay Falcon-cosigned.
- **A cosigner refuses to cosign a rekey to its own Ed25519 key's address.**
  That key signs only component messages, so the account could never spend
  again. A listed rekey never reaches the cosigner, so generation warns, without
  refusing, when a rekey-to list names the account's own Ed25519 cosigner.
- **`/keytypes` lists the cosigner types a key type takes.**
  `cosigner_component_key_types` replaces `cosigner_component_key_type` there,
  in the SDKs and in apadmin's key type info; `/keys` still names each
  account's one type.

## apadmin draws each signing request

- **The signer sends a typed review with every signing request.**
  `sign_request` carries `review` (`aplane.review.v1`) beside the text
  description, and the text is printed from the review, so the two cannot
  disagree. apapprover stays text-only.
- **apadmin draws the review in the whole window.** A group is a list, lanes
  (a column per account or app, an arrow per movement) or a table, chosen by
  the request's shape; `v` cycles them and `t` shows the text. The detail pane
  shows the selected transaction's fields and warnings, then the request's
  warnings, the accounts (each full address with a colour mark) and what the
  signer changed.
- **Balances and signability.** Right before the prompt, after every gate,
  the signer reads each account in the review from its own algod for the
  request's network. The review shows the round, each ALGO balance, and
  whether the signer can sign for the account. The read is display only; when
  it fails the review says why and the prompt goes out.
- **Lookalike accounts.** The review warns when two different addresses in one
  request share six or more characters at both ends. apshell's `send` and
  `sweep` warn when a recipient looks like a held account or an address-book
  entry, and ask before anything is signed.
- **A rekey to a key the signer holds is a notice,** shown without alarm. It
  still forces review under `always_review_warnings`. A rekey anywhere else
  stays critical.
- **Operators get four minutes to answer.** `approval_wait` defaults to 4m
  instead of 60s.
- **Key types are named by how they sign:** "Native Ed25519", "Native
  Falcon-1024", "LogicSig Falcon-1024" and "LogicSig Ed25519", in apadmin and
  in `/keytypes` `display_name`. The Generate list and the bounds preset screen
  show the selected choice in a box under the list, and every file name field
  offers ctrl+o.

## The signer reads a rotating account's stage from its last spend

- **An optional Indexer per network finds a rotating account's stage.**
  Configure `networks.<network>.indexer` (`server`, `token`) in the signer's
  `config.yaml`. A fresh install's config names Nodely's public Indexer for
  `mainnet` and `testnet`, beside the algod endpoints the installer writes;
  an existing `config.yaml` is left as it is. The signer has no built-in
  provider, so deleting the entry and restarting turns the lookup off. When the signer cannot place an account's authorizer, its
  search first reads the account's last confirmed rekey from the Indexer and
  tries the stage that spend's program names, plus one. The lookup is one
  request for one result, within ten seconds and a 128 KiB response, once
  per search, used only if the account sent it. Anyone holding the clawback
  address of any asset can hide that spend from the lookup with one
  zero-amount clawback naming the account, at one minimum fee; the signer
  then searches as it does without an Indexer. A larger limit would only
  multiply that cost, so the lookup asks the Indexer for its lightest query.
  After a restore or
  on a new machine the account usually resolves on the next pass, after one
  derivation. The stage is a candidate only: the signer accepts it when the
  address it derives from the seed is the authorizer its own algod reports.
  Without an Indexer, or when the lookup cannot be done or does not match,
  the search runs as before; a candidate that does not match costs it one
  stage. `rotate recover <account>` without `--stage` begins with the same
  lookup. `rotate status` and `/status` (`recovery.lookup`) show what it
  found, and the signer logs one line per lookup. The setting is file-only;
  apshell and apadmin have none. `aplocalnet` writes the LocalNet Indexer
  (`http://localhost:8980`) into the signer's config when it uses the
  default algod and the config names none, or the one `--indexer-url`
  gives, which must be an http or https URL with a host.

- **`rotate status` says when the signer's view is of another authorizer.**
  The authorizer is read by apshell now and the signer's line is from its
  last finished pass, so after a spend the two could show a stage beside an
  authorizer it did not belong to. The signer line now reads `sees another
  authorizer`, names the authorizer and round the signer saw, and no longer
  calls that stage live or gives its readiness; it says the alerts and notes
  below come from the same read. It does not say which read is older. An
  account with no entry in the signer's status shows `no view of this account
  in its status`. The JSON result gains `signer_view_differs`.

- **This release is new-install only.** The installer's minimum supported
  upgrade version is v0.50.0, so an earlier install, or a development build
  before v0.50.0, needs a fresh install root.

## Rotating stage programs carry their stage number

- **Every stage program opens with its stage number.** The XMSS, WOTS+C
  and SLH-DSA rotating key types put the number in an eight-byte constant
  right after `#pragma version 13`. The program never reads it. The program
  of an account's last confirmed spend is public on chain, so it shows which
  stage signed, and the live stage is that number plus one. Pass it to
  `rotate recover <account> --stage N` after a restore. The number grants
  nothing: the signer still accepts a stage only when the address it
  derives matches the authorizer its own node reports.
- **Rotating accounts from earlier builds cannot be opened.** Every stage
  address changed, the account address among them, so this build derives a
  different account from the same seed and cannot sign for one created
  earlier. The key types keep their names. Empty every rotating account that
  holds funds, on any network, before you use this build.
- **Stage programs are 11 bytes longer and cost 2 more opcode units.** XMSS
  is 2,672 bytes (2,675 salted) with a ceiling of 95,859. WOTS+C is 2,494
  (2,497) at exactly 15,723. SLH-DSA is 2,845 (2,848) with a ceiling of
  68,647. Group sizes and minimum fees do not change.
- **The signer refuses a program that names another stage.** Before any
  stage key signs, the signer parses the program it derived again and
  requires it to carry the stage it signs for, so a refusal costs no
  one-time leaf. The open test of the next stage, which runs before a spend
  rekeys the account to it, makes the same check.
- **apshell checks the stage number of a signed spend.** The spend's program
  must carry the prepared stage's number, or the group is not submitted. The
  SDKs do not check it yet.

## apshell checks more of what the signer plans

- **A `presign-plan` plan may not change the fee of a slot the plugin
  signs.** The plan check let a fee rise on any slot the mutation report
  listed. The signer never raises the fee of a slot it does not sign: it
  charges the authorization cost the plugin declares for its slot to the
  APlane-managed slots. So a faulty signer could raise the plugin's fee, and
  the plugin then signed it with no approval of the signer's. Such a plan is
  now refused before the plugin is called, as `plan changed the fee of
  plugin-owned slot at index N from A to B microAlgos`, whether or not the
  report lists the change. A raise on a managed slot is unchanged. Nothing
  changes while the signer plans correctly.
- **JS `plan()` checks the plan before it returns it.** It handed the
  signer's answer to the script unchecked, so a faulty signer could change a
  field, and a script could pass the changed bytes on to a counterparty.
  `plan()` now applies the check the `presign-plan` and cosigned flows apply:
  canonical bytes, the report's counts, no change but the group ID and the
  fee raises the report lists, and canonical dummies appended. A foreign
  position's fee may not change, as in `presign-plan`. A group with a
  passthrough position must come back exactly as sent, with nothing
  appended: any change would void its signature. A plan
  that fails throws `plan() error: invalid group plan: <reason>`. A plan that
  passes is returned unchanged, with its mutation report.
- **Every plan check holds the group ID to the planner's rules.** The
  `presign-plan`, cosigned and JS `plan()` checks share one function. A
  single transaction must come back with the group ID it was sent with, and
  a report of a group ID change for one is refused. A group whose
  transactions all carry a group ID may not come back regrouped without a
  fee raise or a dummy. Only the cosigned check refused that before.

## Plugin reviews say who authorizes each slot

- **A pregrouped-signed review names each slot's authorizer.** That review is
  the only gate a plugin-signed group gets, but it was built from the bare
  transactions, so a slot spending from your own account through a delegated
  LogicSig read like any other. Each slot now shows an `Authorized by:` line,
  the one the signer's prompt gives a passthrough slot: a single signature by
  the sender or by a named authorizer, a multisig, a LogicSig account or a
  delegated LogicSig. Nothing checks the signature here; the network does.
- **Every plugin review shows each slot's valid rounds.**
- **A slot the plugin signs is marked for each held aplane key it involves.**
  `THIS SIGNER HOLDS THE APLANE KEY FOR THE SENDER; apsigner does not sign
  this slot` is shown when the signer holds the sender's key, whoever the
  envelope names. `THIS SIGNER HOLDS THE APLANE KEY FOR <address>, NAMED IN
  THIS SLOT'S AUTHORIZATION; apsigner does not sign this slot` is shown, as
  well, for each other held address the signed envelope names: its auth
  address and every multisig subsignature key, a LogicSig's multisig
  included. A presign-plan slot is not signed yet at the review, so only its
  sender is judged there. The held addresses are the key list the check
  fetched when the group rekeys, and otherwise apshell's signer cache, which
  can be out of date. The marks are advice. They refuse nothing and fetch
  nothing.

## Plugin reviews name draft fees as before planning

- **The fee line of a plugin review says when the fees are not final.** In
  the default flow and in `presign-plan`, apsigner plans the group after the
  review and may raise its fees, but the review showed `Fees paid by
  APlane-managed accounts` as if they were final. The line now reads `Fees
  paid by APlane-managed accounts before planning`, and says that any raise
  is reported when the command ends, as the `Fee adjustment` and `[PLUGIN]
  Signer raised fees` lines already do. The line is shown whenever the group
  has an APlane-managed slot, a zero total included. A total too large for
  64 bits is shown as too large to add up, where it used to wrap to a
  smaller number or vanish.

## A payment to the zero address is a warning

- **Warning analysis flags ALGO paid to the zero address.** A builder that
  leaves a payment's receiver unset sends the amount to the zero address,
  where no one can spend it. The approval prompt showed that address like
  any other and warned of nothing. A payment of a non-zero amount to it is
  now a warning (`Receiver`), in the signer's approval prompt and in
  apshell's review of a plugin group. Like every warning, it asks for review
  under `always_review_warnings` on the signer's own slots. On a passthrough
  or foreign slot it asks for review even with `always_review_warnings` off,
  as every warning does there: a group in which another party's slot pays
  ALGO to the zero address is now reviewed under `always_review_warnings`.
  Such a group was already left to the operator, since Always Approve never
  applies to one, so whether it prompts is unchanged: it does with User
  Auto-Approve off and does not with it on. What changes is the review rule
  the console and audit log record for it. It refuses nothing. A zero
  payment to the zero address, an asset transfer to it and an unset
  close-to are not flagged.

## JS app calls refuse reference lists that are not arrays

- **`appCall()` and `appCallRaw()` refuse `apps`, `assets` or `boxes` that is
  not an array.** `{apps: 456}`, `{assets: "31566704"}` or `{boxes: "name"}`
  was read as an empty list, so the call was built with no foreign
  references and no error. Each is now refused as `invalid apps: expected an
  array, got a number`, as `accounts` already was; `null` and `undefined`
  are refused too. `appCall()`'s `args` is refused the same way when it is
  not an array; it was read as no arguments. An empty array is unchanged.

## JSON transaction files must state what they decode to

- **`sign <file>` and JS `sign()` compare a JSON transaction with what was
  decoded from it.** The SDK's decoder accepted a 31-byte `votekey` and
  padded it with a zero (the account then can't vote), turned a 16-byte `am`
  into a different hash, cut a 33-byte key, rounded `9007199254740993.0`,
  and read `1e3`, `"5"` and a list of byte numbers without a word. Each
  transaction in a JSON object or array is now compared, field by field,
  with the SDK's JSON encoding of the decoded transaction, and a difference
  is refused, naming the transaction and the field. Base64 must be spelled
  as the SDK spells it, so `"QR=="` (stray bits) and a value with a line
  break in it are refused. Addresses may still be base32, so a `txnjson/`
  file reads back. A field at its zero value must be
  left out, as the encoding leaves it out: the decoder read `"amt": ""` as
  no amount and `"note": {}` as no note, and any explicit `0`, `false`,
  `""`, `[]` or `{}` field is now refused. An empty entry inside a list is
  written as the SDK writes it. A file that is not valid UTF-8 is refused:
  the SDK signed the raw bytes of an asset name such as `a\xffb` while the
  comparison read U+FFFD. A `\u` escape for half a surrogate pair, which
  both decoders read as U+FFFD, is refused too. Unknown keys were already
  refused by the decoder. The `{"txn": [...]}` and msgpack forms are
  unchanged.

## Write mode keeps every digit

- **A `txnjson/` file states the transaction's numbers exactly.** Write mode
  read the SDK's JSON through float64 before indenting it, so an amount,
  fee, round, asset ID or asset total past 2^53 was rounded, and one near
  2^64 was written as a number that is not a uint64, in a file named after
  the real transaction ID. Numbers are now copied as written. Addresses are
  still base32 and the indentation is unchanged.
- **A `txnjson/` file is written only if it reads back as its transaction.**
  Write mode now reads each file with the reader `sign` uses before writing
  it, and requires the transaction it is named after. An asset name that is
  not UTF-8 was written as U+FFFD, a nil app argument as `null`, and a state
  proof with reveals as invalid JSON; such a transaction is now not written,
  and a warning says it cannot be written exactly as JSON and why. The
  submission is unaffected.

## `send` refuses an account listed twice in a set

- **A set of senders or receivers may name each account once.** `send`
  built one transaction per listed account without looking for repeats, so
  `send 100 usdc from treasury to [@team bob]`, with bob also in `@team`,
  built two transfers to bob, and a plain send submitted each on its own.
  The sets are now expanded to addresses and a repeat on either side (an
  alias and its address, a set and one of its members listed again, or a
  stored set holding an address twice) is refused, naming the account and
  whether it is a sender or a recipient, before anything is prepared. This
  holds for plain and atomic sends. `sweep`, `validate` and `balance` are
  unchanged.

## A LogicSig argument can name the account it is for

- **`arg:<account>:<name>=<value>` gives an argument to one account's
  transactions.** A command gave every `arg:` word to every transaction it
  built, so a group with two LogicSig accounts that take different arguments
  (a hashlock's `preimage` and another's `secret`, or a hashlock and a Falcon
  LogicSig account) was refused by each account for the other's argument and
  could not be signed, and two hashlock accounts in one group could not be
  given different preimages. `arg:<name>=<value>` still goes to every
  transaction; with an address or an alias before the name, the argument goes
  only to the transactions that account sends. An account that is not one of
  those the command was asked to send from is refused before anything is
  sent; for a set the set is expanded first, and a `sweep` source that is
  skipped still counts. A name given twice to one transaction is refused once
  each account is resolved to an address: twice for one account (an alias and
  its address, or two aliases), or both with no account and for an account.
  An argument name may not contain `:`. apshell places arguments only by the
  account named, never by what a key declares. See
  [USER_COMMANDS.md](USER_COMMANDS.md#logicsig-arguments).
- **The signer refuses `lsig_args` for a native key.** An ed25519 or native
  Falcon key has no program to give arguments to; `/plan`, `/sign` and
  `/sign/component` dropped them without a word, so a mistyped argument on a
  native account was ignored. They now answer 400 naming the position and the
  key, before planning or approval. An argument given with no account to a
  group or set that includes a native account is therefore refused on that
  account's position: name the LogicSig account instead. HTTP API and SDK
  callers that sent `lsig_args` to a native key get the same 400.
- **An atomic `send` to or from a set carries LogicSig arguments**, each
  position getting its own sender's. It refused `arg:` before.
- **Plugin commands.** The arguments go to the plugin's first result, and the
  accounts are the senders of its transactions. A first result that succeeds
  with no transactions is refused rather than its arguments dropped, and its
  continuation is not run; one that fails is reported as the plugin's own
  failure. An argument that reaches a `presign-plan` position the plugin
  signs, given for every transaction or naming its account, is refused
  before the group is shown: the plugin is asked to sign with no arguments.
  `pregrouped-signed` still takes none.
- **The client's check of required arguments and lengths reads the key that
  signs.** It ran before the auth address was refreshed and read the
  sender's own key, so an account rekeyed to a LogicSig key was checked
  against the wrong key's arguments, and a LogicSig account rekeyed to a
  native key was refused for its own key's required argument. It now runs
  after the refresh, against the key that signs for the sender.
- JavaScript's `lsigArgs` option is unchanged and goes to every transaction
  the call builds; the JS API has no per-account form.
- Known limit: two transactions from the same sender in one command get the
  same arguments.

## The rotating approval prompt states the signer's charge

- **`/sign/rotating/sign` prompts with the fee prepare added.** The
  prompt showed the spend's final fee, the dummies and the contributions, but
  not how much of the fee was the signer's authorization charge, so a client
  that padded its own fee read the same as an ordinary charge. It now prints
  `N microAlgos of fee added when the spend was prepared`, above "The fees
  shown already include these". It is not worded as the planning prompt's
  "Group fee adjustment", since this request changes nothing. Display only: what is signed, the
  approval binding and the order of the checks are unchanged. A
  `/sign/component` group, never raised, shows no adjustment.

## apshell refuses repeated options and transactions for another network, and JS plugin() runs every step

- **A single-valued option given twice is refused.** Only `fee=` refused a
  repeat; every other option took its last value, so
  `app call ... --pay 100000 ... pay=10000000` sent the larger payment and
  `... from alice ... from treasury` signed from treasury, with no error. Each
  is now refused with `<option> given more than once`. This covers `note=`,
  `arg:<name>=` for the same name, app call's `from`, `--abi`/`abi=` and
  `--pay`/`pay=` (each one option in either spelling), `oncomp=`, the approval
  and clear programs, `app deploy`'s schema options and `extra-pages=`, sweep's
  `leaving`, keyreg's `key=value` options, `generate` parameters, and the
  value flags of `rotate recover`, `enroll` and `endpoints add`. List options
  (`--arg`, `arg-raw=`, `account=`, `app=`, `asset=`, `box=`) and `arg:` with
  different names still repeat.
- **A transaction for another network is refused before it is signed.** The
  signer refuses a genesis hash it does not recognize, but a plugin or a
  transaction file could carry one it does: on a testnet shell, a plugin's
  mainnet payment was signed under mainnet policy and sent to the testnet
  algod, whose operator then held a valid mainnet transaction. apshell now
  compares each transaction's genesis hash, and its genesis ID when set, with
  the active algod's before `/plan` or `/sign`, and refuses a mismatch as
  "transaction at index N is for another network", naming both networks when
  they are known. This covers plugin drafts in the default and `presign-plan`
  modes, a plugin's `pregrouped-signed` group (refused before it is sent to
  algod), transaction files given to `sign` and JS `sign()`, and the requests
  JS `plan()` sends, passthrough entries by their inner transaction; a
  `plan()` request that is not a canonical transaction is refused before
  `/plan`. The genesis comes from the suggested-parameters read the consensus
  check already makes, so no algod call is added; that read is reused for up
  to 30 seconds per algod client. An algod that reports no 32-byte genesis
  hash is refused.
- **JS `plugin()` follows plugin continuations.** It submitted the first
  step's transactions, ignored the plugin's `continuation` and returned
  `success: true`, so a workflow whose first step funds an escrow stopped
  there while the script read success. `plugin()` now runs through the same
  loop as the `apshell` command and MCP, and returns after the last step with
  that step's result. `data.txids` lists every transaction submitted
  (simulated, in simulate mode), and `data.steps` each step's, when there is
  more than one. Once the run has produced transaction IDs, a step's error,
  cancel or reported failure throws, and the error lists every ID the run
  produced, a failing step's included when its submission returned IDs with
  its error, and says to look them up before running the plugin again.
  The list does not say which confirmed; what became of a failing step's
  transactions is not reported. Before any IDs, a cancel or the plugin's
  failure is still `{ success: false }`. `data.txids` is apshell's record and
  replaces a `txids` field the plugin set, `data.steps` likewise in a run of
  more than one step, and `data` has `localSigners` removed in every outcome.
  When a run sent transactions, plugin data that is not an object is not
  returned. Two error texts changed with the shared loop: "not connected to
  signer" no longer adds "use connect() first", and a first-step submission
  error no longer starts with "failed to sign/submit:".

## The valid rekey target check judges every position of a group

The signer refused a rekey to a held aplane key that is not a valid rekey
target only at the positions it signs. The same rekey at a passthrough or
foreign position of the group got a warning, which User Auto-Approve satisfies
without a prompt, so the signer could put its signature into a group that made
one of its own aplane keys, a rotating account's for one, another account's
authority.

- **Every position is judged.** When a request reaches the signer's gates and
  any transaction of its group rekeys an account, its own address included,
  to an address the signer holds an aplane key for that is not a valid rekey
  target, the whole request is refused with HTTP 403 and
  `rekey_target_not_valid`, naming that position. This covers passthrough and
  foreign positions on `/sign`, a passthrough-only `/sign`, and contextual
  positions on `/sign/component`, under every `rekeys` setting. A request
  refused before the gates, such as a cosigned account sent to `/sign`
  (`bounded_cosigner_required`), is refused for that reason, as before.
- **One code for a rekey to a held rotating account.** It is refused with
  `rekey_target_not_valid` at every position, and the message keeps the
  reason: its address is a one-time stage key, so an account rekeyed to it
  would be stuck on that stage and reuse that key. The rotating check, which
  refused it with `forbidden` at a position the signer signs, now runs after
  the valid rekey target check, as a second line.
- **A signer-invariant refusal is audited at every position it concerns.** It
  writes a `SIGN_REJECTED` for each position the signer signs and one for the
  position it names, whatever its kind, and each identifies its transaction
  as planned the way a `SIGN_APPROVED` does, with its `txid` and the group's
  `group_id`, `group_txids` and `dummy_count`, so the entries join by group.
  An entry for a position the signer does not sign has no `txn_auth`. A
  refused passthrough-only request is on record too. Policy and operator
  rejections write what they did before.
- **Nothing else widens.** The rotating and nonparticipation invariants and the
  `rekeys` setting still judge only the positions the signer signs. `/plan`
  runs no signer invariant; the `/sign` that follows refuses.

## Every key type declares whether it is a valid rekey target

The signer passed a rekey of an account to any address it held an aplane key
for, whatever its key type. An `aplane.htlc.v1` account is one: its program never
checks `Sender`, forbids every rekey and allows only a payment that closes the
whole balance, so an account rekeyed to it was left to whoever could satisfy the
program. Such a rekey passed the shipped default, and its warning said "You
possess the keys for the new address."

- **Every key type declares `valid_rekey_target`**: the key type author's
  declaration that an aplane key of this type may be the signing authority an
  account is rekeyed to, its own account included, subject to that key's own
  restrictions (its bounds, a cosigner, its program).
  `ed25519`, `falcon1024`, `aplane.falcon1024.v1` and `aplane.ed25519.v1` declare
  true; the rotating key types, `aplane.witness-falcon1024.v1` and
  `aplane.htlc.v1` declare false. A YAML template must declare it to be
  installed. `/keytypes` reports the declaration.
- **Each aplane key records the declaration when it is created**, in its key
  record, and keeps it. `/keys` reports the recorded value. The declaration is
  part of a template's definition and its fingerprint: reinstalling the same
  version with another declaration is refused, and a wrong declaration is
  corrected by a new version of the template.
- **A rekey to a held aplane key that is not a valid rekey target is
  refused**, the account's own address included, before policy and under every
  `rekeys` setting, with HTTP 403 and the error code `rekey_target_not_valid`.
  Neither `allow_rekeys` nor the account's rekey-to list lifts it. The `rekeys`
  setting still decides foreign targets, addresses the
  signer holds no aplane key for, as before.
- **The rekey warning names what the signer holds.** "This signer holds the
  aplane key for the new address." replaces "You possess the keys for the new
  address."; a rekey of an account to its own address says it returns signing
  authority there; and at a position this signer does not sign, a rekey to a
  held aplane key that is not a valid rekey target, the account's own included,
  says so.
- **apshell refuses a plugin-built group that rekeys to a held aplane key
  that is not a valid rekey target**, in every plugin mode, at any position
  and whoever signs it, the account's own address included, and a rekey to a
  held rotating account whatever its record says. A `pregrouped-signed` group
  never reaches the signer, so apshell applies the signer's rule itself, with
  the same wording at its core, before the group is shown, sent to the signer
  or submitted:
  `transaction N: cannot rekey to <address>: this signer holds its aplane key
  (<key type>), which is not a valid rekey target`. A rekey to a foreign
  address remains a warning. A plugin group with any rekey is judged against
  the signer's key list fetched when it is checked and again when it is
  submitted, and is refused when apshell is not connected to the signer, the
  signer is locked, or the list cannot be fetched; a `pregrouped-signed` group
  with a rekey therefore needs a signer connection. A group with no rekey
  needs none.
- **apshell's plugin review reads `valid_rekey_target` from `/keys`.** It
  treats every aplane key the signer lists as held, a generic LogicSig
  included, so a rekey to a held aplane key that is a valid rekey target says
  the signer holds it, as the signer's prompt does. Before, it left out every
  generic LogicSig and treated every other listed key, a rotating account
  included, as a valid target. The review does not read an account's rekey-to
  list, so a rekey to a listed address the signer does not hold still reads
  as losing control.

## apshell checks more of what the signer returns

- **Signed bytes the client submits must be canonical.** An ordinary `/sign`
  response, an assembled cosigned group, the managed slots of a plugin
  `presign-plan` group and a plugin's `pregrouped-signed` group were checked
  as decoded and then submitted as received. Bytes with trailing data, a
  second transaction, a repeated field or an explicit empty field are now
  refused, so what was checked is what goes to the network. The rotating path
  already refused them. The transactions a `/plan` answer returns for a plugin
  `presign-plan` group are held to the same rule, as the cosigned plan's
  already were.
- **The cosigned and plugin plan checks reconcile fees as `/sign` does.** One
  check now runs on all three: a fee the report lists must have risen (an
  unchanged one passed on the cosigned and plugin plans), the rises must not
  wrap around when summed, and a negative `total_fees_delta` is refused.
- **The cosigned client checks budget dummies with the canonical dummy check.**
  Its own check skipped the validity window, genesis and lease; it now
  rebuilds each dummy as every other path does, before it signs the dummies.
- **The client's checks of a signer response name a transaction by index.**
  Some counted from 1 ("returned transaction 1") and others from 0 ("original
  index 0"), so two errors about one transaction could name it differently.
  Every check of a `/sign`, `/plan`, component, assembly or rotating response,
  and of the signed transactions a plugin returns, now says "index N",
  counting from 0 as the signer's mutation report does, and an appended dummy
  is named by its index in the group.
- **Cosigner discovery keeps each key type of a public key.** It kept the first
  advertised entry for a public key, so a second witness key type with the
  same public key could not be routed, and `endpoints discover-cosigners`
  called it a repeat publication. Only one witness key type exists today.
  The diagnostic's count, `cosigner_key_count` in its structured result (was
  `public_key_count`), counts each key type and public key pair, and a key
  advertised by two endpoints is reported with its key type.

## The audit log records what was signed

The signer's audit log described each request as it arrived. Planning may
then raise fees, set the group ID and add dummies, so the log did not name
the transactions that were signed. And `/plan`, which signs nothing, was
logged as a request to sign.

- **`SIGN_APPROVED` records the transaction as signed**: `txid`, its final
  `fee` (`0` is written) and, for a transaction signed in a group,
  `group_id`, `group_txids` (every transaction of the group, in order) and
  `dummy_count` (how many of them, at the end, are dummies the request added
  and signed). These are the IDs of the transactions returned to the client.
  `SIGN_REQUEST` still records what was asked.
- **Every entry of a signing or planning request carries its `request_id`**
  as `operation_id`, so what was asked and what was signed, refused or failed
  read together. A request sent without one gets a random ID from the
  signer, `req-` and 16 hex digits, which `/sign/component` and
  `/sign/assemble` return and the approval line on the signer console shows.
  A client's own `request_id` is used as given: if the client reuses one,
  its requests share an `operation_id`.
- **`/plan` is logged as `PLAN_REQUEST`** and writes no `SIGN_*` entry.
- **A rotating signature refused at its last check says so.** It is already
  recorded as `SIGN_APPROVED` by then; a `SIGN_FAILED` whose reason begins
  `signature withheld after it was recorded as signed` now follows it, with
  the same `txid` and `group_id`.
- Cosigner and bounded base components record the target's `txid` and its
  frozen group.

See [USER_LOGGING.md](USER_LOGGING.md#signing).

## The signer refuses request fields it does not know

- Every signer endpoint that reads a request body refuses a field its request
  type does not declare, at any depth, with a 400 naming it: `request has
  unknown field "<name>"`. Such a field used to be dropped, so a misspelled
  hint did nothing and said nothing. So did the retired `lsig_size` written in
  any case but lowercase. Data after the JSON value is refused too. apshell
  and the SDKs send only declared fields. A caller that adds its own keys to a
  request object passed to the SDKs now gets the 400. A body whose read
  fails, a timeout or a body cut short, gets a 400 saying `failed to read
  request body`, before or after the value.
- A passthrough entry on `/sign` or `/plan` whose signed transaction carries
  no signature is refused, as `/sign/assemble` already refused one. The signer
  adds nothing to a passthrough and returns it as signed. On all three
  endpoints, a multisig none of whose subsigs is signed counts as no
  signature, whether it signs the transaction or delegates a LogicSig: it can
  never meet its threshold. `/sign/assemble` used to accept one. An escrow
  LogicSig, a program with no delegation, still counts.
- A LogicSig runtime argument that declares neither `byte_length` nor
  `max_size` was planned as 0 bytes, so a large one got too few dummies and
  the network refused the group. The signer now plans it at the size the
  request sends. It measures the hex without decoding it, so a secret value
  such as an HTLC preimage is not copied. If such an argument is required and
  the request leaves it out, `/plan`, `/sign` and `/sign/component` refuse
  the request with 400 (`missing required arg: <name>`): a plan made without
  the value would be short of dummies when `/sign` receives it. No template is
  refused for leaving the size out.
- A bounded account's derived arguments, the recipient proof and the rekey-to
  list proof, go in the slot that has their name. Assembly used to rely on the
  declarations and the slots being in the same order, which held only because
  generation writes them that way.
- `keyset_revision` in `/status` starts at a random value in each signer
  process instead of 0. A restarted signer reported the same low revisions
  again, so a client that had cached the key list under one of them could keep
  using a stale list. Clients compare it for equality, as before.
- ARCH_SIGNING.md now says that a single transaction carrying its own group ID
  can go through `/sign` and `/plan` only, and that the signer checks the
  assembly receipt, the chain does not.

## Approval prompts say what the signer changed, and who signs what

What the person approving a request is shown, and what the cosigned client
prints, now matches what happened. Nothing changes in what the signer signs,
refuses or approves.

- **The single-transaction prompt shows the signer's fee raise.** apadmin and
  apapprover marked a lone request as changed only when dummies were added. A
  fee raised for a native Falcon signature or for LogicSig program bytes, with
  no dummies, was shown only as the final fee. The prompt now carries the same
  `[MODIFIED BY SERVER]` lines as the group prompt: the amount added and what
  it is for.
- **A frozen group is not called modified.** The `/sign/component` prompt of a
  cosigned spend said the server had added dummies and recomputed the group
  ID, and that the fees were covered by existing fees, for bytes this request
  only checked. The `/sign/rotating/sign` prompt of a rotating spend said the
  same, though it only verifies the group prepare built, byte for byte. Both
  now say the group was checked as sent and changed by nothing here, with the
  dummies and contributions its fees already include. A lone transaction is
  not called a group.
- **Each position of a group prompt names its signing key.** The header said
  "2 auth addresses (see details)" and the details never said which key signs
  which position.
- **A passthrough position names who authorized it**, and with what: a single
  signature, a multisig with its threshold, a native post-quantum signature or
  a LogicSig, read from its signed bytes and marked as not verified by the
  signer. A multisig or LogicSig program whose address is not the
  authorizer's names that address, and a LogicSig delegated more than once is
  shown as malformed.
- **apapprover shows the validity window**, as apadmin does.
- **A clawback from the sender's own holding is described as one.** It was
  shown as an ordinary transfer, though it uses the clawback authority and
  moves the holding even when it is frozen. It is not a warning, and
  `reject_clawback` still does not refuse it.
- **The LogicSig program contribution is given as "about" N microAlgos.** Each
  contribution is rounded up on its own while the fee adjustment rounds the
  group's total once, so the listed parts could differ from the adjustment by
  a microAlgo. The adjustment is the exact amount added.
- **The cosigned client prints the fee the signer raised** when it plans the
  group, beside the dummies it added.
- **The approval of the ordinary positions in a mixed cosigned group shows the
  cosigned positions' ABI method labels**, as the cosigned approval does.
- **apshell's ASA balance checks speak in the asset's units.** `send` printed
  base units beside the unit name, so 1.5 USDC read "Sender has 1500000 USDC".
  Balances now show the way the send result shows the amount, "Sender has 1.5
  USDC", and ALGO amounts in these messages drop trailing zeros the same way.
  When an ALGO amount plus its fee overflows, the message says so instead of
  printing a clamped requirement as the amount needed. The checks compare whole base
  units instead of floating-point numbers, so very large amounts compare
  exactly. These are checks before signing; the network's own check is
  unchanged.

## Rotating timing refusals have their own error code

- `/sign/rotating/sign` refuses a spend whose validity window is not current at
  the round the signer read, `first_valid` more than 2 rounds ahead or fewer
  than 10 rounds before `last_valid`, with the new code
  `rotating_window_not_current` (HTTP 409). It was a `bad_request` (400) that
  clients could tell apart only by its message text. The refusal releases no
  signature; rebuild the validity rounds and prepare again. The same code
  covers the SLH-DSA re-read after signing, whose aged window was a plain
  `bad_request` that apshell did not retry.
- apshell retries a rotating spend on `rotating_stage_changed` and
  `rotating_window_not_current` only, by code. A window longer than 100 rounds
  is still a `bad_request`.

## Resource dummies are counted at their real opcode cost

- The dummy transactions the signer adds to pool LogicSig budget were counted
  at an opcode cost of 1. Their program runs three opcodes, so it costs 3. A
  group whose declared LogicSig costs came within 2 per dummy of a 20,000
  boundary was planned one dummy short, and the network rejected it: one
  LogicSig declaring 39,999 got one dummy, though the group can then cost
  40,002, over two transactions' 40,000. It now gets two.
- The signer's planner, apshell's fee reserve, its cosigned and plugin dummy
  declarations, and the plain host's resource check and fee-limit warning at
  generation all count 3, as do the Go, Python and TypeScript SDKs' cosigned
  dummy declarations. No wire field changed.

## apshell refuses input it used to ignore or guess at

More places where what was sent could differ from what was typed, all in
apshell and its JavaScript API:

- **Unknown trailing words on a command are refused.** `send`, `sweep`,
  `optin`, `optout`, `close` and `keyreg` ignored a word they did not take, so
  `sweep algo to main leaving=1` dropped the reserve and swept the whole
  balance, and `send ... fee 2000` used the default fee. A fee given twice is
  refused too, on these and on `app call` and `app deploy`. A `to` with no
  address after it on `optout` is refused; it used to be dropped.
- **A command line may end with `# a comment`.** The documented examples do;
  they worked only because the trailing words were ignored. A `#` standing
  alone, followed by a space or the end of the line, now starts a comment. A
  word that begins with `#`, such as `#42`, is still an argument.
- **`note <text>` is gone; write `note=<text>`.** The spaced form took the next
  word as the note, whatever it was.
- **A rekey or close to the zero address is refused.** The network reads the
  zero address in that field as no rekey or close at all, so the transaction
  did nothing and was reported as done. The same holds for closing out an
  asset.
- **`keyreg <account> offline eligible=true` is refused.** It paid the 2 ALGO
  incentive fee on a registration that cannot be eligible. `eligible=` takes
  `true` or `false` only; `eligible=yes` was read as false.
- **Pasting more than one participation key is refused**, including part of
  one, or only its round lines, followed by all of another. The fields of two
  keys could be mixed.
- **`arg:` is refused on an atomic `send` to or from a set**: that path does
  not carry LogicSig arguments, and they were left out silently. An app call's companion
  payment (`--pay`) now carries the call's LogicSig arguments.
- **JavaScript numbers are not coerced.** An amount, fee or ID must be a
  number, a `BigInt` or a plain decimal string. `null`, `undefined`, `''`,
  `true`, `'0x10'` and `'1e6'` were read as 0, 0, 0, 1, 16 and 1000000; each
  is now an error, as is a whole number past `Number.MAX_SAFE_INTEGER`. The
  same forms are accepted inside option objects. `algo()` takes a number
  only: `algo(null)` was 0 ALGO and `algo('1e6')` a million.
- **JavaScript options are checked.** An option of the wrong type, such as
  `{wait: 'false'}` or `{note: 123}`, is an error; it was read as not given.
  So is an option a function does not read, such as `{Fee: 0}`,
  `{nowait: true}` or `{lsigArgs: ...}` on `send()`; each was ignored.
- **`setSimulate()`, `setWriteMode()` and `setVerbose()` take `true` or
  `false` only.** `setSimulate(undefined)` switched simulation off, and
  `setSimulate('false')` switched it on.
- **JavaScript account lists must hold only strings.** Another kind of entry
  was dropped, moving every entry after it.
- **`undefined` and `null` are refused where a name is expected.** They were
  read as the aliases "undefined" and "null". `NaN`, `Infinity` and fractions
  are refused there too. A plugin still receives a boolean or a `BigInt` as
  its text.
- **JavaScript `sweep()` is now the `sweep` command.** It closed the account,
  sending everything and resetting the account; the command of the same name
  sends the balance less what is to be left and keeps the account open. It
  now does that: `sweep(from, to, {asset, leaving, fee, wait})`, with `from`
  one account or a list, returning each account's outcome. To close an
  account from a script, call `close()`.
- **An ALGO `sweep` given no `leaving` leaves each account its minimum
  balance.** The default was 0, which builds a transaction the network
  refuses: an open account cannot send its minimum balance. The command and
  `sweep()` both do this. `leaving 0` is still taken as written, and an ASA
  sweep still leaves nothing by default.
- **`rekey`, `unrekey` and `close` say what they are about to do before the
  transaction is signed.** The lines, including the warning that this system
  cannot sign for a rekey target, were printed with the result, after the
  account had been rekeyed or closed. There is no new prompt.
- The MCP tool description said every amount is in human units. `fee=`,
  `pay=` and all JavaScript amounts are in microAlgos or base units, and it
  now says so.

## One description of a transaction, for the signer and for apshell

- apshell's review of a plugin-built group and the signer's approval prompt
  each had their own code for describing a transaction, and the two disagreed
  in places. Both now use one describer and one set of warning rules, so they
  say the same thing about the same bytes. The plugin review reads like the
  signer's prompt, followed by every finding the signer would warn about, each
  marked `!!`. That now includes a ClearState, an asset freeze and a fee above
  1 ALGO, which the plugin review did not flag. It names the network from the
  transaction's genesis hash, and says a rekey keeps control when the target
  is a key the connected signer holds.
- Two warnings are new for the signer as well: a key registration that marks
  the account nonparticipating (which the signer refuses to sign in any case),
  and one that carries only one of the vote and selection keys. Under
  `always_review_warnings` the second now forces a review.
- When no network name is known for a transaction's chain, the description
  shows the genesis hash.
- A key registration that goes online shows its participation keys in full,
  in base64, the form `goal account partkeyinfo` prints them in, so they can
  be compared. The signer's prompt showed the first 8 bytes of each, in hex.
  A key that is absent is shown as `(none)`.
- A transaction's lease is shown when it has one.
- A transaction type the describer does not know is shown with a line saying
  its fields are not shown.

## App calls keep the apps you list, as you list them

- `app call`, `app call raw` and the JS `appCall()` / `appCallRaw()` used to
  tidy the foreign-apps list: repeats were dropped and the called app was
  removed. A program that reads the list by position (`txna Applications N`)
  then found its apps moved.
- The list is now sent exactly as given: order, repeats, and the called app.
- An app needed only by a box reference is still added for you, at the end,
  and only when the list doesn't already have it.
- A box written without an app ID always points at position 0, whether or
  not the called app is listed.
- Repeats and the called app now use reference slots, so a call that listed
  them near the network's limit can be rejected by the node. `app=0`, which
  used to be dropped, is refused.

## The signer refuses request bytes that aren't canonical

- `/sign` and `/plan` decoded a request's transaction bytes leniently: the `TX`
  prefix was optional, and trailing data, a repeated field and a wrong-length
  address were accepted. The signer then reviewed and signed its own
  re-encoding, which could differ from the bytes the client sent, so the
  client's transaction ID no longer matched.
- Sign-mode and foreign bytes must now be `TX`-prefixed and canonical, as
  every other signer endpoint already required. Anything else is a 400.
- A passthrough entry's signed bytes must be canonical too. They are returned
  as given, so they have to be exactly what was decoded and reviewed.
- apshell holds a plugin's signed slots to the same rule, so a plugin that
  signs is told before the group reaches the signer. The Algorand SDKs'
  encoders already produce canonical bytes; a hand-rolled encoder that writes
  an explicit empty field or unsorted keys is now refused.
- Every signer endpoint answers undecodable transaction bytes with the same
  fixed text. The codec's own wording, which quotes bytes from the request,
  goes only to the signer's console, escaped.
- apshell and the SDKs have always sent this form.

## Reviews show more of what a transaction does

- **ABI method label.** The signer never held the app's contract, so the method
  name on an app call was always the client's claim, tied to the call by a
  4-byte selector. The review now says so, `Method (the client's label, not
  verified)`, and shows the selector. The label is shown only when the first
  argument is exactly those four bytes; when a label is offered that doesn't
  match, the review says so without showing it. The heading no longer adds
  `[ABI]` on the client's word.
- **Access list.** An app call that names its resources in the newer access
  list (`al`) showed no accounts, apps, assets or boxes at all. Every entry is
  now listed, and `RejectVersion` is shown when set.
- **Plugin group review** (apshell). The review of a plugin-built group showed
  a payment's amount and receiver and little else. It now shows what each
  transaction type does, lists every account, app, asset, box and access
  entry an app call names, and marks every rekey, close, clawback, app update
  or delete, and asset reconfigure or destroy, whatever the type. A plugin-signed slot is not
  reviewed at the signer, so this can be the only review it gets.

## apshell reads transaction input as it is written

Five places where apshell built a transaction from input read differently from
how it was typed:

- **ABI numbers.** An `app call` argument for a `uintN`, `byte` or `ufixedNxM`
  type must be plain decimal, and a `bool` exactly `true` or `false`. Before,
  `0100` was read as octal 64, `0x10` and `1_000` were accepted, and `null`
  became zero or false.
- **JS `appCall()` arguments** are converted by their ABI type. Before, a
  `Uint8Array` or number array for a `byte[]` argument was sent as the text
  `[1 2 3]`, and `null` as the text `<nil>`. `null` and `undefined` are now
  refused.
- **Byte values** (`arg-raw=`, LogicSig `arg:`, box names, and the same
  strings in the JS API) accept `int:`,
  `str:` and `addr:`, and refuse a bare value that contains a colon. Before,
  `int:5` was sent as five text bytes. Literal text with a colon is written
  `text:key:value`.
- **Transaction files** (`sign <file>`, JS `sign()`). Several msgpack
  transactions written one after another are all read; before, only the first
  was signed. Leftover bytes, a non-canonical msgpack transaction, a JSON key
  named twice, a `null`, an empty transaction, and any key beside `txn` in a
  `{"txn": [...]}` file are refused.
- **`keyreg online`** requires `keydilution`, `votefirst` and `votelast`.
  The old defaults (10000, and rounds 0 to 3000000) need not match the
  participation key, and a mismatched registration goes through but can't
  vote. Pasting `goal account partkeyinfo` output still supplies it. The JS
  `keyreg()` requires the same options.

## The review of a mixed cosigned group no longer calls the signer's own accounts foreign

- A mixed cosigned group is signed in several requests, and each shows the whole
  group. A position signed in another request used to be headed `[FOREIGN - not
  signing]`, even when its account was this signer's. It is now headed `[THIS SIGNER
  HOLDS THIS ACCOUNT'S KEY - not signed in this request]`.
- A listed rekey on such a position used to warn "YOU WILL LOSE CONTROL OF THIS
  ACCOUNT". The warning now names it as a handover to an address on the account's
  rekey-to list, as the request that signs it does.
- The group line counts the positions whose key the signer holds apart from the
  foreign ones.
- The signer recognises a position from its own records, by the sender, not from
  the client. What a request signs, and what its policy judges, is unchanged, and a
  rekey still forces review.
- Where a `/sign/component` request names one of the signer's keys as the authorizer
  of another sender, the review says the request named it and that it isn't checked
  against the chain. It keeps the unlisted-rekey warning.
- Not covered: on `/sign`, a position whose sender was rekeyed to an account this
  signer holds still shows as foreign.

## Generation: a held cosigner key is allowed, a rotating rekey target is refused

- Lifted: an account's cosigner public key may now be a key this signer holds as an
  account's key. Generation used to refuse it with "bounded cosigner public key
  collides with signer-managed key".
- It is safe because the two roles sign different messages: a cosigner signs the hash
  of a message that begins `APLANE_COSIGNER_V1`, an account key signs a transaction ID,
  the transaction itself or an assembly receipt, and no account key signs bytes a caller
  chooses. See [ARCH_COSIGNED.md](ARCH_COSIGNED.md#role-separation).
- The product itself never produces this case. A cosigner key is generated on a
  cosigner node from a random seed and can't be imported from a mnemonic, and a node is
  a signer or a cosigner, not both. The warning fires only when key material was copied
  by hand.
- What it costs is independence, so generation warns: "The cosigner is a key this
  signer holds. It is the key of `<address>`, so the cosigner isn't independent of this
  signer: whoever controls this signer's keys can give both signatures." The warning is
  in the apadmin review, in `prepare_generate_result.warnings`, and in the
  `/admin/generate` response's `warnings`, which apshell prints.
- Kept: an account's own spending key can't be its cosigner.
- New refusal: generation refuses a rekey-to list that names a rotating account this
  signer holds, with `rekey_to: cannot rekey to <address>: it is a rotating account,
  ...`. The signer never signs that rekey, so the entry was a way out that didn't
  exist. It catches only accounts this signer holds, only the rotating account's own
  address (not its later stage addresses), and it runs only at generation: an account
  already stored with such a list still loads. This reverses, for this one case, the
  earlier entry that a rekey-to list may name any address.
- apadmin's review keeps to one warning line. One warning shows its first sentence.
  Several show "Warning: N things to read before generating. See details.", and the
  details list each in full.
- New: `generate_result` carries `warnings`, and apadmin's generated-account screen
  names each by its first sentence, or counts them when there are more than two. `w`
  there shows them in full. Generation reads the signer's keys again, so a warning can
  be there that the review didn't have.
- New: the JavaScript `generateKey()` returns the signer's `warnings`, an array that is
  empty when there are none.

## The signer refuses a few transactions the network never accepts

- New: before policy or approval, the signer refuses a transaction whose `LastValid`
  is before its `FirstValid`, whose validity window is longer than the network's
  maximum transaction life, or whose note is longer than the network's absolute
  maximum. It answers `400` and names the transaction.
- Why: a caller that supplies transaction bytes bypasses an SDK constructor's checks,
  and the mistake used to surface only at submission, after an approval and a
  signature. This was a wasted approval, not a safety problem: the network refuses
  these transactions regardless.
- The limits come from the pinned consensus parameters (`MaxTxnLife` and
  `MaxAbsoluteTxnNoteBytes`). A note above `MaxTxnNoteBytes`, where the surcharge
  starts, and within the absolute maximum is valid and pays that surcharge, as before.
- A cosigner node makes the same check before it gives a witness signature.
- It is not full validation. Other malformed transactions are still refused only by
  the network.

## Templates can't declare LogicSig arguments the network refuses

- New: installing a template is refused when it declares more than 255 LogicSig
  arguments or a single argument over 4,096 bytes (`byte_length` or `max_size` on a
  runtime argument).
  Algorand refuses such a LogicSig whatever its group looks like, so a key made from
  that template could never have signed a transaction.
- A composed template's count includes its base's signature arguments. A bounded
  template's whole layout counts: signatures, proofs, runtime arguments and the
  cosigner's signature. Both are refused when the template is installed.
- A runtime argument value over 4,096 bytes is refused at signing too, which covers an
  argument that declares no size.
- When each check runs: at install for a template, at key generation for a bounded
  account's argument layout, and at signing for a supplied argument value.
- Nothing is re-checked at load. A template already installed, or a key already
  stored, that is past a limit still loads, so a reload never fails over these limits.
  No key can be generated from such a bounded template, and signing still refuses an
  argument value over 4,096 bytes.
- A bounded template is now checked against its template-level contract at install.
  Two mistakes that used to surface only at key generation are refused at install too:
  a parameter with the reserved `bounded_` prefix, and a `rekey_to` parameter that
  doesn't match the framework's own. A template already installed with either mistake
  still loads, and key generation refuses it as before.
- No bundled template or built-in key type is affected. The largest argument any of
  them carries is 2,928 bytes, and none carries more than five.

## A bounded account's fee limit is configurable

- Removed: the fixed cap of 10,000 microAlgos on a bounded account's `max_fee`, in
  templates (`bounded.max_fee`) and in stored metadata validation. `max_fee` is still
  required on `bounded2`, and any value from 0 to 2^53 - 1 is valid (the largest every
  client reads exactly as a JSON number). A `plain1` account still
  has no fee ceiling.
- New: the plain hosts take an optional bounds parameter `max_fee`, and a boundary file
  an optional field `max_fee` (a whole number of microAlgos, written as a number or a
  string; it needs `spend`). Absent means 10,000, and `max_fee: 10000` resolves to the
  same contract, shape fingerprint and boundary digest as leaving it out.
- Another ceiling is the same shape compiled with that value: the same shape
  descriptor, its own shape fingerprint and boundary digest. The grammar fingerprint
  is unchanged and still covers the 147 shapes at the default ceiling.
- The presets (Allowlist, Locked Allowlist, Corridor) fill in 10,000, and a sample
  boundary file written from a preset says `max_fee: 10000`. apadmin's Custom bounds
  form has a Fee Limit field, and apshell's boundary preview prints the fee limit.
- A ceiling below what a path costs is no longer refused at generation ("path needs a
  fee of N, above the account's ceiling"). The apadmin review warns instead, through
  the new `prepare_generate_result.warnings`, so a sponsored-only account such as
  `max_fee: 0` can be created. The `/admin/generate` response carries the same
  `warnings`, which apshell prints. The warning is a lower bound, computed before the
  program exists. A path that doesn't fit one transaction's resource limits is still
  refused.
- Unchanged at signing: the planner never raises a bounded slot above its `max_fee`,
  and planning fails if no other signer-controlled transaction in the group can take
  the charge. Why: the cap was a protective default, not a real budget. The presets
  are the safe defaults, and other choices are advised on, not refused.

## Bounded accounts no longer have a timelock

- Removed: the bounded Layer-3 policies `timelock`, `fixed_allowlist_timelock` and
  `merkle_allowlist_timelock`, the `unlock_round` bounds parameter and boundary-file
  field of the plain hosts, and the Timelock preset in apadmin. The presets are now
  Allowlist, Locked Allowlist and Corridor, and each plain host offers 147 bounded
  shapes.
- Why: the timelock only delayed spends. A rekey never reached it, so under most rekey
  settings the account could leave the lock early.
- For a time condition, write the check in author TEAL in a custom template (for
  example `txn FirstValid` compared with a round). The review reports it as a custom
  policy, not as a timelock.
- A vault, if one is added, will be its own key type.
- It was removed before any release, so there is nothing to migrate.

## A cosigner policy can be as open as you make it

- A cosigner document's `transaction_types` may allow any type, `"*"` included. It
  used to accept `allow` only for `pay` and `axfer`. Routes still govern those two;
  any other allowed type is signed on its type verdict alone.
- `rekey_policy` accepts `"*"` as a sender or a target, and `"self"` as a target (a
  rekey back to the account's own address). `"self"` as a sender is refused, since a
  sender is always itself; use `"*"`.
- A route may set `allow_close` with a `"*"` destination, on both node roles.
- `appolicy check` and `apadmin policy apply` print an advisory for each of these wide
  choices, saying what it means. Nothing coherent is refused.
- No policy allows a `keyreg` with nonparticipation; the node refuses it before policy.

## Cosigned groups charge the right account

- In a group with a cosigned account, the signer's own non-cosigned positions are now
  planned as its own, not as another party's. The authorization charge follows the same
  payer order as an ordinary `/sign`: a native Falcon position takes it, ahead of any
  LogicSig account. It used to land on the cosigned account, and a bounded account with
  a tight fee ceiling could fail to plan a group that signs on the ordinary path.
- Those positions are sized from the signer's records, on the path each one takes. The
  client no longer sends a worst-case size for them, which could add a dummy
  transaction the group didn't need.
- `/sign/component` contextual positions take `auth_address` and `lsig_args` for a
  position the signer holds. All three SDKs send them.
- apshell refuses a cosigned group that has a position the signer doesn't hold, before
  planning. Such a group could never finish: it used to fail at the follow-up `/sign`,
  after the operator had approved it.

## A nonparticipating keyreg is refused

- apsigner refuses a `keyreg` with nonparticipation at any position it signs, with 403,
  before any policy runs: on the signer role (`/sign`, bounded components, rotating
  sign) and on a cosigner (`/sign/component`). Going nonparticipating marks the account
  as unable to participate, permanently, so no policy can allow it; a `keyreg` `allow`
  covers online and offline registrations only. Passthrough and foreign positions are
  not judged.
- The SDKs no longer build one: the Go `Nonparticipation` field, the TypeScript
  `nonParticipation` option and the Python `nonpart` keyword are gone. SDK keyreg
  prep takes an explicit `online` or `offline` mode, as apshell's `keyreg` does. An
  online keyreg needs the state proof key, and it can ask for incentive eligibility,
  which adds the 2 ALGO fee unless the account is already eligible.
- A signer-invariant refusal is audited as `signer_invariant:` on both node roles. On
  the signer role, a rekey to a rotating account used to be audited as
  `policy_engine_rejected:`.
- Refusing a rekey to a rotating account now says why: its address is a one-time stage
  key, so an account rekeyed to it would be stuck on that stage and every signature
  would reuse that key. Refusing a rekey to an account that is itself rekeyed drops its
  `policy rejection:` prefix, since no policy is involved.

## An alias can't redirect an address

- An address always resolves as itself. Before, an alias named like a real address took
  precedence over it, so `addAlias('<treasury>', '<other>')` from a script or an agent
  redirected every later send, close, rekey or app call to `<treasury>`.
- apshell's `alias` command and JS `addAlias()` refuse a name that is itself an
  Algorand address, in either case.
- An address-named alias already in the client cache is ignored, with a warning naming
  the address it pointed to, when the cache loads, and the next save drops it.

## Approval prompts escape client and chain text

- An approval prompt shows an asset's name, unit and URL, a transaction's genesis ID and
  type, an ABI method label and the request's auth address with every non-printing
  character escaped (`\x1b`, `\r`, `\n`, `\u202e`). Before, a client or an asset's issuer
  could put terminal control sequences in them that cleared apapprover's screen or wrote
  over lines already shown, so the operator approved something other than what was
  signed. The signer escapes the prompt where it sends it, and apadmin and apapprover
  escape it again where they receive it. The daemon's console copy is escaped too.
- `app_call_info.method` must be printable ASCII, as every ABI method signature is.
  `/sign`, `/plan`, `/sign/component` and `/sign/rotating/sign` refuse anything else
  with 400.
- ASA set unit names, and the asset names a policy preview shows, replace format
  characters such as U+202E with `?`, as they already did control characters.

## Bounds are an overlay of the plain hosts

This release is install-fresh only.

- The general bounded key type `aplane.falcon1024-b.v1` is gone, with `lsig/boundedaccount`.
  Its bounds (transfer kinds, a recipient list, a timelock, or limits only, under the
  10,000 microAlgo fee ceiling) are now an overlay of the plain hosts
  `aplane.falcon1024.v1` and `aplane.ed25519.v1`, beside the cosigner and the rekey-to
  list. A request with any bounds parameter (`spend_effects`, `recipients`,
  `recipient_scope`, `unlock_round`, `list_encoding`) is a `bounded2` account; with
  overlay parameters only it is `plain1`; with none, the plain program. The contracts,
  the durable record, the wire and the signing paths are unchanged.
- The grammar is every combination the contracts allow: 294 `bounded2` shapes per base
  (six policies, seven overlay arrangements, seven transfer subsets) beside the seven
  `plain1` arrangements. The general type's grammar limits are lifted: a refused rekey, a
  timelock with a spending-key or plus-cosigned rekey, and a refused account that can't
  send what it holds are accounts like any other. `plus_cosigned` still needs a
  cosigner.
- Ed25519 takes every bound and overlay, `bounded2` with a cosigner included: generation
  admission, the template rules and the signer's completed workflows admit it, as phase 5
  did for `plain1`. Its spending key is classical, which the review says. Template
  validation now asks the generation support policy whether a base takes a cosigner,
  instead of naming the Falcon base.
- `aplane.falcon1024.v1` is enabled by default, as the general type was, so it is no
  longer in the KeyType Library and can't be enabled or disabled there; `apadmin keytype
  enable aplane.falcon1024.v1` reports that it is not library-visible. `aplane.ed25519.v1`
  stays opt-in. `require_contained` and `require_cosigner` restrict new plain host
  accounts.
- Both plain hosts report `boundary_schema` `aplane.boundary.v1`. One grammar fingerprint
  per base covers every arrangement and shape, and the boundary digest is
  `APLANE_HOST_BOUNDARY_V1` under schema `aplane.boundary.v1`; the plain host's own
  `aplane.plain-host.v1` name is gone.
- Boundary files apply to the plain type they are used with (`generate
  aplane.falcon1024.v1 --boundary rules.yaml`, apadmin's Load boundary file). A file may
  leave out `spend`: it then describes an overlays-only `plain1` account and can't name
  recipients, a scope, an encoding or an unlock round, and apshell's summary says it has
  no bounds. `rekey: {authority: refused}` is accepted.
- apadmin's Generate on a plain type opens the preset screen: **No bounds**, the presets,
  **Custom bounds** (every bounds field in the overlay form, without a file) and **Load
  boundary file**. It lists titles, with the selected row's description, so every row
  fits 80x24. A bounded form's rekey control offers "No, never" too, and Custom bounds
  leaves the recipient scope and list encoding unset until chosen. The review names an
  Ed25519 account's classical spending key with bounds too, and says a timelock can be
  left by any rekey path it has. The Corridor v1 profile is the Corridor preset of
  `aplane.falcon1024.v1`.
- A parameter given with an empty value is refused rather than read as absent, so an
  empty unlock round, transfer list or cosigner can't make a weaker account than the
  request named; leave a parameter out to leave it unset. The bounded shapes are built on first
  use, so a process that never selects one, such as a client, doesn't build them at
  start.
- The O4 agreement harness runs every shape of both bases and every arrangement (about
  600 programs) against its corpus. The general type's names are on `test/arch`'s
  retired list.

## Choosing overlays

This release is install-fresh only.

- apadmin's Generate form for a plain host or `aplane.falcon1024-b.v1` shows the overlay
  choices: **Require a cosigner (Falcon-1024)**, optional unless a preset needs it and
  cleared with Backspace; **Add rekey-to addresses**; and **Allow rekeys** (No, never, or
  Yes, by the spending key, with the cosigner when there is one) or, with a list,
  **Rekey-to option** (Only these addresses, or, with a cosigner, These, plus others
  with the cosigner). On the general type the preset's bounds come first as one group;
  the preset fills in the overlay choices and the operator can change them. Each type is
  offered every setting it declares, and every field fits 80x24: a list field such as
  recipients or rekey-to addresses no longer pushes a parameter form into the panel
  scroller at that size.
- apadmin's review details say which kind of protection the rekey setting is, and on a
  post-quantum account name each held classical target and ask the operator to confirm
  that the other listed targets are post-quantum. They say a listed key is an exit in a
  mesh. These are statements, not refusals.
- "Guarded" is now "cosigned" everywhere it named a cosigned account: the client package
  `internal/engine/guarded` is `internal/engine/cosigned`, `docs/ARCH_GUARDED.md` is
  `docs/ARCH_COSIGNED.md` (the MCP docs tool names it `ARCH_COSIGNED`), apshell's
  `[GUARDED]` progress lines read `[COSIGNED]`, and apadmin's "Generate Guarded Account"
  reads "Generate Cosigned Account". The SDKs rename their public API with no aliases:
  `SignPreparedGuardedGroup` and `SimulatePreparedGuardedGroup` become
  `SignPreparedCosignedGroup` and `SimulatePreparedCosignedGroup` (Python
  `sign_prepared_cosigned_group`, TypeScript `signPreparedCosignedGroup`, and their
  simulate twins), and every `Guarded*` type becomes `Cosigned*`. No wire value changes:
  the flow label stays `cosigned1`. The old name is on `test/arch`'s retired list.
- apshell's `generate` takes its own options as flags: `--boundary <file>` and
  `--result <file>` (or `--flag=file`) replace `boundary=` and `result=`. Every
  `param=value` now goes to the signer, so a template's own `boundary` or `result`
  parameter reaches it, and only `--boundary` reads the signer's key types, once. Any
  other `--` argument is refused. `--result` works for every key type.
- The generation setting `boundary_require_cosigner` is now `require_cosigner`, beside
  `require_contained`, in the product runtime config and the admin settings, since both
  govern the plain hosts too; apadmin shows them as "Require contained accounts" and
  "Require cosigned accounts". A config that sets an old name fails to load.
- apshell's boundary summary names the key type, its result names the rekey setting and
  any rekey-to list, and `generate`'s help names the plain hosts' parameters.

## Plain hosts replace the dedicated cosigned account

This release is install-fresh only.

- `aplane.falcon1024.v1` and `aplane.ed25519.v1` are now plain hosts: LogicSig
  accounts on the new `plain1` contract, which has no host rules. Every transaction
  that doesn't rekey is a spend, of any type, closes and clawback included, and there
  is no fee ceiling. A rekey still passes only as a pure rekey, on the paths the rekey
  setting gives. Both types move from internal-only to the library, opt-in: enable one
  before generating.
- A plain host takes the general type's request vocabulary: `cosigner`,
  `rekey_authority` and `rekey_to`. It has seven arrangements per base: `refused`,
  `spending_key` and `only_these`, each with or without a cosigner, and
  `plus_cosigned`, which needs one. With no parameters it is the plain program, the
  composition base every bounded account names and the program of restored plain
  keys, and it can now be created as an account too. Each arrangement has a
  fingerprint, each base a grammar fingerprint, and each request a boundary digest.
- A cosigned plain host signs through `cosigned1`, and its cosigner's policy is the
  only restriction on its spends besides the spending key. One without a cosigner signs
  through ordinary `/sign` (`bounded1`). The cosigned flow completes Ed25519 spending
  keys on `plain1`; `bounded2` stays Falcon-only. The Ed25519 plain host is classical.
- apadmin's review says a plain host has no fee limit or transfer list, that the
  cosigner's policy decides what it signs, that a refused rekey still leaves closes,
  without a cosigner that the spending key alone decides, and on Ed25519 that the
  spending key is classical. Every arrangement fits 80x24. Account labels read "Plain
  host". apshell creates one through the generic `generate`.
- The dedicated cosigned account type `aplane.falcon1024-cosigner1024.v1` is gone, with
  `lsig/falcon1024_guarded` and the `cosigner1` flow: the `user` component kind and
  role (role byte `0x01` is retired and never reused), the user component's approval
  gate, the `guarded` assembly target kind with its user signature and runtime-argument
  fields, and the client's `cosigner1` route and "cannot mix" check. `cosigner1` is now
  an unknown flow, so a leftover account fails closed, as a rekey target too. The string
  `cosigner1` stays as the cosigner overlay's contract label. A cosigned plain host
  replaces the dedicated type.
- `bounded_authorization.contract` is `bounded2` or `plain1`, and `max_fee` is optional
  in the durable record, the wire and the admin protocol: required on `bounded2`,
  absent on `plain1`. `/keys` reports `spend_effects: []` on a plain host. The client
  caches each account's contract beside its fee ceiling, and refuses an account whose
  contract is missing or unknown, or a bounded host without its ceiling, before any
  request. `txeffects.ClassifyFor` refuses an unknown contract instead of treating it
  as bounded.
- Key types gain `boundary_schema`, the boundary file grammar a per-key type's requests
  take: `aplane.boundary.v1` on the general type, absent on a plain host.
  `per_key_contract` no longer implies the boundary workflow: apadmin opens the boundary
  presets, and apshell accepts `boundary=`, only when `boundary_schema` is set.
- `docs/PLAIN_EFFECT_CLASSIFICATIONS.json` is `plain1`'s independent judgment of the
  protocol surface, compared with the plain manifest by the inventory tests. The
  classifier sends a plain host's transaction without `RekeyTo` to the spend path by a
  new rule, `open_spend`. `bounded2`'s canonical encoding and golden vectors are
  unchanged; `plain1`'s profile has no fee field. Templates can't declare `plain1`.
- Mnemonic import is native-only: the LogicSig mnemonic provider hook is gone, and every
  LogicSig type refuses import.
- Product restrictions are lifted, so users get the configuration they ask for; a
  warning layer comes later. Durable validation and the composer no longer refuse a
  refused account without `pay`, or one that opts into assets without `axfer`, and they
  accept a timelock with a spending-key rekey, so expert templates may declare either.
  A rekey-to list may name any address, including the account's own cosigner's or a
  rotating account's. The general type keeps its 147 shapes until bounds become an
  overlay; its refusals of a bare refused rekey and of a timelock with a spending-key
  rekey now read as grammar limits and point to expert templates.
- Contract fixtures: `keys_response_guarded.json` becomes `keys_response_plain_host.json`
  (a `plain1` account without `max_fee`), the mixed assembly request's guarded target
  becomes a listed rekey, and the per-key keytypes fixture carries `boundary_schema`.
  The admin protocol stays at 8.0, which is still unreleased.
- `guarded_assembly.tla` retires with its companions. A8 is now
  `A8_PassthroughTxidBound` in `bounded_cosigner.tla`, and the surviving properties move
  to its section of `FORMAL_TRACEABILITY.md`.
- The O4 harness covers all seven plain arrangements on both bases, 161 shapes over the
  same corpus. LocalNet tests cover every plain arrangement on chain, plain hosts
  through the signer, and a bounded mesh: native members rekeyed to allowlist programs
  that name each other. The Docker four-node smoke takes a cosigned plain host through
  its real cosigner node via apshell and all three SDKs (Go as a host-built static
  binary, TypeScript from a locally packed tarball, and Python), closes it out, and
  checks that its spend fails once the cosigner key is deleted.
- The SDKs follow: `max_fee` is optional and checked only on `bounded2`, key types carry
  `boundary_schema`, and the `cosigner1` flow and the explicit-group API
  (`SignGuardedGroup`, `sign_guarded_group`, `signGuardedGroup` and their simulate
  twins) are removed; the prepared cosigned helpers remain.

## Cosigned bounded accounts can be rekeyed

This release is install-fresh only.

- A bounded account with a cosigner can now take rekeys. `aplane.falcon1024-b.v1`
  offers five rekey arrangements, each with all seven spend subsets: the spending
  key; only these; the spending key with a cosigner, a cosigned rekey that needs the
  spending key and the cosigner, whose `rekey_policy` picks the targets; only these
  with a cosigner, where a listed rekey takes the spending key alone and the cosigner
  is not asked; and the new plus cosigned, which needs a cosigner: a listed target
  takes the spending key alone, and any other target the spending key and the
  cosigner. A timelock takes only `only_these`, with or without a cosigner, because a
  cosigned rekey would leave the lock early too.
- `rekey_authority=refused` is no longer offered, with or without a cosigner, so
  every account has a way out besides its transfers. The request is refused with a
  pointer to `only_these`. The general type has 147 shapes: 70 allowlists, 42
  timelocks and 35 limits-only.
- Requests take `rekey_authority=plus_cosigned` with `rekey_to`, which needs
  `cosigner`, and `rekey_authority=spending_key` with a cosigner. Boundary files take
  `rekey: {authority: plus_cosigned, to: [...]}`. `rekey.authority` accepts
  `spending_key`, `only_these` and `plus_cosigned`; `refused` is refused.
- Corridor is now a cosigner plus only these, and asks for its rekey-to list: "A
  Merkle list and a cosigner on every spend. It can be rekeyed only to an address on
  its rekey-to list, with the spending key alone." A Corridor account whose cosigner
  is gone can no longer spend, but its listed key can still take it over.
- Plus cosigned is stored as `rekey: spending_key` plus `rekey_list`, only these as
  `rekey: refused` plus `rekey_list`. A cosigner's `required_on` is `[spend]`, or
  `[spend, spending_rekey]` when the account takes a spending-key rekey, and the
  cosigner slot is required on exactly those paths and forbidden on `listed_rekey`.
  Templates can declare `bounded.rekey: plus_cosigned`, which needs a cosigner, and
  must write `required_on: [spend, spending_rekey]` beside a spending-key rekey.
  `rekey: refused`, with or without a cosigner, stays available to templates under
  the rule that it keep a transfer.
- The cosigner check is now one subroutine that the spend path and a cosigned rekey
  both call, so the cosigner key compiles once, and every cosigned program changes
  with it, templates' included. The cosigned shapes are new and the grammar
  fingerprint has changed, so a review prepared before the upgrade is refused as
  changed; prepare it again. Shapes without a cosigner keep their programs. Under
  plus cosigned a non-empty list proof commits a rekey to the listed branch, which
  never falls through to the cosigner. Golden vector 3 in `ARCH_BOUNDED_DSA.md` now
  uses the plus cosigned shape.
- `require_contained` still accepts only refused or only these accounts with
  a recipient list. A spending-key account with a cosigner, and a plus cosigned one,
  are only as strong as their two online keys.
- The cosigned flow is now `cosigned1`, replacing `bounded-cosigner1`, so a client
  that knows only the old flow refuses a cosigned key instead of asking the cosigner
  to sign a listed rekey. It carries spends, cosigned rekeys and listed rekeys. Each
  bounded-base component in the `/sign/component` response names its `path`
  (`spend`, `spending_rekey` or `listed_rekey`). The client asks the cosigner for
  every target but a listed rekey, sends no cosigner request when no target needs
  one, and budgets a cosigned position in a mixed group on its component's path.
- `cosigner_signature` is optional on a `bounded-cosigner` assembly target and still
  required on a `guarded` one. `/sign/assemble` classifies the transaction again
  against stored metadata, through the planner's function, requires the cosigner
  signature on `spend` and `spending_rekey`, and refuses one on `listed_rekey`. A
  wrong mark can stall a request, never weaken it. Plain `/sign` still refuses every
  cosigned account with `bounded_cosigner_required`.
- The cosigner node is unchanged. A cosigned rekey reaches it as any rekey does, and
  `reject_rekey`, the `rekey_policy` edge and the pure shape decide. A listed rekey
  never reaches it, so on an account with a rekey-to list `reject_rekey: true` no
  longer stops every rekey: a rekey to a listed address goes through. The signer's
  `rekeys: reject_all_rekeys` still rejects it.
- apadmin's review reads "Spending key and cosigner" for a cosigned rekey and "These
  N, spending key alone; others need the cosigner" for plus cosigned. Account labels
  say "cosigned rekey" and "rekey to listed, or cosigned". apshell's summary names the
  cosigned arrangements and says the cosigner is not asked for a listed address.
  `prepare_generate_result.bounded.rekey_list` is also set for plus cosigned. The admin
  protocol stays at 8.0, which is still unreleased.
- The SDKs follow: they route `cosigned1`, read the component `path`, skip the
  cosigner on a listed rekey, and assemble without its signature.
- `bounded_cosigner.tla` now models spends, cosigned rekeys and listed rekeys, and
  BS2 covers the listed rekey.

## Rekey-to lists and the signer's rekey setting

This release is install-fresh only.

- Signer policy documents replace the boolean `reject_foreign_rekey` with one setting,
  `rekeys`, which takes `reject_all_rekeys`, `reject_foreign_rekey` (the default, as before)
  or `allow_rekeys`. It only rejects: a rekey it lets through still meets the rekey warning,
  review rules and operator approval, and User Auto-Approve can approve it, as today.
  `allow_rekeys` turns the rejection off. The signer's own rotation rekeys are never
  rejected, so a rotating account keeps spending under `reject_all_rekeys`. A document with
  `reject_foreign_rekey` is refused; write `"rekeys": "reject_foreign_rekey"`. Cosigner
  documents are unchanged.
- Bounded accounts without a cosigner can have a rekey-to list ("only these addresses"):
  `rekey_authority=only_these` with `rekey_to`, 1 to 16 distinct nonzero addresses. The
  spending key alone can then rekey the account only to a listed address, and the program
  refuses every other rekey. The list compiles to a salted Merkle root that reveals nothing
  about its entries. The signer keeps the entries in the key file and derives the salts from
  the spending key, so a backup of the key carries everything, and `/keys` never shows the
  entries.
- A listed address can take the account over whenever the spending key chooses. List keys
  you hold apart from the spending key. For a post-quantum account, list a native
  `falcon1024` account: an Ed25519 key puts the account on a classical key after a handover.
  Generation refuses an entry that could never act on the account: one of this signer's
  rotating accounts, or the address of an imported cosigner reference.
- `refused` without a cosigner is no longer offered: use `only_these`. Corridor stays
  `refused` with a cosigner, because a cosigned account can't have a list yet. The Locked
  Allowlist and Timelock presets are now `only_these` and ask for the rekey-to addresses;
  Allowlist is unchanged. On a timelock a listed rekey is a way around the lock: no rule
  holds a rekey back until the unlock round, so the lock holds only while the holders of the
  listed keys cooperate. apadmin's review and apshell's summary say so.
- Boundary files take `rekey: {authority: only_these, to: [...]}`. `rekey.to` needs
  `only_these`, and `only_these` needs `rekey.to`. An `only_these` account with a recipient
  list counts as contained for `require_contained`.
- The general type has 81 shapes: 34 allowlists, 30 timelocks and 17 limits-only. Every
  shape fingerprint, boundary digest and bounded template fingerprint has changed, because
  every bounded profile now encodes a list marker and a `listed_rekey` rule for each argument
  slot. The spending-key and cosigned shapes keep their programs. A review prepared before
  the upgrade is refused as changed; prepare it again.
- Templates can declare `bounded.rekey: only_these`. The framework adds the `rekey_to`
  parameter and a 160-byte list-proof argument after any Merkle proof, so a runtime argument
  moves one slot later. The rule that a `refused` template must allow `pay`, and `axfer` with
  `asset_opt_in`, now applies only without a list.
- A rekey on an "only these" account takes the new `listed_rekey` path through ordinary
  `/sign`, and the signer builds the list proof. A target that isn't on the list is refused
  before anything is signed, with the new error code `bounded_rekey_target_not_listed` (HTTP
  400). Every listed rekey needs review (`bounded_rekey_requires_review`), which User
  Auto-Approve satisfies and the self no-op rule never does. Under `reject_foreign_rekey` a
  target on the signing account's own list counts as declared; `reject_all_rekeys` still
  rejects it. The approval says the transaction hands the account to an address on its
  rekey-to list and, when this signer doesn't hold that address, that the account leaves
  this signer's custody.
- `/keys` and `/keytypes` carry `bounded_authorization.rekey_list` (`contract` `rekey_list1`,
  `depth`, and in `/keys` the account's `root`). Resource profiles gain a `listed_rekey`
  cell, which clients from this release require, and argument layouts a `listed_rekey` rule.
  Account labels say "rekey to listed only".
- apadmin's `prepare_generate_result.bounded` gains `rekey_list`. The admin protocol stays at
  8.0, which is still unreleased.
- The SDKs follow: the `listed_rekey` resource path and path-mask field, the `rekey_list`
  record, path selection for a rekey on an "only these" account, and the new error code.

## Bounded accounts move to the bounded2 contract

This release is install-fresh only.

- The bounded contract is now `bounded2`. An account states one rekey setting,
  `refused` or `spending_key`, in place of bounded1's `admin_operations` with a
  `policy_gate`. `/keys`, `/keytypes` and apadmin's `prepare_generate_result` carry
  `rekey` instead of `admin_operations`, and no longer publish an `admin_rekey` path in
  resource profiles or argument layouts. Signing flow names stay `bounded1` and
  `bounded-cosigner1`.
- No account rule gates a rekey any more: the program checks the spending signature and
  the fee ceiling, then accepts or refuses a rekey before any recipient, timelock or
  cosigner rule. So a timelock now refuses rekeys, in the general type and in templates.
  The Timelock preset can never be rekeyed.
- Templates declare `rekey: refused` or `rekey: spending_key` in their `bounded` block.
  `admin_operations` and `policy_gate` are refused, and a runtime argument can only be
  required on spend. A template with `rekey: refused` must also allow `pay`, and `axfer`
  if it allows `asset_opt_in`: such an account can neither close nor be rekeyed, so it
  would otherwise trap what it holds.
- The general type has 57 shapes. Every program, fingerprint and boundary digest has
  changed.
- New limits-only accounts: a boundary file (or request) with `recipient_scope: any` makes
  an account with no recipient list and no timelock, so only its transfer kinds and fee
  ceiling apply. It must be asked for: a missing list is still an error. `any` can't be
  combined with `recipients`, `encoding` or `unlock_round`. Its stored Layer 3 policy is
  `none`, which templates can't declare, and it is never contained. There is no preset
  for it.
- The last retired templates (`aplane.falcon1024-allowlist.v1`, `.v2` and
  `aplane.falcon1024-timelock.v1`) are deleted, and so is `library/retired`.
- The signer decides a bounded transaction's path from the account's declared contract
  and names the rule it applied. Refusals name the contract, for example "bounded2
  account permanently disables rekey".
- The review rule `bounded_admin_operation_requires_review` is now
  `bounded_rekey_requires_review`.
- The SDKs follow: `rekey` replaces `admin_operations`, and the `admin_rekey` resource
  path and path-mask field are gone.
- The admin protocol is now 8.0, which folds in the unreleased 7.4 changes. A 7.x
  apadmin would read an account with no `admin_operations` as having no rekey path, so
  it is refused at authentication instead.

## The contract-admin key is gone

This release is install-fresh only.

- `aprekey` is removed, along with the `.adm` admin key and its `.adm.json` public
  reference. Nothing in APlane reads them any more; a `.adm` file in a key store is just an
  unexpected file.
- The signer no longer serves `POST /sign/bounded-admin`. The `bounded_admin_required` and
  `bounded_admin_target_rejected` error codes are gone, and so are `admin_key_id` and
  `program_binding` in `/keys` and `/keytypes`. The admin rekey target rule went with them.
- A bounded1 template can no longer declare an `admin_key` rekey or a
  `bounded_admin_public_key` parameter. Its rekey is by the spending key, or there is none.
- The retired templates `aplane.falcon1024-allowlist-lock.v1` and `aplane.corridor.v1` are
  deleted. Use the Locked Allowlist and Corridor presets of `aplane.falcon1024-b.v1`, which
  refuse rekeys. The other three retired templates are unchanged.
- apadmin's Generate form no longer has a Contract Admin Reference field, and its review
  no longer shows a contract admin. apshell's `generate` result drops `admin_key_id`.
- apshell's `rekey` and `unrekey` refuse an argument they don't take. They used to ignore
  one, so `rekey alice to bob using ...` would have become a plain spending-key rekey once
  the old `using` guard was gone.
- A witness key is a cosigner key now; it has no admin role.
- The SDKs drop their bounded-admin request and response types, the client call, and the
  two error codes.
- The admin protocol stays at 7.4. It also removes `admin_key_id` from
  `prepare_generate_result`.

## General bounded accounts no longer use an admin key

This release is install-fresh only.

- `aplane.falcon1024-b.v1` offers two rekey authorities: `spending_key`, and the new
  `refused`, which gives the account no rekey path. `admin_key` and
  `bounded_admin_public_key` are refused, and a boundary file no longer takes
  `rekey.admin_key`.
- The Locked Allowlist and Corridor presets now refuse rekeys. Their accounts can never
  be rekeyed, where the retired templates allowed an `aprekey` ceremony.
- A cosigner needs `refused`.
- An account that refuses rekeys can neither close nor be rekeyed, so it must be able to
  transfer what it holds: its transfer kinds must include `pay`, and `asset_opt_in` needs
  `axfer`. It keeps its minimum balance forever.
- The type now has 56 shapes instead of 96. Spending-key shapes compile to the same
  programs with the same fingerprints and boundary digests. A review prepared before the
  upgrade is refused as changed; prepare it again.
- `boundary_require_admin_key` is now `require_contained`, shown in apadmin as
  "Require contained accounts". A contained account refuses rekeys and has a recipient
  list, so a timelock with no list does not qualify. Fees are capped per transaction, not
  in total, so containment does not stop a stolen key from burning the balance on fees. The runtime config is read strictly,
  so a config that still sets `boundary_require_admin_key` fails to load. The admin
  protocol is now 7.4.
- Expert templates and `aprekey` are unchanged in this release.

## apadmin can list and prune the deleted archive

- `apadmin archive list` and `apadmin archive prune --confirm <deleted/path>...` now run.
  The daemon and client code existed, but apadmin's command table didn't route `archive`,
  so a store at the deleted-archive limit (4,096 entries or 256 MiB) had no supported way
  to free space. `archive list` unlocks a locked signer first; the daemon never served it
  to a read-only session.
- `apadmin generations discard --confirm <generation-id>...` now runs too. apadmin
  rejected it before connecting.

## Admin and cosigner files have separate names

This release is install-fresh only. Stores don't carry over in place, and the old
names below are no longer read.

- `aprekey generate` now writes `<WitnessKeyID>.adm` for the encrypted admin key and
  `<WitnessKeyID>.adm.json` for its public reference. `.wit` and `.wit.json` are gone,
  and `aprekey` refuses them.
- Cosigner private keys stay `.cos`. Their store sidecars are now `.cos.json`, and
  apadmin suggests `cosigner-<id>.cos.json` for exports instead of
  `.aplane-cosigner.json`.
- apadmin's Contract Admin Reference field and a boundary file's `rekey.admin_key`
  accept only `.adm.json`, so both refuse a cosigner reference by name. A name doesn't
  prove custody: check the key with `aprekey verify` and compare the ID.
- apadmin's cosigner import browser now lists `.cos.json` files by default. Press `a`
  to list everything. `cosigner import` refuses a `.adm.json` file, and `cosigner export`
  refuses to write one.
- A boundary file must be a regular file of at most 8 MiB, and its `rekey.admin_key` a
  regular file of at most 16 KiB. A symbolic link is refused for both.
- `aprekey generate --out` refuses a directory inside a signer store, where the new
  file would stop the signer at its next reload. It also prints the two paths it wrote.
- A relative `rekey.admin_key` now follows symbolic links the way the system does. A path
  with `..` through a link could previously read a different file.
- Only filenames change. Witness Key IDs, schemas, encryption, and signing authority
  are the same.
- **Keep your existing admin keys.** A `.wit` file behind a deployed bounded account is
  still that account's admin authority. Rename `<id>.wit` to `<id>.adm` and
  `<id>.wit.json` to `<id>.adm.json` in every copy, including cold storage.
- Move cosigner and signer keys with a normal backup, then restore into the new store.
  Restore writes the new sidecars.

## Clients choose bounded flows from the signer's inventory

- apadmin and apshell now pick the preset and boundary-file flows from the signer's
  `per_key_contract` field, not the key type's name. Nothing changes for current key types.
- If apadmin hasn't received the signer's key types, choosing a type to generate shows an
  error and reloads them. It no longer opens the form from its compiled list.
- `generate ... boundary=` or `result=` now reads the signer's key types first. If that fails,
  or the signer doesn't report the type, apshell stops and sends no generation request. A
  `generate` with neither option doesn't need the lookup.
- apadmin's template library now says bounded presets are under Generate.

## Bounded generation refuses workflows a base cannot complete

- New accounts are refused when their base can't complete a declared workflow. An
  `authorization: admin_key` rekey or a cosigner on a non-Falcon base is refused at generation,
  because the admin ceremony and bounded cosigner flow need a Falcon-1024 spending key. Such an
  account could previously be created with an external-admin rekey that could never complete.
- Installed templates and existing accounts are unaffected. Fingerprints don't change, the
  template stays listed, and the store keeps unlocking and committing.
- Template import is unchanged, so the refusal appears when generating an account.

## Five templates leave the default library

- `aplane.falcon1024-allowlist.v1`, `aplane.falcon1024-allowlist.v2`,
  `aplane.falcon1024-allowlist-lock.v1`, `aplane.corridor.v1`, and
  `aplane.falcon1024-timelock.v1` moved to `library/retired/`. New accounts should use the
  matching preset of `aplane.falcon1024-b.v1`.
- Existing accounts are unaffected. Fingerprints and addresses do not change, schema v2 stays
  supported, and installed templates keep working and stay listed. The store is not touched.
- The installer copies the files to `<APSIGNER_DATA>/library/retired/` so an operator can
  repair an account; a re-import matches the installed copy. It does not delete older copies
  from `library/templates/`, so an upgraded signer keeps listing them.
- apadmin's KeyType Library can now view the stored YAML of an installed template that has
  no library file.
- A later release deletes these templates and `library/retired/`; see
  [Bounded accounts move to the bounded2 contract](#bounded-accounts-move-to-the-bounded2-contract).

## Bounded templates can use framework timelock policies

- A schema-v2 template can now set `bounded.layer3.policy` to `timelock`,
  `fixed_allowlist_timelock`, or `merkle_allowlist_timelock`, with a new
  `unlock_round_parameter`. Each requires `FirstValid >= unlock_round`, and the combined
  policies then apply the matching recipient check. They reject `teal`.
- A rekey with `policy_gate: none` and every admin-key rekey skip the timelock, so they
  can move the account before the unlock round.
- Such accounts record the policy name as their `layer3_policy`. Binaries from before
  this change reject those key files.
- `aprekey` program validation now accepts Layer 3 that reads `txn FirstValid`, which also
  lets an existing custom timelock with an admin key complete a ceremony.

## Bounded accounts can have a timelock

- `aplane.falcon1024-b.v1` accepts `unlock_round`, alone or with a recipient list, and apadmin
  has a Timelock preset. A spending-key rekey waits for the round. An admin rekey does
  not, so it stays available for recovery.
- Existing bounded accounts and their fingerprints are unchanged.

## Admin protocol 7.3 adds review values for the general bounded key type

- `prepare_generate_result` adds `review_fingerprint` and `boundary_digest`. Admin
  settings add `boundary_require_admin_key` and `boundary_require_cosigner`, both writable. Key types add `per_key_contract`.
  `apadmin` now prepares every parameterized request before generating it. Key details
  add `policy_label`. `generate_key` accepts an optional
  `expected_boundary_digest`. A prepared request now sends `review_fingerprint` as
  `expected_fingerprint`; for existing key types it equals `fingerprint`.
- `aplane.falcon1024-b.v1` is new and enabled by default on every signer, on fresh installs and
  upgrades alike. It lets an operator choose an account's recipient rules at generation
  instead of importing a template for each. See
  [USER_KEYTYPES.md](USER_KEYTYPES.md#bounded-accounts).

## Admin protocol 7.2 can prepare a key generation request

- The new local-IPC `prepare_generate_key` message reports what a request would create:
  its resolved parameters, bounded contract, and external authority IDs. It creates
  nothing, and later generation repeats every check.
- `generate_key` accepts an optional `expected_fingerprint`, and rejects the request if
  the definition changed after review. apadmin does not use either yet.

## Bounded templates can add a custom rule to a framework allowlist

- A schema-v2 template can now declare `bounded.layer3` with `fixed_allowlist` or
  `merkle_allowlist` and also supply `teal`. The allowlist runs first, then the TEAL, and
  both must pass, so a custom rule no longer has to reimplement the recipient check.
- Such accounts record `fixed_allowlist_custom` or `merkle_allowlist_custom` as their
  `layer3_policy`. Binaries from before this change reject those key files.
- A framework-policy template with no `teal` now rejects `bounded.runtime_args`, since
  nothing would read them. Existing keys are not affected.

## Plain LogicSig providers are internal-only

- Plain `aplane.falcon1024.v1` and `aplane.ed25519.v1` are internal-only:
  absent from the KeyType Library and creation discovery, with standalone
  enablement, generation and mnemonic import rejected even for old enabled
  records. Use native `falcon1024` and `ed25519` for ordinary accounts.
- Their providers remain registered for composed templates and existing-key
  signing and encrypted restore. Existing accounts remain visible and eligible
  as contract-admin rekey targets; create a native account if a new target is
  needed. No account or enablement record is rewritten.
- This implements the previously announced removal of plain LogicSig mnemonic
  import. Mnemonic import, export, and recovery apply only to native accounts. See
  [mnemonic backup and recovery](ARCH_KEYTYPES.md#mnemonic-backup-and-recovery).

## apadmin lists fit the 80-column minimum

- Enrolled Clients keeps the whole fingerprint and the `connected` flag on each row. Label,
  key type, source address, and request time for the selected row now appear below the list.
- The restore preview keeps its `present`, `hint`, and `+policy` flags whole; the address and
  key type shorten instead.
- The policy preset picker wraps each summary, so the whole text and the
  `(fill in placeholders)` note stay visible.
- The Policies list uses short statuses. The selected row's full status and its document's
  size, SHA-256, and applied time appear below the list.
- KeyType Library, Cosigner References, and Choose Cosigner rows now line up in fixed columns.
- The restore preview keeps its RESTORE button on screen at 80×24, showing fewer keys at a
  time if it has to. Its size and SHA-256 are now on separate lines, and the selected and
  total counts share one.
- Status messages and the policy review prompt now wrap instead of running off the screen.
- The Policies list now scrolls with the selection, so a long list no longer hides its last
  rows, the selected row's details, or the result of an apply.

## HTLC is ALGO-only and pays out once

- `aplane.htlc.v1` no longer handles ASAs, and `allowed_optin_assets` is gone. Same-chain
  swaps use atomic groups; the HTLC is for swaps across chains.
- Claim and refund must now close the account. A repeatable partial payment would have
  let anyone burn the balance in fees once the preimage was public or the timeout had
  passed. The opt-in path allowed the same without either.
- `recipient` and `refund_address` can no longer be the zero address, and the program
  requires a nonzero close target. A zero `CloseRemainderTo` means no close-out, so a
  zero destination let either path repeat and burn the balance in fees. Generic and
  composed templates can set `nonzero: true` on an `address` parameter.
- A claim must now expire before `timeout_round`. Checking only `FirstValid` let a
  backdated claim land up to about 1,000 rounds after the timeout, so the two windows
  overlapped. A default 1,000-round claim must now start that far before the timeout.
- The fee is now capped at 10,000 microAlgos rather than fixed at 1,000, so a higher
  network minimum can't strand funds.
- The preimage can now be 1 to 64 bytes rather than exactly 32, so the typed phrase
  `apadmin` offers at creation can actually be claimed. Generic templates can set
  `max_size` on a variable-length runtime argument.

## Rekey-locked allowlist renamed and its limits removed

- `aplane.falcon1024-allowlist-alock.v1` is now
  `aplane.falcon1024-allowlist-lock.v1`, with no alias for the old name.
- It no longer takes `asset_ids`, `max_payment_amount` or `max_asset_amount`; it
  takes `recipients` and the contract-admin key. One program is valid on every network, so a listed asset ID
  could mean a different asset on each chain, and one base-unit cap meant very
  different amounts for assets with different decimals. Set per-network asset and
  amount limits in signer policy.
- Composed templates can no longer set the matching `bounded.layer3` fields.

## Rotating signatures stop at lock

- A lock during rotating signing could neither stop the signature nor wait for the
  seed to be cleared. Locking now cancels the request and waits for the seed to be
  cleared. The signer refuses to release a signature if it locked, the request was
  cancelled or the key was removed. Slow SLH-DSA signing already checked this;
  WOTS, XMSS and WOTS+C did not.
- A leaf-family spend could reuse a one-time leaf, with unused leaves left and nothing
  reported, if a delayed reset of the release memory landed after the spend passed its
  restore check. The spend now fails with an error and can be retried.
- A restore interrupted by a lock, cancellation, recovery or refused key use no
  longer lets spends through with releases missing. Unrestored accounts stay held
  for another restore attempt in the current session. Ordinary restore failures
  still open the wait and can leave leaf history missing.

## Rotating WOTS key type removed

- `aplane.rotating-triple-wots.v1` is gone. `aplane.rotating-triple-wotsc.v1` is its
  intended replacement: a smaller signature, a lower constant cost, one transaction fewer, and
  64 one-time leaves per stage instead of one. With intact history and unused
  leaves, a rebuilt transaction takes a fresh leaf; an identical retry keeps its
  recorded leaf. Exhaustion or missing history can still cause reuse, and missing
  history can also prevent a reuse warning.
- WOTS+C isn't frozen, and a change would derive different accounts from the same
  seed. XMSS and SLH-DSA are the frozen rotating key types.
- There's no migration. A store with this key type enabled, or holding one of its
  key files, goes into recovery when it loads, even if it holds no WOTS keys.
- This release is new-install only: the installer's minimum supported upgrade
  version is v0.49.0, so an earlier install, or a development build before
  v0.49.0, needs a fresh install root.

## Rotating WOTS+C key type

- New library key type `aplane.rotating-triple-wotsc.v1`: a rotating account whose
  stages require Falcon-1024, Ed25519 and a signature from a tree of 64 WOTS+C keys.
  A spend needs 3 transactions and a 628-byte hash signature, the smallest of the
  rotating types. Enable it, then generate an account as for the others.
- WOTS+C isn't a standard, and the key type isn't frozen. See
  [KEYTYPE_ROTATING_TRIPLE_HYBRID.md](KEYTYPE_ROTATING_TRIPLE_HYBRID.md#12-wotsc-variant).

## Lost signer notifications are shown

- If apadmin, apconsole's signer pane, or apapprover can't keep up with the
  signer, notifications are dropped, and an approval request can be among them.
  The TUIs now show the number lost in the status bar for the rest of the
  session, including across reconnects, and apapprover prints a warning.

## `endpoints public-key` prints the client's SSH public key

- `endpoints public-key [<alias>]` prints the OpenSSH public key line and
  fingerprint of an endpoint's SSH identity, for an operator to import. It reads
  the existing key, so it works at any time and never creates one.

## apconsole shows cache warnings

- apconsole used to discard every cache warning, including the one reporting
  that a cache may have been tampered with. They now appear in the shell pane,
  whether raised during startup or later in the session.
- Cache messages go to stderr, not stdout, so they no longer mix with `--script`
  results. The routine message on first use now appears only at `loglevel info`.

## Diagnostics have one control: `loglevel`

- `loglevel [error|warn|info|debug]` sets which diagnostics appear in `apshell`
  and in the apconsole shell pane. The default is `warn`.
- Use `loglevel info` to show plugin output. It no longer appears by default, so
  plugins don't write over command results, and `apshell --mcp` still logs it to
  stderr. The sandbox startup line appears at `info` too.
- If a plugin fails while its output is hidden, its last 20 lines are shown as
  warnings above the error, so a crash keeps its reason.
- Plugin output in apconsole used to be discarded. It now appears in the shell
  pane at `loglevel info`.
- Plugin output is reported a line at a time under a fixed `[plugin name stderr]`
  prefix, and terminal control characters in it, including in the plugin's name,
  are shown as escapes.
- `verbose` is unchanged: it controls signing detail only.
- SSH connection loss and key revocation are now warnings, on stderr in `apshell`
  and in the shell pane in apconsole, which used to discard them.
- A newly generated SSH key is announced with its fingerprint, in apconsole too.
  `endpoints public-key` prints the key itself, which replaces the copy that was
  printed once at generation.

## Builds move to a pinned Go 1.27 toolchain

- Releases are built with Go 1.27.3, pinned by the `toolchain` line in
  `go.mod`. Building from source needs Go 1.27 or later, and the macOS
  binaries now need macOS 13 or later.
- `golang.org/x/crypto` moves to v0.58.0 and `golang.org/x/text` to v0.43.0,
  and the Go update picks up standard library fixes. These clear the known
  advisories reachable from the shipped binaries, most of them in the SSH
  transport.
- Release builds now run from `v*` tags only, every workflow action is pinned
  to a commit, and signing needs approval through a protected environment.
- The Go SDK needs Go 1.26 or later from aplanesdk v0.48.1.
- Answering a client enrollment request from the popup now reports the
  outcome in the status bar with a shortened fingerprint, so it fits at 80
  columns, and a success no longer carries a `Warning:` label.

## apadmin needs an 80×24 window; apconsole's split layout is rebuilt

- apadmin lays out for a window of at least 80×24 and every screen fits at
  that size. In a smaller window it shows only a "Window too small" screen,
  which says when an approval request is waiting, and ignores every key but
  `ctrl+c`, so no key acts on a screen you cannot see.
- apconsole's split view now puts apadmin in a left column exactly 80
  columns wide inside its border, with the daemon pane under it at its
  compact height, and gives the shell the rest of the width at full height.
  Split view starts at 133×39 (82 columns wide on a cosigner node); in a
  smaller terminal apconsole shows one pane at a time, where apadmin's pane
  needs a terminal of at least 82×30.
- An apsigner apconsole did not start (an attached socket, systemd attach
  mode, or `--no-start-daemon`) gets no daemon pane, and split view then
  starts at 30 rows; the title bar still shows the daemon's status. A failed
  start keeps the pane, which says why.
- Function keys are fixed: F1 is apadmin, F2 the shell, F3 the daemon, and a
  key whose pane is absent does nothing. On cosigner nodes the daemon moves
  from F2 to F3.
- The client key import, cosigner key import and export, and backup import
  forms are compacted to fit; the cosigner export buttons now sit side by
  side.

## Only the native key types are enabled by default; new installs only

- This release is new-install only: the installer's minimum supported upgrade
  version is v0.48.0, so an earlier install needs a fresh install root and
  fresh `apclient`/`apsigner` data directories.
- Signer nodes now enable only the protocol-native key types, `ed25519` and
  `falcon1024`, by default. The LogicSig Falcon key type
  `aplane.falcon1024.v1` is library-visible like every other LogicSig key
  type, and new stores install no templates (the
  `aplane.falcon1024-allowlist.v1` template is no longer installed by
  default). Cosigner nodes keep `aplane.witness-falcon1024.v1` enabled.
- Enable any other key type from the apadmin KeyType Library or with
  `apadmin keytype enable <key_type>`; import templates with
  `apadmin template import`. Generating or importing a key type the node has
  not enabled now names that step instead of reporting an invalid key type.
- The quickstarts now generate a native `falcon1024` key.

## Signer fee charges no longer consume a client's extra fee

- The signer used to count every fee already in a group toward the charges
  its own authorization adds: native Falcon contributions, opcode-budget
  dummy base fees and priced LogicSig program bytes. An app call's extra fee
  reserved for inner transactions was therefore spent on those charges, and
  the group failed on chain once its inner transactions ran out of fee
  credit. A Mithras deposit from a native Falcon key failed this way. The
  signer now adds its charge on top of the client's fees and never spends a
  client surplus. See [Fee Ownership](FEE_HANDLING.md#fee-ownership).
- A client that already included the signer's charge in its own fees now
  pays it twice. Build transactions with ordinary suggested fees and let the
  signer add its charge.
- A group whose only signer-controlled slots are bounded keys, and whose
  surplus previously covered the charge, is refused at planning when the
  bounded `max_fee` leaves too little room for it.
- Send a single transaction's original draft to `/sign`, not the transaction
  `/plan` returned: a single transaction has no group ID, so planning the
  planned transaction again adds the charge again. Multi-transaction `/plan`
  output is unaffected, because its group ID makes `/sign` check it without
  raising it.

## Enrollment command renamed `enroll`

- apshell's `request-enrollment` command is now `enroll`, with the same flags
  (`--endpoint`, `--label`). The old name is gone; it is an unknown command.
- The SSH username a client uses to request enrollment is now `enroll`
  (it was `request-enrollment`); the session's exec command and the queued
  request's ID already used `enroll`. This is a wire change: an older
  apshell or SDK cannot enroll with an upgraded signer, and the reverse.
  Upgrade the signer, apshell and the SDKs together. Already enrolled keys
  are unaffected; they connect as before.

## Rotating SLH-DSA triple accounts and signing hardening

- New rotating key type `aplane.rotating-triple-slhdsa.v1`: Falcon-1024,
  SLH-DSA and Ed25519 per stage, with a fresh SLH-DSA key for every stage.
  The SLH-DSA leg is the SLH-DSA-SHA2-128s construction of FIPS 205 with its
  hypertree shortened to two layers of height 11 (h = 22), which is not a
  FIPS 205 parameter set: a stage key normally signs one spend, so the
  shorter tree is enough, and it cuts the signature to 4,400 bytes and a
  spend to six transactions (six minimum fees). Like the other rotating
  types it is opt-in through the key type library. Independent security
  review and production qualification are pending; see
  [SLHDSA_EVALUATION.md](SLHDSA_EVALUATION.md).
- SLH-DSA is stateless, so this type tracks no leaves: retries and restored
  copies exhaust nothing, and signing the same transaction again gives the
  same signature. Its security margin is stated for at most 2^16 distinct
  messages per stage key, which the signer does not count or enforce.
  Deriving a stage takes about 100 ms, so lookahead is capped at two stages
  and a restore rebuilds its address cache at roughly two to three stages
  per second.
- Rotating prepare builds the group with the same resource solver, fee
  allocator and group construction as `/sign` and `/plan`, replacing a
  private copy. Single spends produce the same groups as before.
- `/sign/rotating/prepare` now requires a canonically encoded transaction,
  as `/sign/rotating/sign` already did; encodings that do not re-encode to
  the same bytes, such as trailing data, are refused.
- The approval binding, which refuses to sign anything other than what was
  approved, now also covers each request's LogicSig arguments and a rotating
  spend's stages and target address, on every signing path.
- `/sign/rotating/sign` accepts optional `app_call_info`, and apshell sends
  it, so the approval prompt for a rotating application call names its ABI
  method as `/sign` does.

## Rotating XMSS triple accounts and consensus v43

- In-place upgrade now requires an existing install of v0.44.0 or newer: the
  installer's minimum supported upgrade version is v0.44.0. A v0.43.0 install,
  or a development build between v0.43.0 and v0.44.0, needs a fresh install
  root; stores written by v0.43.0 are not read, because the rotating key types
  were renamed.
- Support exactly consensus v42 and v43 with Algorand Go SDK v2.14.0, replacing
  the temporary SDK commit pin. Clients accept either protocol while rejecting
  unknown versions; the signer uses their shared LogicSig and native-PQ rules.
  Account close-out preparation now checks aggregate minimum balance, including
  application size sponsorship, for both `close` and payments with close-out.
  Algod 5.0.4 enforces this check on v42 before the v43 consensus activation.
- The rotating key types are renamed for the hash-based scheme they carry:
  `aplane.rotating-triple-hybrid.v1` (shipped in v0.43.0) is now
  `aplane.rotating-triple-wots.v1`, and the new XMSS type is
  `aplane.rotating-triple-xmss.v1`. Derivation, stage programs and account
  addresses are unchanged. The old identifier is not accepted; a store
  written by v0.43.0 is not upgraded.
- New rotating key type `aplane.rotating-triple-xmss.v1`: Falcon-1024,
  RFC 8391 XMSS (`XMSS-SHA2_16_256`) and Ed25519 per stage, with one XMSS
  tree serving 1,024 stages and 64 leaves per stage. A stage can release up
  to 64 distinct transactions before any one-time leaf repeats, so retries
  and repairs keep all three hedges; a repeat is reported as it is for a
  twice-signed triple stage. Creating an account builds the first tree
  (seconds); spends pay five minimum fees, one more than the WOTS triple.
  After the signer starts or unlocks, the first spend from each XMSS account
  can wait about 16 seconds (on four cores) while that account's current tree
  is rebuilt in memory; the next tree is built ahead in the background, so
  later spends and tree boundaries do not wait.
  The signature format and verifier are RFC 8391, with the stage
  additionally requiring a message checksum of at most 511, which bounds
  its verification cost and which the signer meets by choosing the
  randomizer deterministically among PRF outputs; leaf management is best
  effort and the signer claims no RFC or SP 800-208 conformance for its
  signing procedure. `ROTATING_RELEASE` audit entries gain `rotating_tree`
  and `rotating_index` for this type. The WOTS triple is unchanged.
- A rotating account's own rekey, the rotation to the next stage the signer
  derives and proves itself, is no longer a warning-level finding. Warning
  analysis reports nothing for it, so `always_review_warnings` no longer
  forces review of every rotating spend and the approval prompt no longer
  shows a rekey warning for it. Any other dangerous field on the spend still
  warns, and a rekey to any other address still warns.
- User Auto-Approve now satisfies all signer review requirements without an
  operator prompt, including warning, transaction-type, routing, foreign-leg,
  and bounded admin-operation review. Unattended agents no longer need a
  connected apadmin for those requests. Hard policy rejections, authentication,
  key unlock, and signing validation still apply. Matched review rules remain
  in audit records and console output.

## Bounded rotating stage recovery

The stage table worker no longer scans without a ceiling for a rotating
account whose authorizer it cannot place. Before, such an account was
derived one batch per tick, the seed opened each time, until the key was
deleted. Now the worker classifies the authorizer first (stage 0, a cached
stage, a key this signer holds, or unknown) and searches only for an
unknown one, under a recovery grant bounded by a per-account, per-unlock
allowance (`rotating.recovery_max_stages`, default 1,024 past the cache,
never replenished within the unlock; `rotating.recovery_timeout`, default
5m, caps its derivation time). An exhausted search leaves the account
unresolved with a `/status` note and a stopped reason, the way a
non-rotating account rekeyed to an unknown address is left alone; it is not
an alert, and it never claims the account was exited. Lookahead to
`rotating.stage_horizon` is unchanged; `stage_horizon` is not deprecated.
Operators get `rotate recover <account>` (new signer route
`POST /admin/rotating/recover`, new client action `keys.recover`, audited as
`ROTATING_RECOVERY`): a search with the operator's own budget, optionally
with a stage hint that is derived directly and probed around, then the
cache is filled up to the found stage; `cancel` stops it. `/status` gains
`rotating[]` with each account's observed authorizer, classification,
cached stages and recovery state, and `rotate status` shows it. Prepares
are unchanged: a request whose stage is not cached still runs its own
bounded discovery. Unchanged and stated plainly: the worker still derives
to the horizon on a timer and opens the seed to do so; this bounds the
pathological case and does not narrow idle secret handling. Contract
fixtures `rotating_recover_{request,response}.json` and
`status_response_rotating.json` are added.

## Admin rekeys stay in the signer's custody

An admin-key bounded rekey (`/sign/bounded-admin`, `aprekey rekey`) may now
only move the account to a nonrotating signing credential the same signer
holds: a native Ed25519 or Falcon-1024 key, or a plain `aplane.falcon1024.v1`
or `aplane.ed25519.v1` LogicSig account. Unheld addresses and bounded,
guarded, composed, generic, witness or rotating credentials are refused with
the new wire code `bounded_admin_target_rejected` before policy and approval,
and the credential is loaded, bound to the target address (a LogicSig
target's program is re-derived through its family provider and must match
the stored bytecode) and self-tested again at release. A rekey of the
bounded account to itself still passes; a
rekey-to-self of another account under the bounded program's authority is
checked like any other target. The rule is a
signer invariant independent of `reject_foreign_rekey`; moving an account out
of APlane custody is an admin rekey to a local key followed by an ordinary
rekey from that key. The error code is added to the signer API contract
fixtures and the SDK code tables; no other wire change.

## One rotating key type

The Falcon hybrid (`aplane.rotating-hybrid.v1`) and hash hybrid
(`aplane.rotating-wots-hybrid.v1`) rotating key types are removed, before
any external use. `aplane.rotating-triple-hybrid.v1` is the only rotating
account: it dominates both on security, since a forgery needs Falcon, SHA-256
and Ed25519 broken together, and the fee difference is a few thousandths of
an ALGO per spend. The `rotating1` flow, commands, stage address cache,
alerts, restore behavior, endpoints and DTOs are unchanged; the signer API
contract fixture `keys_response_rotating.json` now describes the triple and
`keys_response_rotating_wots.json` is gone. Key files of the removed types
are rejected at scan as unregistered rotating key types.

## Rotating triple hybrid accounts

New library-visible key type `aplane.rotating-triple-hybrid.v1`: the rotating
account whose every stage requires a Falcon-1024, a WOTS-w16 (SHA-256) and an
Ed25519 signature over the TxID, each derived from one signer-held seed under
the type's own derivation label. A forgery needs breaks of lattices, SHA-256
and Ed25519 at once. It uses the same `rotating1` flow, commands, stage
address cache, alerts and restore behavior as the other rotating types; a
spend carries three resource dummies and pays four minimum fees. A stage
that released twice loses only its WOTS protection and rests on Falcon-1024
and Ed25519 until one of its transactions lands; the reuse warning now names
what a reused stage still rests on for each type. The Falcon and hash
hybrids are unchanged and remain the cheaper options. `/keys` and
`/keytypes` report the type with `signing_flow: rotating1`; no new error
codes.

## Per-key signer policy

Policy is now one document per key with a node default behind it, laid out
the same way on signer and cosigner nodes. Every store holds `default.json`,
seeded at `apstore initialize` and `rebuild` from the shipped default for the
role, and zero or one `policies/<key>.json` per key (the address on a signer
node, the Witness Key ID on a cosigner node). A key with a file of its own is
governed by that file alone; a key without one follows the default. There is
no inheritance: `key_overrides` is gone, and so are `transfer_policy.enabled`,
the `aplane.signer-policy.v1` and `aplane.cosigner-policy.v1` formats, and the
cosigner-only rule ids `cosigner:non_transfer`,
`cosigner:deterministic_routing`, `cosigner:transfer_policy_required`, and
`cosigner_key_has_no_policy`.

- One format, `aplane.policy.v1`, with a required `role` (`signer` or
  `cosigner`, matching the node) and `key` (`default` or the key the file
  governs). Every verdict-bearing field is required and unknown fields are
  rejected. The new required `transaction_types` map gives each transaction
  type (or `*`) `allow`, `review`, or `reject`, evaluated before every other
  rule with rule id `transaction_type:<type>`; on a cosigner node only `pay`
  and `axfer` may be `allow`, and no cosigner document may express `review`.
- The shipped signer default rejects a foreign rekey, reviews warning-level
  fields, and leaves everything else to the operator default, so with
  `user_auto_approve` on, a key with no file signs whatever the default does
  not reject or force to review. The shipped cosigner default is deny-all: a
  cosigner key signs nothing until it is given a file.
- `apadmin policy template [--key K]` writes the node's current default, or
  it with the key filled in, as the starting point for a key file;
  `template --embedded signer|cosigner [--key K]` writes the shipped default
  and is the only form that needs no node. `remove` now deletes a key's own
  file on either role (the default cannot be removed), `status` lists the
  default and each held key as `own policy` or `default`, and diffs are
  effective: a new key file is compared with the default the key followed.
  `apstore policy check|verify|sign` cover every stored document, backups
  carry a key's own file as `policies/<key>.apb` on both roles, and the
  apadmin TUI lists the default first and opens a key without a file on the
  default with the key filled in.
- Approval warnings, which force review under `always_review_warnings`, now
  also cover application update, asset reconfigure (naming the manager,
  reserve, freeze, and clawback addresses) and destroy, and asset freeze or
  unfreeze.

Stores from earlier releases are not read: there is no compatibility shim for
`policy.json`, the old formats, or `key_overrides`. Re-initialize the store, or
rewrite its policy documents in the new format before starting the node. The
installer's in-place upgrade floor moves to v0.41.0 accordingly: an install
from an earlier release needs a fresh install root rather than an upgrade.

## Rotating hash hybrid accounts

New library-visible key type `aplane.rotating-wots-hybrid.v1`: the rotating
account with a hash-based stage. Each stage checks a Winternitz one-time
signature (SHA-256 only, w = 16, 67 chains) and an Ed25519 signature, both
derived from one signer-held seed, so the post-quantum half rests on SHA-256
alone. It uses the same `rotating1` flow, commands, stage address cache,
alerts and restore behavior as the Falcon hybrid and differs only in its
stage program: about 300 bytes, a 2,144-byte signature, a worst-case opcode
cost of 58,063 (two resource dummies per spend) and stage derivation in
microseconds. A stage that released twice (an expired release and its
repair, or a client re-signing a rebuilt transaction) is Ed25519-only until
one of its transactions lands; the signer's release memory now marks the
reuse and reports it as a warning for this type until a chain read shows the
account moved. The same mark appears in the Falcon hybrid's in-flight note,
where it is harmless. `/keys` and `/keytypes` report the type with
`signing_flow: rotating1`; no new error codes.

## Rotating hybrid accounts

New library-visible key type `aplane.rotating-hybrid.v1`: an account whose
address never changes while the program that authorizes it changes on every
spend. Each stage checks a Falcon-1024 and an Ed25519 signature derived from
one signer-held seed, and every spend rekeys the account to the next stage,
whose keys have never been revealed. Enable it with `apadmin keytype enable
aplane.rotating-hybrid.v1` and generate with the `network` parameter.

- Signing uses a new flow, `rotating1`: `POST /sign/rotating/prepare` and
  `POST /sign/rotating/sign`. `/keys` and `/keytypes` report
  `signing_flow: rotating1`. `/plan`, `/sign`, `/sign/bounded-admin` and
  `/sign/component` refuse these accounts with the new error code
  `rotating_signing_required`; the new flow adds `rotating_stage_unproven`
  and `rotating_stage_changed` (both `409`). Clients that do not know
  `rotating1` fail closed.
- The signer keeps no durable state for these accounts. It reads the live
  stage from its own node (`networks.<net>.algod`) at every request, and
  caches stage addresses in plaintext under `identities/default/stages/`,
  which it rebuilds from the seed whenever missing or damaged. A restored
  backup signs again without any recovery step. New setting
  `rotating.stage_horizon` (default 4096) bounds the background lookahead.
- apshell routes sends from these accounts automatically and adds
  `rotate <account>` and `rotate status`.
- A rotation's target counts as the signer's own address for
  `reject_foreign_rekey`.
- The signer alerts, in the daemon log, `/status` warnings, a new optional
  `warnings` list on the admin `status` message shown in apadmin, and
  apshell's `rotate status`, when a signed transaction expired while its
  stage still controls the account. Releases still in flight appear in the
  new `/status` `notes` field. A new durable audit entry,
  `ROTATING_RELEASE`, records every release and rebuilds this memory at
  unlock.

## Enrollment requests wait for the operator

`request-enrollment` no longer waits for the operator. The node queues the
request and answers `pending <fingerprint>` at once; apshell prints that the
request is waiting and returns. The operator approves or rejects it whenever
convenient: it pops up in `apadmin` if an operator is connected, every
waiting request is shown again at the next login, and the **Enrolled
Clients** screen lists them under *Waiting for approval* (`a` approve, `x`
reject). `apapprover` shows them too and answers by fingerprint. Once
approved, the client runs `connect`. The old "no operator connected"
refusal, the wait for approval, the one-request-at-a-time limit, and the
preemption of an enrollment prompt by a signing request are gone, along with
the `client_enrollment_response` and `client_enrollment_request_canceled`
admin messages.

The queue is `identities/default/.ssh/pending_enrollments.json`, written only
by the daemon and loaded at startup like the registry, so requests survive a
restart. It holds one entry per key (a repeat refreshes it), at most 16 keys,
and drops an entry after 7 days. A client that finds the queue full is told
so.

The operator can also pre-enroll a client without a request from it, by
importing its public key file: `i` on the Enrolled Clients screen, or
`apadmin clients import <public-key-file|-> [--label <text>]`. The new batch
commands `apadmin clients list|approve|reject|revoke|import` cover the whole
registry without the TUI. Admin protocol: `list_pending_enrollments`,
`approve_enrollment`, `reject_enrollment`, and `import_client_key` (with their
results). Audit logs record
`CLIENT_ENROLLMENT_REQUESTED` when a request is queued and
`CLIENT_ENROLLMENT_REJECTED` when one is rejected; `CLIENT_ENROLLED` now
carries the approving admin session.

Guided cosigner setup (`endpoints add`) submits the enrollment request and
stops with the connection configured when the cosigner's operator has to
approve it; rerun setup afterwards. The SDKs' `requestEnrollment` now reports
whether the request is pending.

The **Enrolled Clients** screen now opens with `c` from the key list rather
than from Settings, and keeps itself current: the signer sends a new
`enrollment_changed` admin notification whenever a request is queued,
approved, rejected, imported, or a key is revoked, and whenever an enrolled
client connects or disconnects, and the screen re-fetches its lists on each
one. The screen's `R` refresh key is gone. Admin clients that do not know the
notification ignore it.

## The client's SSH key is its only credential

The API token is gone. A client no longer holds `aplane.token` or
`tokens/<alias>.token`, no request carries an `Authorization` header, and the
signer no longer keeps a product token under `identities/default/`. A client
authenticates once, at the SSH handshake, with the key the operator enrolled;
the node's SSH server hands each tunneled API channel to its REST handler with
that identity (`client:<SHA256 fingerprint>`) attached. The daemon's loopback
REST port carries no identity and now answers only `GET /health`.

`request-enrollment [--endpoint <alias>] [--label <text>]` replaces
`request-token`. It still creates the client key if needed and performs host
trust, and the operator still approves the fingerprint in `apadmin` or
`apapprover`; the difference is that nothing is issued or saved afterwards.
The SSH username for the request is now `request-enrollment`. Guided cosigner
setup (`endpoints add`) enrolls automatically when a cosigner refuses the key.

The operator manages keys from the new **Enrolled Clients** panel in `apadmin`
(`c` on the key list): it lists each key's fingerprint, label, type, and
connection state, and can revoke one key or every key. Revocation closes the
key's live connections at once and the next handshake is refused. The old
token revoke (`t`) and the `revoke_token` admin message are gone, replaced by
`list_enrolled_keys`, `revoke_enrolled_key`, and `revoke_all_enrolled_keys`.
Audit logs record `CLIENT_ENROLLED` and `CLIENT_KEY_REVOKED` instead of
`TOKEN_PROVISIONED`.

The registry is `identities/default/.ssh/authorized_keys`, written only by
the daemon: option-free lines are client keys, options beginning `aplane-`
are reserved, and a duplicate key is refused. The server setting
`endpoint.ssh.authorized_keys_path` is removed. In client `endpoints.yaml`,
`token_file` joins `signer_port` and `local_port` as a retired key: ignored on
load, dropped on the next write. Endpoints no longer carry a token, so
creating, re-importing, or deleting one no longer retires anything.

The SDKs are updated separately to authenticate with the SSH key.

## Client endpoints name only the address

The client-side `signer_port` and `local_port` fields are gone from
`endpoints.yaml`, together with `--cosigner-port` on `endpoints add`,
`--cosignerport` on `endpoints create`, and the `signer_port` / `local_port`
members of the `aplane.endpoint.v1` envelope that `apadmin endpoint export`
writes. They never did anything: a node's SSH server accepts only loopback
channel destinations and forwards every channel to its own REST listener, so
the client never chose the remote port, and the signer-role tunnel always
bound a free local port at connect time. A connection is now identified by its
URL alone, which is also what the token rules compare.

Existing `endpoints.yaml` files keep working: the two retired keys are ignored
on load and dropped by the next write. An endpoint envelope that still carries
them is refused as having unknown fields. The signer-side `endpoint.signer_port`
in `config.yaml`, the daemon's real REST bind port, is unchanged, and the apadmin
settings panel still shows it. The apadmin header no longer shows it, since a
client has no use for it; the header keeps the endpoint address.

## The cosigner export is the key only; clients are given the address

A cosigner's exported file is now the public key reference
(`aplane.witness-key-public.v1`) and nothing else. The
`aplane.cosigner-enrollment.v1` setup file that also carried the cosigner's
endpoint is gone, with the `apadmin cosigner enrollment export|import`
commands, the export screen's host field and loopback warning, and the
signer-side `endpoint_import` result that never did anything. The signer
imports the key file as before, with **Use key file...**, **Paste public
JSON...**, or `apadmin cosigner import`, and refuses a file that carries
anything more.

The client is configured by hand with the cosigner's address:
`endpoints add <cosigner-url>` (for example
`endpoints add ssh://cosigner.example:1127`). It no longer takes a file or a
pasted document, and no longer compares a key from a file against the node;
it reports how many keys the cosigner advertises and leaves key trust to the
signer. The guided checks are otherwise unchanged: a connection already
configured for the URL is reused, the node must report the cosigner role,
access is requested over SSH, and routes are reported. Handing the client the
key file is refused with that guidance. The apadmin export result screen shows
the address to give clients, from `endpoint.advertise_url` when it is
configured, so the installer's client-reachable address prompt keeps its
purpose.

A client that has already added a cosigner needs no change for later keys on
it. Two keys on one cosigner therefore never leave a client wondering which
file to add: no file is added at all.
## Policies start with self-transfers only

A new signer store now starts with routing enabled and one route,
`self-transfer`, which lets any account send any asset to itself on any
network, with `on_no_route: reject`. Opt-ins and self-sends pass; a transfer
to any other address, a close-out, or a clawback is rejected until a route
allows it. Before, a new store had routing off and every transfer went to the
operator's approval default. The cosigner starting document that the apadmin
editor and `apadmin policy template` begin from holds the same route; a
cosigner key still has no stored document until one is applied.

Existing stores are not changed: the starting document is written only at
`apstore initialize` and `apstore rebuild`. The integration test environment
applies its own permissive policy, as before.

## Comments in policy files and an annotated starting template

Policy files may now carry `//` and `/* */` comments outside strings. The
`apadmin policy` commands and the apadmin TUI (file load and editor) remove
them before the document reaches the node, so the node still accepts, digests,
and stores strict JSON and `apadmin policy export` returns the document without
them. `apstore policy check|sign` read the store directly and still require
plain JSON there.

`apadmin policy template signer|cosigner` writes the node's starting document
with a comment on its self-transfer route. It needs no node and no
passphrase; `--key` fills in a cosigner key. The TUI editor
opens a cosigner key with no policy, or a signer whose policy is still the
initial one, on the same template; stripped of comments it decodes equal to
the starting document, so applying it unedited changes nothing.

No policy format, admin RPC, or stored state changed.

## Edit policy JSON in apadmin

The apadmin TUI can now edit a policy document in place. In Policies (`p`),
press `e` on a policy to open its JSON in an editor, and `ctrl+s` to check it.
The edit goes through the same check, diff review, and confirmed apply as a
loaded policy file; nothing is stored before the apply.

A cosigner key that has no policy opens on a starting document with no routes,
which rejects every request, so a new key's policy is always edited up from
zero permissions. Syntax errors are reported with a line and column, a rejected
document keeps the editor open with the node's problems, and leaving the review
returns to the editor with the text intact.

No policy format, admin RPC, or stored state changed: a key with no policy
still has no stored document until one is applied.

## Cosigner setup in three actions and `endpoints add`

Setting up a cosigner-protected account now takes three actions with one public
setup file: export it on the cosigner, choose it while generating the account
on the signer, and run `endpoints add <file>` on each client.

- apshell `endpoints add` replaces `cosigner add`, which still works and
  forwards with a notice. The command stores a connection to a cosigner, not a
  key, so a later key on the same cosigner needs no client change and running
  the command again reuses the existing connection without prompts. The
  connection name is suggested from the endpoint host.
- Guided setup confirms through `/status` that the node is a cosigner, and
  reports the connection, the key from the file, and account routes as separate
  results. It fails only for the connection being added, so cosigners can be
  set up one at a time.
- apadmin's account-generation **Cosigner** field offers **Use setup file...**
  and **Paste public JSON...**, and reuses a key that is already imported. The
  Cosigners manager is no longer a required step. The cosigner-side export is
  labelled **Export Setup File**.
- `endpoints add` is blocked through MCP; other `endpoints` subcommands are
  unchanged.

No file format, admin RPC, HTTP API, or SDK contract changed.

### Fix: a replaced endpoint no longer inherits the previous token

An endpoint token is now presented only to the destination that issued it.
Previously, replacing an alias's URL or SSH-backed API port left the previous
destination's token in place, so `endpoints import`, `endpoints create`, or an
interrupted and rerun `cosigner add` could present it to the new destination.

A token now lives and dies with one endpoint:

- Creating an endpoint removes any token file already at its path.
- Changing an endpoint's destination removes its token before the new route is
  written.
- `endpoints delete` removes the endpoint's token with it.
- `request-token` discards a token whose endpoint changed while the request
  awaited approval.

A token file that another endpoint also uses is never removed; creating or
re-pointing an endpoint onto it is refused instead.

**Action needed for manually installed tokens:** install the token file after
the endpoint exists. A token copied into place before `endpoints import`,
`endpoints create`, or `endpoints add` creates the endpoint is removed, and the
output says so. After changing a destination, request or install a token for
the new one.

## Unified guarded and bounded-cosigner signing flow

Guarded and bounded-cosigner signing now share `/plan`, `/sign/component`, and
`/sign/assemble`. Component requests use explicit `user`, `cosigner`, or
`bounded-base` targets over one frozen group; assembly uses discriminated
`guarded` or `bounded-cosigner` targets. `/plan` is the sole canonicalizer, and
bounded authorization is reconstructed from signer-held metadata before the
operator approves the exact frozen bytes.

The pre-release `/sign/bounded-component` and `/sign/bounded-assemble` routes
were removed and return 404. SDK callers must use `requestComponents` and
`requestAssemble` (with language-appropriate naming). Mixed `cosigner1` and
`bounded-cosigner1` targets remain rejected pending an atomic multi-gate signing
implementation. Contract-admin `bounded1` remains separate through `aprekey`
and `/sign/bounded-admin`.

## Fixed single-product runtime

APlane is a single-operator, single-signing-authority product. Every
signer or cosigner process owns exactly one runtime at `identities/default/`.
Any additional direct entry under `identities/` fails startup before token,
key, policy, template, or watcher loading. HTTP and SSH bind the fixed product
runtime; admin protocol v5 and product CLIs expose no runtime selector.

The runtime has no runtime routing, keyed admin-session registry, mutable grant
graph, or owner-keyed template-provider accounting. SDK token enrollment uses
the fixed SSH username `request-token`; normal SSH uses `aplane`. HTTP status,
admin protocol, and audit records carry no runtime identifier.

## Native Falcon-1024

APlane now supports Algorand protocol-native Falcon-1024 accounts under the
exact key type `falcon1024`. Generation and import are available on signer
nodes through the ordinary key-management workflows. Recovery uses a 25-word
Algorand mnemonic, signing emits top-level `PQsig` scheme `f1`, and APlane
accounts for the protocol's additional post-quantum fee contribution.

This release supports exactly the consensus-v42 authorization contract. It is
distinct
from the LogicSig type `aplane.falcon1024.v1`, whose
24-word mnemonic and LogicSig key material are not convertible to native
Falcon.

The implementation temporarily pins the official Algorand Go SDK commit
`967fcacfacdf` through pseudo-version
`v2.11.2-0.20260731180711-967fcacfacdf`. Return to the first tagged SDK release
that contains the same native-PQ wire types and v42 support.

## TEAL v13 LogicSig planning

Bundled APlane LogicSig key types now compile as TEAL v13 and use algod's
compiler-owned auto-salting. APlane persists the final compiler-returned
bytecode and independently verifies its derived address is off-curve. Because
this is a pre-release in-place migration, previously generated development
LogicSig keys and addresses must be regenerated.

Group planning now models LogicSig program bytes, argument bytes, and opcode
cost separately under one compiled v42 contract. Dummies are added only for
pooled arguments or opcode capacity; excess program bytes are paid through the
group-wide consensus fee. Clients validate algod's consensus identifier and
own ordinary transaction fee selection. The signer does not contact a network
algod during `/plan` or `/sign`; it adds only authorization-induced dummy,
program, and native-PQ fees. Foreign slots use the structured
`lsig_resources` wire field, replacing the former combined `lsig_size` scalar.
Plugins and SDKs must provide `programBytes`, `argumentBytes`, and
`maxOpcodeCost` and use the signer's `/plan` output as the canonical group.
Passthrough LogicSig requests must retain that structured declaration through
final `/sign`; apsigner verifies the observable program/argument sizes and uses
the reviewed opcode ceiling instead of guessing. First-party executable paths
also refresh the live algod v42 check before signature release or verbatim
pregrouped submission. First-party `plan()` performs the same check; the
apsigner `/plan` endpoint remains network-independent.
The breaking plugin wire change uses the one-way protocol declaration
`initialize.result.protocol: "aplane-plugin/2"`; the host sends no protocol
token that a legacy plugin could echo. JavaScript
`plan()` and `presign-plan` plugin signers can declare native Falcon foreign
slots with `pqScheme: "f1"` so the planner includes their PQ fee contribution.

## First supported release

This is APlane's first supported release. There is no supported migration from
earlier internal tags, including their stores, backup archives, or admin
protocols. Initialize a fresh store and create new credential backups with this
release.

`apadmin endpoint export` now reads endpoint defaults through authenticated
admin IPC. The signer daemon must be running, and unattended scripts must
provide the same admin authentication used by other live `apadmin`
operations.

Pre-1.0 releases may intentionally make incompatible storage, archive, config,
or protocol changes when needed to establish a sound supported contract. This
is a pre-1.0 policy, not a permanent promise that every APlane release will be
incompatible. Before 1.0, each release's notes will state its compatibility and
migration requirements explicitly; the 1.0 release will define the stable
compatibility policy.
