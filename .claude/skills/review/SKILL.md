---
name: review
description: Review the current branch's changes to attestations-api against master using a repo-specific checklist (signature formats shared with the CLI, validator config, challenge/week logic, SQLite schema, Docker/CI). Use before opening or updating a PR, or when asked to review a branch, diff or PR in this repo.
---

# /review — attestations-api

Review the diff between the current branch and `master`. Report findings; do not modify
files unless the user asks for fixes.

## 1. Get the diff

```bash
git fetch origin master
git diff --stat origin/master...HEAD
git diff origin/master...HEAD
git log --oneline origin/master..HEAD
git status --short          # uncommitted work is in scope too: git diff HEAD
```

If reviewing a PR by number: `gh pr diff <N> --repo warpdotgreen/attestations-api`.

Read every changed file in full, not just the hunks: `main.py` and `db.py` are short and
their functions depend on each other (`get_current_challenge` is called by every endpoint).
Read `AGENTS.md` first for the invariants referenced below.

## 2. Checklist

Go through every item. Each one ends up in the output as a finding or as an explicit
"considered, N/A" line. Do not skip items silently.

### A. Signature verification (security-critical)

- `verifyChiaSig` / `get_attestation_message` in `main.py`: is the message text still
  byte-identical to `get_attestation_message` in the `cli` repo's `commands/rekey.py`
  (compare against `../cli/commands/rekey.py` or
  `gh api repos/warpdotgreen/cli/contents/commands/rekey.py`)? Is the signed value still
  `Program.to(message).get_tree_hash()` and the scheme still `AugSchemeMPL`? Any change breaks
  every validator's Tangem/Ozone signing flow described in the `docs` repo
  (`validators/attestations.md`).
- `verifyEthSig`: are the EIP-712 domain (`name`, `version`, no `chainId`), the type
  `AttestationMessage(bytes32 challenge, uint8 validatorIndex)` and the field order unchanged?
  Is the recovered address still compared against `config["evm_cold_addresses"][validator_index]`
  (and if comparison became case-insensitive, is that deliberate)?
- `post_attestation`: is there any path that reaches `create_attestation` without a
  successful verification for the requested `chain_type`? Check the boolean structure of the
  `if (chain == "evm" and not ...) or (chain == "chia" and not ...)` block after the change,
  and that a new `chain_type` cannot fall through both branches unverified.
- Is the signature verified against the **current** challenge from `get_current_challenge`,
  with the key selected by the **claimed** validator index, and stored under that same index
  and week?
- Does any new `try/except` swallow a verification exception and continue?

### B. Validator set and `config.json`

- Were `xch_cold_keys` / `evm_cold_addresses` reordered, or entries removed from the middle?
  Index is identity; this silently reassigns history and invalidates signatures. Blocker
  unless explicitly requested by a maintainer.
- Are the two lists the same length? Are EVM addresses EIP-55 checksummed (the code compares
  with `==`)? Are Chia keys 48-byte hex without `0x`?
- If the validator count changed, does every place still derive it from
  `len(config["xch_cold_keys"])` (no new hard-coded count like the old `range(10)` in
  `get_notifications`, which commit `e48c1ab` had to edit by hand)?
- Does the PR say who authorised the key/address change? Flag any config change that is not
  the stated purpose of the PR.
- Nothing secret added to `config.json`, `.env.example`, the Dockerfile or the workflow.

### C. Challenge rotation and week arithmetic

- `get_current_challenge`: are the 7-day (week <= 12) and 28-day periods and the +1 / +4
  increments intact, or changed consistently with `/overview`'s `week_offset` stepping
  (`week <= 13`) and `week_name` logic (`week <= 12`)? Walk through weeks 11, 12, 13, 17 by
  hand.
- Does `/overview` still find a `Challenge` row for every week it iterates? A missing row is
  reported as `challenge_info: null` (not a 500), and `get_challenges_last_28_weeks` only
  looks back 32 weeks, so a stepping mismatch shows up as unexpected null entries.
- Empty-database behaviour: with no `challenges` row, `get_current_challenge` creates week
  `FIRST_CHALLENGE_WEEK` (env, default 1). Does the change preserve that, and does it never
  restart the sequence on a database that already has rows?
- Could two concurrent requests both create a challenge (duplicate `week` primary key, or two
  different challenges for one period)?
- `get_period_challenge`: still derives the challenge from a finalized-enough block
  (`peak - 64`, previous transaction block) and still returns bare hex (`[2:]` strips `0x`)?
  A challenge that is predictable in advance or controllable by the caller defeats the
  purpose.

### D. Database (`db.py`, SQLite `data.db`)

- Any model/column/index change? `Base.metadata.create_all` will not alter the existing
  production tables. Is there a migration plan, and is the code tolerant of the old schema?
- Do new queries keep the `(validator_index, week, chain_type)` uniqueness assumption? It is
  enforced only in `post_attestation`.
- Types passed to queries: `get_notifications` passes `validator_index` as `str`; does the
  change rely on SQLite's coercion anywhere new?
- Is `data.db` (or any dump of it) accidentally committed? Does the change alter where the DB
  lives (`sqlite:///./data.db`, relative to the working directory, `/data` in Docker)?
- Sessions: obtained via `Depends(get_db)` and closed; no session shared across requests.

### E. Input validation and error handling

- `post_attestation` parsing of `"{index}-{sig_hex}"`: non-integer index, missing `-`,
  negative index, `0x`-prefixed hex, wrong signature length (Chia 96 bytes, EVM 65 bytes).
  These currently produce a mix of 400s and unhandled 500s; a change should not add new
  500 paths and must never convert a parse failure into acceptance.
- Bounds check uses `len(config["xch_cold_keys"])`; is `evm_cold_addresses` indexing safe?
- Outbound RPC in `get_period_challenge`: no timeout, no status check, no retry. If the
  change touches it, are timeouts added and are failures surfaced without writing a bad
  challenge row? Is `CHIA_RPC_URL` unset handled?
- New endpoints: are they safe to expose unauthenticated with `allow_origins=["*"]`? Can a
  caller use them to force work (RPC calls, DB writes) or to write unverified data?

### F. API contract and backwards compatibility

- Response models `ChallengeResponse`, `AttestationResponse`, `WeekInfo`, `OverviewResponse`
  and the `/notifications` dict (string keys `"0"`.., exact message strings such as
  `"Missing XCH and EVM attestation(s)"`): any renamed/removed field, changed type or changed
  string is a breaking change for consumers that live outside this org's repos. Additive only
  unless the PR states the consumers were updated.
- Request model `AttestationCreationRequest` (`chain_type`, `attestation`) and accepted
  `chain_type` values `"evm"` / `"chia"` unchanged?
- Paths, methods and the port (8002 in Docker) unchanged?

### G. Network / environment

- There is no mainnet/testnet flag. Does the change introduce network-specific values
  (explorer URLs in `time_proof`, RPC hosts, chain IDs) and are they correct for the network
  `CHIA_RPC_URL` points at? Are new env vars documented in `.env.example`, the Dockerfile
  `ENV`/comments and `AGENTS.md`?
- `config.json` / `data.db` are read relative to the working directory; does the change still
  work with the Docker entrypoint that copies `$ATTESTATIONS_CONFIG` to `/data/config.json`?

### H. Docker, CI and deploy

- `Dockerfile`: is `CLI_IMAGE` still pinned by digest (not a tag) and still multi-arch? If the
  digest changed, which chia-blockchain / chia_rs versions does the new base provide, and do
  `main.py`'s imports (`chia.types.blockchain_format.*`, `chia_rs`) still resolve?
- Still runs as uid 10001, workdir `/data`, port 8002, entrypoint copies the config?
- `.dockerignore` still excludes `.env`, `data.db`, `venv/`?
- `.github/workflows/build.yml`: platforms still `linux/amd64,linux/arm64`; push still gated
  for fork PRs; permissions not broadened; tags unchanged (`master`, `sha-*`, `pr-N`)?
  Remember that merging to `master` publishes the `master` image tag.
- Did you actually run `docker build -t attestations-api:review .`? Say so either way.

### I. Dependencies

- `requirements.txt` changes: exact pins kept? Do new versions of `web3` / `eth-account`
  still export `encode_typed_data` with the `(domain, types, message)` call form used in
  `verifyEthSig`, and still produce the same EIP-712 hash? Do `fastapi` / `pydantic` /
  `sqlalchemy` bumps conflict with what the CLI base image already has installed?
- chia packages come only from the base image; adding them to `requirements.txt` can
  downgrade/upgrade the base's versions.
- README pins `chia-dev-tools==1.2.6` while the base image has 1.2.5; did the change make
  this divergence matter?

### J. Tests and verification

- The repo has no tests. For any change to verification, rotation or parsing, did the author
  add tests, or at least describe a manual check (for example a `TestClient` round trip with
  a throwaway BLS key and EVM account and a temporary `config.json`)? A change to section A
  or C with no evidence of a positive *and* a negative case is at least a Major finding.
- Were claims in the PR description ("tested", "works") backed by commands that were run?

### K. Docs

- `AGENTS.md` updated if commands, endpoints, env vars, invariants or the validator count
  changed? `README.md` made no more stale than it is?
- If a signature format or the validator flow changed, is a matching change needed in the
  `docs` repo (`validators/attestations.md`) and the `cli` repo? Name the follow-ups.

## 3. Output format

```
## Review: <branch> vs master (<N> files, +<a>/-<d>)

### Findings
1. [BLOCKER|MAJOR|MINOR|NIT] <file>:<line> — <one-line title>
   What: <what is wrong, concretely>
   Why it matters: <failure scenario in this service>
   Fix: <specific suggestion>

### Checklist
A. Signature verification — <finding #s | OK: what you checked | considered, N/A: reason>
B. Validator set / config.json — ...
C. Challenge rotation / weeks — ...
D. Database — ...
E. Input validation / errors — ...
F. API contract — ...
G. Network / environment — ...
H. Docker / CI / deploy — ...
I. Dependencies — ...
J. Tests / verification — ...
K. Docs — ...

### Verified by running
<commands you ran and their result, or "nothing run">

### Verdict
<approve | approve with nits | request changes> — <one sentence>
```

Severity: **BLOCKER** = an attestation could be accepted without a valid signature, validator
identity/index mix-up, secret committed, data loss on the production DB, or a breaking change
to a signed message format. **MAJOR** = endpoint 500s in a reachable state, breaking API
change, broken image/CI, missing migration. **MINOR** = robustness or clarity issue with a
workaround. **NIT** = style.

Rules: every finding cites `file:line` from the current branch. Every checklist letter A-K
appears exactly once, with `considered, N/A: <reason>` when the diff does not touch that
area. Distinguish pre-existing problems (label them "pre-existing") from ones the diff
introduces. Do not report something as verified unless you ran it.
