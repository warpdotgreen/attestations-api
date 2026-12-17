# AGENTS.md — attestations-api

## What this is

A small FastAPI service for the warp.green bridge (Chia <-> EVM). It issues a periodic
32-byte challenge and records validator *attestations*: signatures over that challenge made
with each validator's **cold** keys (Chia BLS cold key and EVM cold address), proving the
validator still controls them. It only ever sees public keys and signatures. It moves no
funds and holds no private keys, but its output is what people rely on to believe the
bridge's cold multisig is still live, so a verification bug here is a security bug.

Where it fits:

- `cli` repo, `commands/rekey.py`: `get_attestation_message()` and
  `rekey sign-challenge` / `rekey verify-challenge` produce and check the Chia-side
  signature. `main.py:get_attestation_message` is a byte-for-byte copy of that function.
- `docs` repo, `validators/attestations.md`: the validator-facing guide (describes the manual
  CLI flow; it does not mention this API).
- The `Dockerfile` builds `FROM ghcr.io/warpdotgreen/cli` (pinned by digest) to get
  `chia-blockchain` / `chia_rs`.
- No sibling repo (`warp-ui`, `monitoring`, `watcher`, `cli`, `docs`, `tokenAssets`) calls
  this API's endpoints; its HTTP consumers live outside those repos. Treat every response
  shape as a public contract you cannot grep for.

## Commands

There is a small pytest suite in `tests/` (fresh-start behaviour), no linter config and no
type checker. CI (`.github/workflows/build.yml`) only builds the Docker image; it does not
run the tests. Do not claim tests pass unless you ran them.

Docker is the verified way to build and run (this is what CI and production use):

```bash
docker build -t attestations-api:dev .                       # verified
docker run --rm -p 127.0.0.1:8002:8002 \
  -e CHIA_RPC_URL=https://api.coinset.org attestations-api:dev   # verified (serves on :8002)
```

That starts with an empty `data.db` inside the container; the first request opens period
`FIRST_CHALLENGE_WEEK` (default 1) from `CHIA_RPC_URL`. To persist or reuse a database, mount a
volume at `/data` that is writable by uid 10001.

Image contents (verified): Python 3.11, chia-blockchain 2.2.1, chia_rs 0.4.1,
chia-dev-tools 1.2.5, plus `requirements.txt`. The base image also ships `pytest` and
`httpx`, so `fastapi.testclient.TestClient` works inside the container if you add tests
(verified to run):

```bash
docker run --rm -v "$PWD:/src:ro" --entrypoint sh attestations-api:dev \
  -c 'mkdir /tmp/w && cd /tmp/w && cp /src/config.json . && PYTHONPATH=/src python -m pytest /src/tests -p no:cacheprovider'
```

Importing `main` creates `data.db` in the working directory and reads `config.json` from it,
which is why the command runs from a scratch directory.

Native install, as in `README.md` (Python >= 3.10 is required; `db.py` uses `X | None`):

```bash
python3 -m venv venv && . ./venv/bin/activate
pip install --extra-index-url https://pypi.chia.net/simple/ chia-dev-tools==1.2.6
pip install -r requirements.txt
cp .env.example .env        # set CHIA_RPC_URL
uvicorn main:app --reload   # port 8000 by default; Docker uses 8002
```

The native install was **not** verified: on macOS arm64 with Python 3.10 the
`chia-dev-tools` step did not finish within 20+ minutes (pip resolving / building from
source). Note the README pins `chia-dev-tools==1.2.6` while the Docker base image has 1.2.5.
Prefer Docker.

## Architecture

Three Python modules at the repo root, no package:

| File | Role |
| --- | --- |
| `main.py` | FastAPI app, all endpoints, challenge rotation, both signature verifiers |
| `db.py` | SQLAlchemy models (`Challenge`, `Attestation`) and queries; SQLite at `./data.db` |
| `config.py` | Loads `./config.json` once at import into `config` |
| `config.json` | The validator set: `xch_cold_keys[i]` and `evm_cold_addresses[i]` for validator `i` |
| `Dockerfile` | Image on top of the CLI image; uvicorn on 8002 as uid 10001; workdir `/data` |
| `.github/workflows/build.yml` | Multi-arch (amd64 + arm64) build and push to GHCR |

Endpoints (`main.py`):

- `GET /challenge` -> `{week, challenge, time_proof, created_at}`
- `POST /attestation` with `{chain_type: "chia"|"evm", attestation: "<validator_index>-<sig hex>"}`
- `GET /overview` -> 7 periods of `week_infos` plus `xch_pubkeys` and `eth_addresses`
- `GET /notifications` -> `{"0": "", "1": "Missing XCH attestation(s)", ...}` per validator

Challenge rotation (`get_current_challenge`): challenges are created **lazily on a request**,
not by a scheduler. While `week <= 12` a new challenge is cut 7 days after the last one and
`week` increases by 1; after that, every 28 days and `week` increases by 4 (a row with
`week = 13` covers "Weeks #13-16"). The challenge is the header hash of the transaction block
preceding `peak - 64`, fetched from `CHIA_RPC_URL` (`get_period_challenge`). `/overview`
mirrors this stepping with its own `week <= 13` / `week <= 12` arithmetic; the two must stay
in sync.

## Signature formats (shared with other software — do not change casually)

- **Chia**: message is the UTF-8 bytes of
  `Validator #{i} attests having access to their cold private XCH key by signing this message with the following challenge: {challenge_hex}`;
  the signed value is `Program.to(message).get_tree_hash()`, verified with
  `AugSchemeMPL.verify` against `xch_cold_keys[i]`. Must stay identical to
  `cli/commands/rekey.py:get_attestation_message` (and to what Ozone/Tangem signs per the docs).
- **EVM**: EIP-712 typed data, domain `{name: "warp.green Validator Attestations", version: "1"}`
  (no `chainId`, no `verifyingContract`), primary type
  `AttestationMessage(bytes32 challenge, uint8 validatorIndex)`. The recovered address is
  compared with `==` to `evm_cold_addresses[i]`, so config addresses must be EIP-55
  checksummed. The signer for this lives outside the sibling repos.
- **Attestation string**: `"{validator_index}-{signature_hex}"`, hex **without** `0x`
  (a `0x` prefix is rejected as "Invalid signature"). Signatures are stored as bare hex.

## Config, secrets, environments

- `CHIA_RPC_URL` (env or `.env`, read on each challenge creation): base URL of a Chia
  full-node-style RPC accepting `POST /get_blockchain_state` and
  `POST /get_block_record_by_height` (coinset.org works; the calls were switched from GET to
  POST for that; verified against `https://api.coinset.org`). If it is unset the URL becomes
  `"None/..."` and challenge creation raises. Each call has a 30-second timeout
  (`CHIA_RPC_TIMEOUT`); there is no retry or other error handling, so a slow or failing RPC
  makes the triggering request return 500 without writing a challenge row.
- `ATTESTATIONS_CONFIG` (Docker only): path copied to `/data/config.json` by the entrypoint
  on every start. Defaults to the `config.json` baked into the image.
- `config.json` and `data.db` are resolved **relative to the working directory**, not the
  source directory. `data.db` is gitignored and dockerignored; never commit it.
- There are no secrets in this repo. `config.json` holds public keys/addresses only. Keep it
  that way: never add private keys, mnemonics or RPC credentials to it.
- There is no mainnet/testnet switch. The committed `config.json` (10 validators) is
  what the image uses by default, and `time_proof` strings hard-code mainnet explorers (xchscan.com, spacescan.io). The
  network is determined solely by which chain `CHIA_RPC_URL` points at.
- Deployment: CI pushes `ghcr.io/warpdotgreen/attestations-api` with tags `master`,
  `sha-<short>`, `pr-<N>` (and version tags on `v*`). Same-repo PRs push a `pr-<N>` image.
  Merging to `master` publishes the `master` tag. The deployment manifests are not in this
  repo.

## Hazards and invariants

1. **Validator index is the identity.** `xch_cold_keys` and `evm_cold_addresses` are parallel
   arrays indexed by validator index, and that index is embedded in signed messages and
   stored in `attestations.validator_index`. Never reorder or remove from the middle; only
   append or replace in place. The lists must have equal length (the bounds check only uses
   `len(config["xch_cold_keys"])`).
2. **Validator count comes from `config.json`.** `/notifications` iterates over
   `len(config["xch_cold_keys"])`. Changing the validator set (as after the 2026-12-16 rekey,
   which removed old 0, 6 and 8 and renumbered the rest 0-6) changes every index, so it goes
   with a fresh `data.db`: old attestations name old indices.
3. **Empty database opens the first period.** With no `challenges` row, `get_current_challenge`
   creates one with `week = FIRST_CHALLENGE_WEEK` (env, default 1), so a fresh start can
   continue the previous numbering (e.g. 133 after period 129).
4. **No migrations.** Schema is created with `Base.metadata.create_all`, which never alters
   existing tables. Changing a model requires a manual migration of the production `data.db`.
5. **`week` semantics are load-bearing.** `challenges.week` is the primary key and the join
   key for attestations. `/overview` looks up the challenge row for each expected week and
   returns `challenge_info: null` for a week with no row (a gap in the sequence, or one
   older than the 32-week lookback). Changing the 1/4 stepping without updating
   `/overview` silently produces those null entries.
6. **One attestation per (validator, week, chain)** is enforced in application code only
   (`get_attestation` then `create_attestation`); there is no unique constraint.
7. **SQLite + lazy rotation means single instance.** Do not assume it is safe to run multiple
   replicas or workers against one `data.db`.
8. **Malformed input yields 400.** `post_attestation` rejects a non-integer index and a
   signature of the wrong length (Chia 96 bytes, EVM 65 bytes) before verifying. A
   correctly sized signature that is not a valid encoding (e.g. bytes that are not a G2
   point, or an EVM `v` outside 27/28/0/1) can still raise inside the verifier and return 500. If you touch
   `post_attestation`, keep verification strict and make failures a 400; never turn an
   exception into acceptance.
9. **CORS is wide open** (`allow_origins=["*"]`) and there is no auth or rate limiting; any
   request can trigger challenge rotation and outbound RPC calls. Endpoints must stay safe to
   expose publicly.
10. **Base image is pinned by digest** on purpose, so this image does not change when
    `cli:master` (which validators run) changes. Bump the digest deliberately, keep it
    multi-arch, and re-check the chia/chia_rs versions it provides. `requirements.txt` does
    not list chia packages; they come only from the base image.

## Conventions

- Flat modules, plain functions, 4-space indent, no formatter. `main.py` does
  `from db import *` and gets `time` through it.
- Pydantic models for request/response bodies; errors are `HTTPException(400, detail=...)`.
- DB access goes through helper functions in `db.py` with a `Session` from `get_db`.
- Hex strings everywhere are bare (no `0x`), except EVM addresses in `config.json`.
- Dependencies are pinned exactly in `requirements.txt`.
- Commit history is terse lowercase messages straight to `master`; newer work uses PRs with
  descriptive titles. The default branch is `master`.

## Do not

- Change the attestation message text, the EIP-712 domain/types, or the
  `index-signature` format without coordinating with the CLI, the docs and the signers.
- Reorder `config.json`, or change the validator set without an explicit instruction from a
  maintainer: this file decides whose signatures count.
- Loosen signature verification, or add any path that stores an attestation without verifying it.
- Commit `data.db`, `.env`, or anything secret. Do not run against or modify a production `data.db`.
- Float the base image to a tag, or drop `linux/arm64` from the build (PR #1 added it because the service is moving to ARM nodes).
- Change existing response field names or the string keys of `/notifications`; consumers are
  outside this org's sibling repos.
- Document or report a command as working unless you ran it.

Use the `/review` skill (`.claude/skills/review/SKILL.md`) before opening a PR.
