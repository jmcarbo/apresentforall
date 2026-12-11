# Post-Quantum Hybrid Encryption Architecture & Operations Guide

**A Present For All** supports NIST-standardized **Post-Quantum Hybrid Encryption** built in 100% pure Rust (zero C/C++/OpenSSL/CMake native dependencies beyond `ring`), protecting data **at rest**, **in transit**, and in **offline-portable GDPR Art. 20 exports**, with **per-group cryptographic isolation and immediate crypto-shredding**.

---

## 1. Cryptographic Primitives & Standards

| Layer | Suite / Standard | Properties |
| --- | --- | --- |
| **Hybrid KEM** | **IETF X-Wing** (`ML-KEM-768` FIPS 203 + `X25519` RFC 7748 + `SHA3-256` / `SHAKE256`) | IND-CCA2 secure if *either* ML-KEM-768 or X25519 remains unbroken; canonical FIPS 203 §7.2 encapsulation key validation + contributory X25519 check |
| **Authenticated Encryption** | **XChaCha20-Poly1305** (256-bit key, 192-bit random OS nonce) + **HKDF-SHA256** | 256-bit post-quantum symmetric security (Grover-resistant 128-bit effective strength), safe random nonces, full-header + scope + path AAD commitment |
| **At-Rest Envelope** | **`APFAPQ01`** binary envelope (1,188 bytes overhead: 1,172 B header + 16 B Poly1305 tag) | Per-record fresh X-Wing encapsulation + fresh 192-bit nonce; binds `SHA256(header[28..1172])`, length-prefixed `scope_id`, and canonical POSIX `rel_path` into HKDF `info` and AEAD AAD |
| **Keyring Protection** | **HMAC-SHA256** manifest authentication + scope-bound `HKDF-SHA256` + `XChaCha20-Poly1305` seed wrapping | Prevents `active_kid` rollback, retired-key stripping, and cross-group keyring transplantation |
| **Outbound TLS 1.3** | Pure-Rust **`X25519MLKEM768`** (`0x11EC`) over `rustls` + `ring` + `webpki-roots` | Enabled automatically for Google OAuth2 and Resend gateways with transparent 1-RTT classical `X25519` fallback |
| **GDPR Art. 20 Export** | `POST /api/compliance/export-encrypted` (`.pqc.json`, v1) + offline **`apfa_pqc_tool`** CLI | Supports **Passphrase** (`Argon2id` 19 MiB / 2 iter / 1 lane + ephemeral X-Wing) and **Recipient X-Wing Public Key** (1,216 B) modes; strictly preserves Art. 15(4) Surprise Shield blindness |

---

## 2. Per-Group Cryptographic Isolation & Crypto-Shredding

To limit blast radius and guarantee cryptographic erasure when a gift circle ends, persistent files are partitioned across two key scopes:

- **`KeyScope::Instance`** (`pq_keys/keyring.json`):
  - `users/<uid>.json`, `sessions/<sid>.json`, `mail_prefs/<uid>.json`, `mail_logs/<uid>.json`, `consents/<subject>.json`, `avatars/<aid>.{png,jpg,webp}`
- **`KeyScope::Group(group_id)`** (`pq_keys/groups/<group_id>.json`):
  - `groups/<group_id>.json`
  - `presents/<present_id>.json` (sealed under its owning `group_id`)
  - `budgets/<group_id>/<user_id>.json`

### Security Properties
1. **Blast-Radius Isolation**: Each gift circle holds an independent X-Wing (`ML-KEM-768` + `X25519`) keypair wrapped with a group-scope-bound KEK derived from `PQ_MASTER_KEY` and wire scope encoding (`0x01 || u32_be(len) || group_id`). Compromise or export of one group's key material cannot decrypt any other group's presents, budgets, or membership records.
2. **Anti-Transplant Binding**: Every `APFAPQ01` ciphertext commits to its wire `scope_kind` (`0x00` for instance, `0x01` for group), length-prefixed `scope_id` (`""` for instance or `<group_id>` for group), and canonical relative path (`presents/<pid>.json`, etc.) inside both HKDF `info` and XChaCha20-Poly1305 AAD. Moving or renaming a ciphertext file across paths or across groups causes immediate AEAD verification failure.
3. **Immediate Crypto-Shredding**:
   - When a group is deleted (`DELETE /api/groups/:id`) or automatically purged as a solo-member circle during GDPR Art. 17 erasure (`DELETE /api/compliance/account`), its per-group keyring file `pq_keys/groups/<group_id>.json` is **zero-overwritten, fsynced, unlinked, and evicted from memory** (`group_key_shredded: true`).
   - Any historical filesystem snapshot or backup of that circle's `groups/`, `presents/`, or `budgets/` ciphertexts becomes permanently undecryptable even with `PQ_MASTER_KEY`.
   - Periodic maintenance (`run_full_storage_maintenance`) also shreds any stale orphaned group keyrings whose group file no longer exists.
4. **Bounded Memory Footprint (Fly.io 256 MiB Safe)**: Active per-group keys are cached in a bounded 256-entry LRU (`~1 MiB` total RAM for expanded ML-KEM-768 + X25519 keys) backed by a lightweight non-evicting `kid_raw -> KeyScope` index, so instances with thousands of groups remain well under the 256 MiB Fly Machine ceiling.

---

## 3. Configuration & Environment Variables

Post-quantum at-rest encryption is **opt-in by default** (matching `RESEND_API_KEY`) so local development and existing plaintext JSON deployments continue working without friction, while enforcing **fail-closed** invariants once activated.

| Variable | Allowed Values / Format | Default | Description |
| --- | --- | --- | --- |
| `PQ_MASTER_KEY` | 32-byte key: 64 hex chars, 44 padded standard base64, or 43 unpadded base64url (rejects degenerate/all-zero keys & whitespace) | *(unset)* | Root master secret that wraps instance and per-group X-Wing seeds. Generate with `apfa_pqc_tool generate-master-key`. |
| `PQ_ENCRYPTION_MODE` | `disabled`, `pq-hybrid`, `pq-hybrid-strict` | `pq-hybrid` if `PQ_MASTER_KEY` is set, else `disabled` | `pq-hybrid` reads legacy plaintext & writes `APFAPQ01`; `pq-hybrid-strict` rejects any plaintext at rest and requires full PQC. **Fails closed at startup** if `disabled` is requested on a `DATA_DIR` containing `pq_keys/` or `APFAPQ01` files, or if `pq-hybrid*` is requested without `PQ_MASTER_KEY`. |
| `PQ_PREVIOUS_MASTER_KEY` | Same 32-byte format as `PQ_MASTER_KEY` | *(unset)* | Enables atomic zero-downtime re-wrapping of `pq_keys/keyring.json` and every `pq_keys/groups/*.json` keyring during master key rotation. Unset after deployment succeeds. |
| `PQ_KEY_EPOCH` | Integer `1..=64` | `1` | Idempotent target X-Wing keypair epoch for the instance keyring (`pq_keys/keyring.json`). Incrementing `PQ_KEY_EPOCH` generates a new active instance X-Wing keypair while retaining prior keypairs as `decrypt_only` for seamless reads. Safe across repeated machine restarts. |
| `PQ_MIGRATE_ON_STARTUP` | `true` / `false` | `true` | Automatically migrates legacy plaintext records in `DATA_DIR` to `APFAPQ01` envelopes (using per-group scopes for `groups/`, `presents/`, `budgets/`) on startup. |
| `PQ_REENCRYPT_RETIRED_ON_STARTUP` | `true` / `false` | `false` | When `true`, re-encrypts records still sealed under `decrypt_only` `kid`s onto the active X-Wing keypair on startup. |

---

## 4. Quick Start & Fly.io Deployment

### Generate a Master Key Locally

```bash
cargo run --bin apfa_pqc_tool -- generate-master-key
```

### Enable on Fly.io (GitHub Actions or CLI)

1. Store the generated 32-byte key in GitHub **Actions Secrets** as `PQ_MASTER_KEY` (strictly `secrets.*` — never Repository Variables).
2. Optionally set `PQ_ENCRYPTION_MODE=pq-hybrid-strict` in Repository Variables (or omit to auto-select `pq-hybrid` whenever `PQ_MASTER_KEY` is present).
3. Deploy via **Actions → Deploy to Fly.io** or:
   ```bash
   printf 'PQ_MASTER_KEY: ' && IFS= read -rs PQ_MASTER_KEY && printf '\n'
   export PQ_MASTER_KEY
   ./scripts/deploy_fly.sh --app your-app-name --region iad --pq-encryption-mode pq-hybrid-strict
   unset PQ_MASTER_KEY
   ```

### Zero-Downtime Master Key Rotation

1. Generate a fresh key: `NEW_KEY=$(apfa_pqc_tool generate-master-key)`.
2. Stage `PQ_PREVIOUS_MASTER_KEY=<old-key>` and `PQ_MASTER_KEY=<new-key>`, then deploy.
3. On startup, the server atomically re-wraps `pq_keys/keyring.json` and every `pq_keys/groups/<gid>.json` file (per-file crash-safe and resumable).
4. Once `/api/security/pqc` and `/api/health` confirm healthy startup, remove the old secret:
   ```bash
   flyctl secrets unset PQ_PREVIOUS_MASTER_KEY --app your-app-name
   ```

---

## 5. Offline Post-Quantum GDPR Art. 20 Exports (`apfa_pqc_tool`)

Users can download a post-quantum encrypted copy of their personal data from **My Data & Privacy** (`POST /api/compliance/export-encrypted`), choosing either:
- **Passphrase mode** (recommended for most users): sealed with `Argon2id` (19 MiB, 2 iterations, 1 lane — OWASP minimum safe on 256 MB Fly.io VMs) mixed into a fresh X-Wing encapsulation, or
- **Recipient X-Wing Public Key mode** (advanced): sealed directly to a user-owned 1,216-byte X-Wing public key encoded in standard padded base64 (`recipient_public_key_b64`, printed by `apfa_pqc_tool keygen`).

### Companion CLI Usage

```bash
# 1. Generate an offline X-Wing keypair JSON (written atomically with 0600 permissions)
apfa_pqc_tool keygen --out my-xwing-keypair.json

# 2. Inspect a downloaded .pqc.json bundle without decrypting
apfa_pqc_tool inspect my-export.pqc.json

# 3. Decrypt with passphrase (reads from stdin or --passphrase-file; NEVER argv)
apfa_pqc_tool decrypt my-export.pqc.json --passphrase-file passphrase.txt --out decrypted-export.json

# 4. Decrypt with an offline X-Wing keypair file
apfa_pqc_tool decrypt my-export.pqc.json --secret-key my-xwing-keypair.json --out decrypted-export.json
```

---

## 6. Public Inspection & Formal Verification

- **Non-Secret Posture API**: `GET /api/security/pqc` (and the embedded `pqc` object in `GET /api/compliance/legal-notice`) reports active encryption mode, algorithm suite (`X-Wing(ML-KEM-768+X25519)+HKDF-SHA256+XChaCha20-Poly1305`), outbound TLS group (`X25519MLKEM768`), per-group isolation flag, and the full SHA-256 public key fingerprint (`sha256:<64-hex>`) — never exposing raw keys, seeds, or secrets.
- **Verus Formal Verification (Theorems 52–57)**: [`formal/gift_protocol_proofs.rs`](../formal/gift_protocol_proofs.rs) (`pub mod pqc_proofs`) formally proves:
  - **Theorem 52**: Hybrid KEM security composition (secure if either classical X25519 or post-quantum ML-KEM-768 holds).
  - **Theorem 53**: Envelope AAD domain & path binding (cross-scope and cross-path ciphertext transplants are rejected).
  - **Theorem 54**: Fail-closed startup & downgrade prevention (PQC-enabled `DATA_DIR` cannot silently downgrade to plaintext).
  - **Theorem 55**: Per-group key isolation & immediate crypto-shredding on group deletion / GDPR Art. 17 erasure while preserving sibling circles.
  - **Theorem 56**: Keyring manifest integrity, idempotent epoch monotonicity, and rollback prevention.
  - **Theorem 57**: Post-quantum GDPR Art. 20 encrypted export confidentiality & Art. 15(4) Surprise Shield blindness preservation.
- **Executable Verification Suite**: [`tests/formal_pqc_verification.rs`](../tests/formal_pqc_verification.rs) and [`tests/e2e/test_pqc_encryption.py`](../tests/e2e/test_pqc_encryption.py).
