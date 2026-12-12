# Post-quantum encryption and recovery

The server can encrypt data on disk, offer hybrid TLS for Google OAuth and Resend, and produce encrypted personal exports. Each feature has its own trust boundary. The server sees plaintext during use, including passphrases submitted for export. Inbound HTTPS is handled by the hosting provider.

## Choose a storage mode

| `PQ_ENCRYPTION_MODE` | Read policy | New writes | Default `PQ_MIGRATE_ON_STARTUP` |
| --- | --- | --- | --- |
| `disabled` | Plaintext. Startup refuses existing PQ keyrings or encrypted records. | Plaintext | `false` |
| `pq-hybrid` | Allows plaintext and earlier envelopes on a trusted volume. | Encrypted | `true` |
| `pq-hybrid-strict` | Requires current encrypted records. | Encrypted | `false` |

If you omit the mode, setting `PQ_MASTER_KEY` selects `pq-hybrid`. Without a key the default is `disabled`. Both encrypted modes require a key. Strict startup checks headers, scope and key availability. Records are authenticated when opened. These checks do not constitute a full integrity scan.

### New deployment

1. Run `cargo run --bin apfa_pqc_tool -- generate-master-key` in a private terminal. Store the generated 32-byte secret separately from the volume and its backups. Losing the secret or the keyrings can permanently prevent recovery.
2. Set `PQ_MASTER_KEY` in GitHub **Actions secrets**. Set `PQ_ENCRYPTION_MODE=pq-hybrid-strict` in **Repository variables** for an empty volume. Deploy using **Actions → Deploy to Fly.io**.
3. Check `GET /api/health` and `GET /api/security/pqc`. Confirm that `enabled`, `strict_mode` and `migration_complete` are true. Verify a read and a write before enabling traffic.

For the deployment script, supply keys through the environment and keep them off the command line. The key parser accepts 64 hexadecimal characters, 44 characters of standard padded base64 or 43 characters of unpadded base64url.

```bash
(
  set +x
  IFS= read -rs -p "PQ master key " PQ_MASTER_KEY || exit 1
  export PQ_MASTER_KEY
  ./scripts/deploy_fly.sh --app your-app-name --region iad --pq-encryption-mode pq-hybrid-strict
)
```

### Upgrade an existing volume

**Take a consistent backup first.** Stop writes and keep the service isolated from users during migration. Only migrate data whose origin and integrity you trust. Earlier builds of PR #28 used storage envelope version 1. Anyone holding the public key could create those records.

1. For plaintext or version 1 data, start once with `PQ_ENCRYPTION_MODE=pq-hybrid`, `PQ_MIGRATE_ON_STARTUP=true` and the matching master key. For an encrypted volume, retain the entire `pq_keys/` directory and the configured key epoch. The server rewrites records before serving requests. Migration is resumable per file.
2. Confirm `migration_complete` and inspect the startup report for skipped orphans. Investigate skipped records and any missing keyrings before continuing. Test access to existing groups and sessions.
3. Switch to `pq-hybrid-strict`, remove the migration override and restart. Version 1 records require the hybrid migration above. An explicit `PQ_MIGRATE_ON_STARTUP=true` in strict mode allows importing trusted plaintext on every boot, so remove it after a one-time migration.
4. Keep the backup under a retention policy. Earlier builds cannot read version 2 envelopes. To roll back, restore the complete matching backup in isolation and account for writes since the backup.

Encrypted startup also migrates legacy session filenames even when general migration is off. Session files use `sessions/<digest>.v1.json` with a domain-separated SHA-256 digest of the random session ID. The filename version is independent of the envelope version. This change preserves existing logins and keeps bearer tokens out of directory listings.

## Rotation and backups

Use **Actions secrets** for `PQ_MASTER_KEY` and `PQ_PREVIOUS_MASTER_KEY`. The workflow accepts `PQ_ENCRYPTION_MODE`, `PQ_KEY_EPOCH`, `PQ_MIGRATE_ON_STARTUP` and `PQ_REENCRYPT_RETIRED_ON_STARTUP` as repository variables. The script accepts the same environment variables. Plan for startup time on the single Fly machine.

- **Master key rotation**. Back up the volume and record which key protects it. Stage the old secret as `PQ_PREVIOUS_MASTER_KEY` and a fresh secret as `PQ_MASTER_KEY`. Deploy with both. Each instance and group keyring is rewrapped atomically. If interrupted, retry with both keys. After a successful startup and read checks, remove the previous key from Actions and Fly with `flyctl secrets unset PQ_PREVIOUS_MASTER_KEY --app your-app-name`. Retain the old secret separately if older backups still require it.
- **Instance key rotation**. Increase `PQ_KEY_EPOCH` (1 through 64, default 1) to generate a new active instance keypair. Keep this value on subsequent deployments. Existing keys remain available for decryption. Repeating the same epoch is idempotent. To rewrite retired records, set both migration and re-encryption flags to `true` on a trusted volume for one startup. Re-encryption defaults to `false`. Each keyring is limited to 192 KiB.
- **Backup and restore**. Follow the [Fly backup guide](DEPLOY_FLY.md#backup-restore--day-2-operations). Restore records and keyrings together. Keep an independent record of snapshot freshness. HMAC-SHA256 detects edits to a keyring manifest, but a complete, valid older snapshot can still be replayed.

## What deletion covers

| Scope | Keyring | Collections |
| --- | --- | --- |
| Instance | `pq_keys/keyring.json` | users, sessions, mail preferences, mail logs, pending mail, consents, avatars |
| Group | `pq_keys/groups/<group_id>.json` | groups, presents and budgets for that group |

Deleting a group or erasing its sole member removes the live group key. The server drains active key users, evicts the cached keys, renames the keyring to a pending `.shredding` file, overwrites and syncs it, then unlinks it. Startup resumes pending deletions. Periodic maintenance also checks for abandoned group keys. Up to 256 group keyrings are cached, with a separate index for locating keys.

The master key alone cannot recover a deleted group key. **Backups containing the old keyring and the matching master secret remain decryptable.** Overwriting a file cannot guarantee physical erasure on copy-on-write storage, snapshots or flash media. Apply separate retention policies to backups, instance-scoped records and downloaded exports.

## Wire formats and transport

- Storage uses the `APFAPQ01` magic and version byte 2. Each record has a 1,172-byte header and a 16-byte Poly1305 tag. It uses a fresh X-Wing encapsulation (ML-KEM-768 and X25519), a random 24-byte nonce and XChaCha20-Poly1305. HKDF-SHA256 combines the shared secret with a domain-separated writer secret derived from the private seed. The authenticated data commits to the header, key scope and canonical relative path. Moving or renaming files requires resealing them. Collection names, file sizes and most record identifiers remain visible.
- Google OAuth and Resend clients offer `X25519MLKEM768` (0x11EC) with TLS 1.3. Classical fallback is available. The `GET /api/security/pqc` endpoint reports configuration and public fingerprints. The actual TLS group depends on the peer.

## Offline personal exports

Use **My Data & Privacy** to request a `.pqc.json` download. The server serializes the same recipient-blind data as the plaintext export. Encrypted bundles are limited to 32 MiB. Keep downloads, private keys and decrypted files private.

**Passphrase mode** uses Argon2id (19 MiB, two iterations and one lane) with an ephemeral X-Wing keypair. Choose a long, unique passphrase. The CLI accepts redirected standard input or a private UTF-8 passphrase file. It refuses passphrases on the command line and interactive input that could echo the secret.

```bash
apfa_pqc_tool inspect my-export.pqc.json
apfa_pqc_tool decrypt my-export.pqc.json --passphrase-file passphrase.txt --out export.json
```

**Recipient mode** uses the 1,216-byte X-Wing public key printed by `keygen`. Paste only the public key into the browser. Keep the keypair file offline.

```bash
apfa_pqc_tool keygen --out my-xwing-keypair.json
apfa_pqc_tool decrypt my-export.pqc.json --secret-key my-xwing-keypair.json --out export.json
```

The CLI creates private files with mode 0600 on Unix and refuses to overwrite an existing output. Inspection checks the structure only. Recipient encryption provides confidentiality but does not prove sender identity. Anyone with the public key can create a bundle. Obtain exports over authenticated HTTPS.

## Verification scope

[Verus theorems 61–66](../formal/gift_protocol_proofs.rs) check a model of key validation, authenticated data, mode selection, scope isolation, epoch transitions and export admission. The model assumes properties of the cryptographic primitives. It cannot certify the Rust implementation or physical erasure. [Rust integration tests](../tests/formal_pqc_verification.rs) exercise the implementation, and [Chromium tests](../tests/e2e/test_pqc_encryption.py) cover downloads, offline decryption, localized disclosures and group deletion.
