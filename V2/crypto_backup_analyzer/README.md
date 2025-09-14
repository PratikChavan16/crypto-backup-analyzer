# Crypto Backup Analyzer

Encrypted chunked backup & analysis framework with support for:
- Per-chunk HKDF key derivation (random-nonce standard mode)
- Convergent (dedup) encryption (deterministic key; shared ciphertext)
- AES-GCM encrypted metadata with AAD header (backup_id/version/dedup)
- Metadata integrity (separate HKDF-derived HMAC key)
- Passphrase master key wrapping (PBKDF2 or Argon2id) + AES-GCM
- Parallel chunk encryption (multiprocessing) with deterministic output ordering
- Optional fixed-size or content-defined chunking (CDC)

## Repository Structure
- `crypto/` – Symmetric primitives & KDF helpers (AES-GCM wrapper, PBKDF2, HKDF)
- `chunker/` – Fixed-size chunker + SHA-256 helpers
- `storage/` – Local filesystem storage (chunk files + encrypted metadata)
- `backup/` – `create.py` (writer) & `restore.py` (reader)
- `analyzer/` – (Placeholder) benchmarking & plotting utilities
- `cli/` – Interactive CLI scaffold
- `tests/` – Roundtrip + dedup test coverage

## Core Concepts
| Feature | Standard Mode | Dedup Mode |
|---------|---------------|------------|
| Per-chunk key | HKDF(master_key, info=file:index) | HKDF(sha256(chunk), info="convergent") |
| Nonce | Random 96-bit per chunk | Random per first occurrence; reused (same ciphertext) |
| Ciphertext reuse | No (identical plaintext -> different ciphertext) | Yes (identical plaintext -> identical ciphertext) |
| Metadata | AES-GCM (AAD header) | AES-GCM (AAD header) |
| Integrity | Chunk SHA-256 + metadata HMAC | Chunk SHA-256 + metadata HMAC |
| Privacy | Highest | Leaks equality of identical chunks |

## Quick Start
Install (standard PBKDF2 + cryptography):
```bash
pip install .
```

With Argon2 support:
```bash
pip install .[argon2]
```

From source (dev):
```bash
python -m venv .venv
source .venv/bin/activate  # Windows: .venv\\Scripts\\activate
pip install -e .[argon2]
```

### Creating a Backup
```python
from backup.create import create_backup

res = create_backup([
	"path/to/file1.bin",
	"path/to/file2.log"
], backup_id="demo01", chunk_size=65536, passphrase="correct horse", dedup=False, parallel_workers=2)

print(res)
```

### Restoring a Backup
```python
from backup.restore import restore_backup

report = restore_backup("demo01", dest_dir="restored", passphrase="correct horse")
print(report)
```

### Dedup Mode Example
```python
from backup.create import create_backup
from backup.restore import restore_backup

res = create_backup(["data/A.bin", "data/B.bin"], backup_id="dedup01", chunk_size=262144, passphrase="pw", dedup=True)
restore_backup("dedup01", dest_dir="out", passphrase="pw")
```

## Testing
```bash
pytest -q
```

## Incremental Backups (Experimental)
An initial incremental mode is available for dedup backups. Provide a `parent_backup_id` (and its passphrase if protected) when creating a new backup; unchanged chunk hashes are reused without re‑encrypting or rewriting chunk files.

Example:
```python
from backup.create import create_backup

# Base (dedup) backup
create_backup(["data/file.bin"], backup_id="base01", dedup=True, confirm_dedup=True, passphrase="pw1")

# Modify or add files, then incremental referencing base01
create_backup(["data/file.bin"], backup_id="inc01", dedup=True, confirm_dedup=True,
			  passphrase="pw2", parent_backup_id="base01", parent_passphrase="pw1")
```

Metadata now includes `parent_backup_id`. Limitations:
- Currently only leverages hash reuse in dedup mode; standard (non-dedup) mode still re-encrypts all chunks.
- Parent must be locally present and readable.
- If parent uses passphrase, you must supply `parent_passphrase`.
- No pruning/GC yet; removing parents may strand shared chunks.

Planned enhancements:
- Multi-level chain traversal for GC reference counts.
- Hybrid reuse for non-dedup (key/nonce stable derivation strategy or secure reuse index).
- CLI flags (`--parent-backup-id`, `--parent-passphrase`).

## Security Notes
- Standard mode: Random nonce per chunk + per-chunk HKDF key → identical plaintext chunks produce unrelated ciphertext.
- Dedup mode: Convergent key (HKDF over plaintext hash) + reused ciphertext of first occurrence (nonce & key reused) → identical plaintext chunks reveal equality and allow chosen-plaintext cross-backup inference; only enable with `--confirm-dedup` after accepting disclosure risk.
- Metadata: AES-GCM with AAD header (binding backup_id/version/dedup flag) + independent HMAC over canonical JSON.
- Key wrapping: Passphrase with PBKDF2-HMAC-SHA256 (200k iters) or Argon2id (time=2, mem=64MB, parallelism=2) wraps random 256-bit master key.
- Integrity: Each chunk SHA-256 verified; tampering triggers restore failure before writing incorrect data.
- Avoid using dedup mode for highly sensitive or low-entropy data (dictionary attacks easier due to deterministic ciphertext).

## Roadmap Ideas
- Content-defined chunking (rolling hash) for better dedup ratios
- Incremental/versioned backups (manifest chaining)
- Reference counting / garbage collection for orphaned chunks
- Optional signature over encrypted metadata (e.g., Ed25519)
- Streaming restore & memory optimizations for very large backups

## CLI
Installable console entry point: `crypto-backup`.

Examples:
```bash
crypto-backup backup --files file1.bin file2.bin --backup-id demo --passphrase secret
crypto-backup backup --files data/A.bin data/B.bin --backup-id demo-dedup --dedup --confirm-dedup
crypto-backup restore --backup-id demo --out restored --passphrase secret
```

Run with Argon2 KDF:
```bash
crypto-backup backup --files file1.bin --backup-id a2 --passphrase pw --kdf argon2
```

## Disclaimer
This is a prototype/demo. Dedup mode intentionally weakens confidentiality. Perform a full security review before production use and rotate backups if threat models change.

