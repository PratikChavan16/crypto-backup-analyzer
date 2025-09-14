# Crypto Backup Analyzer

A two-generation project exploring secure, chunked, encrypted backups with benchmarking and analysis tooling.

## Project Layout

```
V1/                     # Original prototype scripts
  crypto_analyzer.py
  crypto_analyzer_v3.py
  tests/

V2/                     # Current, structured implementation (recommended)
  crypto_backup_analyzer/
    cli/                # User-friendly CLI (create, restore, list, inspect, analyze)
    backup/             # Core backup creation/restore/verification logic
    chunker/            # Chunking algorithms (fixed size, future: content-defined)
    crypto/             # Primitives (KDFs, symmetric encryption)
    storage/            # Storage backends (local filesystem)
    analyzer/           # Benchmark runner / plotting utilities
    tests/              # Unit tests for backup + crypto layers
```

## Key Features (V2 CLI)
- Encrypted backup creation with configurable chunk size
- Optional deduplication
- PBKDF2 or Argon2 key derivation
- Human-readable CLI with progress bars and rich status output
- Inspect backups (basic metadata without passphrase, full with passphrase)
- Restore backups to a target directory
- Analyze performance with built-in benchmark matrix

## Quick Start

```powershell
# Enter project
cd V2/crypto_backup_analyzer

# (Optional) create virtual environment
python -m venv .venv
. .venv\Scripts\Activate.ps1
pip install -r requirements.txt

# Create a sample file
Set-Content sample.txt "Hello secure world"

# Create a backup
python cli/main.py create sample.txt --passphrase mysecret

# List backups
python cli/main.py list

# Inspect a backup (basic)
python cli/main.py inspect <BACKUP_ID>

# Inspect with passphrase (full details)
python cli/main.py inspect <BACKUP_ID> --passphrase mysecret

# Restore
python cli/main.py restore <BACKUP_ID> restored --passphrase mysecret

# Run benchmarks
python cli/main.py analyze --repeats 1 --warmups 0
```

## Security Notes
- Passphrase never stored; derived keys only held in memory
- Metadata partially readable for listing without passphrase (design trade-off)
- Use a strong passphrase when storing sensitive data

## Roadmap Ideas
- Content-defined chunking (CDC) integration (avg target size parameter is scaffolded)
- Remote storage backends (S3, Azure Blob, etc.)
- Integrity manifests and signed metadata
- Parallel restore pipeline and streaming decrypt
- Better tamper detection / authenticated metadata

## Development

Run tests:
```powershell
cd V2/crypto_backup_analyzer
pytest -q
```

## License
Add an explicit license before making the repository public.

## Disclaimer
This is a research / educational project. Not audited for production security use.
