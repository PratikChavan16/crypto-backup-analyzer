import os
import sys
import pytest
from pathlib import Path

# Add the package directory (crypto_backup_analyzer root) to sys.path
PKG_ROOT = Path(__file__).resolve().parents[1]
if str(PKG_ROOT) not in sys.path:
    sys.path.insert(0, str(PKG_ROOT))

from backup.create import create_backup  # type: ignore
from backup.restore import restore_backup  # type: ignore

# Skip entire module if argon2 backend not available
try:
    from crypto.kdf import ARGON2_AVAILABLE  # type: ignore
except Exception:  # pragma: no cover
    ARGON2_AVAILABLE = False

if not ARGON2_AVAILABLE:  # pragma: no cover
    pytest.skip("argon2 not installed; skipping argon2 KDF tests", allow_module_level=True)

def test_roundtrip_argon2_kdf(tmp_path):
    data = b"Argon2 test payload" * 100
    f = tmp_path / "payload.bin"
    f.write_bytes(data)
    backup_id = "argon2t1"
    res = create_backup([str(f)], backup_id=backup_id, passphrase="secretPW", passphrase_kdf="argon2", parallel_workers=1)
    assert res["backup_id"] == backup_id
    out_dir = tmp_path / "out"
    out_dir.mkdir()
    restore_backup(backup_id, dest_dir=str(out_dir), passphrase="secretPW")
    restored = (out_dir / "payload.bin").read_bytes()
    assert restored == data
