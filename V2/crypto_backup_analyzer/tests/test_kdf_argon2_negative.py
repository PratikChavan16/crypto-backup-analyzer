import sys
from pathlib import Path
import pytest

PKG_ROOT = Path(__file__).resolve().parents[1]
if str(PKG_ROOT) not in sys.path:
    sys.path.insert(0, str(PKG_ROOT))

from backup.create import create_backup  # type: ignore
from backup.restore import restore_backup, RestoreError  # type: ignore

try:
    from crypto.kdf import ARGON2_AVAILABLE  # type: ignore
except Exception:
    ARGON2_AVAILABLE = False

pytestmark = pytest.mark.skipif(not ARGON2_AVAILABLE, reason="argon2 not installed")

def test_argon2_wrong_passphrase(tmp_path):
    f = tmp_path / "file.bin"
    f.write_bytes(b"secret data")
    bid = "argon2neg"
    create_backup([str(f)], backup_id=bid, passphrase="correctPW", passphrase_kdf="argon2", parallel_workers=1)
    out_dir = tmp_path / "out"
    out_dir.mkdir()
    with pytest.raises(RestoreError):
        restore_backup(bid, dest_dir=str(out_dir), passphrase="wrongPW")
