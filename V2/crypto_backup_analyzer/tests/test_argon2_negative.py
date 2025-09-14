import pytest
from pathlib import Path
import sys
import shutil

# Add the package directory to sys.path
PKG_ROOT = Path(__file__).resolve().parents[1]
if str(PKG_ROOT) not in sys.path:
    sys.path.insert(0, str(PKG_ROOT))

from backup.create import create_backup  # type: ignore
from backup.restore import restore_backup, RestoreError  # type: ignore

try:
    from crypto.kdf import ARGON2_AVAILABLE  # type: ignore
except Exception:
    ARGON2_AVAILABLE = False


def setup_module(module):
    # ensure backups root is clean
    root = Path("backups")
    if root.exists():
        shutil.rmtree(root)

def teardown_module(module):
    # cleanup
    root = Path("backups")
    if root.exists():
        shutil.rmtree(root)


@pytest.mark.skipif(not ARGON2_AVAILABLE, reason="Argon2 not available")
def test_argon2_wrong_passphrase(tmp_path: Path):
    """Test that wrong passphrase fails when using Argon2 KDF"""
    # create file and backup with argon2 if available
    f = tmp_path / "f.txt"
    f.write_bytes(b"secret data")
    
    # attempt to create with argon2 if available
    try:
        res = create_backup([str(f)], backup_id="argon1", chunk_size=64, passphrase="strongpwd", passphrase_kdf="argon2", parallel_workers=1)
    except RuntimeError:
        pytest.skip("Argon2 not available; skipping argon2 negative test")
    
    # now attempt restore with wrong passphrase
    out_dir = tmp_path / "out"
    out_dir.mkdir()
    with pytest.raises(Exception):
        restore_backup("argon1", dest_dir=str(out_dir), passphrase="wrongpwd")