import shutil
from pathlib import Path
import sys
sys.path.append(str(Path(__file__).resolve().parents[1]))
from backup.create import create_backup
from backup.restore import restore_backup, RestoreError

def setup_module(module):
    root = Path("backups")
    if root.exists():
        shutil.rmtree(root)

def teardown_module(module):
    root = Path("backups")
    if root.exists():
        shutil.rmtree(root)
    out = Path("restored")
    if out.exists():
        shutil.rmtree(out)

def test_metadata_aad_and_roundtrip(tmp_path):
    f = tmp_path / "file.txt"
    f.write_bytes(b"abc" * 100)
    res = create_backup([str(f)], backup_id="phA1", chunk_size=32, passphrase="pwd123", passphrase_kdf="pbkdf2", parallel_workers=1)
    out_dir = tmp_path / "out"
    out_dir.mkdir()
    restore_backup("phA1", dest_dir=str(out_dir), passphrase="pwd123")
    assert (out_dir / "file.txt").read_bytes() == f.read_bytes()

def test_deterministic_ordering_with_parallel(tmp_path):
    f = tmp_path / "big.txt"
    data = b"0123456789ABCDEF" * 1024
    f.write_bytes(data)
    create_backup([str(f)], backup_id="phA2", chunk_size=512, passphrase="pwd123", parallel_workers=2)
    out_dir = tmp_path / "out2"
    out_dir.mkdir()
    restore_backup("phA2", dest_dir=str(out_dir), passphrase="pwd123")
    assert (out_dir / "big.txt").read_bytes() == data
