import os
import shutil
import tempfile
from pathlib import Path
import sys
sys.path.append(str(Path(__file__).resolve().parents[1]))
from backup.create import create_backup
from backup.restore import restore_backup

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
    out = Path("restored")
    if out.exists():
        shutil.rmtree(out)

def test_roundtrip_with_passphrase(tmp_path):
    # write a small file
    f = tmp_path / "hello.txt"
    f.write_bytes(b"hello world")
    # create backup with passphrase and metadata encryption
    res = create_backup([str(f)], backup_id="ut1", chunk_size=4, passphrase="pwd123", dedup=False, parallel_workers=1)
    assert "backup_id" in res
    # restore
    out_dir = tmp_path / "out"
    out_dir.mkdir()
    report = restore_backup("ut1", dest_dir=str(out_dir), passphrase="pwd123")
    restored = (out_dir / "hello.txt").read_bytes()
    assert restored == b"hello world"

def test_roundtrip_dedup_mode(tmp_path):
    f1 = tmp_path / "a.txt"
    f2 = tmp_path / "b.txt"
    data = b"A" * 1000
    f1.write_bytes(data)
    f2.write_bytes(data)  # identical content to trigger dedup
    res = create_backup([str(f1), str(f2)], backup_id="ut2", chunk_size=256, passphrase="pwd123", dedup=True, confirm_dedup=True, parallel_workers=1)
    assert "backup_id" in res
    out_dir = tmp_path / "out2"
    out_dir.mkdir()
    report = restore_backup("ut2", dest_dir=str(out_dir), passphrase="pwd123")
    assert (out_dir / "a.txt").read_bytes() == data
    assert (out_dir / "b.txt").read_bytes() == data
