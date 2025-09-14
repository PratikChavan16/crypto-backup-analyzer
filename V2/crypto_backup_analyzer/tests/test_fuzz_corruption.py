import os
import shutil
from pathlib import Path
import base64
import json
import random
import sys

# Add the package directory to sys.path
PKG_ROOT = Path(__file__).resolve().parents[1]
if str(PKG_ROOT) not in sys.path:
    sys.path.insert(0, str(PKG_ROOT))

import pytest

from backup.create import create_backup  # type: ignore
from backup.restore import restore_backup, RestoreError  # type: ignore
from storage.local import read_metadata, read_chunk, store_chunk  # type: ignore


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


def corrupt_bytes_array(b: bytes, flips: int = 1) -> bytes:
    arr = bytearray(b)
    n = len(arr)
    if n == 0:
        return b
    for _ in range(flips):
        i = random.randrange(0, n)
        arr[i] = (arr[i] ^ (1 << (random.randrange(0,8)))) & 0xFF
    return bytes(arr)

def test_tampered_chunk_detection(tmp_path: Path):
    """Test that corrupted chunk files are detected during restore"""
    # create file and backup
    f = tmp_path / "hello.txt"
    f.write_bytes(b"hello fuzz test" * 100)
    res = create_backup([str(f)], backup_id="fuzz1", chunk_size=128, passphrase="pwd", parallel_workers=1)
    backup_id = res["backup_id"]
    
    # find chunk files in backups/<backup_id>/chunks/
    chunks_dir = Path("backups") / backup_id / "chunks"
    files = list(chunks_dir.glob("*.bin"))
    assert files, "No chunk files found"
    
    # pick a chunk and corrupt file in-place
    target = files[0]
    orig = target.read_bytes()
    corrupted = corrupt_bytes_array(orig, flips=3)
    target.write_bytes(corrupted)
    
    # Now attempt restore - should raise a RestoreError or ValueError due to hash mismatch or decryption failure
    out_dir = tmp_path / "out"
    out_dir.mkdir()
    with pytest.raises(Exception):
        restore_backup(backup_id, dest_dir=str(out_dir), passphrase="pwd")
    
    # cleanup
    shutil.rmtree(Path("backups") / backup_id)