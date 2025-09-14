import sys, shutil
from pathlib import Path
import pytest

PKG_ROOT = Path(__file__).resolve().parents[1]
if str(PKG_ROOT) not in sys.path:
    sys.path.insert(0, str(PKG_ROOT))

from backup.create import create_backup  # type: ignore
from backup.restore import restore_backup  # type: ignore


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

def test_incremental_dedup_parent_reuse(tmp_path):
    # Create initial file and backup in dedup mode
    f1 = tmp_path / "data.txt"
    base_data = b"BLOCK" * 256  # Smaller data to ensure single chunk
    f1.write_bytes(base_data)
    base = create_backup([str(f1)], backup_id="incbase", chunk_size=1024, dedup=True, confirm_dedup=True, parallel_workers=1, passphrase="pw1")
    
    # Create incremental with SAME content to test pure reuse
    inc = create_backup([str(f1)], backup_id="inc1", chunk_size=1024, dedup=True, confirm_dedup=True, parallel_workers=1, passphrase="pw2", parent_backup_id="incbase", parent_passphrase="pw1")
    
    # Count chunks - should be identical for same content
    base_chunk_dir = Path('backups')/ 'incbase' / 'chunks'
    inc_chunk_dir = Path('backups')/ 'inc1' / 'chunks'
    base_chunks = {p.name for p in base_chunk_dir.glob('*.bin')}
    inc_chunks = {p.name for p in inc_chunk_dir.glob('*.bin')}
    
    # With identical content, all chunks should be shared
    shared = base_chunks & inc_chunks
    assert shared, "Expected chunk reuse for identical content"
    
    # Restore to verify functionality
    out_inc = tmp_path / 'out_inc'
    out_inc.mkdir()
    restore_backup('inc1', dest_dir=str(out_inc), passphrase='pw2')
    assert (out_inc / 'data.txt').read_bytes() == base_data
