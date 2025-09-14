#!/usr/bin/env python3

"""
Debug storage operations
"""

import sys
from pathlib import Path
sys.path.append(str(Path(__file__).resolve().parents[1]))

import shutil
from storage.local import store_chunk, read_chunk, ensure_backup_dirs

def debug_storage():
    print("=== Debug Storage ===")
    
    # Clean up
    backups_root = Path("backups")
    if backups_root.exists():
        shutil.rmtree(backups_root)
    
    # Test storage
    backup_id = "test_storage"
    chunk_name = "test_chunk.enc"
    test_data = b"hello world test data"
    
    print(f"Storing chunk: {chunk_name}")
    print(f"Data: {test_data}")
    
    # Store chunk
    stored_path = store_chunk(backup_id, chunk_name, test_data)
    print(f"Stored at: {stored_path}")
    print(f"File exists: {stored_path.exists()}")
    
    # List directory contents
    backup_dir = backups_root / backup_id / "chunks"
    files = list(backup_dir.glob("*"))
    print(f"Files in chunks dir: {[f.name for f in files]}")
    
    # Try to read chunk
    try:
        read_data = read_chunk(backup_id, chunk_name)
        print(f"Read data: {read_data}")
        print(f"Data matches: {test_data == read_data}")
    except Exception as e:
        print(f"Read failed: {e}")
        
        # Debug: check expected filename
        expected_filename = backup_dir / f"{chunk_name}.bin"
        print(f"Expected filename: {expected_filename}")
        print(f"Expected file exists: {expected_filename.exists()}")

if __name__ == "__main__":
    debug_storage()