"""
Demo: chunk a file, hash chunks, store to local storage, write metadata.
Run from project root:
    python cli/demo_chunk_store.py <path-to-file> [backup_id] [chunk_size_kb]
"""

import sys
from pathlib import Path
# Ensure V2/crypto_backup_analyzer is in sys.path for imports
sys.path.append(str(Path(__file__).resolve().parents[1]))
import uuid
from chunker.fixed_chunker import chunk_file
from chunker.hash import sha256_hex, sha256_b64
from storage.local import store_chunk, write_metadata

def main():
    if len(sys.argv) < 2:
        print("Usage: python cli/demo_chunk_store.py <file_path> [backup_id] [chunk_size_kb]")
        sys.exit(1)
    file_path = sys.argv[1]
    backup_id = sys.argv[2] if len(sys.argv) > 2 else str(uuid.uuid4())[:8]
    chunk_kb = int(sys.argv[3]) if len(sys.argv) > 3 else 64
    chunk_size = chunk_kb * 1024

    print(f"File: {file_path}")
    print(f"Backup ID: {backup_id}")
    print(f"Chunk size: {chunk_size} bytes")

    file_meta = {
        "original_path": str(Path(file_path).resolve()),
        "size": Path(file_path).stat().st_size,
        "chunks": []
    }

    for idx, chunk, clen in chunk_file(file_path, chunk_size):
        hexhash = sha256_hex(chunk)
        b64name = sha256_b64(chunk)
        # store chunk (dedup by name)
        saved = store_chunk(backup_id, b64name, chunk)
        print(f"Chunk {idx}: bytes={clen} sha256={hexhash} stored={saved}")
        file_meta["chunks"].append({
            "index": idx,
            "len": clen,
            "sha256_hex": hexhash,
            "chunk_name": b64name
        })

    metadata = {
        "backup_id": backup_id,
        "created": None,
        "files": [file_meta]
    }

    meta_path = write_metadata(backup_id, metadata)
    print("Wrote metadata:", meta_path)

if __name__ == "__main__":
    main()
