"""
Benchmark runner for Crypto Backup Analyzer (Phase C).

- Reads an experiment matrix (JSON list of experiments)
  each experiment is a dict with keys e.g.:
    {
      "name": "aes_chunk_64k_1mb",
      "file_size": 1048576,
      "chunk_size": 65536,
      "workers": 2,
      "dedup": false,
      "passphrase": "benchmark",          # optional; set to null to use raw master_key
      "passphrase_kdf": "pbkdf2"          # 'pbkdf2' or 'argon2'
    }

- Runs warmup iterations, then repeats measured runs.
- Writes results to CSV with one row per measured run.
"""

import os
import json
import csv
import time
import tempfile
import shutil
from pathlib import Path
from typing import List, Dict, Any

from backup.create import create_backup
from backup.restore import restore_backup
from storage.local import ensure_backup_dirs

# helper
def human_bytes(n: int) -> str:
    for unit in ['B','KiB','MiB','GiB']:
        if n < 1024:
            return f"{n:.2f}{unit}"
        n /= 1024
    return f"{n:.2f}TiB"

def write_csv_header(path: str):
    header = [
        "experiment_name",
        "file_size_bytes",
        "chunk_size",
        "workers",
        "dedup",
        "passphrase_kdf",
        "run_index",
        "encrypt_time_s",
        "decrypt_time_s",
        "plaintext_bytes",
        "ciphertext_bytes",
        "stored_chunks_count",
        "unique_chunk_files",
        "throughput_mb_s_encrypt",
        "throughput_mb_s_decrypt",
        "timestamp_utc"
    ]
    with open(path, "w", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(header)

def append_csv_row(path: str, row: List[Any]):
    with open(path, "a", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(row)

def count_chunk_files(backup_id: str) -> int:
    chunks_dir = Path("backups") / backup_id / "chunks"
    if not chunks_dir.exists():
        return 0
    return len(list(chunks_dir.glob("*.enc.bin")))

def sum_ciphertext_size(backup_id: str) -> int:
    chunks_dir = Path("backups") / backup_id / "chunks"
    if not chunks_dir.exists():
        return 0
    total = 0
    for p in chunks_dir.glob("*.enc.bin"):
        total += p.stat().st_size
    return total

def generate_random_file(path: Path, size: int):
    # write random bytes in streaming fashion to avoid memory blowup
    with path.open("wb") as fh:
        bytes_written = 0
        while bytes_written < size:
            write_size = min(8192, size - bytes_written)
            fh.write(os.urandom(write_size))
            bytes_written += write_size

def run_experiments(matrix_path: str, out_csv: str, warmups:int=1, repeats:int=3, cleanup:bool=True):
    with open(matrix_path, "r") as fh:
        matrix = json.load(fh)

    out_path = Path(out_csv)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    write_csv_header(str(out_path))

    for exp in matrix:
        name = exp.get("name", f"exp_{int(time.time())}")
        file_size = int(exp.get("file_size", 1024*1024))
        chunk_size = int(exp.get("chunk_size", 64*1024))
        workers = int(exp.get("workers", 1))
        dedup = bool(exp.get("dedup", False))
        passphrase = exp.get("passphrase", None)
        passphrase_kdf = exp.get("passphrase_kdf", "pbkdf2")

        print(f"\n=== Experiment: {name} ===")
        print(f"File size: {human_bytes(file_size)}, Chunk size: {human_bytes(chunk_size)}")
        print(f"Workers: {workers}, Dedup: {dedup}, KDF: {passphrase_kdf}")

        # create temp file
        tmpdir = Path(tempfile.mkdtemp(prefix="bench_"))
        src_path = tmpdir / f"{name}.bin"
        print(f"Generating test file: {src_path} size={file_size} bytes...")
        generate_random_file(src_path, file_size)

        # warmups
        for w in range(warmups):
            print(f"Warmup {w+1}/{warmups} (create backup)...")
            res = create_backup([str(src_path)], backup_id=f"{name}_warm_{w}", chunk_size=chunk_size,
                                passphrase=passphrase, passphrase_kdf=passphrase_kdf, dedup=dedup, confirm_dedup=True if dedup else False,
                                parallel_workers=workers)
            # quick restore to warm-up decrypt path
            _ = restore_backup(res['backup_id'], dest_dir=str(tmpdir / f"warm_restore_{w}"), passphrase=passphrase)
            # cleanup warmup backup to save space
            backup_path = Path("backups") / res['backup_id']
            if backup_path.exists():
                shutil.rmtree(backup_path)

        # measured repeats
        for run_index in range(repeats):
            print(f"Run {run_index+1}/{repeats} — encryption...")
            t0 = time.perf_counter()
            res = create_backup([str(src_path)], backup_id=f"{name}_run_{run_index}", chunk_size=chunk_size,
                                passphrase=passphrase, passphrase_kdf=passphrase_kdf, dedup=dedup, confirm_dedup=True if dedup else False,
                                parallel_workers=workers)
            t1 = time.perf_counter()
            encrypt_time = t1 - t0

            stored_chunks = count_chunk_files(res['backup_id'])
            ciphertext_bytes = sum_ciphertext_size(res['backup_id'])

            # decrypt / restore timing
            print(f"Run {run_index+1}/{repeats} — decryption/restore...")
            t0d = time.perf_counter()
            _ = restore_backup(res['backup_id'], dest_dir=str(tmpdir / f"restore_{run_index}"), passphrase=passphrase)
            t1d = time.perf_counter()
            decrypt_time = t1d - t0d

            throughput_enc = (file_size / 1024 / 1024) / encrypt_time if encrypt_time > 0 else 0.0
            throughput_dec = (file_size / 1024 / 1024) / decrypt_time if decrypt_time > 0 else 0.0

            timestamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

            print(f"  Encrypt: {encrypt_time:.3f}s ({throughput_enc:.1f} MB/s)")
            print(f"  Decrypt: {decrypt_time:.3f}s ({throughput_dec:.1f} MB/s)")
            print(f"  Stored chunks: {stored_chunks}, Ciphertext: {human_bytes(ciphertext_bytes)}")

            row = [
                name,
                file_size,
                chunk_size,
                workers,
                dedup,
                passphrase_kdf,
                run_index,
                f"{encrypt_time:.6f}",
                f"{decrypt_time:.6f}",
                file_size,
                ciphertext_bytes,
                stored_chunks,  # unique_chunk_files
                stored_chunks,  # stored_chunks_count
                f"{throughput_enc:.3f}",
                f"{throughput_dec:.3f}",
                timestamp
            ]
            append_csv_row(str(out_path), row)

            if not cleanup:
                print(f"Keeping backup {res['backup_id']} (cleanup disabled).")
            else:
                # cleanup backup to save space
                backup_path = Path("backups") / res['backup_id']
                if backup_path.exists():
                    shutil.rmtree(backup_path)

        # cleanup temp file
        shutil.rmtree(tmpdir)

    print(f"\nAll experiments finished. Results written to: {out_path}")
