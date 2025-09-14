#!/usr/bin/env python3
"""
Simple fuzz runner:
- Repeatedly create a small backup, corrupt a random chunk, attempt restore, log results.
Use carefully; intended for local development.
"""
import random
import time
import shutil
import sys
from pathlib import Path

# Add parent directory to path for imports
sys.path.insert(0, str(Path(__file__).parent.parent))

from backup.create import create_backup
from backup.restore import restore_backup


def corrupt_random_chunk(backup_id: str):
    """Corrupt a random chunk file for the given backup"""
    chunks_dir = Path("backups") / backup_id / "chunks"
    files = list(chunks_dir.glob("*.bin"))
    if not files:
        return False
    target = random.choice(files)
    b = bytearray(target.read_bytes())
    if len(b) == 0:
        return False
    # flip a random bit
    i = random.randrange(0, len(b))
    b[i] ^= 1 << random.randrange(0,8)
    target.write_bytes(bytes(b))
    return True


def fuzz_loop(iterations: int = 10):
    """Run fuzz testing loop"""
    print(f"Starting fuzz testing with {iterations} iterations...")
    successes = 0
    failures = 0
    
    for i in range(iterations):
        print(f"\n--- Iteration {i+1}/{iterations} ---")
        
        # create sample file
        tmpname = f"fuzz_sample_{i}.bin"
        data = bytes([random.randrange(0,256) for _ in range(4096)])
        Path(tmpname).write_bytes(data)
        
        try:
            res = create_backup([tmpname], backup_id=f"fuzz{i}", chunk_size=512, passphrase="pwd", parallel_workers=1)
            print(f"Created backup: {res['backup_id']}")
            
            # corrupt a random chunk
            corrupted = corrupt_random_chunk(res['backup_id'])
            if not corrupted:
                print("No chunk found to corrupt, skipping...")
                continue
                
            print("Corrupted random chunk, attempting restore...")
            
            try:
                restore_backup(res['backup_id'], dest_dir=f"restored_{i}", passphrase="pwd")
                print("⚠️  Restore unexpectedly succeeded despite corruption — investigate!")
                successes += 1
            except Exception as e:
                print(f"✅ Restore failed as expected: {type(e).__name__}: {e}")
                failures += 1
                
        except Exception as e:
            print(f"❌ Backup creation failed: {e}")
            
        finally:
            # cleanup
            try:
                shutil.rmtree(Path("backups")/f"fuzz{i}", ignore_errors=True)
                Path(tmpname).unlink(missing_ok=True)
                shutil.rmtree(f"restored_{i}", ignore_errors=True)
            except Exception:
                pass
                
        time.sleep(0.1)
    
    print(f"\n--- Fuzz Testing Results ---")
    print(f"Unexpected successes (investigate): {successes}")
    print(f"Expected failures (good): {failures}")
    print(f"Total iterations: {iterations}")
    
    if successes > 0:
        print("⚠️  Some corrupted backups were restored successfully - this may indicate a problem!")
        return False
    else:
        print("✅ All corrupted backups failed to restore as expected")
        return True


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="Fuzz test backup corruption detection")
    parser.add_argument("--iterations", "-n", type=int, default=10, help="Number of fuzz iterations")
    args = parser.parse_args()
    
    success = fuzz_loop(args.iterations)
    sys.exit(0 if success else 1)