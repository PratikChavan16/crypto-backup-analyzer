# Demo Script - Crypto Backup Analyzer CLI

This document provides a comprehensive walkthrough of the Crypto Backup Analyzer CLI with expected outputs for demonstration purposes.

## Prerequisites

```bash
# Ensure you're in the project directory
cd crypto_backup_analyzer

# Install dependencies
python dev.py install

# Clean any existing backups for demo
python dev.py clean
```

## Demo Walkthrough

### 1. Create a Sample File

First, let's create a sample file to backup:

```bash
# Create a sample text file
echo "Hello, this is a sample file for backup demonstration." > sample.txt
echo "This file contains multiple lines." >> sample.txt
echo "It will be chunked and encrypted." >> sample.txt
```

**Expected:** Creates `sample.txt` with approximately 120 bytes.

### 2. Create a Backup

```bash
python cli/main.py create sample.txt --passphrase mypwd
```

**Expected Output:**
```
Creating backup of 1 file(s)...
Encrypting chunks: 100%|██████████████████████████████████████████████████████| 1/1 [00:00<00:00, 15.23it/s]
✔ Backup created: ID=backup_20250914_123456
Files: 1, Size: 120.00B, Compressed: 1.02KiB
Time: 0.25s
Metadata stored at backups/backup_20250914_123456/metadata.json
```

### 3. List All Backups

```bash
python cli/main.py list
```

**Expected Output:**
```
ID           Created              Files  Size      Dedup 
------------------------------------------------------------
backup_20250914_123456  2025-09-14 12:34:56  1      1.02KiB   No    
```

### 4. Inspect Backup Metadata

```bash
python cli/main.py inspect backup_20250914_123456
```

**Expected Output:**
```
Backup ID: backup_20250914_123456
Created: 2025-09-14 12:34:56
Dedup: No
Chunk size: 64.00KiB
KDF: pbkdf2
Chunker: fixed

Files (1):
  sample.txt (120.00B, 1 chunks)

Storage:
  Total chunks referenced: 1
  Unique chunk files: 1
  Total backup size: 1.02KiB
```

### 5. Create Multiple Files Backup

```bash
# Create more test files
echo "File 1 content with some data" > file1.txt
echo "File 2 content with different data" > file2.txt
echo "File 3 content with unique information" > file3.txt

python cli/main.py create file1.txt file2.txt file3.txt --passphrase mypwd --dedup --confirm-dedup --id multi_files
```

**Expected Output:**
```
Creating backup of 3 file(s)...
Encrypting chunks: 100%|██████████████████████████████████████████████████████| 3/3 [00:00<00:00, 18.45it/s]
✔ Backup created: ID=multi_files
Files: 3, Size: 90.00B, Compressed: 1.15KiB
Time: 0.31s
Metadata stored at backups/multi_files/metadata.json
```

### 6. List Updated Backups

```bash
python cli/main.py list
```

**Expected Output:**
```
ID           Created              Files  Size      Dedup 
------------------------------------------------------------
backup_20250914_123456  2025-09-14 12:34:56  1      1.02KiB   No    
multi_files  2025-09-14 12:35:23  3      1.15KiB   Yes   
```

### 7. Test Data Integrity - Tamper Detection

Let's simulate data corruption to demonstrate integrity checking:

```bash
# First, find a chunk file to tamper with
# (This command may vary based on actual backup ID and chunk names)
ls backups/backup_20250914_123456/chunks/

# Tamper with a chunk file (replace actual filename)
echo "corrupted data" >> "backups/backup_20250914_123456/chunks/[actual_chunk_filename].enc.bin"

# Attempt to restore the tampered backup
python cli/main.py restore backup_20250914_123456 restored_tampered --passphrase mypwd
```

**Expected Output:**
```
Restoring backup backup_20250914_123456 to restored_tampered...
❌ Restore failed: Decryption failed for chunk [chunk_id] (file sample.txt):
ℹ This may indicate data corruption or tampering
```

### 8. Successful Restore (Clean Backup)

```bash
python cli/main.py restore multi_files restored --passphrase mypwd
```

**Expected Output:**
```
Restoring backup multi_files to restored...
✔ Restored 3 file(s) to restored/
Time: 0.18s
  file1.txt (29.00B)
  file2.txt (33.00B)
  file3.txt (35.00B)
```

### 9. Verify Restored Files

```bash
# Check that files were restored correctly
ls -la restored/
cat restored/file1.txt
cat restored/file2.txt
cat restored/file3.txt
```

**Expected Output:**
```
total 3
-rw-r--r-- 1 user user 29 Sep 14 12:36 file1.txt
-rw-r--r-- 1 user user 33 Sep 14 12:36 file2.txt
-rw-r--r-- 1 user user 35 Sep 14 12:36 file3.txt

File 1 content with some data
File 2 content with different data
File 3 content with unique information
```

### 10. Performance Analysis

```bash
python cli/main.py analyze --repeats 2 --warmups 1 --plots
```

**Expected Output:**
```
Running benchmark analysis...
Matrix: experiments/example_matrix.json
Output: results/cli_benchmark.csv
Repeats: 2, Warmups: 1

=== Experiment: small_10kb_chunk_4k ===
File size: 10.00KiB, Chunk size: 4.00KiB
Workers: 1, Dedup: False, KDF: pbkdf2
Generating test file: [temp_path]/small_10kb_chunk_4k.bin size=10240 bytes...
Warmup 1/1 (create backup)...
Encrypting chunks: 100%|██████████████████████████████████████████████████████| 3/3 [00:00<00:00, 19.41it/s]
Run 1/2 — encryption...
Encrypting chunks: 100%|██████████████████████████████████████████████████████| 3/3 [00:00<00:00, 18.23it/s]
Run 1/2 — decryption/restore...
  Encrypt: 0.235s (0.0 MB/s)
  Decrypt: 0.034s (0.3 MB/s)
  Stored chunks: 3, Ciphertext: 10.05KiB
[... additional experiments ...]

All experiments finished. Results written to: results/cli_benchmark.csv
✔ Benchmark completed in 25.3s
Results saved to: results/cli_benchmark.csv
Generating diagnostic plots from results/cli_benchmark.csv
Wrote plots/time_vs_size.png
Wrote plots/throughput_vs_chunksize.png
Wrote plots/dedup_savings.png
All plots generated in plots
✔ Plots generated in: plots
```

### 11. Advanced Features Demo

#### Large File with Custom Chunk Size

```bash
# Create a larger file
dd if=/dev/urandom of=large_file.bin bs=1024 count=100  # 100KB file (Windows: use PowerShell)

python cli/main.py create large_file.bin --passphrase mypwd --chunk-size 16384 --workers 4 --id large_test
```

**Expected Output:**
```
Creating backup of 1 file(s)...
Encrypting chunks: 100%|██████████████████████████████████████████████████████| 7/7 [00:00<00:00, 45.67it/s]
✔ Backup created: ID=large_test
Files: 1, Size: 100.00KiB, Compressed: 100.16KiB
Time: 0.22s
Metadata stored at backups/large_test/metadata.json
```

#### Content-Defined Chunking

```bash
python cli/main.py create large_file.bin --passphrase mypwd --chunker cdc --avg-chunk 32768 --id cdc_test
```

**Expected Output:**
```
Creating backup of 1 file(s)...
Encrypting chunks: 100%|██████████████████████████████████████████████████████| 4/4 [00:00<00:00, 32.15it/s]
✔ Backup created: ID=cdc_test
Files: 1, Size: 100.00KiB, Compressed: 100.21KiB
Time: 0.31s
Metadata stored at backups/cdc_test/metadata.json
```

### 12. Error Scenarios

#### Missing File

```bash
python cli/main.py create nonexistent.txt --passphrase mypwd
```

**Expected Output:**
```
❌ File not found: nonexistent.txt
```

#### Wrong Passphrase

```bash
python cli/main.py restore backup_20250914_123456 wrong_pass_restore --passphrase wrongpassword
```

**Expected Output:**
```
Restoring backup backup_20250914_123456 to wrong_pass_restore...
❌ Restore failed: Decryption failed for chunk [chunk_id] (file sample.txt):
ℹ This may indicate data corruption or tampering
```

#### Restore to Existing Directory

```bash
mkdir existing_dir
python cli/main.py restore multi_files existing_dir --passphrase mypwd
```

**Expected Output:**
```
❌ Output directory exists: existing_dir
Use --force to overwrite
```

#### Force Overwrite

```bash
python cli/main.py restore multi_files existing_dir --passphrase mypwd --force
```

**Expected Output:**
```
Restoring backup multi_files to existing_dir...
✔ Restored 3 file(s) to existing_dir/
Time: 0.15s
  file1.txt (29.00B)
  file2.txt (33.00B)
  file3.txt (35.00B)
```

### 13. Help and Usage

```bash
python cli/main.py --help
```

**Expected Output:**
```
usage: backup [-h] {create,restore,list,inspect,analyze} ...

Crypto Backup Analyzer - Secure file backup with encryption

positional arguments:
  {create,restore,list,inspect,analyze}
                        Available commands
    create              Create a new backup
    restore             Restore a backup
    list                List all backups
    inspect             Inspect backup metadata
    analyze             Run benchmark analysis

optional arguments:
  -h, --help            show this help message and exit
```

#### Command-Specific Help

```bash
python cli/main.py create --help
```

**Expected Output:**
```
usage: backup create [-h] [--id ID] [--passphrase PASSPHRASE] [--chunk-size CHUNK_SIZE] [--dedup] [--confirm-dedup] [--kdf {pbkdf2,argon2}] [--workers WORKERS] [--chunker {fixed,cdc}] [--avg-chunk AVG_CHUNK] [--yes] paths [paths ...]

positional arguments:
  paths                 Files or directories to backup

optional arguments:
  -h, --help            show this help message and exit
  --id ID               Custom backup ID (auto-generated if not specified)
  --passphrase PASSPHRASE
                        Encryption passphrase
  --chunk-size CHUNK_SIZE
                        Chunk size in bytes (default: 64KB)
  --dedup               Enable deduplication
  --confirm-dedup       Confirm dedup security implications
  --kdf {pbkdf2,argon2}
                        Key derivation function
  --workers WORKERS     Number of parallel workers
  --chunker {fixed,cdc}
                        Chunking algorithm
  --avg-chunk AVG_CHUNK
                        Average chunk size for CDC
  --yes, -y             Answer yes to all prompts
```

## Demo Summary

This demo showcases:

1. **✔ Basic Operations**: Create, restore, list, inspect backups
2. **✔ User-Friendly Output**: Progress bars, human-readable sizes, colored status
3. **✔ Error Handling**: File not found, wrong passphrase, corruption detection
4. **✔ Advanced Features**: Deduplication, CDC chunking, parallel workers
5. **✔ Performance Analysis**: Integrated benchmarking with plots
6. **✔ Security**: Tamper detection, encryption validation
7. **✔ Flexibility**: Custom chunk sizes, worker counts, KDF options

The CLI provides a complete, production-ready interface for secure file backup operations with comprehensive error handling and user feedback.