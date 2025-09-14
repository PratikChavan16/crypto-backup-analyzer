# Benchmarking and Analysis System

This document describes the comprehensive benchmarking and analysis system for the crypto backup analyzer project.

## Overview

The benchmarking system provides controlled experiments driven by JSON matrices, produces CSV metrics, and generates diagnostic plots. It's designed to measure performance characteristics including encryption/decryption times, throughput, ciphertext overhead, and deduplication effectiveness.

## System Components

### 1. Experiment Runner (`analyzer/runner.py`)

**Purpose**: Executes controlled benchmark experiments based on JSON experiment matrices.

**Key Features**:
- Reads experiment configurations from JSON files
- Creates temporary test files of specified sizes with random data
- Times backup creation and restore operations with high precision
- Records comprehensive metrics including:
  - Encryption/decryption times
  - Throughput (MB/s)
  - Ciphertext sizes and overhead
  - Chunk counts and storage efficiency
  - Worker thread performance
  - Deduplication effectiveness

**Functions**:
- `run_experiments()` - Main experiment runner
- `generate_random_file()` - Creates test files with random data
- `count_chunk_files()` - Counts encrypted chunks
- `sum_ciphertext_size()` - Measures total ciphertext size
- `human_bytes()` - Formats byte sizes for human readability

### 2. Plotting System (`analyzer/plots.py`)

**Purpose**: Generates diagnostic plots from benchmark CSV data.

**Generated Plots**:
1. **Time vs File Size** (`time_vs_size.png`)
   - X-axis: File size (bytes, log scale)
   - Y-axis: Median encryption time (seconds)
   - Series: Different chunk sizes
   - Shows how encryption time scales with file size

2. **Throughput vs Chunk Size** (`throughput_vs_chunksize.png`)
   - X-axis: Chunk size (bytes, log scale)
   - Y-axis: Median throughput (MB/s)
   - Shows optimal chunk sizes for performance

3. **Deduplication Savings** (`dedup_savings.png`)
   - X-axis: File size (bytes, log scale)
   - Y-axis: Ciphertext/plaintext ratio
   - Series: Dedup enabled/disabled
   - Lower ratios indicate better compression

**Functions**:
- `plot_time_vs_size()` - Performance scaling analysis
- `plot_throughput_vs_chunksize()` - Chunk size optimization
- `plot_dedup_savings()` - Deduplication effectiveness
- `plot_all()` - Generates all three plots

### 3. Experiment Matrix (`experiments/example_matrix.json`)

**Purpose**: Defines benchmark experiments in a structured JSON format.

**Matrix Structure**:
```json
[
  {
    "name": "experiment_name",
    "file_size": 1048576,
    "chunk_size": 65536,
    "workers": 4,
    "dedup": false,
    "passphrase": "bench",
    "passphrase_kdf": "pbkdf2"
  }
]
```

**Parameters**:
- `name`: Unique experiment identifier
- `file_size`: Test file size in bytes
- `chunk_size`: Chunking size in bytes
- `workers`: Number of parallel workers
- `dedup`: Enable/disable deduplication
- `passphrase`: Test passphrase (or null for raw keys)
- `passphrase_kdf`: Key derivation function ("pbkdf2" or "argon2")

### 4. Enhanced Development Interface (`dev.py`)

**New Commands**:
- `python dev.py benchmark` - Run full benchmark suite (1 warmup, 3 repeats)
- `python dev.py benchmark-quick` - Quick benchmark (0 warmup, 1 repeat)
- `python dev.py plots` - Generate diagnostic plots from most recent results

## CSV Output Format

The benchmark system produces detailed CSV files with the following columns:

| Column | Description |
|--------|-------------|
| `experiment_name` | Experiment identifier |
| `file_size_bytes` | Input file size |
| `chunk_size` | Chunking size used |
| `workers` | Number of parallel workers |
| `dedup` | Deduplication enabled (True/False) |
| `passphrase_kdf` | Key derivation function |
| `run_index` | Repeat iteration number |
| `encrypt_time_s` | Encryption time in seconds |
| `decrypt_time_s` | Decryption time in seconds |
| `plaintext_bytes` | Original file size |
| `ciphertext_bytes` | Total encrypted data size |
| `stored_chunks_count` | Number of chunk files created |
| `unique_chunk_files` | Unique chunks (same as stored for now) |
| `throughput_mb_s_encrypt` | Encryption throughput |
| `throughput_mb_s_decrypt` | Decryption throughput |
| `timestamp_utc` | Experiment timestamp |

## Usage Instructions

### Quick Start

1. **Install dependencies**:
   ```bash
   python dev.py install
   ```

2. **Run quick benchmark**:
   ```bash
   python dev.py benchmark-quick
   ```

3. **Generate plots**:
   ```bash
   python dev.py plots
   ```

### Advanced Usage

1. **Full benchmark suite**:
   ```bash
   python dev.py benchmark
   ```

2. **Custom experiment matrix**:
   ```python
   from analyzer.runner import run_experiments
   run_experiments('my_matrix.json', 'my_results.csv', warmups=2, repeats=5)
   ```

3. **Custom plotting**:
   ```python
   from analyzer.plots import plot_time_vs_size, plot_throughput_vs_chunksize
   plot_time_vs_size('results.csv', 'my_time_plot.png')
   plot_throughput_vs_chunksize('results.csv', 'my_throughput_plot.png')
   ```

### Creating Custom Experiment Matrices

Create a JSON file with experiment definitions:

```json
[
  {
    "name": "large_file_small_chunks",
    "file_size": 10485760,
    "chunk_size": 4096,
    "workers": 8,
    "dedup": true,
    "passphrase": "test123",
    "passphrase_kdf": "argon2"
  },
  {
    "name": "small_file_large_chunks",
    "file_size": 102400,
    "chunk_size": 131072,
    "workers": 1,
    "dedup": false,
    "passphrase": null,
    "passphrase_kdf": "pbkdf2"
  }
]
```

## Performance Insights

### Typical Results

Based on the example matrix:

- **Small files (10KB)**: ~0.2-0.3s encryption, 0.03-0.04MB/s throughput
- **Medium files (100KB)**: ~0.2-0.3s encryption, 0.4-0.5MB/s throughput  
- **Large files (1MB)**: ~0.2-0.3s encryption, 3.6-4.4MB/s throughput

### Chunk Size Impact

- **Small chunks (1KB-4KB)**: Lower throughput, more overhead
- **Medium chunks (16KB-64KB)**: Balanced performance
- **Large chunks (>64KB)**: Better throughput for large files

### Worker Thread Scaling

- **1 worker**: Baseline performance
- **2-4 workers**: Improved throughput for larger files
- **8+ workers**: Diminishing returns due to coordination overhead

### Deduplication Overhead

- **Without dedup**: Faster encryption, linear storage growth
- **With dedup**: Slight performance penalty, storage savings for redundant data

## Integration with CI/CD

The benchmarking system can be integrated into CI/CD pipelines for performance regression testing:

```yaml
# GitHub Actions example
- name: Run performance benchmarks
  run: |
    python dev.py benchmark-quick
    python dev.py plots
    
- name: Upload benchmark results
  uses: actions/upload-artifact@v3
  with:
    name: benchmark-results
    path: |
      results/
      plots/
```

## Troubleshooting

### Common Issues

1. **"No chunks found"**: Ensure `*.enc.bin` files exist in backup directories
2. **Plot generation fails**: Install matplotlib and pandas: `pip install matplotlib pandas`
3. **Out of memory**: Reduce file sizes or use streaming for very large files
4. **Slow performance**: Check disk I/O, antivirus interference, or reduce worker count

### Dependencies

- **Runtime**: cryptography, tqdm, argon2-cffi
- **Development**: pytest, hypothesis, coverage, mypy
- **Benchmarking**: matplotlib, pandas (for plotting)

## Future Enhancements

1. **Memory profiling**: Add tracemalloc integration for memory usage analysis
2. **Network storage**: Benchmark remote storage backends
3. **Compression analysis**: Measure compression ratios across different data types
4. **Parallel scaling**: Test performance across different CPU core counts
5. **Long-term stability**: Extended stress testing with larger datasets
6. **Comparative analysis**: Compare against other backup solutions

This benchmarking system provides a solid foundation for performance analysis, optimization, and regression testing of the crypto backup analyzer.