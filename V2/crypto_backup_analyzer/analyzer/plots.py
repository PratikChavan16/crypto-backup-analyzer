"""
Plotting utilities for benchmark CSV produced by analyzer/runner.py
"""

import csv
import math
from collections import defaultdict
from pathlib import Path
from typing import List, Dict, Any

def read_results(csv_path: str):
    """Read CSV results and return data structure for plotting"""
    results = []
    with open(csv_path, 'r', newline='') as fh:
        reader = csv.DictReader(fh)
        for row in reader:
            # Convert numeric fields
            row['file_size'] = float(row['file_size_bytes'])
            row['chunk_size'] = float(row['chunk_size'])
            row['encrypt_time_s'] = float(row['encrypt_time_s'])
            row['decrypt_time_s'] = float(row['decrypt_time_s'])
            row['ciphertext_bytes'] = float(row['ciphertext_bytes'])
            row['stored_chunks_count'] = int(row['stored_chunks_count'])
            row['throughput_enc'] = float(row['throughput_mb_s_encrypt'])
            row['throughput_dec'] = float(row['throughput_mb_s_decrypt'])
            row['dedup'] = row['dedup'] == 'True'
            results.append(row)
    return results

def plot_time_vs_size(csv_path: str, out_png: str):
    """Plot median encrypt time vs file size (log scale) by chunk size"""
    try:
        import matplotlib.pyplot as plt
        import pandas as pd
    except ImportError:
        print("matplotlib and pandas required for plotting. Install with:")
        print("pip install matplotlib pandas")
        return
    
    df = pd.read_csv(csv_path)
    df['file_size'] = pd.to_numeric(df['file_size_bytes'], errors='coerce')
    df['chunk_size'] = pd.to_numeric(df['chunk_size'], errors='coerce')
    df['encrypt_time_s'] = pd.to_numeric(df['encrypt_time_s'], errors='coerce')
    
    agg = df.groupby(['chunk_size','file_size'])['encrypt_time_s'].median().reset_index()
    
    fig, ax = plt.subplots(figsize=(10,6))
    for cs in sorted(agg['chunk_size'].unique()):
        sub = agg[agg['chunk_size']==cs]
        ax.plot(sub['file_size'], sub['encrypt_time_s'], marker='o', label=f"chunk {int(cs//1024)}KiB")
    
    ax.set_xscale('log')
    ax.set_xlabel('File size (bytes, log scale)')
    ax.set_ylabel('Median encrypt time (s)')
    ax.set_title('Median Encrypt Time vs File Size (by chunk size)')
    ax.legend()
    ax.grid(True, alpha=0.3)
    fig.tight_layout()
    
    Path(out_png).parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_png, dpi=150, bbox_inches='tight')
    plt.close(fig)
    print("Wrote", out_png)

def plot_throughput_vs_chunksize(csv_path: str, out_png: str):
    """Plot median throughput vs chunk size"""
    try:
        import matplotlib.pyplot as plt
        import pandas as pd
    except ImportError:
        print("matplotlib and pandas required for plotting. Install with:")
        print("pip install matplotlib pandas")
        return
    
    df = pd.read_csv(csv_path)
    df['chunk_size'] = pd.to_numeric(df['chunk_size'], errors='coerce')
    df['throughput_enc'] = pd.to_numeric(df['throughput_mb_s_encrypt'], errors='coerce')
    
    # aggregate median throughput across file sizes
    agg = df.groupby(['chunk_size'])['throughput_enc'].median().reset_index()
    
    fig, ax = plt.subplots(figsize=(10,6))
    ax.plot(agg['chunk_size'], agg['throughput_enc'], marker='o', linewidth=2, markersize=8)
    ax.set_xscale('log')
    ax.set_xlabel('Chunk size (bytes, log scale)')
    ax.set_ylabel('Median throughput (MB/s encrypt)')
    ax.set_title('Encryption Throughput vs Chunk Size')
    ax.grid(True, alpha=0.3)
    
    # Add value labels on points
    for _, row in agg.iterrows():
        ax.annotate(f'{row["throughput_enc"]:.1f}', 
                   (row['chunk_size'], row['throughput_enc']),
                   textcoords="offset points", xytext=(0,10), ha='center')
    
    fig.tight_layout()
    Path(out_png).parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_png, dpi=150, bbox_inches='tight')
    plt.close(fig)
    print("Wrote", out_png)

def plot_dedup_savings(csv_path: str, out_png: str):
    """Plot dedup effect: ciphertext/plaintext ratio"""
    try:
        import matplotlib.pyplot as plt
        import pandas as pd
    except ImportError:
        print("matplotlib and pandas required for plotting. Install with:")
        print("pip install matplotlib pandas")
        return
    
    df = pd.read_csv(csv_path)
    df['file_size'] = pd.to_numeric(df['file_size_bytes'], errors='coerce')
    df['ciphertext_bytes'] = pd.to_numeric(df['ciphertext_bytes'], errors='coerce')
    df['dedup'] = df['dedup'] == 'True'
    
    # dedup experiments: compare ciphertext_bytes / plaintext_bytes ratio
    df['ratio'] = df['ciphertext_bytes'] / df['file_size']
    agg = df.groupby(['dedup','file_size'])['ratio'].median().reset_index()
    
    fig, ax = plt.subplots(figsize=(10,6))
    for d in sorted(agg['dedup'].unique()):
        sub = agg[agg['dedup']==d]
        ax.plot(sub['file_size'], sub['ratio'], marker='o', label=f"dedup={d}", linewidth=2, markersize=8)
    
    ax.set_xscale('log')
    ax.set_xlabel('File size (bytes, log scale)')
    ax.set_ylabel('Median ciphertext/plaintext ratio')
    ax.set_title('Dedup Effect: Ciphertext/Plaintext Ratio (lower = more saving)')
    ax.legend()
    ax.grid(True, alpha=0.3)
    
    # Add horizontal line at ratio=1.0 for reference
    ax.axhline(y=1.0, color='gray', linestyle='--', alpha=0.5, label='No compression')
    
    fig.tight_layout()
    Path(out_png).parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_png, dpi=150, bbox_inches='tight')
    plt.close(fig)
    print("Wrote", out_png)

def plot_all(csv_path: str, plots_dir: str = "plots"):
    """Generate all three diagnostic plots"""
    plots_path = Path(plots_dir)
    plots_path.mkdir(parents=True, exist_ok=True)
    
    print("Generating diagnostic plots from", csv_path)
    plot_time_vs_size(csv_path, str(plots_path / "time_vs_size.png"))
    plot_throughput_vs_chunksize(csv_path, str(plots_path / "throughput_vs_chunksize.png"))
    plot_dedup_savings(csv_path, str(plots_path / "dedup_savings.png"))
    print("All plots generated in", plots_path)
