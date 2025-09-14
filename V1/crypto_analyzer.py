# crypto_analyzer_v2.py
"""
Cryptography Algorithms Analyzer (v2)
- Secure crypto primitives via `cryptography`
- CLI with subcommands (demo, benchmark, plot, test, export-metadata)
- Reproducible benchmark matrix runner (warmups, repeats, CSV)
- Plotting helper (matplotlib + pandas)
- Test scaffolding (pytest compatible)
Requires:
    pip install cryptography pandas matplotlib
Python: 3.10+
"""
import argparse
import base64
import csv
import json
import os
import platform
import secrets
import shutil
import subprocess
import sys
import time
import tracemalloc
import uuid
from dataclasses import dataclass, asdict
from datetime import datetime
from typing import Any, Dict, List, Optional

# crypto
from cryptography import __version__ as cryptography_version
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# plotting + analysis
import pandas as pd
import matplotlib.pyplot as plt

# -------------------------
# Utilities
# -------------------------
def now() -> float:
    return time.perf_counter()

def b64(b: bytes) -> str:
    return base64.b64encode(b).decode('ascii')

def ub64(s: str) -> bytes:
    return base64.b64decode(s.encode('ascii'))

def ensure_dirs(paths: List[str]):
    for p in paths:
        os.makedirs(p, exist_ok=True)

def git_commit_hash() -> str:
    try:
        res = subprocess.run(['git', 'rev-parse', 'HEAD'], capture_output=True, text=True, check=True)
        return res.stdout.strip()
    except Exception:
        return ""

def system_metadata() -> Dict[str, Any]:
    return {
        "timestamp_utc": datetime.utcnow().isoformat() + "Z",
        "python_version": platform.python_version(),
        "platform": platform.platform(),
        "processor": platform.processor(),
        "cryptography_version": cryptography_version,
        "git_commit": git_commit_hash(),
        "run_uuid": str(uuid.uuid4())
    }

# -------------------------
# Implementations (secure-backed)
# -------------------------
@dataclass
class ResultDict:
    content: Dict[str, Any]

class RSAKey:
    def __init__(self, key_size: int = 2048):
        if key_size < 1024:
            raise ValueError("RSA key_size should be >= 1024")
        self.key_size = key_size
        self.priv = rsa.generate_private_key(public_exponent=65537, key_size=key_size)
        self.pub = self.priv.public_key()

    def encrypt_oaep_b64(self, plaintext: bytes) -> Dict[str, Any]:
        tracemalloc.start()
        t0 = now()
        try:
            ct = self.pub.encrypt(
                plaintext,
                padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
            )
            t1 = now()
            current, peak = tracemalloc.get_traced_memory()
            tracemalloc.stop()
            return {"ciphertext_b64": b64(ct), "time_s": t1 - t0, "memory_mb": peak/(1024*1024)}
        except Exception as e:
            tracemalloc.stop()
            return {"error": str(e), "time_s": now() - t0, "memory_mb": 0.0}

    def decrypt_oaep_b64(self, ciphertext_b64: str) -> Dict[str, Any]:
        ct = ub64(ciphertext_b64)
        tracemalloc.start()
        t0 = now()
        try:
            pt = self.priv.decrypt(
                ct,
                padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
            )
            t1 = now()
            current, peak = tracemalloc.get_traced_memory()
            tracemalloc.stop()
            return {"plaintext": pt, "time_s": t1 - t0, "memory_mb": peak/(1024*1024)}
        except Exception as e:
            tracemalloc.stop()
            return {"error": str(e), "time_s": now() - t0, "memory_mb": 0.0}

    def hybrid_encrypt(self, plaintext: bytes) -> Dict[str, Any]:
        # AES-256-GCM + wrap AES key with RSA-OAEP
        key = secrets.token_bytes(32)
        aes = AESGCM(key)
        nonce = secrets.token_bytes(12)
        tracemalloc.start()
        t0 = now()
        try:
            ct = aes.encrypt(nonce, plaintext, associated_data=None)
            wrapped_key = self.pub.encrypt(
                key,
                padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
            )
            t1 = now()
            current, peak = tracemalloc.get_traced_memory()
            tracemalloc.stop()
            return {
                "wrapped_key_b64": b64(wrapped_key),
                "nonce_b64": b64(nonce),
                "ciphertext_b64": b64(ct),
                "time_s": t1 - t0,
                "memory_mb": peak/(1024*1024)
            }
        except Exception as e:
            tracemalloc.stop()
            return {"error": str(e), "time_s": now() - t0, "memory_mb": 0.0}

    def hybrid_decrypt(self, wrapped_key_b64: str, nonce_b64: str, ciphertext_b64: str) -> Dict[str, Any]:
        wrapped = ub64(wrapped_key_b64)
        nonce = ub64(nonce_b64)
        ct = ub64(ciphertext_b64)
        tracemalloc.start()
        t0 = now()
        try:
            key = self.priv.decrypt(
                wrapped,
                padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
            )
            aes = AESGCM(key)
            pt = aes.decrypt(nonce, ct, associated_data=None)
            t1 = now()
            current, peak = tracemalloc.get_traced_memory()
            tracemalloc.stop()
            return {"plaintext": pt, "time_s": t1 - t0, "memory_mb": peak/(1024*1024)}
        except Exception as e:
            tracemalloc.stop()
            return {"error": str(e), "time_s": now() - t0, "memory_mb": 0.0}

class AESGCMWrapper:
    def __init__(self, key_size: int = 256):
        if key_size not in (128,192,256):
            raise ValueError("AES key must be 128/192/256")
        self.key = secrets.token_bytes(key_size//8)
        self.key_size = key_size

    def encrypt(self, plaintext: bytes) -> Dict[str, Any]:
        nonce = secrets.token_bytes(12)
        tracemalloc.start()
        t0 = now()
        try:
            aes = AESGCM(self.key)
            ct = aes.encrypt(nonce, plaintext, associated_data=None)
            t1 = now()
            current, peak = tracemalloc.get_traced_memory()
            tracemalloc.stop()
            return {"ciphertext_b64": b64(ct), "nonce_b64": b64(nonce), "time_s": t1 - t0, "memory_mb": peak/(1024*1024)}
        except Exception as e:
            tracemalloc.stop()
            return {"error": str(e), "time_s": now() - t0, "memory_mb": 0.0}

    def decrypt(self, nonce_b64: str, ciphertext_b64: str) -> Dict[str, Any]:
        nonce = ub64(nonce_b64)
        ct = ub64(ciphertext_b64)
        tracemalloc.start()
        t0 = now()
        try:
            aes = AESGCM(self.key)
            pt = aes.decrypt(nonce, ct, associated_data=None)
            t1 = now()
            current, peak = tracemalloc.get_traced_memory()
            tracemalloc.stop()
            return {"plaintext": pt, "time_s": t1 - t0, "memory_mb": peak/(1024*1024)}
        except Exception as e:
            tracemalloc.stop()
            return {"error": str(e), "time_s": now() - t0, "memory_mb": 0.0}

class X25519DH:
    def __init__(self):
        self.priv = x25519.X25519PrivateKey.generate()
        self.pub = self.priv.public_key()

    def public_b64(self) -> str:
        return b64(self.pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))

    def shared_with(self, peer_public_b64: str) -> Dict[str, Any]:
        t0 = now()
        tracemalloc.start()
        try:
            peer = x25519.X25519PublicKey.from_public_bytes(ub64(peer_public_b64))
            shared = self.priv.exchange(peer)
            t1 = now()
            current, peak = tracemalloc.get_traced_memory()
            tracemalloc.stop()
            return {"shared_b64": b64(shared), "time_s": t1 - t0, "memory_mb": peak/(1024*1024)}
        except Exception as e:
            tracemalloc.stop()
            return {"error": str(e), "time_s": now() - t0, "memory_mb": 0.0}

# -------------------------
# Benchmark harness
# -------------------------
@dataclass
class Row:
    algorithm: str
    operation: str
    key_size: int
    input_size: int
    run_index: int
    time_s: float
    memory_mb: float
    success: bool
    extra: Dict[str, Any]

class BenchmarkRunner:
    def __init__(self):
        self.rows: List[Row] = []

    def append_row(self, **kwargs):
        self.rows.append(Row(**kwargs))

    def run_matrix(self, matrix: List[Dict[str,Any]], warmups: int = 2, repeats: int = 5, csv_out: Optional[str] = None, verbose: bool=False):
        # ensure directories
        ensure_dirs(['results', 'plots'])
        meta = system_metadata()
        for exp in matrix:
            alg = exp['algorithm']
            key_size = int(exp.get('key_size', 0))
            input_size = int(exp.get('input_size', 0))
            # prepare payload
            data = secrets.token_bytes(input_size) if input_size > 0 else b''
            if verbose:
                print(f"[EXP] {alg} key={key_size} input={input_size}B")
            if alg == 'rsa':
                rsa_obj = RSAKey(key_size=key_size)
                # OAEP small message constraints
                max_plain = (key_size // 8) - 2*32 - 2
                if input_size > max_plain:
                    # record failure rows
                    for ri in range(repeats):
                        self.append_row(algorithm='RSA-OAEP', operation='encrypt', key_size=key_size, input_size=input_size, run_index=ri, time_s=0.0, memory_mb=0.0, success=False, extra={'note':'input too large for direct OAEP'})
                    continue
                for _ in range(warmups):
                    rsa_obj.encrypt_oaep_b64(b'warmup')
                for ri in range(repeats):
                    res = rsa_obj.encrypt_oaep_b64(data)
                    success = 'ciphertext_b64' in res
                    self.append_row(algorithm='RSA-OAEP', operation='encrypt', key_size=key_size, input_size=input_size, run_index=ri, time_s=res.get('time_s',0.0), memory_mb=res.get('memory_mb',0.0), success=success, extra={k:v for k,v in res.items() if k not in ('time_s','memory_mb')})
            elif alg == 'hybrid_rsa':
                rsa_obj = RSAKey(key_size=key_size)
                for _ in range(warmups):
                    rsa_obj.hybrid_encrypt(b'warmup')
                for ri in range(repeats):
                    res = rsa_obj.hybrid_encrypt(data)
                    success = 'ciphertext_b64' in res and 'wrapped_key_b64' in res
                    self.append_row(algorithm='RSA-HYBRID', operation='hybrid_encrypt', key_size=key_size, input_size=input_size, run_index=ri, time_s=res.get('time_s',0.0), memory_mb=res.get('memory_mb',0.0), success=success, extra={k:v for k,v in res.items() if k not in ('time_s','memory_mb')})
            elif alg == 'aes':
                for ri in range(repeats):
                    aes = AESGCMWrapper(key_size=key_size)
                    for _ in range(warmups):
                        aes.encrypt(b'warmup')
                    res = aes.encrypt(data)
                    success = 'ciphertext_b64' in res
                    self.append_row(algorithm='AES-GCM', operation='encrypt', key_size=key_size, input_size=input_size, run_index=ri, time_s=res.get('time_s',0.0), memory_mb=res.get('memory_mb',0.0), success=success, extra={k:v for k,v in res.items() if k not in ('time_s','memory_mb')})
            elif alg == 'dh':
                for ri in range(repeats):
                    a = X25519DH()
                    b = X25519DH()
                    for _ in range(warmups):
                        a.public_b64(); b.public_b64()
                    pk_b = b.public_b64()
                    res = a.shared_with(pk_b)
                    success = 'shared_b64' in res
                    self.append_row(algorithm='X25519', operation='shared', key_size=255, input_size=0, run_index=ri, time_s=res.get('time_s',0.0), memory_mb=res.get('memory_mb',0.0), success=success, extra={k:v for k,v in res.items() if k not in ('time_s','memory_mb')})
            else:
                # unknown algorithm
                continue
        # write CSV if requested
        if csv_out:
            self.to_csv(csv_out, meta)

    def to_csv(self, path: str, metadata: Optional[Dict[str,Any]] = None):
        # ensure folder exists
        os.makedirs(os.path.dirname(path) or '.', exist_ok=True)
        fieldnames = ['algorithm','operation','key_size','input_size','run_index','time_s','memory_mb','success','extra']
        with open(path, 'w', newline='') as fh:
            writer = csv.DictWriter(fh, fieldnames=fieldnames)
            writer.writeheader()
            for r in self.rows:
                writer.writerow({
                    'algorithm': r.algorithm,
                    'operation': r.operation,
                    'key_size': r.key_size,
                    'input_size': r.input_size,
                    'run_index': r.run_index,
                    'time_s': f"{r.time_s:.6f}",
                    'memory_mb': f"{r.memory_mb:.6f}",
                    'success': r.success,
                    'extra': json.dumps(r.extra)
                })
        # write metadata sidecar
        if metadata is None:
            metadata = system_metadata()
        meta_path = path + ".metadata.json"
        with open(meta_path, 'w') as mh:
            json.dump(metadata, mh, indent=2)

    def summary(self) -> str:
        if not self.rows:
            return "No rows"
        grouped = {}
        for r in self.rows:
            k = (r.algorithm, r.operation, r.key_size, r.input_size)
            grouped.setdefault(k, []).append(r)
        lines = []
        for k,v in grouped.items():
            times = [float(rr.time_s) for rr in v if rr.success]
            mems = [float(rr.memory_mb) for rr in v if rr.success]
            succ = sum(1 for rr in v if rr.success)
            total = len(v)
            avg_t = sum(times)/len(times) if times else None
            avg_m = sum(mems)/len(mems) if mems else None
            lines.append(f"{k}: runs={total}, success={succ}, avg_time={avg_t:.6f} avg_mem={avg_m:.6f}" if avg_t is not None else f"{k}: runs={total}, success={succ}, avg_time=NA")
        return "\n".join(lines)

# -------------------------
# Plotting / Analysis
# -------------------------
def plot_csv(csv_path: str, out_png: str):
    df = pd.read_csv(csv_path)
    # convert types
    df['time_s'] = pd.to_numeric(df['time_s'], errors='coerce')
    df['memory_mb'] = pd.to_numeric(df['memory_mb'], errors='coerce')
    # example plots: time vs input_size for AES and hybrid
    ensure_dirs([os.path.dirname(out_png) or '.'])
    agg = df.groupby(['algorithm','input_size'])['time_s'].median().reset_index()
    fig, ax = plt.subplots(figsize=(8,5))
    for algo in agg['algorithm'].unique():
        sub = agg[agg['algorithm']==algo]
        ax.plot(sub['input_size'], sub['time_s'], marker='o', label=algo)
    ax.set_xscale('log')
    ax.set_xlabel('Input size (bytes, log scale)')
    ax.set_ylabel('Median time (s)')
    ax.set_title('Median time vs input size')
    ax.legend()
    fig.tight_layout()
    fig.savefig(out_png)
    print(f"Wrote plot: {out_png}")

# -------------------------
# CLI
# -------------------------
EXAMPLE_MATRIX = [
    {"algorithm":"aes", "key_size":256, "input_size":128},
    {"algorithm":"aes", "key_size":256, "input_size":1024},
    {"algorithm":"hybrid_rsa", "key_size":2048, "input_size":1024*8},
    {"algorithm":"rsa", "key_size":2048, "input_size":32},
    {"algorithm":"dh", "key_size":0, "input_size":0}
]

def cmd_demo(args):
    print("Demo: basic operations")
    # RSA demo
    rsa_obj = RSAKey(key_size=args.rsa_key if args.rsa_key else 2048)
    msg = b"Hello Crypto Analyzer Demo"
    print("RSA hybrid encrypt (demo)...")
    h = rsa_obj.hybrid_encrypt(msg)
    print("wrapped_key_len:", len(h.get('wrapped_key_b64','')) if 'wrapped_key_b64' in h else 'err')
    dec = rsa_obj.hybrid_decrypt(h.get('wrapped_key_b64'), h.get('nonce_b64'), h.get('ciphertext_b64'))
    print("RSA hybrid success:", dec.get('plaintext')==msg)
    # AES demo
    aes = AESGCMWrapper(key_size=256)
    enc = aes.encrypt(msg)
    dec2 = aes.decrypt(enc.get('nonce_b64'), enc.get('ciphertext_b64'))
    print("AES success:", dec2.get('plaintext')==msg)
    # DH demo
    a = X25519DH(); b = X25519DH()
    pk_b = b.public_b64()
    s1 = a.shared_with(pk_b); s2 = b.shared_with(a.public_b64())
    print("X25519 shared match:", s1.get('shared_b64')==s2.get('shared_b64'))

def cmd_benchmark(args):
    # read matrix
    if args.matrix:
        with open(args.matrix,'r') as fh:
            matrix = json.load(fh)
    else:
        matrix = EXAMPLE_MATRIX
    runner = BenchmarkRunner()
    runner.run_matrix(matrix, warmups=args.warmups, repeats=args.repeats, csv_out=args.out, verbose=True)
    print("Benchmark finished. Summary:")
    print(runner.summary())
    if args.out:
        print("Results saved to", args.out)

def cmd_plot(args):
    plot_csv(args.csv, args.out)

def cmd_export_metadata(args):
    md = system_metadata()
    path = args.out or 'results/metadata.json'
    ensure_dirs([os.path.dirname(path) or '.'])
    with open(path,'w') as fh:
        json.dump(md, fh, indent=2)
    print("Wrote metadata to", path)

def cmd_test(args):
    print("Run pytest for test suite (if present).")
    # run pytest if available
    res = shutil.which('pytest')
    if res is None:
        print("Pytest not found. Install pytest to run tests.")
        return
    subprocess.run(['pytest','-q'])

def main():
    parser = argparse.ArgumentParser(prog='crypto_analyzer_v2', description='Cryptography Algorithms Analyzer v2')
    sub = parser.add_subparsers(dest='cmd')
    # demo
    p_demo = sub.add_parser('demo')
    p_demo.add_argument('--rsa-key', type=int, default=2048)
    p_demo.set_defaults(func=cmd_demo)
    # benchmark
    p_bench = sub.add_parser('benchmark')
    p_bench.add_argument('--matrix', type=str, help='JSON path with experiment matrix')
    p_bench.add_argument('--warmups', type=int, default=1)
    p_bench.add_argument('--repeats', type=int, default=3)
    p_bench.add_argument('--out', type=str, default='results/full_runs.csv')
    p_bench.set_defaults(func=cmd_benchmark)
    # plot
    p_plot = sub.add_parser('plot')
    p_plot.add_argument('--csv', type=str, required=True)
    p_plot.add_argument('--out', type=str, required=True)
    p_plot.set_defaults(func=cmd_plot)
    # export metadata
    p_meta = sub.add_parser('export-metadata')
    p_meta.add_argument('--out', type=str, default='results/metadata.json')
    p_meta.set_defaults(func=cmd_export_metadata)
    # run tests
    p_test = sub.add_parser('test')
    p_test.set_defaults(func=cmd_test)

    args = parser.parse_args()
    if not getattr(args,'cmd',None):
        parser.print_help()
        return
    args.func(args)

if __name__ == '__main__':
    main()
