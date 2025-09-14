# crypto_analyzer_v3.py
"""
Interactive Cryptography Algorithms Analyzer (v3)

- Interactive menu-driven UI (no CLI args required)
- Secure crypto via `cryptography`
- Benchmark runner (interactive prompts for matrix / example)
- Plotting helper (asks for CSV and output)
- Metadata export
- Demo utilities (RSA hybrid, AES, X25519)
Requires:
    pip install cryptography pandas matplotlib
Python: 3.10+
"""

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
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Dict, List, Optional

# crypto imports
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
        key = secrets.token_bytes(32)  # AES-256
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
        ensure_dirs(['results','plots'])
        meta = system_metadata()
        for exp in matrix:
            alg = exp['algorithm']
            key_size = int(exp.get('key_size', 0))
            input_size = int(exp.get('input_size', 0))
            data = secrets.token_bytes(input_size) if input_size > 0 else b''
            if verbose:
                print(f"[EXP] {alg} key={key_size} input={input_size}B")
            if alg == 'rsa':
                rsa_obj = RSAKey(key_size=key_size)
                max_plain = (key_size // 8) - 2*32 - 2
                if input_size > max_plain:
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
                continue
        if csv_out:
            self.to_csv(csv_out, meta)

    def to_csv(self, path: str, metadata: Optional[Dict[str,Any]] = None):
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
    df['time_s'] = pd.to_numeric(df['time_s'], errors='coerce')
    df['memory_mb'] = pd.to_numeric(df['memory_mb'], errors='coerce')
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
# Interactive menu
# -------------------------
EXAMPLE_MATRIX = [
    {"algorithm":"aes", "key_size":256, "input_size":128},
    {"algorithm":"aes", "key_size":256, "input_size":1024},
    {"algorithm":"hybrid_rsa", "key_size":2048, "input_size":8192},
    {"algorithm":"rsa", "key_size":2048, "input_size":32},
    {"algorithm":"dh", "key_size":0, "input_size":0}
]

def ask_int(prompt: str, default: Optional[int] = None, choices: Optional[List[int]] = None) -> int:
    while True:
        val = input(f"{prompt} " + (f"[default {default}]: " if default is not None else ": "))
        if not val and default is not None:
            return default
        try:
            iv = int(val)
            if choices and iv not in choices:
                print("Choose one of:", choices)
                continue
            return iv
        except Exception:
            print("Enter a valid integer")

def ask_str(prompt: str, default: Optional[str] = None) -> str:
    val = input(f"{prompt} " + (f"[default '{default}']: " if default is not None else ": "))
    if not val and default is not None:
        return default
    return val

def menu_loop():
    ensure_dirs(['results','plots'])
    while True:
        print("\n" + "="*60)
        print("Cryptography Algorithms Analyzer - Interactive")
        print("="*60)
        print("Options:")
        print("1. Run demonstration")
        print("2. Run performance benchmark")
        print("3. Test RSA encryption/decryption")
        print("4. Test AES encryption/decryption")
        print("5. Test Diffie-Hellman (X25519) key exchange")
        print("6. Plot results CSV")
        print("7. Export run metadata")
        print("8. Run pytest (if installed)")
        print("9. Exit")
        choice = input("Select (1-9): ").strip()
        if choice == '1':
            run_demo_interactive()
        elif choice == '2':
            run_benchmark_interactive()
        elif choice == '3':
            run_rsa_test_interactive()
        elif choice == '4':
            run_aes_test_interactive()
        elif choice == '5':
            run_dh_test_interactive()
        elif choice == '6':
            run_plot_interactive()
        elif choice == '7':
            run_export_metadata()
        elif choice == '8':
            run_pytest_if_present()
        elif choice == '9':
            print("Goodbye!")
            break
        else:
            print("Invalid choice - try again.")

# -------------------------
# Interactive command handlers
# -------------------------
def run_demo_interactive():
    print("\n--- DEMO ---")
    rsa_bits = ask_int("Enter RSA key size for demo (bits)", default=2048, choices=[1024,2048,3072])
    rsa = RSAKey(key_size=rsa_bits)
    msg_str = ask_str("Enter demo plaintext", default="Hello Crypto Analyzer Demo")
    msg = msg_str.encode('utf-8')
    print("Running RSA hybrid encrypt/decrypt demo...")
    out = rsa.hybrid_encrypt(msg)
    if 'error' in out:
        print("Error during hybrid encrypt:", out['error'])
    else:
        dec = rsa.hybrid_decrypt(out['wrapped_key_b64'], out['nonce_b64'], out['ciphertext_b64'])
        ok = dec.get('plaintext') == msg
        print("Hybrid decrypt matches original:", ok)
    print("Running AES-GCM demo...")
    aes_bits = ask_int("AES key size (128/192/256)", default=256, choices=[128,192,256])
    aes = AESGCMWrapper(key_size=aes_bits)
    enc = aes.encrypt(msg)
    if 'error' in enc:
        print("AES encrypt error:", enc['error'])
    else:
        dec2 = aes.decrypt(enc['nonce_b64'], enc['ciphertext_b64'])
        print("AES decrypt matches original:", dec2.get('plaintext') == msg)
    print("Running X25519 key exchange demo...")
    a = X25519DH(); b = X25519DH()
    pk_b = b.public_b64()
    s1 = a.shared_with(pk_b)
    s2 = b.shared_with(a.public_b64())
    print("X25519 shared match:", s1.get('shared_b64') == s2.get('shared_b64'))

def run_benchmark_interactive():
    print("\n--- BENCHMARK ---")
    use_example = input("Use example experiment matrix? (Y/n): ").strip().lower() or 'y'
    if use_example.startswith('y'):
        matrix = EXAMPLE_MATRIX
    else:
        path = ask_str("Path to JSON matrix file", default="experiments/matrix.json")
        try:
            with open(path,'r') as fh:
                matrix = json.load(fh)
        except Exception as e:
            print("Failed to load matrix:", e)
            return
    warmups = ask_int("Warmup runs (per config)", default=1)
    repeats = ask_int("Measured repeats (per config)", default=3)
    out = ask_str("CSV output path", default="results/full_runs.csv")
    runner = BenchmarkRunner()
    runner.run_matrix(matrix, warmups=warmups, repeats=repeats, csv_out=out, verbose=True)
    print("Benchmark complete. Summary:")
    print(runner.summary())
    print("Results saved to", out)
    print("Metadata saved to", out + ".metadata.json")

def run_rsa_test_interactive():
    print("\n--- RSA TEST ---")
    bits = ask_int("RSA key size", default=2048, choices=[1024,2048,3072])
    msg = ask_str("Message to encrypt", default="test message").encode('utf-8')
    rsa = RSAKey(key_size=bits)
    max_plain = (bits // 8) - 2*32 - 2
    if len(msg) > max_plain:
        print("Message too large for direct RSA-OAEP; switching to hybrid.")
        out = rsa.hybrid_encrypt(msg)
        dec = rsa.hybrid_decrypt(out['wrapped_key_b64'], out['nonce_b64'], out['ciphertext_b64'])
        print("Hybrid decrypt success:", dec.get('plaintext') == msg)
    else:
        enc = rsa.encrypt_oaep_b64(msg)
        if 'error' in enc:
            print("Encrypt error:", enc['error'])
            return
        dec = rsa.decrypt_oaep_b64(enc['ciphertext_b64'])
        if 'error' in dec:
            print("Decrypt error:", dec['error'])
        else:
            print("Decrypted equals original:", dec.get('plaintext') == msg)

def run_aes_test_interactive():
    print("\n--- AES TEST ---")
    bits = ask_int("AES key size", default=256, choices=[128,192,256])
    msg = ask_str("Message to encrypt", default="hello aes").encode('utf-8')
    aes = AESGCMWrapper(key_size=bits)
    enc = aes.encrypt(msg)
    if 'error' in enc:
        print("Encrypt error:", enc['error'])
        return
    dec = aes.decrypt(enc['nonce_b64'], enc['ciphertext_b64'])
    if 'error' in dec:
        print("Decrypt error:", dec['error'])
    else:
        print("Decrypted equals original:", dec.get('plaintext') == msg)

def run_dh_test_interactive():
    print("\n--- DIFFIE-HELLMAN (X25519) TEST ---")
    a = X25519DH(); b = X25519DH()
    pk_b = b.public_b64()
    r1 = a.shared_with(pk_b)
    r2 = b.shared_with(a.public_b64())
    if 'error' in r1 or 'error' in r2:
        print("Error computing shared secret")
    else:
        print("Shared keys equal:", r1.get('shared_b64') == r2.get('shared_b64'))

def run_plot_interactive():
    print("\n--- PLOT ---")
    csv_path = ask_str("Path to results CSV", default="results/full_runs.csv")
    if not os.path.exists(csv_path):
        print("CSV not found:", csv_path)
        return
    out_png = ask_str("Output PNG path", default="plots/median_time.png")
    try:
        plot_csv(csv_path, out_png)
    except Exception as e:
        print("Plotting failed:", e)

def run_export_metadata():
    print("\n--- EXPORT METADATA ---")
    md = system_metadata()
    out = ask_str("Output path for metadata JSON", default="results/metadata.json")
    ensure_dirs([os.path.dirname(out) or '.'])
    with open(out,'w') as fh:
        json.dump(md, fh, indent=2)
    print("Wrote metadata to", out)

def run_pytest_if_present():
    print("\n--- RUN PYTEST (if installed) ---")
    res = shutil.which('pytest')
    if res is None:
        print("pytest not found. Install pytest to run tests.")
        return
    subprocess.run(['pytest','-q'])

# -------------------------
# Startup
# -------------------------
if __name__ == "__main__":
    try:
        menu_loop()
    except KeyboardInterrupt:
        print("\nInterrupted. Exiting.")
        sys.exit(0)
