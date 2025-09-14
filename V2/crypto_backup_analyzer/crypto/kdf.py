"""KDF helpers (updated)
- derive_master_key_from_passphrase(passphrase, method='pbkdf2'|'argon2')
- hkdf_expand_master, derive_per_chunk_key, derive_metadata_hmac_key
- base64 helpers
"""

import os, base64
from typing import Tuple
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

try:
    from argon2.low_level import hash_secret_raw, Type
    ARGON2_AVAILABLE = True
except Exception:
    ARGON2_AVAILABLE = False

def b64e(b: bytes) -> str:
    return base64.b64encode(b).decode('ascii')

def b64d(s: str) -> bytes:
    return base64.b64decode(s.encode('ascii'))

def derive_master_key_from_passphrase(passphrase: str, salt: bytes = None,
                                      iterations: int = 200_000, length: int = 32,
                                      method: str = "pbkdf2") -> Tuple[bytes, bytes, dict]:
    if salt is None:
        salt = os.urandom(16)
    meta = {"method": method}
    if method == "argon2":
        if not ARGON2_AVAILABLE:
            raise RuntimeError("Argon2 not available (install argon2-cffi) or choose method='pbkdf2'")
        time_cost = 2
        memory_cost_kb = 65536
        parallelism = 2
        key = hash_secret_raw(secret=passphrase.encode('utf-8'), salt=salt, time_cost=time_cost, memory_cost=memory_cost_kb, parallelism=parallelism, hash_len=length, type=Type.ID)
        meta.update({"time_cost": time_cost, "memory_cost_kb": memory_cost_kb, "parallelism": parallelism})
        return key, salt, meta
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=length, salt=salt, iterations=iterations)
    key = kdf.derive(passphrase.encode('utf-8'))
    meta.update({"iterations": iterations})
    return key, salt, meta

def hkdf_expand_master(master_key: bytes, info: bytes = b'backup-per-chunk', length: int = 32) -> bytes:
    hkdf = HKDF(algorithm=hashes.SHA256(), length=length, salt=None, info=info)
    return hkdf.derive(master_key)

def derive_per_chunk_key(master_key: bytes, file_path: str, chunk_index: int, length: int = 32) -> bytes:
    info = f"{file_path}:{chunk_index}".encode('utf-8')
    hkdf = HKDF(algorithm=hashes.SHA256(), length=length, salt=None, info=info)
    return hkdf.derive(master_key)

def derive_metadata_hmac_key(master_key: bytes, length: int = 32) -> bytes:
    return hkdf_expand_master(master_key, info=b"backup-metadata-hmac", length=length)
