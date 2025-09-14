#!/usr/bin/env python3

"""
Debug convergent encryption/decryption
"""

import sys
from pathlib import Path
sys.path.append(str(Path(__file__).resolve().parents[1]))

import os
import base64
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
import hashlib
import binascii

def debug_convergent_crypto():
    print("=== Debug Convergent Encryption ===")
    
    # Test data (same as used in the failing test)
    test_data = b"A" * 256  # First chunk from dedup test
    
    print(f"Test data: {len(test_data)} bytes")
    
    # Convergent key derivation (create.py style)
    chunk_digest = hashlib.sha256(test_data).digest()
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=b"convergent-chunk-key",
        info=b"dedup",
    )
    create_key = hkdf.derive(chunk_digest)
    print(f"Create key: {create_key.hex()}")
    
    # Encrypt
    nonce = os.urandom(12)
    aesgcm = AESGCM(create_key)
    ciphertext = aesgcm.encrypt(nonce, test_data, associated_data=None)
    print(f"Ciphertext: {len(ciphertext)} bytes")
    print(f"Nonce: {base64.b64encode(nonce).decode()}")
    
    # Restore key derivation (restore.py style)
    from chunker.hash import sha256_hex
    chunk_hash_hex = sha256_hex(test_data)
    chunk_digest_from_hex = binascii.unhexlify(chunk_hash_hex)
    hkdf2 = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=b"convergent-chunk-key",
        info=b"dedup",
    )
    restore_key = hkdf2.derive(chunk_digest_from_hex)
    print(f"Restore key: {restore_key.hex()}")
    print(f"Keys match: {create_key == restore_key}")
    
    # Decrypt with restore key
    try:
        aesgcm2 = AESGCM(restore_key)
        plaintext = aesgcm2.decrypt(nonce, ciphertext, associated_data=None)
        print(f"Decryption successful: {len(plaintext)} bytes")
        print(f"Data matches: {test_data == plaintext}")
        return True
    except Exception as e:
        print(f"Decryption failed: {e}")
        return False

if __name__ == "__main__":
    success = debug_convergent_crypto()
    if success:
        print("\n✓ Convergent encryption working correctly")
    else:
        print("\n✗ Convergent encryption has issues")