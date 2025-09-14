#!/usr/bin/env python3

"""
Debug metadata and chunk consistency
"""

import sys
from pathlib import Path
sys.path.append(str(Path(__file__).resolve().parents[1]))

import json
import base64
from backup.restore import restore_backup
from storage.local import read_metadata, read_chunk
from crypto.kdf import b64d, derive_master_key_from_passphrase
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

def debug_metadata():
    print("=== Debug Metadata and Chunks ===")
    
    backup_id = "debug_dedup"
    passphrase = "test123"
    
    # Read and decrypt metadata
    meta_storage = read_metadata(backup_id)
    meta_blob = meta_storage.get("meta_blob")
    wrapped_master_public = meta_storage.get("wrapped_master_public")
    
    # Unwrap master key
    salt_b64 = wrapped_master_public.get("salt_b64")
    nonce_b64 = wrapped_master_public.get("nonce_b64")
    wrapped_key_b64 = wrapped_master_public.get("wrapped_key_b64")
    salt = b64d(salt_b64)
    derived_key, _ = derive_master_key_from_passphrase(passphrase, salt=salt)
    aesgcm = AESGCM(derived_key)
    master_key = aesgcm.decrypt(b64d(nonce_b64), b64d(wrapped_key_b64), associated_data=None)
    
    # Decrypt metadata
    meta_cipher_b64 = meta_blob.get("meta_ciphertext_b64")
    meta_nonce_b64 = meta_blob.get("meta_nonce_b64")
    cipher = base64.b64decode(meta_cipher_b64)
    nonce = base64.b64decode(meta_nonce_b64)
    aesgcm = AESGCM(master_key)
    meta_plain_bytes = aesgcm.decrypt(nonce, cipher, associated_data=None)
    metadata = json.loads(meta_plain_bytes.decode('utf-8'))
    
    print(f"Backup ID: {metadata['backup_id']}")
    print(f"Dedup mode: {metadata.get('dedup', False)}")
    print(f"Number of files: {len(metadata['files'])}")
    
    # Examine first file and first chunk
    first_file = metadata['files'][0]
    print(f"First file: {first_file['rel_path']}")
    print(f"Number of chunks: {len(first_file['chunks'])}")
    
    first_chunk = first_file['chunks'][0]
    print(f"First chunk: {first_chunk}")
    
    # Try to read the chunk data
    chunk_name = first_chunk['chunk_name']
    try:
        ciphertext = read_chunk(backup_id, chunk_name)
        print(f"Chunk data read successfully: {len(ciphertext)} bytes")
        print(f"Expected ciphertext length: {first_chunk['ciphertext_len']}")
        print(f"Lengths match: {len(ciphertext) == first_chunk['ciphertext_len']}")
    except Exception as e:
        print(f"Failed to read chunk: {e}")
    
    # Check all chunks for the first file
    print(f"\nAll chunks for {first_file['rel_path']}:")
    for i, chunk in enumerate(first_file['chunks']):
        print(f"  Chunk {i}: {chunk['chunk_name']}")
        print(f"    SHA256: {chunk['sha256_hex']}")
        print(f"    Index: {chunk['index']}")
        print(f"    Ciphertext len: {chunk['ciphertext_len']}")

if __name__ == "__main__":
    debug_metadata()