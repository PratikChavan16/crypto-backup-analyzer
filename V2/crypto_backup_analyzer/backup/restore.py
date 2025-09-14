
"""Restore backup (Phase A updates):
- Uses metadata header as AAD when decrypting metadata
- Supports passphrase KDF meta (pbkdf2|argon2)
- Clear contextual exceptions via RestoreError
"""

import json, base64
from pathlib import Path
from typing import Optional, Dict, Any
from storage.local import read_metadata, read_chunk
from crypto.kdf import derive_master_key_from_passphrase, derive_per_chunk_key, derive_metadata_hmac_key, hkdf_expand_master
from chunker.hash import sha256_hex
from cryptography.hazmat.primitives import hmac, hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

def compute_hmac_bytes(key: bytes, data_bytes: bytes) -> str:
    h = hmac.HMAC(key, hashes.SHA256())
    h.update(data_bytes)
    return base64.b64encode(h.finalize()).decode('ascii')

class RestoreError(Exception):
    pass

def restore_backup(backup_id: str, dest_dir: str, passphrase: Optional[str] = None, passphrase_kdf: Optional[str] = None, backups_root: Optional[str] = None) -> Dict[str, Any]:
    meta_storage = read_metadata(backup_id, backups_root)
    header_b64 = meta_storage.get("header_b64")
    meta_blob = meta_storage.get("meta_blob")
    wrapped_master_public = meta_storage.get("wrapped_master_public")
    if header_b64 is None or meta_blob is None or wrapped_master_public is None:
        raise RestoreError("Invalid metadata format (missing header/meta/blob).")

    header = base64.b64decode(header_b64)
    meta_cipher_b64 = meta_blob.get("meta_ciphertext_b64")
    meta_nonce_b64 = meta_blob.get("meta_nonce_b64")
    if meta_cipher_b64 is None or meta_nonce_b64 is None:
        raise RestoreError("Invalid meta blob structure.")

    # Unwrap master key
    if wrapped_master_public.get("method") == "passphrase":
        if not passphrase:
            raise RestoreError("This backup requires a passphrase to unwrap the master key.")
        salt_b64 = wrapped_master_public.get("salt_b64")
        kdf_meta = wrapped_master_public.get("kdf_meta", {})
        method = kdf_meta.get("method", passphrase_kdf or "pbkdf2")
        try:
            derived_key, _, _ = derive_master_key_from_passphrase(passphrase, salt=base64.b64decode(salt_b64), method=method)
        except Exception as e:
            raise RestoreError(f"Failed to derive passphrase key (KDF error): {e}")
        aesgcm_wrap = AESGCM(derived_key)
        try:
            master_key = aesgcm_wrap.decrypt(base64.b64decode(wrapped_master_public['nonce_b64']), base64.b64decode(wrapped_master_public['wrapped_key_b64']), associated_data=None)
        except Exception:
            raise RestoreError("Wrong passphrase or corrupted wrapped master key.")
    elif wrapped_master_public.get("method") == "none":
        master_key = base64.b64decode(wrapped_master_public.get("master_key_b64"))
    else:
        raise RestoreError("Unknown wrapped_master_public method in metadata.")

    aesgcm = AESGCM(master_key)
    try:
        meta_plain_bytes = aesgcm.decrypt(base64.b64decode(meta_blob['meta_nonce_b64']), base64.b64decode(meta_blob['meta_ciphertext_b64']), associated_data=header)
    except Exception as e:
        raise RestoreError(f"Metadata decryption failed (possible tampering or wrong master key): {e}")
    metadata = json.loads(meta_plain_bytes.decode('utf-8'))

    meta_copy = dict(metadata)
    meta_hmac = meta_copy.pop("metadata_hmac_b64", None)
    meta_bytes = json.dumps(meta_copy, sort_keys=True, separators=(',', ':')).encode('utf-8')
    meta_key = derive_metadata_hmac_key(master_key)
    recomputed = compute_hmac_bytes(meta_key, meta_bytes)
    if recomputed != meta_hmac:
        raise RestoreError("Metadata HMAC mismatch — metadata tampered or wrong master key.")

    dest_root = Path(dest_dir)
    dest_root.mkdir(parents=True, exist_ok=True)
    report: Dict[str, Any] = {"restored_files": []}
    dedup_flag = metadata.get("dedup", False)

    for fmeta in metadata.get("files", []):
        rel_name = fmeta["rel_path"]
        out_path = dest_root / rel_name
        out_path.parent.mkdir(parents=True, exist_ok=True)
        with out_path.open("wb") as out_fh:
            for ch in fmeta.get("chunks", []):
                chunk_name = ch["chunk_name"]
                nonce_b64 = ch["nonce_b64"]
                try:
                    ciphertext = read_chunk(backup_id, chunk_name)
                except FileNotFoundError:
                    raise RestoreError(f"Missing chunk in storage: {chunk_name} (needed for file {rel_name})")
                try:
                    if dedup_flag:
                        per_key = hkdf_expand_master(ch['sha256_hex'].encode('utf-8'), info=b"convergent", length=32)
                    else:
                        per_key = derive_per_chunk_key(master_key, rel_name, ch["index"])
                    aesgcm_chunk = AESGCM(per_key)
                    plaintext = aesgcm_chunk.decrypt(base64.b64decode(nonce_b64), ciphertext, associated_data=None)
                except Exception as e:
                    raise RestoreError(f"Decryption failed for chunk {chunk_name} (file {rel_name}): {e}")
                sha_hex = sha256_hex(plaintext)
                if sha_hex != ch["sha256_hex"]:
                    raise RestoreError(f"Chunk hash mismatch for {chunk_name} (file {rel_name}): expected {ch['sha256_hex']}, got {sha_hex}")
                out_fh.write(plaintext)
        report["restored_files"].append(str(out_path))
    return report
