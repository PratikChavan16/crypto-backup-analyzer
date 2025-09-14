
"""Create backup (Phase A updates + CDC retention)

Features:
    - Deterministic ordering via worker returning rel_path/index and regrouping
    - Metadata encryption with AAD header
    - Optional dedup requires confirm_dedup=True (privacy warning)
    - Passphrase KDF selectable (pbkdf2|argon2)
    - Retains chunker selection (fixed|cdc)
"""

import os, json, uuid, base64, time
from pathlib import Path
from typing import List, Dict, Any, Optional, Tuple, Iterable
from multiprocessing import Pool
from tqdm import tqdm

from chunker.fixed_chunker import chunk_file
from chunker.cdc_chunker import cdc_chunks
from chunker.hash import sha256_hex, sha256_b64
from storage.local import store_chunk, write_metadata, ensure_backup_dirs
from crypto.kdf import derive_master_key_from_passphrase, derive_per_chunk_key, derive_metadata_hmac_key, b64e, hkdf_expand_master
from cryptography.hazmat.primitives import hmac, hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

def compute_hmac(key: bytes, data_bytes: bytes) -> str:
    h = hmac.HMAC(key, hashes.SHA256())
    h.update(data_bytes)
    return base64.b64encode(h.finalize()).decode('ascii')

def _encrypt_chunk_worker(args: Tuple[str, str, int, bytes, bytes, bool, Optional[str], bool]) -> Dict[str, Any]:
    backup_id, rel_path, idx, chunk_bytes, master_key, dedup, sha_hex_hint, is_duplicate = args
    sha_hex = sha_hex_hint or sha256_hex(chunk_bytes)
    chunk_basename = sha256_b64(chunk_bytes)
    if dedup and is_duplicate:
        # Duplicate indicator: no encryption, just reference marker; real data filled later
        return {
            "rel_path": rel_path,
            "index": idx,
            "chunk_name": None,
            "sha256_hex": sha_hex,
            "ciphertext_len": None,
            "nonce_b64": None,
            "duplicate": True
        }
    if dedup:
        per_chunk_key = hkdf_expand_master(sha_hex.encode('utf-8'), info=b"convergent", length=32)
        chunk_name = f"{chunk_basename}.enc"
    else:
        per_chunk_key = derive_per_chunk_key(master_key, rel_path, idx)
        rnd = base64.urlsafe_b64encode(os.urandom(4)).decode('ascii').rstrip('=')
        chunk_name = f"{chunk_basename}-{rnd}.enc"
    nonce = os.urandom(12)
    aesgcm = AESGCM(per_chunk_key)
    ciphertext = aesgcm.encrypt(nonce, chunk_bytes, associated_data=None)
    store_chunk(backup_id, chunk_name, ciphertext)
    res = {
        "rel_path": rel_path,
        "index": idx,
        "chunk_name": chunk_name,
        "sha256_hex": sha_hex,
        "ciphertext_len": len(ciphertext),
        "nonce_b64": base64.b64encode(nonce).decode('ascii'),
        "duplicate": False
    }
    return res

def create_backup(file_paths: List[str],
                  backup_id: Optional[str] = None,
                  chunk_size: int = 64*1024,
                  passphrase: Optional[str] = None,
                  passphrase_kdf: str = "pbkdf2",
                  dedup: bool = False,
                  confirm_dedup: bool = False,
                  parallel_workers: Optional[int] = None,
                  chunker: str = "fixed",
                  avg_chunk_size: int = 64*1024,
                  parent_backup_id: Optional[str] = None,
                  parent_passphrase: Optional[str] = None) -> Dict[str, Any]:
    if dedup and not confirm_dedup:
        raise ValueError("Dedup mode is sensitive to privacy — must call with confirm_dedup=True to proceed.")
    if backup_id is None:
        backup_id = str(uuid.uuid4())[:8]
    ensure_backup_dirs(backup_id)
    created_ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    master_key = os.urandom(32)

    if passphrase:
        try:
            derived_key, salt, meta = derive_master_key_from_passphrase(passphrase, method=passphrase_kdf)
        except Exception as e:
            raise RuntimeError(f"KDF error: {e}")
        aesgcm = AESGCM(derived_key)
        nonce = os.urandom(12)
        wrapped = aesgcm.encrypt(nonce, master_key, associated_data=None)
        wrapped_master_public = {
            "method": "passphrase",
            "kdf_meta": meta,
            "salt_b64": b64e(salt),
            "nonce_b64": b64e(nonce),
            "wrapped_key_b64": b64e(wrapped)
        }
    else:
        wrapped_master_public = {"method": "none", "master_key_b64": b64e(master_key)}

    tasks = []
    # Incremental support: if parent provided, attempt to load its metadata (plaintext) to reuse chunk ciphertext.
    parent_chunk_map: Dict[str, Dict[str, str]] = {}
    if parent_backup_id:
        # Lazy import to avoid circular
        from storage.local import read_metadata as _read_meta
        from backup.restore import restore_backup as _restore  # type: ignore
        try:
            # We need plaintext metadata; easiest path: decrypt via restore logic but without writing files.
            # Instead of modifying restore, decrypt manually replicating minimal steps.
            parent_storage = _read_meta(parent_backup_id)
            parent_header_b64 = parent_storage.get("header_b64")
            parent_meta_blob = parent_storage.get("meta_blob")
            parent_wrapped_master_public = parent_storage.get("wrapped_master_public")
            if not parent_header_b64 or not parent_meta_blob or not parent_wrapped_master_public:
                raise RuntimeError("Parent backup metadata format invalid")
            parent_header = base64.b64decode(parent_header_b64)
            parent_nonce = base64.b64decode(parent_meta_blob['meta_nonce_b64'])
            parent_cipher = base64.b64decode(parent_meta_blob['meta_ciphertext_b64'])
            # Unwrap parent master key
            if parent_wrapped_master_public.get("method") == "passphrase":
                if not parent_passphrase:
                    raise RuntimeError("parent_passphrase required to use parent_backup_id with passphrase-protected parent")
                from crypto.kdf import derive_master_key_from_passphrase as _kdf
                salt = base64.b64decode(parent_wrapped_master_public['salt_b64'])
                kdf_meta = parent_wrapped_master_public.get('kdf_meta', {})
                method = kdf_meta.get('method', passphrase_kdf)
                derived_key, _, _ = _kdf(parent_passphrase, salt=salt, method=method)
                parent_wrap_nonce = base64.b64decode(parent_wrapped_master_public['nonce_b64'])
                parent_wrapped = base64.b64decode(parent_wrapped_master_public['wrapped_key_b64'])
                from cryptography.hazmat.primitives.ciphers.aead import AESGCM as _A
                _aes = _A(derived_key)
                parent_master = _aes.decrypt(parent_wrap_nonce, parent_wrapped, associated_data=None)
            else:
                parent_master = base64.b64decode(parent_wrapped_master_public['master_key_b64'])
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM as _A
            _aes_parent = _A(parent_master)
            parent_plain = _aes_parent.decrypt(parent_nonce, parent_cipher, associated_data=parent_header)
            parent_meta = json.loads(parent_plain.decode('utf-8'))
            # Build chunk map keyed by sha256_hex -> {chunk_name, nonce_b64, ciphertext_len}
            for f in parent_meta.get('files', []):
                for ch in f.get('chunks', []):
                    parent_chunk_map.setdefault(ch['sha256_hex'], {
                        'chunk_name': ch['chunk_name'],
                        'nonce_b64': ch['nonce_b64'],
                        'ciphertext_len': ch.get('ciphertext_len')
                    })
        except Exception as e:
            raise RuntimeError(f"Failed to load parent backup {parent_backup_id}: {e}")
    # For dedup mode: track which hashes have been scheduled as primary
    dedup_seen: Dict[str, bool] = {}
    files_meta_template: Dict[str, Dict[str, Any]] = {}
    for file_path in file_paths:
        p = Path(file_path)
        if not p.exists() or not p.is_file():
            raise FileNotFoundError(f"File not found: {file_path}")
        rel_path = p.name
        files_meta_template[rel_path] = {
            "original_path": str(p.resolve()),
            "rel_path": rel_path,
            "size": p.stat().st_size,
            "chunks": []
        }
        if chunker == "fixed":
            for idx, chunk_bytes, clen in chunk_file(file_path, chunk_size):
                if dedup:
                    sha_hex = sha256_hex(chunk_bytes)
                    is_dup = sha_hex in dedup_seen
                    if not is_dup:
                        dedup_seen[sha_hex] = True
                    # If parent has this chunk hash, treat as duplicate to reuse ciphertext directly
                    if sha_hex in parent_chunk_map:
                        # fabricate a duplicate result after encryption phase by marking as duplicate and seen
                        tasks.append((backup_id, rel_path, idx, chunk_bytes, master_key, True, sha_hex, True))
                    else:
                        tasks.append((backup_id, rel_path, idx, chunk_bytes, master_key, True, sha_hex, is_dup))
                else:
                    tasks.append((backup_id, rel_path, idx, chunk_bytes, master_key, False, None, False))
        elif chunker == "cdc":
            for idx, chunk_bytes, clen in cdc_chunks(file_path, avg_size=avg_chunk_size):
                if dedup:
                    sha_hex = sha256_hex(chunk_bytes)
                    is_dup = sha_hex in dedup_seen
                    if not is_dup:
                        dedup_seen[sha_hex] = True
                    if sha_hex in parent_chunk_map:
                        tasks.append((backup_id, rel_path, idx, chunk_bytes, master_key, True, sha_hex, True))
                    else:
                        tasks.append((backup_id, rel_path, idx, chunk_bytes, master_key, True, sha_hex, is_dup))
                else:
                    tasks.append((backup_id, rel_path, idx, chunk_bytes, master_key, False, None, False))
        else:
            raise ValueError("unknown chunker")
    if not tasks:
        raise ValueError("No chunks to process (empty file list?)")

    workers = parallel_workers or max(1, min(4, os.cpu_count() or 1))
    results = []
    with Pool(processes=workers) as pool:
        for r in tqdm(pool.imap_unordered(_encrypt_chunk_worker, tasks), total=len(tasks), desc="Encrypting chunks"):
            results.append(r)

    if dedup:
        canonical: Dict[str, Dict[str, str]] = {}
        # Seed canonical with parent chunk map so duplicates referencing parent can resolve
        if parent_chunk_map:
            for h, info in parent_chunk_map.items():
                canonical[h] = {
                    'chunk_name': info['chunk_name'],
                    'nonce_b64': info['nonce_b64'],
                    'ciphertext_len': info['ciphertext_len']
                }
        # collect first occurrences (non-duplicates) as canonical
        for r in results:
            if not r.get('duplicate'):
                canonical.setdefault(r['sha256_hex'], {
                    'chunk_name': r['chunk_name'],
                    'nonce_b64': r['nonce_b64'],
                    'ciphertext_len': r['ciphertext_len']
                })
        # fill duplicates
        for r in results:
            if r.get('duplicate'):
                canon = canonical.get(r['sha256_hex']) or parent_chunk_map.get(r['sha256_hex'])
                if not canon:
                    raise RuntimeError("Canonical chunk missing for duplicate sha256 (parent + current)")
                r['chunk_name'] = canon['chunk_name']
                r['nonce_b64'] = canon['nonce_b64']
                r['ciphertext_len'] = canon['ciphertext_len']
        # Ensure any reused parent chunks are present in current backup storage directory by copying
        if parent_backup_id and parent_chunk_map:
            from pathlib import Path as _P
            from shutil import copyfile as _copy
            from storage.local import DEFAULT_BACKUPS_ROOT
            current_chunks_dir = (DEFAULT_BACKUPS_ROOT / backup_id / 'chunks')
            parent_chunks_dir = (DEFAULT_BACKUPS_ROOT / parent_backup_id / 'chunks')
            if parent_chunks_dir.exists():
                current_chunks_dir.mkdir(parents=True, exist_ok=True)
                # Copy all parent chunks that are referenced in canonical map
                for sha_hex, info in parent_chunk_map.items():
                    if sha_hex in canonical:  # This chunk is being reused
                        cname = info['chunk_name']
                        src = parent_chunks_dir / f"{cname}.bin"
                        dst = current_chunks_dir / f"{cname}.bin"
                        if src.exists() and not dst.exists():
                            _copy(src, dst)

    grouped: Dict[str, List[Dict[str, Any]]] = {}
    for r in results:
        grouped.setdefault(r['rel_path'], []).append(r)
    files_meta = []
    for rel, meta in files_meta_template.items():
        entries = sorted(grouped.get(rel, []), key=lambda x: x['index'])
        for entry in entries:
            meta['chunks'].append({
                "index": entry['index'],
                "chunk_name": entry['chunk_name'],
                "sha256_hex": entry['sha256_hex'],
                "ciphertext_len": entry['ciphertext_len'],
                "nonce_b64": entry['nonce_b64']
            })
        files_meta.append(meta)

    metadata_plain = {
        "backup_id": backup_id,
        "created": created_ts,
        "version": 2,
        "wrapped_master_public": wrapped_master_public,
        "chunk_size": chunk_size,
        "chunker": chunker,
        "avg_chunk_size": avg_chunk_size,
        "dedup": bool(dedup),
        "files": files_meta,
        "parent_backup_id": parent_backup_id
    }

    meta_key = derive_metadata_hmac_key(master_key)
    meta_bytes = json.dumps(metadata_plain, sort_keys=True, separators=(',', ':')).encode('utf-8')
    metadata_plain["metadata_hmac_b64"] = compute_hmac(meta_key, meta_bytes)

    header = json.dumps({"backup_id": backup_id, "version": metadata_plain["version"], "dedup": bool(dedup)}).encode('utf-8')
    aesm = AESGCM(master_key)
    meta_nonce = os.urandom(12)
    meta_ciphertext = aesm.encrypt(meta_nonce, json.dumps(metadata_plain).encode('utf-8'), associated_data=header)
    encrypted_metadata_storage = {
        "backup_id": backup_id,
        "created": created_ts,
        "header_b64": base64.b64encode(header).decode('ascii'),
        "meta_blob": {
            "meta_ciphertext_b64": base64.b64encode(meta_ciphertext).decode('ascii'),
            "meta_nonce_b64": base64.b64encode(meta_nonce).decode('ascii'),
            "meta_version": metadata_plain["version"]
        },
        "wrapped_master_public": wrapped_master_public
    }
    meta_path = write_metadata(backup_id, encrypted_metadata_storage)
    return {"backup_id": backup_id, "metadata_path": str(meta_path)}
