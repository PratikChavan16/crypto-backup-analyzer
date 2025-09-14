import json
from pathlib import Path
from typing import Dict, Set, List, Optional

from storage.local import DEFAULT_BACKUPS_ROOT

def list_orphaned_chunks(backups_root: Optional[Path] = None) -> Dict[str, List[str]]:
    """Scan all backups' metadata and find chunk files not referenced by any metadata.
    Returns dict with keys: referenced (count), orphaned (list of chunk filenames without .bin), total_chunks.
    Non-destructive; does not delete anything.
    """
    root = backups_root or DEFAULT_BACKUPS_ROOT
    if not root.exists():
        return {"referenced": 0, "orphaned": [], "total_chunks": 0}
    referenced: Set[str] = set()
    chunk_files: Set[str] = set()
    for backup_dir in root.iterdir():
        if not backup_dir.is_dir():
            continue
        meta_path = backup_dir / 'metadata.json'
        chunks_dir = backup_dir / 'chunks'
        if chunks_dir.exists():
            for cf in chunks_dir.glob('*.bin'):
                # store basename without extension for comparison with metadata chunk_name
                base = cf.name[:-4] if cf.name.endswith('.bin') else cf.name
                chunk_files.add(base)
        if not meta_path.exists():
            continue
        try:
            meta = json.loads(meta_path.read_text(encoding='utf-8'))
            # decrypt of metadata is not required because chunk names live inside encrypted blob;
            # thus if metadata missing plaintext we cannot attribute; we only consider accessible plain metadata.
            # (Future enhancement: decrypt each metadata entry to reconstruct references safely.)
            blob = meta.get('meta_blob')
            header_b64 = meta.get('header_b64')
            # If we cannot decrypt, skip (needs passphrase). Future: accept passphrases map.
            if not blob or not header_b64:
                continue
            # We would need the master key to list referenced chunks. For now, skip encrypted metadata (placeholder).
            # Extension point: provide passphrase map to decrypt and gather references.
        except Exception:
            continue
    # Without decrypting metadata we cannot list references; placeholder returns all as orphans.
    # This minimal stub signals incomplete implementation.
    return {"referenced": len(referenced), "orphaned": sorted(chunk_files - referenced), "total_chunks": len(chunk_files)}

__all__ = ["list_orphaned_chunks"]
