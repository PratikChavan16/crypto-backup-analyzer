"""
Local storage backend for chunks + metadata.

Structure on disk (under `backups_root`):
backups_root/
  <backup_id>/
	chunks/
	  <chunk_name>.bin
	metadata.json

This storage backend:
- stores chunk bytes as files named by their chunk-hash (dedup-friendly)
- writes metadata JSON for each backup
- supports reading chunks back
"""

import json
from pathlib import Path
from typing import Optional

DEFAULT_BACKUPS_ROOT = Path("backups")

def ensure_backup_dirs(backup_id: str, backups_root: Optional[Path] = None) -> Path:
	root = backups_root or DEFAULT_BACKUPS_ROOT
	backup_dir = root / backup_id
	(backup_dir / "chunks").mkdir(parents=True, exist_ok=True)
	return backup_dir

def store_chunk(backup_id: str, chunk_name: str, chunk_bytes: bytes, backups_root: Optional[Path] = None) -> Path:
	"""
	Save chunk bytes to backups/<backup_id>/chunks/<chunk_name>.bin
	Returns the Path to the saved file.
	"""
	backup_dir = ensure_backup_dirs(backup_id, backups_root)
	chunks_dir = backup_dir / "chunks"
	filename = chunks_dir / f"{chunk_name}.bin"
	# If file exists (dedup), skip rewrite
	if not filename.exists():
		with filename.open("wb") as fh:
			fh.write(chunk_bytes)
	return filename

def read_chunk(backup_id: str, chunk_name: str, backups_root: Optional[Path] = None) -> bytes:
	backup_dir = (backups_root or DEFAULT_BACKUPS_ROOT) / backup_id
	filename = backup_dir / "chunks" / f"{chunk_name}.bin"
	if not filename.exists():
		raise FileNotFoundError(f"Chunk not found: {filename}")
	return filename.read_bytes()

def write_metadata(backup_id: str, metadata: dict, backups_root: Optional[Path] = None) -> Path:
	backup_dir = ensure_backup_dirs(backup_id, backups_root)
	meta_path = backup_dir / "metadata.json"
	with meta_path.open("w", encoding="utf-8") as fh:
		json.dump(metadata, fh, indent=2)
	return meta_path

def read_metadata(backup_id: str, backups_root: Optional[Path] = None) -> dict:
	backup_dir = (backups_root or DEFAULT_BACKUPS_ROOT) / backup_id
	meta_path = backup_dir / "metadata.json"
	if not meta_path.exists():
		raise FileNotFoundError(f"Metadata not found for backup_id {backup_id}")
	return json.loads(meta_path.read_text(encoding="utf-8"))
