import sys
from pathlib import Path
sys.path.append(str(Path(__file__).resolve().parents[1]))

from backup.create import create_backup
from backup.restore import restore_backup


def test_cdc_roundtrip_passphrase(tmp_path):
	data = b"ABCDEF" * 5000  # ~30KB repetitive to trigger CDC variability
	f = tmp_path / "big.txt"
	f.write_bytes(data)
	res = create_backup([str(f)], backup_id="cdc1", passphrase="pwd", chunker="cdc", avg_chunk_size=4096, parallel_workers=1)
	out_dir = tmp_path / "out"
	out_dir.mkdir()
	restore_backup("cdc1", dest_dir=str(out_dir), passphrase="pwd")
	assert (out_dir / "big.txt").read_bytes() == data


def test_cdc_roundtrip_no_passphrase(tmp_path):
	data = b"RANDOMDATA" * 8000  # ~80KB
	f = tmp_path / "raw.txt"
	f.write_bytes(data)
	res = create_backup([str(f)], backup_id="cdc2", chunker="cdc", avg_chunk_size=8192, parallel_workers=1)
	out_dir = tmp_path / "out2"
	out_dir.mkdir()
	restore_backup("cdc2", dest_dir=str(out_dir))
	assert (out_dir / "raw.txt").read_bytes() == data
