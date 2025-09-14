import sys, os
from pathlib import Path
sys.path.append(str(Path(__file__).resolve().parents[1]))
from backup.create import create_backup
from backup.restore import restore_backup


def test_dedup_reuses_ciphertext(tmp_path):
	data = b'A'*50000
	f1 = tmp_path / 'one.bin'
	f2 = tmp_path / 'two.bin'
	f1.write_bytes(data)
	f2.write_bytes(data)
	res = create_backup([str(f1), str(f2)], backup_id='dup1', chunk_size=8192, dedup=True, confirm_dedup=True, parallel_workers=1)
	# count unique chunk files stored
	chunk_dir = Path('backups')/'dup1'/'chunks'
	all_chunks = sorted(p.name for p in chunk_dir.glob('*.enc'))
	assert len(all_chunks) < 2 * (len(data)//8192 + 1)  # stored chunks fewer than naive double
	# restore to verify integrity
	out_dir = tmp_path / 'out'
	out_dir.mkdir()
	restore_backup('dup1', dest_dir=str(out_dir))
	assert (out_dir/'one.bin').read_bytes() == data
	assert (out_dir/'two.bin').read_bytes() == data
