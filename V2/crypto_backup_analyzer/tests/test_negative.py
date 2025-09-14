import sys, json
from pathlib import Path
sys.path.append(str(Path(__file__).resolve().parents[1]))
import pytest
from backup.create import create_backup
from backup.restore import restore_backup


def test_wrong_passphrase(tmp_path):
	f = tmp_path / 'secret.txt'
	f.write_bytes(b'secret-data')
	create_backup([str(f)], backup_id='neg1', passphrase='correct', chunk_size=32, parallel_workers=1)
	out_dir = tmp_path / 'out'
	out_dir.mkdir()
	with pytest.raises(Exception):
		restore_backup('neg1', dest_dir=str(out_dir), passphrase='wrong')


def test_tampered_metadata(tmp_path):
	f = tmp_path / 'doc.txt'
	f.write_bytes(b'document-body')
	create_backup([str(f)], backup_id='neg2', passphrase='pw', chunk_size=16, parallel_workers=1)
	meta_path = Path('backups')/'neg2'/'metadata.json'
	data = json.loads(meta_path.read_text())
	# Tamper inside encrypted blob: flip one char in base64 ciphertext string
	cipher_b64 = data['meta_blob']['meta_ciphertext_b64']
	# flip a character (ensure change)
	flipped = ('A' if cipher_b64[0] != 'A' else 'B') + cipher_b64[1:]
	data['meta_blob']['meta_ciphertext_b64'] = flipped
	meta_path.write_text(json.dumps(data))
	out_dir = tmp_path / 'out2'
	out_dir.mkdir()
	with pytest.raises(Exception):
		restore_backup('neg2', dest_dir=str(out_dir), passphrase='pw')
