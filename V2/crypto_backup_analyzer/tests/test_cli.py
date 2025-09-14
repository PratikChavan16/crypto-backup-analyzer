import sys, subprocess, json, os
from pathlib import Path
sys.path.append(str(Path(__file__).resolve().parents[1]))

CLI = [sys.executable, str(Path(__file__).resolve().parents[1] / 'cli' / 'main.py')]


def test_cli_backup_list_restore(tmp_path):
	file_path = tmp_path / 'note.txt'
	data = b'hello cli world' * 10
	file_path.write_bytes(data)
	backup_id = 'cli1'
	# backup with passphrase and cdc chunker
	cmd = CLI + ['backup', '--id', backup_id, '--passphrase', 'pw', '--chunker', 'cdc', '--avg-chunk', '4096', str(file_path)]
	res = subprocess.run(cmd, capture_output=True, text=True)
	assert res.returncode == 0, res.stderr
	# list backups
	cmd = CLI + ['list']
	res2 = subprocess.run(cmd, capture_output=True, text=True)
	assert res2.returncode == 0
	assert backup_id in res2.stdout
	# restore
	out_dir = tmp_path / 'out'
	cmd = CLI + ['restore', backup_id, '--passphrase', 'pw', '--output', str(out_dir)]
	res3 = subprocess.run(cmd, capture_output=True, text=True)
	assert res3.returncode == 0, res3.stderr
	restored = (out_dir / 'note.txt').read_bytes()
	assert restored == data
