VENV?=venv
PY?=python

.PHONY: venv install test create-demo restore-demo clean

venv:
	$(PY) -m venv $(VENV)
	. $(VENV)/Scripts/activate && pip install --upgrade pip

install:
	. $(VENV)/Scripts/activate && pip install -r requirements.txt

test:
	. $(VENV)/Scripts/activate && pytest -q

create-demo:
	. $(VENV)/Scripts/activate && python -c "from backup.create import create_backup; print(create_backup(['sample.txt'], backup_id='demo01', chunk_size=64*1024, passphrase='demo'), flush=True)"

restore-demo:
	. $(VENV)/Scripts/activate && python -c "from backup.restore import restore_backup; print(restore_backup('demo01','restored', passphrase='demo'), flush=True)"

clean:
	rm -rf backups results plots restored
