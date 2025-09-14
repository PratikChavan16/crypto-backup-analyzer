from pathlib import Path
import shutil, sys
sys.path.append('V2/crypto_backup_analyzer')
from backup.create import create_backup

if Path('backups').exists(): shutil.rmtree('backups')

p = Path('basefile.bin')
p.write_bytes(b'BLOCK'*1024)
create_backup([str(p)], backup_id='incbase', chunk_size=1024, dedup=True, confirm_dedup=True, parallel_workers=1, passphrase='pw1')

p.write_bytes(b'BLOCK'*1024 + b'TAIL')
create_backup([str(p)], backup_id='inc1', chunk_size=1024, dedup=True, confirm_dedup=True, parallel_workers=1, passphrase='pw2', parent_backup_id='incbase', parent_passphrase='pw1')

print('Base chunks:')
for f in sorted((Path('backups')/'incbase'/'chunks').glob('*.bin')):
    print(f.name)
print('Inc chunks:')
for f in sorted((Path('backups')/'inc1'/'chunks').glob('*.bin')):
    print(f.name)
