import sys, json, base64, pathlib
sys.path.append(str(pathlib.Path('V2/crypto_backup_analyzer').resolve()))
from crypto.kdf import derive_master_key_from_passphrase, derive_per_chunk_key
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
meta = json.loads(open('backups/phA1/metadata.json','r').read())
wm = meta['wrapped_master_public']
salt = base64.b64decode(wm['salt_b64'])
dk, _, _ = derive_master_key_from_passphrase('pwd123', salt=salt, method=wm['kdf_meta']['method'])
aes_wrap = AESGCM(dk)
master_key = aes_wrap.decrypt(base64.b64decode(wm['nonce_b64']), base64.b64decode(wm['wrapped_key_b64']), None)
print('master_key_hex', master_key.hex())
header = base64.b64decode(meta['header_b64'])
mb = meta['meta_blob']
aes_meta = AESGCM(master_key)
metadata_plain = json.loads(aes_meta.decrypt(base64.b64decode(mb['meta_nonce_b64']), base64.b64decode(mb['meta_ciphertext_b64']), header).decode())
print('file list', [f['rel_path'] for f in metadata_plain['files']])
first_chunk = metadata_plain['files'][0]['chunks'][0]
print('first chunk record', first_chunk)
nonce = base64.b64decode(first_chunk['nonce_b64'])
chunk_path = pathlib.Path(f"backups/phA1/chunks/{first_chunk['chunk_name']}")
ct = chunk_path.read_bytes()
key = derive_per_chunk_key(master_key, metadata_plain['files'][0]['rel_path'], first_chunk['index'])
print('per_chunk_key_hex', key.hex())
pt = AESGCM(key).decrypt(nonce, ct, None)
print('plaintext_len', len(pt), 'head', pt[:32])
