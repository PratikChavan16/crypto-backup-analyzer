import pytest
from crypto_analyzer_v2 import RSAKey, AESGCMWrapper, X25519DH

def test_rsa_hybrid_roundtrip():
    rsa = RSAKey(2048)
    msg = b"hello test"
    out = rsa.hybrid_encrypt(msg)
    assert 'wrapped_key_b64' in out
    dec = rsa.hybrid_decrypt(out['wrapped_key_b64'], out['nonce_b64'], out['ciphertext_b64'])
    assert dec.get('plaintext') == msg

def test_aes_roundtrip():
    aes = AESGCMWrapper(256)
    msg = b"hello aes"
    out = aes.encrypt(msg)
    dec = aes.decrypt(out['nonce_b64'], out['ciphertext_b64'])
    assert dec.get('plaintext') == msg

def test_x25519_shared():
    a = X25519DH(); b = X25519DH()
    sa = a.shared_with(b.public_b64())
    sb = b.shared_with(a.public_b64())
    assert sa.get('shared_b64') == sb.get('shared_b64')
