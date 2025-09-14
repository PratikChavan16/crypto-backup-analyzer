# crypto/primitives.py
import os
import base64
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding, x25519
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

def b64e(data: bytes) -> str:
	return base64.b64encode(data).decode('utf-8')

def b64d(data: str) -> bytes:
	return base64.b64decode(data.encode('utf-8'))

class AESGCMWrapper:
	def __init__(self, key_size: int = 256):
		if key_size not in (128, 192, 256):
			raise ValueError("AES key size must be 128, 192, or 256 bits")
		self.key = AESGCM.generate_key(bit_length=key_size)
		self.aesgcm = AESGCM(self.key)
    
	def encrypt(self, plaintext: bytes) -> dict:
		nonce = os.urandom(12)
		ciphertext = self.aesgcm.encrypt(nonce, plaintext, None)
		return {
			"ciphertext": b64e(ciphertext),
			"nonce": b64e(nonce),
			"key": b64e(self.key)
		}

	def decrypt(self, ciphertext_b64: str, nonce_b64: str) -> bytes:
		ciphertext = b64d(ciphertext_b64)
		nonce = b64d(nonce_b64)
		return self.aesgcm.decrypt(nonce, ciphertext, None)

class RSAHybrid:
	def __init__(self, key_size: int = 2048):
		self.private_key = rsa.generate_private_key(
			public_exponent=65537,
			key_size=key_size
		)
		self.public_key = self.private_key.public_key()

	def wrap_key(self, key: bytes) -> str:
		wrapped = self.public_key.encrypt(
			key,
			padding.OAEP(
				mgf=padding.MGF1(algorithm=hashes.SHA256()),
				algorithm=hashes.SHA256(),
				label=None
			)
		)
		return b64e(wrapped)

	def unwrap_key(self, wrapped_key_b64: str) -> bytes:
		wrapped = b64d(wrapped_key_b64)
		return self.private_key.decrypt(
			wrapped,
			padding.OAEP(
				mgf=padding.MGF1(algorithm=hashes.SHA256()),
				algorithm=hashes.SHA256(),
				label=None
			)
		)

class X25519DH:
	def __init__(self):
		self.private_key = x25519.X25519PrivateKey.generate()
		self.public_key = self.private_key.public_key()

	def get_public_b64(self) -> str:
		return b64e(self.public_key.public_bytes(
			encoding=serialization.Encoding.Raw,
			format=serialization.PublicFormat.Raw
		))

	def compute_shared_key(self, peer_public_b64: str) -> bytes:
		peer_pub = x25519.X25519PublicKey.from_public_bytes(b64d(peer_public_b64))
		shared = self.private_key.exchange(peer_pub)
		# Derive 32-byte AES key from shared secret
		derived = HKDF(
			algorithm=hashes.SHA256(),
			length=32,
			salt=None,
			info=b"x25519-shared"
		).derive(shared)
		return derived
# Crypto primitives module
