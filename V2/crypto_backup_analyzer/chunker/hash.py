import hashlib
from typing import Union

def sha256_hex(data: Union[bytes, bytearray]) -> str:
	h = hashlib.sha256(); h.update(data); return h.hexdigest()

def sha256_b64(data: Union[bytes, bytearray]) -> str:
	import base64
	digest = hashlib.sha256(data).digest(); return base64.urlsafe_b64encode(digest).decode('ascii').rstrip("=")
