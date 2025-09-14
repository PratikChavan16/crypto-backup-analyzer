from typing import Iterator, Tuple
from pathlib import Path

def chunk_file(path: str, chunk_size: int = 64 * 1024) -> Iterator[Tuple[int, bytes, int]]:
	p = Path(path)
	if not p.exists() or not p.is_file():
		raise FileNotFoundError(f"File not found: {path}")
	index = 0
	with p.open("rb") as fh:
		# Handle empty files by yielding one empty chunk
		first_chunk = fh.read(chunk_size)
		if not first_chunk:
			yield 0, b'', 0
			return
		yield index, first_chunk, len(first_chunk)
		index += 1
		
		# Continue with remaining chunks
		while True:
			chunk = fh.read(chunk_size)
			if not chunk:
				break
			yield index, chunk, len(chunk)
			index += 1
