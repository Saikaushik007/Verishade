import hashlib

def calculate_hashes(file_content: bytes) -> dict:
    md5 = hashlib.md5(file_content).hexdigest()
    sha256 = hashlib.sha256(file_content).hexdigest()
    return {
        "md5": md5,
        "sha256": sha256
    }
