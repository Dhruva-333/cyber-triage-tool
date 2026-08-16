import hashlib

def calculate_hashes(file_data_or_path):
    """
    Computes MD5 and SHA-256 hashes for a given file path or byte buffer
    to ensure digital forensic chain-of-custody integrity.
    """
    md5_hash = hashlib.md5()
    sha256_hash = hashlib.sha256()

    if isinstance(file_data_or_path, (bytes, bytearray)):
        md5_hash.update(file_data_or_path)
        sha256_hash.update(file_data_or_path)
    elif isinstance(file_data_or_path, str):
        with open(file_data_or_path, "rb") as f:
            for chunk in iter(lambda: f.read(4096), b""):
                md5_hash.update(chunk)
                sha256_hash.update(chunk)
    else:
        # Streamlit UploadedFile object or similar file stream
        file_bytes = file_data_or_path.getvalue() if hasattr(file_data_or_path, "getvalue") else file_data_or_path.read()
        md5_hash.update(file_bytes)
        sha256_hash.update(file_bytes)

    return {
        "md5": md5_hash.hexdigest(),
        "sha256": sha256_hash.hexdigest()
    }
