import secrets
import json
from typing import Any, Tuple, Dict

from argon2.low_level import hash_secret_raw, Type
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .utils import json_dumps_sorted

def derive_key(master_password: str, salt: bytes, params: Dict[str, Any]) -> bytes:
    return hash_secret_raw(
        secret=master_password.encode("utf-8"),
        salt=salt,
        time_cost=int(params["time_cost"]),
        memory_cost=int(params["memory_cost_kib"]),
        parallelism=int(params["parallelism"]),
        hash_len=int(params["hash_len"]),
        type=Type.ID,   
    )

def encrypt_blob(key: bytes, plaintext: bytes, aad: bytes) -> Tuple[bytes, bytes]:
    aesgcm = AESGCM(key)
    nonce = secrets.token_bytes(12)
    ciphertext = aesgcm.encrypt(nonce, plaintext, aad)
    return nonce, ciphertext

def decrypt_blob(key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes) -> bytes:
    aesgcm = AESGCM(key)
    return aesgcm.decrypt(nonce, ciphertext, aad)

def make_aad(version: int, kdf: str, kdf_params: Dict[str, Any]) -> bytes:
    return json_dumps_sorted({"version": version, "kdf": kdf, "kdfParams": kdf_params})