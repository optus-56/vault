import json
import os
import secrets
from typing import Any, Dict

from .config import KDF_PARAMS, VAULT_VERSION
from .crypto import derive_key, decrypt_blob, encrypt_blob, make_aad
from .models import VaultData
from .utils import b64e, b64d, atomic_write, now_iso

class VaultError(Exception): 
    pass

def load_vault_file(path: str) -> Dict[str, Any]:
    if not os.path.exists(path):
        raise VaultError(f"Vault file not found: {path} . Run `init` first.")
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)
    
def save_vault_file(path: str, vault_obj: Dict[str, Any]) -> None:
    atomic_write(path, json.dumps(vault_obj, indent=2, sort_keys=True))

def decrypt_entries(vault_obj: Dict[str, Any], master_password: str) -> VaultData:
    if vault_obj.get("version") != VAULT_VERSION:
        raise VaultError("Unsupported vault version.")
    
    salt = b64d(vault_obj["salt_b64"])
    kdf_params = vault_obj["kdfParams"]
    key = derive_key(master_password, salt, kdf_params)

    nonce = b64d(vault_obj["nonce_b64"])
    ciphertext = b64d(vault_obj["ciphertext_b64"])

    aad = make_aad(vault_obj["version"], vault_obj["kdf"], kdf_params)

    try: 
        pt = decrypt_blob(key, nonce, ciphertext, aad)
    except Exception:
        raise VaultError("Failed to unlock vault (wrong password or file tampered).")
    
    obj = json.loads(pt.decode("utf-8"))
    if "entries" not in obj or not isinstance(obj["entries"], list):
        raise VaultError("Vault data corrupted (missing entries).")
    return VaultData(entries=obj["entries"])

def encrypt_entries(master_password: str, data: VaultData, salt: bytes, kdf_params: Dict[str, Any]) -> Dict[str, Any]:
    key = derive_key(master_password, salt, kdf_params)
    aad = make_aad(VAULT_VERSION, "argon2id", kdf_params)

    plaintext = json.dumps({"entries": data.entries}, ensure_ascii=False).encode("utf-8")
    nonce, ciphertext = encrypt_blob(key, plaintext, aad)

    return {
        "version": VAULT_VERSION,
        "kdf": "argon2id",
        "kdfParams": kdf_params,
        "salt_b64": b64e(salt),
        "nonce_b64": b64e(nonce),
        "ciphertext_b64": b64e(ciphertext),
        "updatedAt": now_iso(),
    }

def create_new_vault(master_password: str) -> Dict[str, Any]:
    salt = secrets.token_bytes(KDF_PARAMS["salt_len"])
    data = VaultData.empty()
    vault_obj = encrypt_entries(master_password, data, salt=salt, kdf_params=KDF_PARAMS.copy())
    vault_obj["createdAt"] = now_iso()
    return vault_obj

def write_data_back(path: str, master_password: str, vault_obj: Dict[str, Any], data: VaultData) -> None:
    salt = b64d(vault_obj["salt_b64"])
    vault_obj2 = encrypt_entries(master_password, data, salt=salt, kdf_params=vault_obj["kdfParams"])
    vault_obj2["createdAt"] = vault_obj.get("createdAt", now_iso())
    save_vault_file(path, vault_obj2)