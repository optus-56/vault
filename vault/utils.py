import base64
import json
import os
import tempfile
import secrets
import string

def b64e(b: bytes) -> str:
    return base64.b64encode(b).decode("utf-8")

def b64d(s: str) -> bytes:
    return base64.b64decode(s.encode("utf-8"))

def atomic_write(path: str, data: str) -> None:
    dir_name = os.path.dirname(os.path.abspath(path)) or "."
    with tempfile.NamedTemporaryFile("w", delete=False, dir=dir_name, encoding="utf-8") as tf:
        tf.write(data)
        tf.flush()
        os.fsync(tf.fileno())
        tmp_name = tf.name
    os.replace(tmp_name, path)

def json_dumps_sorted(obj) -> bytes:
    return json.dumps(obj, sort_keys=True).encode("utf-8")

def now_iso() -> str:
    import datetime
    return datetime.datetime.now().isoformat(timespec="seconds")

def generate_password(length: int = 20, symbols: bool = True) -> str:
    if length < 0:
        raise ValueError("Use length >= 8.")
    alphabet = string.ascii_letters + string.digits
    sym = "!@#$%^&*()-_=+[]{};:,.?/"
    if symbols:
        alphabet += sym

    parts = [
        secrets.choice(string.ascii_lowercase),
        secrets.choice(string.ascii_uppercase),
        secrets.choice(string.digits),
    ]

    if symbols:
        parts.append(secrets.choice(sym))

    while len(parts) < length:
        parts.append(secrets.choice(alphabet))
    
    secrets.SystemRandom().shuffle(parts)
    return "".join(parts)