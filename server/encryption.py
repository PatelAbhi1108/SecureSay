from cryptography.fernet import Fernet
import hmac
import hashlib
from config import FERNET_KEY, HMAC_SECRET


def get_fernet() -> Fernet:
    """
    Returns a Fernet instance.
    If FERNET_KEY is not set (None), generates one and prints it.
    Copy that key and reuse it for both server and client.
    """
    key = FERNET_KEY
    if not key:
        # Generate once for demo if not provided
        key = Fernet.generate_key().decode()
        print("\n[INFO] Generated FERNET_KEY (copy this and set on server + client):")
        print(key, "\n")
    if isinstance(key, str):
        key = key.encode()
    return Fernet(key)


def encrypt_sensitive(plaintext: str) -> str:
    """Encrypt sensitive text and return token string."""
    f = get_fernet()
    token = f.encrypt(plaintext.encode())
    return token.decode()


def decrypt_sensitive(token: str) -> str:
    """Decrypt previously encrypted token string."""
    f = get_fernet()
    plaintext_bytes = f.decrypt(token.encode())
    return plaintext_bytes.decode()


def compute_hmac(message_bytes: bytes) -> str:
    """
    Computes an HMAC-SHA256 over message_bytes using HMAC_SECRET.
    """
    secret = HMAC_SECRET.encode() if isinstance(HMAC_SECRET, str) else HMAC_SECRET
    h = hmac.new(secret, message_bytes, hashlib.sha256)
    return h.hexdigest()


def verify_hmac(message_bytes: bytes, signature_hex: str) -> bool:
    """Verify that provided HMAC matches the expected one."""
    expected = compute_hmac(message_bytes)
    return hmac.compare_digest(expected, signature_hex)
