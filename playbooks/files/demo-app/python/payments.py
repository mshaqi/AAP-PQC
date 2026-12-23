"""Payments signer - demo code for the AAP-PQC lab (classical crypto on purpose)."""
import os

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC


def signing_key():
    # Quantum-vulnerable: RSA-2048 (replace with ML-DSA-65 / ML-DSA-87)
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def sign_payment(key, payload: bytes) -> bytes:
    return key.sign(payload, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32), hashes.SHA256())


def session_key(peer_public_pem: bytes) -> bytes:
    # Quantum-vulnerable: ECDH P-256 (replace with ML-KEM-768 or a hybrid such as SecP256r1MLKEM768)
    mine = ec.generate_private_key(ec.SECP256R1())
    peer = serialization.load_pem_public_key(peer_public_pem)
    shared = mine.exchange(ec.ECDH(), peer)
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"payments").derive(shared)


def encrypt_record(key: bytes, record: bytes) -> bytes:
    # Quantum-safe enough: AES-256-GCM
    nonce = os.urandom(12)
    return nonce + AESGCM(key).encrypt(nonce, record, b"payments-v1")


def password_hash(password: bytes, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=600000)
    return kdf.derive(password)


if __name__ == "__main__":
    k = signing_key()
    print(len(sign_payment(k, b"pay 100 to vendor 42")))
