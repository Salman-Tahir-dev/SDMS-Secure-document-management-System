import os
import hashlib
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

class CryptoEngine:
    """
    Handles envelope encryption and integrity verification:
    - Cipher: AES-256-GCM (Authenticated Encryption with Associated Data - AEAD)
    - Integrity baseline: SHA-512 digest computed over raw plaintext
    - Envelope: 256-bit Document Encryption Key (DEK) encrypted under 256-bit Key-Encrypting Key (KEK)
    - Nonce/IV: 96-bit (12 bytes) cryptographically random IV per encryption operation
    """

    @staticmethod
    def generate_key() -> bytes:
        """Generates a secure 256-bit symmetric key using OS CSPRNG."""
        return AESGCM.generate_key(bit_length=256)

    @staticmethod
    def compute_sha512(data: bytes) -> str:
        """Calculates 128-hex-character SHA-512 digest of given bytes."""
        hasher = hashlib.sha512()
        hasher.update(data)
        return hasher.hexdigest()

    @staticmethod
    def encrypt_dek(dek: bytes, kek: bytes) -> str:
        """
        Encrypts a Document Encryption Key (DEK) using the Master Key-Encrypting Key (KEK).
        Uses AES-256-GCM. Returns hex string format: <12-byte IV hex>:<ciphertext+tag hex>.
        """
        aesgcm = AESGCM(kek)
        iv = os.urandom(12)  # 96-bit IV
        encrypted_dek = aesgcm.encrypt(iv, dek, None)
        return f"{iv.hex()}:{encrypted_dek.hex()}"

    @staticmethod
    def decrypt_dek(encrypted_dek_str: str, kek: bytes) -> bytes:
        """
        Decrypts an encrypted DEK string using the Master KEK.
        Raises ValueError if key tampering or corruption is detected by AES-GCM.
        """
        try:
            iv_hex, cipher_hex = encrypted_dek_str.split(":")
            iv = bytes.fromhex(iv_hex)
            ciphertext = bytes.fromhex(cipher_hex)
            aesgcm = AESGCM(kek)
            return aesgcm.decrypt(iv, ciphertext, None)
        except Exception as e:
            raise ValueError("DEK decryption failed. Cryptographic material is invalid or tampered.") from e

    @staticmethod
    def encrypt_file(plaintext_bytes: bytes, dek: bytes) -> dict:
        """
        Encrypts plaintext payload using AES-256-GCM with the document's DEK.
        Returns:
            - ciphertext (bytes): Raw encrypted bytes without tag
            - iv_hex (str): 12-byte IV in hex (24 chars)
            - auth_tag_hex (str): 16-byte GCM authentication tag in hex (32 chars)
            - plaintext_sha512 (str): Baseline SHA-512 hash of original plaintext
        """
        plaintext_sha512 = CryptoEngine.compute_sha512(plaintext_bytes)
        
        iv = os.urandom(12)  # 96-bit IV
        aesgcm = AESGCM(dek)
        # AESGCM.encrypt appends 16-byte tag to the end of ciphertext
        encrypted_data = aesgcm.encrypt(iv, plaintext_bytes, None)
        
        ciphertext = encrypted_data[:-16]
        auth_tag = encrypted_data[-16:]

        return {
            "ciphertext": ciphertext,
            "iv_hex": iv.hex(),
            "auth_tag_hex": auth_tag.hex(),
            "plaintext_sha512": plaintext_sha512
        }

    @staticmethod
    def decrypt_file(ciphertext_bytes: bytes, dek: bytes, iv_hex: str, auth_tag_hex: str, expected_sha512: str) -> bytes:
        """
        Decrypts ciphertext and rigorously verifies:
        1. Ciphertext authenticity via AES-256-GCM 16-byte auth tag.
        2. Plaintext end-to-end integrity via expected SHA-512 digest.
        
        Raises ValueError immediately if either check fails (tamper detection).
        """
        try:
            iv = bytes.fromhex(iv_hex)
            auth_tag = bytes.fromhex(auth_tag_hex)
            encrypted_data = ciphertext_bytes + auth_tag
            
            aesgcm = AESGCM(dek)
            decrypted_bytes = aesgcm.decrypt(iv, encrypted_data, None)
        except Exception as e:
            raise ValueError("Ciphertext integrity verification failed! File has been tampered with or corrupted on disk.") from e

        # Step 2: Plaintext integrity check
        calculated_sha512 = CryptoEngine.compute_sha512(decrypted_bytes)
        if calculated_sha512.lower() != expected_sha512.lower():
            raise ValueError(
                f"Plaintext SHA-512 mismatch! Expected: {expected_sha512}, Got: {calculated_sha512}. Document compromised!"
            )

        return decrypted_bytes

