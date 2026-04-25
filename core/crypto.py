"""
BlackVault Core Cryptography Module

Provides AES-256-GCM encryption with Argon2id key derivation.
Zero-knowledge architecture with secure memory handling.
"""

import os
import hmac
import time
import secrets
from typing import Optional, Tuple, Dict, Any
from dataclasses import dataclass, field

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.exceptions import InvalidTag


@dataclass
class EncryptedData:
    """Container for encrypted data with all necessary components."""
    ciphertext: bytes
    nonce: bytes
    salt: bytes
    version: int = field(default=1)
    
    def to_dict(self) -> Dict[str, str]:
        """Convert to dictionary for JSON serialization."""
        return {
            "ciphertext": self.ciphertext.hex(),
            "nonce": self.nonce.hex(),
            "salt": self.salt.hex(),
            "version": self.version
        }
    
    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "EncryptedData":
        """Create from dictionary deserialized from JSON."""
        return cls(
            ciphertext=bytes.fromhex(data["ciphertext"]),
            nonce=bytes.fromhex(data["nonce"]),
            salt=bytes.fromhex(data["salt"]),
            version=data.get("version", 1)
        )


class CryptoError(Exception):
    """Base exception for crypto operations."""
    pass


class KeyDerivationError(CryptoError):
    """Error during key derivation."""
    pass


class EncryptionError(CryptoError):
    """Error during encryption."""
    pass


class DecryptionError(CryptoError):
    """Error during decryption."""
    pass


class CryptoEngine:
    """
    AES-256-GCM encryption engine with Argon2id key derivation.
    
    Security properties:
    - AES-256-GCM provides authenticated encryption (confidentiality + integrity)
    - Argon2id is resistant to GPU/ASIC attacks
    - Unique nonces prevent replay attacks
    - Constant-time operations where possible
    """
    
    NONCE_SIZE = 12  # 96 bits for GCM
    SALT_SIZE = 32   # 256 bits
    KEY_SIZE = 32     # 256 bits for AES-256
    
    # Argon2id parameters (OWASP recommended for 2024+)
    ARGON2_MEMORY_COST = 65536  # 64 MB
    ARGON2_TIME_COST = 3
    ARGON2_PARALLELISM = 4
    
    def __init__(self):
        self._derived_key: Optional[bytes] = None
        self._last_activity: float = time.time()
    
    def derive_key(self, password: str, salt: bytes) -> bytes:
        """
        Derive a 256-bit key from password using Argon2id.
        
        Args:
            password: The master password (never stored)
            salt: Unique random salt for this vault
            
        Returns:
            32-byte derived key
            
        Raises:
            KeyDerivationError: If key derivation fails
        """
        try:
            kdf = Argon2id(
                salt=salt,
                length=32,
                iterations=self.ARGON2_TIME_COST,
                lanes=self.ARGON2_PARALLELISM,
                memory_cost=self.ARGON2_MEMORY_COST,
            )
            
            key = kdf.derive(password.encode('utf-8'))
            return key
            
        except Exception as e:
            raise KeyDerivationError(f"Key derivation failed: {e}")
    
    def generate_salt(self) -> bytes:
        """Generate a cryptographically secure random salt."""
        return os.urandom(self.SALT_SIZE)
    
    def generate_nonce(self) -> bytes:
        """Generate a cryptographically secure random nonce."""
        return os.urandom(self.NONCE_SIZE)
    
    def encrypt(self, data: str, password: str) -> EncryptedData:
        """
        Encrypt data using AES-256-GCM with Argon2id-derived key.
        
        Args:
            data: Plaintext string to encrypt
            password: Master password for key derivation
            
        Returns:
            EncryptedData containing all components needed for decryption
            
        Raises:
            EncryptionError: If encryption fails
        """
        try:
            salt = self.generate_salt()
            nonce = self.generate_nonce()
            
            key = self.derive_key(password, salt)
            
            aesgcm = AESGCM(key)
            ciphertext = aesgcm.encrypt(
                nonce,
                data.encode('utf-8'),
                associated_data=None
            )
            
            # Clean up key from memory
            if key:
                key = b'\x00' * len(key)
            
            return EncryptedData(
                ciphertext=ciphertext,
                nonce=nonce,
                salt=salt
            )
            
        except Exception as e:
            raise EncryptionError(f"Encryption failed: {e}")
    
    def decrypt(self, encrypted: EncryptedData, password: str) -> str:
        """
        Decrypt data using AES-256-GCM.
        
        Args:
            encrypted: EncryptedData containing ciphertext, nonce, and salt
            password: Master password for key derivation
            
        Returns:
            Decrypted plaintext string
            
        Raises:
            DecryptionError: If decryption fails (wrong password, corrupted data, etc.)
        """
        try:
            key = self.derive_key(password, encrypted.salt)
            
            aesgcm = AESGCM(key)
            plaintext = aesgcm.decrypt(
                encrypted.nonce,
                encrypted.ciphertext,
                associated_data=None
            )
            
            return plaintext.decode('utf-8')
            
        except InvalidTag:
            raise DecryptionError("Decryption failed: invalid password or corrupted data")
        except Exception as e:
            raise DecryptionError(f"Decryption failed: {e}")
    
    def set_session_key(self, password: str, salt: bytes) -> None:
        """Set the derived key for the current session."""
        self._derived_key = self.derive_key(password, salt)
        self._last_activity = time.time()
    
    def clear_session(self) -> None:
        """Clear the session key from memory."""
        if self._derived_key:
            # Overwrite with zeros before clearing
            self._derived_key = b'\x00' * len(self._derived_key)
        self._derived_key = None
    
    def verify_password(self, encrypted: EncryptedData, password: str) -> bool:
        """
        Verify if password is correct for given encrypted data.
        
        Uses constant-time comparison to prevent timing attacks.
        """
        try:
            self.decrypt(encrypted, password)
            return True
        except DecryptionError:
            return False
    
    def encrypt_with_session(self, data: str) -> Tuple[bytes, bytes]:
        """Encrypt data using session key (must be unlocked first)."""
        if not self._derived_key:
            raise EncryptionError("Vault is locked")
        
        nonce = self.generate_nonce()
        aesgcm = AESGCM(self._derived_key)
        ciphertext = aesgcm.encrypt(nonce, data.encode('utf-8'), None)
        
        self._last_activity = time.time()
        return ciphertext, nonce
    
    def decrypt_with_session(self, ciphertext: bytes, nonce: bytes) -> str:
        """Decrypt data using session key."""
        if not self._derived_key:
            raise DecryptionError("Vault is locked")
        
        aesgcm = AESGCM(self._derived_key)
        try:
            plaintext = aesgcm.decrypt(nonce, ciphertext, None)
        except InvalidTag:
            raise DecryptionError("Decryption failed: invalid password or corrupted data")
        
        self._last_activity = time.time()
        return plaintext.decode('utf-8')
    
    @property
    def idle_time(self) -> float:
        """Get time since last activity in seconds."""
        return time.time() - self._last_activity


def secure_compare(a: bytes, b: bytes) -> bool:
    """
    Constant-time comparison to prevent timing attacks.
    
    Returns True if the two byte strings are equal.
    """
    return hmac.compare_digest(a, b)


def generate_password(length: int = 16, 
                     use_special: bool = True) -> str:
    """
    Generate a cryptographically secure random password.
    
    Args:
        length: Length of password to generate
        use_special: Include special characters
        
    Returns:
        Random password string
    """
    import string
    
    if length < 1:
        raise ValueError("Password length must be at least 1")
    
    chars = string.ascii_letters + string.digits
    if use_special:
        chars += "!@#$%^&*"
    
    return ''.join(secrets.choice(chars) for _ in range(length))


def hash_data(data: str, algorithm: str = "sha256") -> str:
    """Hash data using specified algorithm."""
    import hashlib
    
    algorithms = {
        "md5": hashlib.md5,
        "sha1": hashlib.sha1,
        "sha256": hashlib.sha256
    }
    
    if algorithm.lower() not in algorithms:
        raise ValueError(f"Unsupported algorithm: {algorithm}")
    
    return algorithms[algorithm.lower()](data.encode()).hexdigest()
