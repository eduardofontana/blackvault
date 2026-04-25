"""
BlackVault Unit Tests

Tests for core cryptography, vault, and cracker modules.
"""

import os
import sys
import pytest
import tempfile
import json
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))


class TestCryptoModule:
    """Tests for the crypto module."""
    
    def test_encrypt_decrypt_roundtrip(self):
        """Test that encryption and decryption work correctly."""
        from core.crypto import CryptoEngine, EncryptedData
        
        engine = CryptoEngine()
        password = "test_password_123"
        plaintext = "Hello, BlackVault!"
        
        encrypted = engine.encrypt(plaintext, password)
        
        assert isinstance(encrypted, EncryptedData)
        assert encrypted.ciphertext is not None
        assert encrypted.nonce is not None
        assert encrypted.salt is not None
        
        decrypted = engine.decrypt(encrypted, password)
        assert decrypted == plaintext
    
    def test_wrong_password_fails(self):
        """Test that wrong password raises decryption error."""
        from core.crypto import CryptoEngine, DecryptionError
        
        engine = CryptoEngine()
        password = "correct_password"
        wrong_password = "wrong_password"
        plaintext = "Secret message"
        
        encrypted = engine.encrypt(plaintext, password)
        
        with pytest.raises(DecryptionError):
            engine.decrypt(encrypted, wrong_password)
    
    def test_different_passwords_produce_different_ciphertext(self):
        """Test that same plaintext with different passwords produces different ciphertext."""
        from core.crypto import CryptoEngine
        
        engine = CryptoEngine()
        password1 = "password1"
        password2 = "password2"
        plaintext = "Same message"
        
        encrypted1 = engine.encrypt(plaintext, password1)
        encrypted2 = engine.encrypt(plaintext, password2)
        
        assert encrypted1.ciphertext != encrypted2.ciphertext
        assert encrypted1.salt != encrypted2.salt
    
    def test_salt_generation(self):
        """Test that salt generation produces unique values."""
        from core.crypto import CryptoEngine
        
        engine = CryptoEngine()
        salt1 = engine.generate_salt()
        salt2 = engine.generate_salt()
        
        assert len(salt1) == 32
        assert salt1 != salt2
    
    def test_nonce_generation(self):
        """Test that nonce generation produces unique values."""
        from core.crypto import CryptoEngine
        
        engine = CryptoEngine()
        nonce1 = engine.generate_nonce()
        nonce2 = engine.generate_nonce()
        
        assert len(nonce1) == 12
        assert nonce1 != nonce2
    
    def test_encrypted_data_serialization(self):
        """Test EncryptedData serialization and deserialization."""
        from core.crypto import CryptoEngine, EncryptedData
        
        engine = CryptoEngine()
        password = "test_password"
        plaintext = "Test data"
        
        encrypted = engine.encrypt(plaintext, password)
        data_dict = encrypted.to_dict()
        
        assert "ciphertext" in data_dict
        assert "nonce" in data_dict
        assert "salt" in data_dict
        
        restored = EncryptedData.from_dict(data_dict)
        assert restored.ciphertext == encrypted.ciphertext
        assert restored.nonce == encrypted.nonce
        assert restored.salt == encrypted.salt
        
        decrypted = engine.decrypt(restored, password)
        assert decrypted == plaintext
    
    def test_empty_string_encryption(self):
        """Test encryption of empty string."""
        from core.crypto import CryptoEngine
        
        engine = CryptoEngine()
        password = "password"
        
        encrypted = engine.encrypt("", password)
        decrypted = engine.decrypt(encrypted, password)
        
        assert decrypted == ""
    
    def test_unicode_encryption(self):
        """Test encryption of unicode strings."""
        from core.crypto import CryptoEngine
        
        engine = CryptoEngine()
        password = "password"
        plaintext = "こんにちは世界 🌍 مرحبا"
        
        encrypted = engine.encrypt(plaintext, password)
        decrypted = engine.decrypt(encrypted, password)
        
        assert decrypted == plaintext
    
    def test_long_text_encryption(self):
        """Test encryption of long text."""
        from core.crypto import CryptoEngine
        
        engine = CryptoEngine()
        password = "password"
        plaintext = "A" * 100000
        
        encrypted = engine.encrypt(plaintext, password)
        decrypted = engine.decrypt(encrypted, password)
        
        assert decrypted == plaintext


class TestHashType:
    """Tests for hash type detection."""
    
    def test_detect_md5(self):
        """Test MD5 hash detection."""
        from core.cracker import HashType
        
        md5_hash = "5f4dcc3b5aa765d61d8327deb882cf99"
        assert HashType.detect(md5_hash) == "md5"
    
    def test_detect_sha1(self):
        """Test SHA1 hash detection."""
        from core.cracker import HashType
        
        sha1_hash = "5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8"
        assert HashType.detect(sha1_hash) == "sha1"
    
    def test_detect_sha256(self):
        """Test SHA256 hash detection."""
        from core.cracker import HashType
        
        sha256_hash = "5e884898da28047d649a3fb3d9a2e15e7f6b6f8e9a5f7a4b3c2d1e0f9a8b7c6d"
        assert HashType.detect(sha256_hash) == "sha256"
    
    def test_detect_unknown(self):
        """Test unknown hash detection."""
        from core.cracker import HashType
        
        unknown_hash = "notavalidhashformat"
        assert HashType.detect(unknown_hash) is None
    
    def test_detect_case_insensitive(self):
        """Test that detection is case insensitive."""
        from core.cracker import HashType
        
        md5_upper = "5F4DCC3B5AA765D61D8327DEB882CF99"
        assert HashType.detect(md5_upper) == "md5"
    
    def test_hash_function_md5(self):
        """Test MD5 hash generation."""
        from core.cracker import HashType
        
        result = HashType.hash("hello", "md5")
        assert result == "5d41402abc4b2a76b9719d911017c592"
    
    def test_hash_function_sha256(self):
        """Test SHA256 hash generation."""
        from core.cracker import HashType
        
        result = HashType.hash("hello", "sha256")
        assert result == "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"


class TestCharset:
    """Tests for charset definitions."""
    
    def test_charset_presets(self):
        """Test charset presets exist."""
        from core.cracker import Charset
        
        assert Charset.PRESETS["lowercase"] is not None
        assert Charset.PRESETS["uppercase"] is not None
        assert Charset.PRESETS["digits"] is not None
        assert Charset.PRESETS["alphanum"] is not None
    
    def test_charset_get(self):
        """Test charset retrieval."""
        from core.cracker import Charset
        
        charset = Charset.get("lowercase")
        assert charset == Charset.LOWERCASE


class TestBruteForceGenerator:
    """Tests for brute force generator."""
    
    def test_generator_basic(self):
        """Test basic generation."""
        from core.cracker import BruteForceGenerator
        
        gen = BruteForceGenerator("ab", 1, 2)
        results = list(gen.generate())
        
        assert "a" in results
        assert "b" in results
        assert "aa" in results
        assert "ab" in results
        assert "ba" in results
        assert "bb" in results
    
    def test_estimate(self):
        """Test estimation of combinations."""
        from core.cracker import BruteForceGenerator
        
        gen = BruteForceGenerator("ab", 1, 2)
        estimated = gen.estimate()
        
        assert estimated == 2 + 4


class TestWordlistLoader:
    """Tests for wordlist loader."""
    
    def test_load_wordlist(self):
        """Test wordlist loading."""
        from core.cracker import WordlistLoader
        import tempfile
        
        with tempfile.NamedTemporaryFile(mode='w', delete=False, suffix='.txt') as f:
            f.write("password\n")
            f.write("123456\n")
            f.write("qwerty\n")
            temp_path = f.name
        
        try:
            loader = WordlistLoader(temp_path)
            words = loader.load()
            
            assert len(words) == 3
            assert "password" in words
            assert "123456" in words
        finally:
            os.unlink(temp_path)
    
    def test_wordlist_not_found(self):
        """Test error on missing wordlist."""
        from core.cracker import WordlistLoader
        
        loader = WordlistLoader("/nonexistent/path/wordlist.txt")
        
        with pytest.raises(FileNotFoundError):
            loader.load()


class TestHashCracker:
    """Tests for hash cracker."""
    
    def test_wordlist_crack_success(self):
        """Test successful wordlist crack."""
        from core.cracker import HashCracker, HashType
        
        cracker = HashCracker(num_threads=2)
        
        password = "password"
        hash_value = HashType.hash(password, "md5")
        
        import tempfile
        with tempfile.NamedTemporaryFile(mode='w', delete=False, suffix='.txt') as f:
            f.write("password\n")
            f.write("123456\n")
            f.write("qwerty\n")
            temp_path = f.name
        
        try:
            result = cracker.crack_wordlist(hash_value, temp_path, "md5")
            
            assert result.success
            assert result.cracked_value == "password"
        finally:
            os.unlink(temp_path)
    
    def test_wordlist_crack_failure(self):
        """Test failed wordlist crack."""
        from core.cracker import HashCracker, HashType
        
        cracker = HashCracker(num_threads=2)
        
        password = "nonexistentpassword"
        hash_value = HashType.hash(password, "sha256")
        
        import tempfile
        with tempfile.NamedTemporaryFile(mode='w', delete=False, suffix='.txt') as f:
            f.write("password\n")
            f.write("123456\n")
            temp_path = f.name
        
        try:
            result = cracker.crack_wordlist(hash_value, temp_path, "sha256")
            
            assert not result.success
            assert result.cracked_value is None
        finally:
            os.unlink(temp_path)
    
    def test_benchmark(self):
        """Test benchmark functionality."""
        from core.cracker import HashCracker
        
        cracker = HashCracker()
        result = cracker.benchmark("md5", duration=0.5)
        
        assert "hashes_per_second" in result
        assert result["hashes_per_second"] > 0


class TestVaultModule:
    """Tests for vault module (basic tests without full vault operations)."""
    
    def test_vault_path_default(self):
        """Test default vault path."""
        from core.vault import Vault
        
        vault = Vault()
        assert vault.vault_path.name == "vault.bv"
    
    def test_credential_creation(self):
        """Test credential creation."""
        from core.vault import Credential
        
        cred = Credential(
            id="test-id",
            site="example.com",
            username="user@test.com",
            password="secret123"
        )
        
        assert cred.id == "test-id"
        assert cred.site == "example.com"
        assert cred.username == "user@test.com"
        assert cred.password == "secret123"
        assert cred.created_at is not None
    
    def test_credential_serialization(self):
        """Test credential to/from dict."""
        from core.vault import Credential
        
        cred = Credential(
            id="test-id",
            site="example.com",
            username="user@test.com",
            password="secret123"
        )
        
        data = cred.to_dict()
        assert data["site"] == "example.com"
        
        restored = Credential.from_dict(data)
        assert restored.site == cred.site


if __name__ == '__main__':
    pytest.main([__file__, '-v'])