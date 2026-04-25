"""
BlackVault Vault Module

Secure password manager with zero-knowledge architecture.
All data encrypted locally with AES-256-GCM.
"""

import json
import os
import uuid
import time
from datetime import datetime, timezone
from typing import Optional, List, Dict, Any
from dataclasses import dataclass, field, asdict
from pathlib import Path

from core.crypto import CryptoEngine, DecryptionError


@dataclass
class Credential:
    """A stored credential entry."""
    id: str
    site: str
    username: str
    password: str
    notes: str = ""
    created_at: str = ""
    updated_at: str = ""
    tags: List[str] = field(default_factory=list)
    favorite: bool = False
    
    def __post_init__(self):
        now = datetime.now(timezone.utc).isoformat()
        if not self.created_at:
            self.created_at = now
        if not self.updated_at:
            self.updated_at = now
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        return asdict(self)
    
    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Credential":
        """Create from dictionary."""
        return cls(**data)


@dataclass
class VaultMetadata:
    """Metadata stored unencrypted in vault header."""
    version: int = 1
    created_at: str = ""
    last_accessed: str = ""
    entries_count: int = 0
    name: str = "BlackVault"
    
    def __post_init__(self):
        now = datetime.now(timezone.utc).isoformat()
        if not self.created_at:
            self.created_at = now
        if not self.last_accessed:
            self.last_accessed = now
    
    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)
    
    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "VaultMetadata":
        return cls(**data)


@dataclass 
class VaultHeader:
    """Encrypted header containing vault metadata and salt."""
    metadata: VaultMetadata
    salt: bytes
    nonce: bytes
    ciphertext: bytes
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "metadata": self.metadata.to_dict(),
            "salt": self.salt.hex(),
            "nonce": self.nonce.hex(),
            "ciphertext": self.ciphertext.hex()
        }
    
    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "VaultHeader":
        return cls(
            metadata=VaultMetadata.from_dict(data["metadata"]),
            salt=bytes.fromhex(data["salt"]),
            nonce=bytes.fromhex(data["nonce"]),
            ciphertext=bytes.fromhex(data["ciphertext"])
        )


class VaultError(Exception):
    """Base exception for vault operations."""
    pass


class VaultLockedError(VaultError):
    """Vault is locked."""
    pass


class VaultNotFoundError(VaultError):
    """Vault file not found."""
    pass


class VaultExistsError(VaultError):
    """Vault already exists."""
    pass


class AuthenticationError(VaultError):
    """Authentication failed."""
    pass


class ClipboardManager:
    """Secure clipboard management with auto-clear."""
    
    def __init__(self, clear_timeout: int = 10):
        self.clear_timeout = clear_timeout
        self._timer: Optional[Any] = None
        self._copied_data: Optional[str] = None
    
    def copy(self, data: str) -> None:
        """Copy data to clipboard and schedule auto-clear."""
        try:
            import pyperclip
            pyperclip.copy(data)
            self._copied_data = data
            self._schedule_clear()
        except ImportError:
            # Avoid shell interpolation because clipboard data can contain metacharacters.
            import subprocess
            subprocess.run(['clip.exe'], input=data, text=True, check=True)
            self._copied_data = data
            self._schedule_clear()
    
    def _schedule_clear(self) -> None:
        """Schedule clipboard clearing after timeout."""
        if self._timer:
            try:
                self._timer.cancel()
            except Exception:
                pass
        
        import threading
        self._timer = threading.Timer(
            self.clear_timeout,
            self._clear_clipboard
        )
        self._timer.daemon = True
        self._timer.start()
    
    def _clear_clipboard(self) -> None:
        """Clear the clipboard."""
        try:
            import pyperclip
            pyperclip.copy("")
            self._copied_data = None
        except Exception:
            pass


class Vault:
    """
    Secure password vault with zero-knowledge design.
    
    Architecture:
    - Master password is never stored
    - Salt stored in vault header
    - All entries encrypted with derived key
    - Session automatically locks after inactivity
    """
    
    VAULT_FILE = "vault.bv"
    HEADER_KEY = "blackvault-header-v1"
    
    def __init__(self, 
                 vault_path: Optional[str] = None,
                 auto_lock_timeout: int = 300,
                 clipboard_clear: int = 10):
        
        self.vault_path = Path(vault_path) if vault_path else self._get_default_path()
        self.crypto = CryptoEngine()
        self.clipboard = ClipboardManager(clear_timeout=clipboard_clear)
        self.auto_lock_timeout = auto_lock_timeout
        self._is_unlocked = False
        self._entries: List[Credential] = []
        self._header: Optional[VaultHeader] = None
        self._session_start: Optional[float] = None
    
    @staticmethod
    def _get_default_path() -> Path:
        """Get default vault path in user's data directory."""
        base = Path.home() / ".blackvault"
        base.mkdir(exist_ok=True)
        try:
            os.chmod(base, 0o700)
        except OSError:
            pass
        return base / Vault.VAULT_FILE
    
    def exists(self) -> bool:
        """Check if vault file exists."""
        return self.vault_path.exists()
    
    def init(self, master_password: str) -> None:
        """
        Initialize a new vault with master password.
        
        Args:
            master_password: The master password for this vault
            
        Raises:
            VaultExistsError: If vault already exists
        """
        if self.exists():
            raise VaultExistsError(f"Vault already exists at {self.vault_path}")
        
        # Generate a single vault salt and use it for every key derivation.
        salt = self.crypto.generate_salt()
        self.crypto.set_session_key(master_password, salt)
        ciphertext, nonce = self.crypto.encrypt_with_session("[]")
        
        # Create metadata
        metadata = VaultMetadata(name="BlackVault")
        
        # Create header
        header = VaultHeader(
            metadata=metadata,
            salt=salt,
            nonce=nonce,
            ciphertext=ciphertext
        )
        
        # Write vault file
        self._write_vault(header)
        self._header = header  # Store header for later use
        
        # Set session key
        self.crypto.set_session_key(master_password, salt)
        self._is_unlocked = True
        self._entries = []
        self._session_start = time.time()
    
    def unlock(self, master_password: str) -> bool:
        """
        Unlock an existing vault.
        
        Args:
            master_password: The master password
            
        Returns:
            True if unlock successful
            
        Raises:
            VaultNotFoundError: If vault doesn't exist
            AuthenticationError: If password is incorrect
        """
        if not self.exists():
            raise VaultNotFoundError(f"No vault found at {self.vault_path}")
        
        # Read vault header
        header = self._read_header()
        
        # Try to decrypt with password
        try:
            self.crypto.set_session_key(master_password, header.salt)
            decrypted = self.crypto.decrypt_with_session(header.ciphertext, header.nonce)
            
            # Success - set up session
            self.crypto.set_session_key(master_password, header.salt)
            self._entries = [
                Credential.from_dict(entry)
                for entry in json.loads(decrypted)
            ]
            self._header = header
            self._is_unlocked = True
            self._session_start = time.time()
            
            # Update last accessed
            self._update_access_time()
            
            return True
            
        except DecryptionError:
            raise AuthenticationError("Invalid master password")
    
    def lock(self) -> None:
        """Lock the vault and clear sensitive data from memory."""
        self.crypto.clear_session()
        self._entries = []
        self._is_unlocked = False
        self._session_start = None
        self._header = None
    
    def is_unlocked(self) -> bool:
        """Check if vault is currently unlocked."""
        if self._is_unlocked and self._session_start:
            elapsed = time.time() - self._session_start
            if elapsed > self.auto_lock_timeout:
                self.lock()
                return False
        return self._is_unlocked
    
    def _check_locked(self) -> None:
        """Raise error if vault is locked."""
        if not self.is_unlocked():
            raise VaultLockedError("Vault is locked. Unlock with master password.")
    
    def add(self, 
            site: str, 
            username: str, 
            password: str,
            notes: str = "",
            tags: Optional[List[str]] = None,
            favorite: bool = False) -> Credential:
        """
        Add a new credential to the vault.
        
        Args:
            site: Website or service name
            username: Account username/email
            password: Account password
            notes: Optional notes
            tags: Optional list of tags
            favorite: Mark as favorite
            
        Returns:
            The created Credential object
        """
        self._check_locked()
        
        credential = Credential(
            id=str(uuid.uuid4()),
            site=site,
            username=username,
            password=password,
            notes=notes,
            tags=tags or [],
            favorite=favorite
        )
        
        self._entries.append(credential)
        self._save_entries()
        self._update_access_time()
        
        return credential
    
    def get(self, credential_id: str) -> Optional[Credential]:
        """Get a credential by ID."""
        self._check_locked()
        self._update_session_time()
        
        for entry in self._entries:
            if entry.id == credential_id:
                return entry
        return None
    
    def get_by_site(self, site: str) -> List[Credential]:
        """Get all credentials matching site."""
        self._check_locked()
        self._update_session_time()
        
        site_lower = site.lower()
        return [e for e in self._entries if site_lower in e.site.lower()]
    
    def list_all(self) -> List[Credential]:
        """List all credentials."""
        self._check_locked()
        self._update_session_time()
        
        return list(self._entries)
    
    def delete(self, credential_id: str) -> bool:
        """Delete a credential by ID."""
        self._check_locked()
        
        for i, entry in enumerate(self._entries):
            if entry.id == credential_id:
                del self._entries[i]
                self._save_entries()
                self._update_access_time()
                return True
        return False
    
    def update(self, credential_id: str, **kwargs) -> Optional[Credential]:
        """Update a credential's fields."""
        self._check_locked()
        
        for entry in self._entries:
            if entry.id == credential_id:
                for key, value in kwargs.items():
                    if hasattr(entry, key):
                        setattr(entry, key, value)
                entry.updated_at = datetime.now(timezone.utc).isoformat()
                self._save_entries()
                self._update_access_time()
                return entry
        return None
    
    def search(self, query: str) -> List[Credential]:
        """Search credentials by site, username, or tags."""
        self._check_locked()
        self._update_session_time()
        
        query_lower = query.lower()
        results = []
        
        for entry in self._entries:
            if (query_lower in entry.site.lower() or
                query_lower in entry.username.lower() or
                any(query_lower in tag.lower() for tag in entry.tags)):
                results.append(entry)
        
        return results
    
    def copy_password(self, credential_id: str) -> bool:
        """Copy password to clipboard."""
        credential = self.get(credential_id)
        if credential:
            self.clipboard.copy(credential.password)
            return True
        return False
    
    def _save_entries(self) -> None:
        """Encrypt and save entries to vault file."""
        if not self._header:
            return
        
        data = json.dumps([e.to_dict() for e in self._entries])
        
        ciphertext, nonce = self.crypto.encrypt_with_session(data)
        
        self._header.ciphertext = ciphertext
        self._header.nonce = nonce
        self._header.metadata.entries_count = len(self._entries)
        
        self._write_vault(self._header)
    
    def _update_access_time(self) -> None:
        """Update last accessed timestamp."""
        if self._header:
            self._header.metadata.last_accessed = datetime.now(timezone.utc).isoformat()
            self._write_vault(self._header)
    
    def _update_session_time(self) -> None:
        """Update session start time on activity."""
        self._session_start = time.time()
    
    def _read_header(self) -> VaultHeader:
        """Read and parse vault header."""
        if not self.vault_path.exists():
            raise VaultNotFoundError(f"No vault found at {self.vault_path}")
        
        with open(self.vault_path, 'r', encoding='utf-8') as f:
            data = json.load(f)
        
        if self.HEADER_KEY not in data:
            raise VaultError("Invalid vault format")
        
        return VaultHeader.from_dict(data[self.HEADER_KEY])
    
    def _write_vault(self, header: VaultHeader) -> None:
        """Write vault file with header."""
        self.vault_path.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.vault_path.parent, 0o700)
        except OSError:
            pass
        
        data = {
            self.HEADER_KEY: header.to_dict()
        }
        
        tmp_path = self.vault_path.with_name(f".{self.vault_path.name}.{uuid.uuid4().hex}.tmp")
        with open(tmp_path, 'w', encoding='utf-8') as f:
            json.dump(data, f, indent=2)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, self.vault_path)
        try:
            os.chmod(self.vault_path, 0o600)
        except OSError:
            pass
    
    def export(self, export_path: str) -> None:
        """Export encrypted vault to another location."""
        if self.exists():
            import shutil
            shutil.copy2(self.vault_path, export_path)
    
    def import_vault(self, import_path: str) -> None:
        """Import a vault from another location."""
        if not Path(import_path).exists():
            raise VaultNotFoundError(f"No vault found at {import_path}")
        
        import shutil
        shutil.copy2(import_path, self.vault_path)
    
    def get_stats(self) -> Dict[str, Any]:
        """Get vault statistics."""
        if not self.exists():
            return {}
        
        header = self._read_header()
        return {
            "name": header.metadata.name,
            "created": header.metadata.created_at,
            "last_accessed": header.metadata.last_accessed,
            "entries": header.metadata.entries_count,
            "path": str(self.vault_path)
        }
