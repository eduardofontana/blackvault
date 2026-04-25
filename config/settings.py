"""
BlackVault Settings Module

Configuration management for BlackVault.
"""

import json
import os
import uuid
from pathlib import Path
from typing import Optional, Dict, Any
from dataclasses import dataclass, asdict


@dataclass
class VaultSettings:
    """Settings for vault operations."""
    auto_lock_timeout: int = 300
    clipboard_clear_timeout: int = 10
    vault_path: Optional[str] = None
    max_failed_attempts: int = 3
    require_complex_password: bool = False
    min_password_length: int = 8


@dataclass
class CrackSettings:
    """Settings for hash cracking."""
    default_threads: int = 4
    default_wordlist: Optional[str] = None
    max_bruteforce_length: int = 8
    default_charset: str = "alphanum"
    progress_update_interval: float = 0.1


@dataclass
class AppSettings:
    """Main application settings."""
    vault: VaultSettings = None
    crack: CrackSettings = None
    logging_level: str = "INFO"
    use_colors: bool = True
    version: str = "1.0.0"
    
    def __post_init__(self):
        if self.vault is None:
            self.vault = VaultSettings()
        if self.crack is None:
            self.crack = CrackSettings()


class SettingsManager:
    """
    Manages BlackVault settings persistence and loading.
    """
    
    CONFIG_FILE = "settings.json"
    
    def __init__(self):
        self.config_dir = Path.home() / ".blackvault"
        self.config_dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.config_dir, 0o700)
        except OSError:
            pass
        self.config_path = self.config_dir / self.CONFIG_FILE
        self._settings: Optional[AppSettings] = None
    
    def load(self) -> AppSettings:
        """Load settings from disk."""
        if self._settings is not None:
            return self._settings
        
        if not self.config_path.exists():
            self._settings = AppSettings()
            self.save(self._settings)
            return self._settings
        
        try:
            with open(self.config_path, 'r', encoding='utf-8') as f:
                data = json.load(f)
            
            vault_data = data.get('vault', {})
            crack_data = data.get('crack', {})
            
            self._settings = AppSettings(
                vault=VaultSettings(**vault_data),
                crack=CrackSettings(**crack_data),
                logging_level=data.get('logging_level', 'INFO'),
                use_colors=data.get('use_colors', True),
                version=data.get('version', '1.0.0')
            )
            
        except Exception:
            self._settings = AppSettings()
        
        return self._settings
    
    def save(self, settings: AppSettings) -> None:
        """Save settings to disk."""
        data = {
            'vault': asdict(settings.vault),
            'crack': asdict(settings.crack),
            'logging_level': settings.logging_level,
            'use_colors': settings.use_colors,
            'version': settings.version
        }
        
        tmp_path = self.config_path.with_name(f".{self.config_path.name}.{uuid.uuid4().hex}.tmp")
        with open(tmp_path, 'w', encoding='utf-8') as f:
            json.dump(data, f, indent=2)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, self.config_path)
        try:
            os.chmod(self.config_path, 0o600)
        except OSError:
            pass
    
    def get(self) -> AppSettings:
        """Get current settings, loading if necessary."""
        if self._settings is None:
            return self.load()
        return self._settings
    
    def update(self, **kwargs) -> AppSettings:
        """Update settings."""
        settings = self.get()
        
        for key, value in kwargs.items():
            if hasattr(settings, key):
                setattr(settings, key, value)
            elif key == 'vault' and isinstance(value, dict):
                for k, v in value.items():
                    if hasattr(settings.vault, k):
                        setattr(settings.vault, k, v)
            elif key == 'crack' and isinstance(value, dict):
                for k, v in value.items():
                    if hasattr(settings.crack, k):
                        setattr(settings.crack, k, v)
        
        self.save(settings)
        return settings
    
    def reset(self) -> AppSettings:
        """Reset to default settings."""
        self._settings = AppSettings()
        self.save(self._settings)
        return self._settings


# Global settings instance
settings_manager = SettingsManager()


def get_settings() -> AppSettings:
    """Get application settings."""
    return settings_manager.get()


def update_settings(**kwargs) -> AppSettings:
    """Update application settings."""
    return settings_manager.update(**kwargs)
