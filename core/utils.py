"""
BlackVault Utilities Module

Common utilities for logging, formatting, and system operations.
"""

import os
import sys
import logging
from pathlib import Path
from typing import Optional, Any
from datetime import datetime


class Colors:
    """ANSI color codes for terminal output."""
    
    # Standard colors
    BLACK = "\033[30m"
    RED = "\033[31m"
    GREEN = "\033[32m"
    YELLOW = "\033[33m"
    BLUE = "\033[34m"
    MAGENTA = "\033[35m"
    CYAN = "\033[36m"
    WHITE = "\033[37m"
    
    # Bright colors
    BRIGHT_BLACK = "\033[90m"
    BRIGHT_RED = "\033[91m"
    BRIGHT_GREEN = "\033[92m"
    BRIGHT_YELLOW = "\033[93m"
    BRIGHT_BLUE = "\033[94m"
    BRIGHT_MAGENTA = "\033[95m"
    BRIGHT_CYAN = "\033[96m"
    BRIGHT_WHITE = "\033[97m"
    
    # Formatting
    RESET = "\033[0m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    UNDERLINE = "\033[4m"
    INVERTED = "\033[7m"
    
    # Background
    BG_BLACK = "\033[40m"
    BG_RED = "\033[41m"
    BG_GREEN = "\033[42m"
    BG_YELLOW = "\033[43m"
    BG_BLUE = "\033[44m"
    BG_MAGENTA = "\033[45m"
    BG_CYAN = "\033[46m"
    BG_WHITE = "\033[47m"
    
    # No colors (for Windows compatibility)
    _NO_COLORS = os.getenv("NO_COLOR", "").strip().lower()
    _FORCE_COLORS = os.getenv("FORCE_COLOR", "").strip().lower()
    
    @classmethod
    def is_enabled(cls) -> bool:
        """Check if colors should be enabled."""
        if cls._FORCE_COLORS:
            return True
        if cls._NO_COLORS:
            return False
        # On Windows, check if running in terminal
        if sys.platform == "win32":
            import colorama
            try:
                colorama.init()
            except Exception:
                return False
        return True


class ColorString:
    """String wrapper for colored output."""
    
    def __init__(self, text: str, color: Optional[str] = None, bold: bool = False):
        self.text = text
        self.color = color
        self.bold = bold
    
    def __str__(self) -> str:
        if not Colors.is_enabled():
            return self.text
        
        result = ""
        if self.color:
            result += self.color
        if self.bold:
            result += Colors.BOLD
        result += self.text
        result += Colors.RESET
        return result
    
    def __repr__(self) -> str:
        return f"ColorString({self.text!r}, color={self.color!r})"


def colorize(text: str, color: Optional[str] = None, bold: bool = False) -> str:
    """Colorize text for terminal output."""
    return str(ColorString(text, color, bold))


def cprint(text: str, color: Optional[str] = None, bold: bool = False, **kwargs) -> None:
    """Print colored text to terminal."""
    print(colorize(text, color, bold), **kwargs)


class Banner:
    """ASCII art banners."""
    
    @staticmethod
    def blackvault() -> str:
        """Main BLACKVAULT ASCII banner."""
        return """
   _|_|_|                                                    _  
   _|  _|      _|  _|_|    _|_|_|    _|_|_|      _|_|      _|_|  
   _|_|        _| _|    _|  _|  _|  _|  _|  _|  _|    _|  _|  _|  
   _|  _|      _| _|    _|  _|  _|  _|  _|  _|  _|    _|  _|  _|  
   _|  _|      _|  _|_|    _|_|    _|  _|  _|    _|_|   _|  _|    
        """
    
    @staticmethod
    def blackvault_v2() -> str:
        """Alternative style banner."""
        return """
    ============================================================
       B L A C K V A U L T
    ============================================================
        """
    
    @staticmethod
    def subtitle() -> str:
        return """
╔══════════════════════════════════════════════════════╗
║   E N C R Y P T  .  S T O R E  .  B R E A K           ║
╚══════════════════════════════════════════════════════╝
        """
    
    @staticmethod
    def tagline() -> str:
        """Additional tagline."""
        return "Zero-Knowledge Security Toolkit v1.0 | AES-256-GCM + Argon2id"


class SafeLogger:
    """
    Secure logger that never logs sensitive data.
    All sensitive operations are logged with sanitized info only.
    """
    
    def __init__(self, name: str = "blackvault", log_level: str = "INFO"):
        self.logger = logging.getLogger(name)
        self.logger.setLevel(getattr(logging, log_level.upper()))
        
        # Avoid duplicate handlers
        if not self.logger.handlers:
            handler = logging.StreamHandler()
            handler.setFormatter(logging.Formatter(
                '%(asctime)s [%(levelname)s] %(message)s',
                datefmt='%H:%M:%S'
            ))
            self.logger.addHandler(handler)
        
        # Log directory
        self.log_dir = Path.home() / ".blackvault" / "logs"
        self.log_dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.log_dir.parent, 0o700)
            os.chmod(self.log_dir, 0o700)
        except OSError:
            pass
        
        # File handler
        log_path = self.log_dir / f"blackvault_{datetime.now().strftime('%Y%m%d')}.log"
        file_handler = logging.FileHandler(
            log_path
        )
        try:
            os.chmod(log_path, 0o600)
        except OSError:
            pass
        file_handler.setFormatter(logging.Formatter(
            '%(asctime)s [%(levelname)s] %(message)s'
        ))
        self.logger.addHandler(file_handler)
    
    def info(self, message: str) -> None:
        """Log info message (never contains secrets)."""
        self.logger.info(message)
    
    def warning(self, message: str) -> None:
        """Log warning message."""
        self.logger.warning(message)
    
    def error(self, message: str) -> None:
        """Log error message."""
        self.logger.error(message)
    
    def debug(self, message: str) -> None:
        """Log debug message."""
        self.logger.debug(message)
    
    def vault_created(self, vault_path: str) -> None:
        """Log vault creation."""
        self.info(f"Vault created at: {vault_path}")
    
    def vault_unlocked(self) -> None:
        """Log vault unlock (no path for security)."""
        self.info("Vault unlocked successfully")
    
    def vault_locked(self) -> None:
        """Log vault lock."""
        self.info("Vault locked")
    
    def entry_added(self, site: str) -> None:
        """Log entry addition (sanitized)."""
        self.info(f"Credential added for: {site}")
    
    def entry_deleted(self, site: str) -> None:
        """Log entry deletion (sanitized)."""
        self.info(f"Credential deleted for: {site}")
    
    def crack_started(self, hash_type: str, method: str) -> None:
        """Log crack operation start."""
        self.info(f"Hash crack started: {hash_type} using {method}")
    
    def crack_completed(self, success: bool, duration: float, attempts: int) -> None:
        """Log crack operation completion."""
        status = "success" if success else "failed"
        self.info(f"Hash crack {status} - Duration: {duration:.2f}s, Attempts: {attempts:,}")
    
    def security_event(self, event: str) -> None:
        """Log security-related events."""
        self.warning(f"Security event: {event}")


def clear_screen() -> None:
    """Clear the terminal screen."""
    os.system('cls' if sys.platform == 'win32' else 'clear')


def get_terminal_size() -> tuple:
    """Get terminal width and height."""
    try:
        import shutil
        size = shutil.get_terminal_size()
        return size.columns, size.lines
    except Exception:
        return 80, 24


def format_bytes(num_bytes: int) -> str:
    """Format bytes into human readable format."""
    for unit in ['B', 'KB', 'MB', 'GB', 'TB']:
        if abs(num_bytes) < 1024.0:
            return f"{num_bytes:.1f} {unit}"
        num_bytes /= 1024.0
    return f"{num_bytes:.1f} PB"


def format_duration(seconds: float) -> str:
    """Format duration in human readable format."""
    if seconds < 1:
        return f"{seconds*1000:.0f}ms"
    elif seconds < 60:
        return f"{seconds:.2f}s"
    elif seconds < 3600:
        minutes = seconds / 60
        return f"{minutes:.1f}m"
    else:
        hours = seconds / 3600
        return f"{hours:.1f}h"


def format_number(num: int) -> str:
    """Format large numbers with commas."""
    return f"{num:,}"


def confirm_action(prompt: str, default: bool = False) -> bool:
    """Ask user to confirm an action."""
    suffix = " [Y/n]: " if default else " [y/N]: "
    response = input(prompt + suffix).lower().strip()
    
    if not response:
        return default
    return response in ('y', 'yes')


def sanitize_path(path: str) -> str:
    """Sanitize a file path for logging."""
    # Replace home directory with ~
    home = str(Path.home())
    if path.startswith(home):
        return "~" + path[len(home):]
    return path


def mask_string(s: str, visible_chars: int = 4) -> str:
    """Mask a string, showing only last few characters."""
    if len(s) <= visible_chars:
        return "*" * len(s)
    return "*" * (len(s) - visible_chars) + s[-visible_chars:]


def is_valid_charset(charset_name: str) -> bool:
    """Check if charset name is valid."""
    from core.cracker import Charset
    return charset_name in Charset.PRESETS or bool(charset_name)


def ensure_directory(path: Path) -> None:
    """Ensure directory exists."""
    path.mkdir(parents=True, exist_ok=True)
