"""
BlackVault Hash Cracker Module

Educational hash cracking utility for pentesting and security research.
Supports MD5, SHA1, SHA256 with wordlist and brute-force attacks.
"""

import os
import re
import string
import hashlib
import itertools
import multiprocessing
import threading
import time
from typing import Optional, List, Dict, Any, Callable
from dataclasses import dataclass, field
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from abc import ABC, abstractmethod

from rich.progress import Progress, TaskID, BarColumn, TextColumn, TimeRemainingColumn, TimeElapsedColumn


@dataclass
class CrackResult:
    """Result of a hash crack attempt."""
    success: bool
    hash_value: str
    cracked_value: Optional[str] = None
    algorithm: Optional[str] = None
    duration: float = 0.0
    attempts: int = 0
    method: str = ""
    
    @property
    def found(self) -> bool:
        return self.success and self.cracked_value is not None


@dataclass
class CrackStats:
    """Statistics for a crack operation."""
    start_time: float
    end_time: Optional[float] = None
    attempts: int = 0
    hashes_per_second: float = 0.0
    eta_seconds: Optional[float] = None


class HashType:
    """Hash type detection and identification."""
    
    PATTERNS = {
        "md5": {
            "length": 32,
            "pattern": r"^[a-f0-9]{32}$",
            "name": "MD5"
        },
        "sha1": {
            "length": 40,
            "pattern": r"^[a-f0-9]{40}$",
            "name": "SHA-1"
        },
        "sha256": {
            "length": 64,
            "pattern": r"^[a-f0-9]{64}$",
            "name": "SHA-256"
        }
    }
    
    @classmethod
    def normalize(cls, algorithm: str) -> str:
        """Normalize and validate a supported hash algorithm name."""
        alg = algorithm.lower().replace("-", "").replace("_", "")
        if alg not in {"md5", "sha1", "sha256"}:
            raise ValueError(f"Unsupported algorithm: {algorithm}")
        return alg
    
    @classmethod
    def get_hash_func(cls, algorithm: str):
        """Return a hashlib constructor for a supported algorithm."""
        return getattr(hashlib, cls.normalize(algorithm))
    
    @classmethod
    def detect(cls, hash_value: str) -> Optional[str]:
        """Detect hash type from hash string."""
        hash_value = hash_value.lower().strip()
        
        for hash_type, info in cls.PATTERNS.items():
            if len(hash_value) == info["length"] and re.match(info["pattern"], hash_value):
                return hash_type
        
        return None
    
    @classmethod
    def hash(cls, data: str, algorithm: str) -> str:
        """Generate hash of data using specified algorithm."""
        return cls.get_hash_func(algorithm)(data.encode()).hexdigest()


class Charset:
    """Character set definitions for brute-force attacks."""
    
    LOWERCASE = string.ascii_lowercase
    UPPERCASE = string.ascii_uppercase
    DIGITS = string.digits
    SPECIAL = "!@#$%^&*"
    ALPHANUM = LOWERCASE + UPPERCASE + DIGITS
    ALL_PRINTABLE = string.printable
    
    PRESETS = {
        "lowercase": LOWERCASE,
        "uppercase": UPPERCASE,
        "digits": DIGITS,
        "alphanum": ALPHANUM,
        "alpha": LOWERCASE + UPPERCASE,
        "special": SPECIAL,
        "all": ALPHANUM + SPECIAL
    }
    
    @classmethod
    def get(cls, charset_name: str) -> str:
        """Get character set by name."""
        if charset_name in cls.PRESETS:
            return cls.PRESETS[charset_name]
        return charset_name


class BruteForceGenerator:
    """Generator for brute-force password combinations."""
    
    def __init__(self, charset: str, min_length: int, max_length: int):
        if not charset:
            raise ValueError("Charset must not be empty")
        if min_length < 1:
            raise ValueError("Minimum length must be at least 1")
        if max_length < min_length:
            raise ValueError("Maximum length must be greater than or equal to minimum length")
        self.charset = charset
        self.min_length = min_length
        self.max_length = max_length
    
    def generate(self):
        """Generate all combinations of passwords."""
        for length in range(self.min_length, self.max_length + 1):
            for combination in itertools.product(self.charset, repeat=length):
                yield ''.join(combination)
    
    def estimate(self) -> int:
        """Estimate total combinations."""
        total = 0
        charset_size = len(self.charset)
        for length in range(self.min_length, self.max_length + 1):
            total += charset_size ** length
        return total


class WordlistLoader:
    """Load and iterate wordlist files."""
    
    def __init__(self, path: str):
        self.path = Path(path)
        self._cached: Optional[List[str]] = None
    
    def load(self, cached: bool = True) -> List[str]:
        """Load wordlist into memory."""
        if cached and self._cached is not None:
            return self._cached
        
        if not self.path.exists():
            raise FileNotFoundError(f"Wordlist not found: {self.path}")
        
        with open(self.path, 'r', encoding='utf-8', errors='ignore') as f:
            words = [line.strip() for line in f if line.strip()]
        
        if cached:
            self._cached = words
        
        return words
    
    def iterate(self, cached: bool = True):
        """Iterate wordlist line by line (memory efficient)."""
        if not self.path.exists():
            raise FileNotFoundError(f"Wordlist not found: {self.path}")
        
        if cached and self._cached is not None:
            yield from self._cached
        else:
            with open(self.path, 'r', encoding='utf-8', errors='ignore') as f:
                for line in f:
                    stripped = line.strip()
                    if stripped:
                        yield stripped
    
    def count(self) -> int:
        """Count lines in wordlist."""
        if self._cached is not None:
            return len(self._cached)
        
        with open(self.path, 'r', encoding='utf-8', errors='ignore') as f:
            return sum(1 for line in f if line.strip())
    
    def clear_cache(self):
        """Clear cached wordlist."""
        self._cached = None


class HashCracker:
    """
    Multi-threaded hash cracking engine.
    
    Features:
    - Wordlist attack with custom wordlists
    - Brute-force attack with configurable charset/length
    - Automatic hash type detection
    - Progress bar with ETA
    - Benchmarking mode
    """
    
    def __init__(self, num_threads: Optional[int] = None):
        self.num_threads = num_threads or multiprocessing.cpu_count()
        self._stop_flag = threading.Event()
        self._current_stats: Optional[CrackStats] = None
        self.max_bruteforce_length = 8
    
    def stop(self) -> None:
        """Stop the current cracking operation."""
        self._stop_flag.set()
    
    def reset(self) -> None:
        """Reset stop flag for new operation."""
        self._stop_flag.clear()
    
    def crack_wordlist(self, 
                      hash_value: str,
                      wordlist_path: str,
                      algorithm: Optional[str] = None,
                      case_permutations: bool = False,
                      hash_upper: bool = False) -> CrackResult:
        """
        Crack hash using wordlist attack.
        
        Args:
            hash_value: The hash to crack
            wordlist_path: Path to wordlist file
            algorithm: Hash algorithm (auto-detect if None)
            case_permutations: Try case permutations of each word
            hash_upper: Hash is uppercase (some tools output this way)
            
        Returns:
            CrackResult with success status and cracked value
        """
        self.reset()
        start_time = time.time()
        
        # Normalize hash
        hash_value = hash_value.lower().strip()
        
        # Detect or validate algorithm
        if algorithm is None:
            algorithm = HashType.detect(hash_value)
            if algorithm is None:
                return CrackResult(
                    success=False,
                    hash_value=hash_value,
                    duration=time.time() - start_time,
                    method="wordlist"
                )
        
        # Load wordlist
        loader = WordlistLoader(wordlist_path)
        wordlist_size = loader.count()
        
        attempts = 0
        found = None
        hash_func = HashType.get_hash_func(algorithm)
        
        # For progress tracking
        def check_hash(candidate: str) -> Optional[str]:
            if hash_upper:
                to_hash = candidate.upper()
            else:
                to_hash = candidate
            
            candidate_hash = hash_func(to_hash.encode()).hexdigest()
            if candidate_hash == hash_value:
                return candidate
            
            if case_permutations:
                for perm in self._case_permutations(candidate):
                    if perm == to_hash:
                        continue
                    perm_hash = hash_func(perm.encode()).hexdigest()
                    if perm_hash == hash_value:
                        return perm
            
            return None
        
        # Process words with threading
        words_batch = []
        batch_size = 1000
        
        for word in loader.iterate(cached=True):
            if self._stop_flag.is_set():
                break
            
            words_batch.append(word)
            attempts += 1
            
            if len(words_batch) >= batch_size:
                found = self._process_batch(words_batch, check_hash)
                if found:
                    break
                words_batch = []
        
        # Process remaining
        if found is None and words_batch:
            found = self._process_batch(words_batch, check_hash)
        
        return CrackResult(
            success=found is not None,
            hash_value=hash_value,
            cracked_value=found,
            algorithm=algorithm,
            duration=time.time() - start_time,
            attempts=attempts,
            method="wordlist"
        )
    
    def crack_wordlist_with_progress(self,
                                    hash_value: str,
                                    wordlist_path: str,
                                    algorithm: Optional[str] = None,
                                    case_permutations: bool = False,
                                    progress_callback: Optional[Callable[[int, int], None]] = None) -> CrackResult:
        """Crack hash with progress callback."""
        self.reset()
        start_time = time.time()
        
        hash_value = hash_value.lower().strip()
        
        if algorithm is None:
            algorithm = HashType.detect(hash_value)
            if algorithm is None:
                return CrackResult(success=False, hash_value=hash_value, method="wordlist")
        
        loader = WordlistLoader(wordlist_path)
        wordlist_size = loader.count()
        hash_func = HashType.get_hash_func(algorithm)
        
        attempts = 0
        found = None
        
        for word in loader.iterate(cached=True):
            if self._stop_flag.is_set():
                break
            
            candidate_hash = hash_func(word.encode()).hexdigest()
            attempts += 1
            
            if candidate_hash == hash_value:
                found = word
                break
            
            if progress_callback:
                progress_callback(attempts, wordlist_size)
        
        return CrackResult(
            success=found is not None,
            hash_value=hash_value,
            cracked_value=found,
            algorithm=algorithm,
            duration=time.time() - start_time,
            attempts=attempts,
            method="wordlist"
        )
    
    def crack_bruteforce(self,
                        hash_value: str,
                        min_length: int = 4,
                        max_length: int = 8,
                        charset: str = "alphanum",
                        algorithm: Optional[str] = None) -> CrackResult:
        """
        Crack hash using brute-force attack.
        
        WARNING: This can be very slow for long passwords.
        """
        self.reset()
        start_time = time.time()
        
        hash_value = hash_value.lower().strip()
        
        if algorithm is None:
            algorithm = HashType.detect(hash_value)
            if algorithm is None:
                return CrackResult(success=False, hash_value=hash_value, method="bruteforce")
        else:
            algorithm = HashType.normalize(algorithm)
        
        if max_length > self.max_bruteforce_length:
            raise ValueError(
                f"Maximum brute-force length is {self.max_bruteforce_length}; got {max_length}"
            )
        
        charset_str = Charset.get(charset)
        generator = BruteForceGenerator(charset_str, min_length, max_length)
        
        hash_func = HashType.get_hash_func(algorithm)
        
        attempts = 0
        found = None
        
        for candidate in generator.generate():
            if self._stop_flag.is_set():
                break
            
            candidate_hash = hash_func(candidate.encode()).hexdigest()
            attempts += 1
            
            if candidate_hash == hash_value:
                found = candidate
                break
        
        return CrackResult(
            success=found is not None,
            hash_value=hash_value,
            cracked_value=found,
            algorithm=algorithm,
            duration=time.time() - start_time,
            attempts=attempts,
            method=f"bruteforce({charset})"
        )
    
    def crack_bruteforce_with_progress(self,
                                       hash_value: str,
                                       min_length: int = 4,
                                       max_length: int = 8,
                                       charset: str = "alphanum",
                                       algorithm: Optional[str] = None,
                                       progress: Optional[Progress] = None,
                                       task_id: Optional[TaskID] = None) -> CrackResult:
        """Crack with progress bar support."""
        self.reset()
        start_time = time.time()
        
        hash_value = hash_value.lower().strip()
        
        if algorithm is None:
            algorithm = HashType.detect(hash_value)
            if algorithm is None:
                return CrackResult(success=False, hash_value=hash_value, method="bruteforce")
        else:
            algorithm = HashType.normalize(algorithm)
        
        if max_length > self.max_bruteforce_length:
            raise ValueError(
                f"Maximum brute-force length is {self.max_bruteforce_length}; got {max_length}"
            )
        
        charset_str = Charset.get(charset)
        generator = BruteForceGenerator(charset_str, min_length, max_length)
        total = generator.estimate()
        
        hash_func = HashType.get_hash_func(algorithm)
        
        attempts = 0
        found = None
        
        for candidate in generator.generate():
            if self._stop_flag.is_set():
                break
            
            candidate_hash = hash_func(candidate.encode()).hexdigest()
            attempts += 1
            
            if progress and task_id is not None:
                progress.update(task_id, completed=attempts)
            
            if candidate_hash == hash_value:
                found = candidate
                break
        
        return CrackResult(
            success=found is not None,
            hash_value=hash_value,
            cracked_value=found,
            algorithm=algorithm,
            duration=time.time() - start_time,
            attempts=attempts,
            method=f"bruteforce({charset})"
        )
    
    def _process_batch(self, words: List[str], check_func: Callable) -> Optional[str]:
        """Process a batch of words in parallel."""
        with ThreadPoolExecutor(max_workers=self.num_threads) as executor:
            futures = {executor.submit(check_func, word): word for word in words}
            for future in as_completed(futures):
                if self._stop_flag.is_set():
                    break
                result = future.result()
                if result is not None:
                    self._stop_flag.set()
                    return result
        return None
    
    def _case_permutations(self, word: str) -> List[str]:
        """Generate case permutations of a word."""
        return [
            ''.join(part)
            for part in itertools.product(*[(c.lower(), c.upper()) for c in word])
        ]
    
    def benchmark(self, algorithm: str = "sha256", duration: float = 5.0) -> Dict[str, Any]:
        """
        Benchmark hash generation speed.
        
        Args:
            algorithm: Hash algorithm to benchmark
            duration: How long to run benchmark (seconds)
            
        Returns:
            Benchmark statistics
        """
        hash_func = HashType.get_hash_func(algorithm)
        
        test_data = b"benchmark_test_data_12345"
        start_time = time.time()
        iterations = 0
        
        while time.time() - start_time < duration:
            hash_func(test_data)
            iterations += 1
        
        elapsed = time.time() - start_time
        hps = iterations / elapsed
        
        return {
            "algorithm": algorithm,
            "duration_seconds": elapsed,
            "iterations": iterations,
            "hashes_per_second": int(hps),
            "time_per_hash_ms": (elapsed / iterations) * 1000
        }
    
    def benchmark_all(self, duration: float = 3.0) -> List[Dict[str, Any]]:
        """Benchmark all supported hash algorithms."""
        return [
            self.benchmark(alg, duration)
            for alg in ["md5", "sha1", "sha256"]
        ]


def create_sample_wordlist(path: Path) -> None:
    """Create a sample wordlist for testing."""
    common_passwords = [
        "password", "123456", "12345678", "qwerty", "abc123",
        "monkey", "1234567", "letmein", "trustno1", "dragon",
        "baseball", "iloveyou", "master", "sunshine", "ashley",
        "bailey", "passw0rd", "shadow", "123123", "654321",
        "superman", "qazwsx", "michael", "football", "password1",
        "password123", "welcome", "welcome1", "admin", "login",
        "hello", "charlie", "donald", "password1234", "test"
    ]
    
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, 'w') as f:
        f.write('\n'.join(common_passwords))
