"""
BlackVault CLI Commands Module

Command handlers for vault and crack operations.
"""

import sys
import getpass
from typing import Optional, List, Any
from pathlib import Path

import click
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.syntax import Syntax
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TaskID
from rich.prompt import Prompt, Confirm

from core.vault import Vault, VaultError, VaultLockedError, AuthenticationError, Credential
from core.cracker import HashCracker, HashType, CrackResult
from core.utils import Colors, Banner, SafeLogger, format_duration, mask_string


console = Console()
logger = SafeLogger()


class VaultCommands:
    """Vault management commands."""
    
    def __init__(self):
        self.vault = Vault()
    
    def init(self, master_password: str) -> None:
        """Initialize a new vault."""
        try:
            if self.vault.exists():
                console.print(f"[red]Vault already exists at {self.vault.vault_path}.[/red]")
                console.print("[yellow]Export or remove it explicitly before creating a new one.[/yellow]")
                return
            
            self.vault.init(master_password)
            logger.vault_created(str(self.vault.vault_path))
            
            console.print(Panel(
                "[green]Vault initialized successfully![/green]\n"
                "[dim]Your vault has been created at:[/dim]\n"
                f"[cyan]{self.vault.vault_path}[/cyan]",
                title="[green]SUCCESS[/green]",
                border_style="green"
            ))
            
        except VaultError as e:
            console.print(f"[red]Error: {e}[/red]")
            sys.exit(1)
    
    def unlock(self, master_password: str, quiet: bool = False) -> bool:
        """Unlock the vault."""
        try:
            if not self.vault.exists():
                console.print("[red]No vault found. Run 'vault init' first.[/red]")
                return False
            
            self.vault.unlock(master_password)
            logger.vault_unlocked()
            if not quiet:
                console.print(Panel(
                    "[green]Vault unlocked successfully![/green]\n"
                    "[dim]This unlock applies only to the current command process.[/dim]",
                    title="[green]UNLOCKED[/green]",
                    border_style="green"
                ))
            return True
            
        except AuthenticationError as e:
            console.print(f"[red]Authentication failed: {e}[/red]")
            return False
        except VaultError as e:
            console.print(f"[red]Error: {e}[/red]")
            return False
    
    def lock(self) -> None:
        """Lock the vault."""
        if not self.vault.is_unlocked():
            console.print("[yellow]Vault is already locked.[/yellow]")
            return
        
        self.vault.lock()
        logger.vault_locked()
        
        console.print(Panel(
            "[yellow]Vault locked.[/yellow]\n[dim]Session ended.[/dim]",
            title="[yellow]LOCKED[/yellow]",
            border_style="yellow"
        ))
    
    def add_entry(self, site: str, username: str, password: str, 
                  notes: str = "", tags: Optional[List[str]] = None) -> None:
        """Add a credential entry."""
        try:
            credential = self.vault.add(
                site=site,
                username=username,
                password=password,
                notes=notes,
                tags=tags or []
            )
            
            logger.entry_added(site)
            
            console.print(Panel(
                f"[green]Credential added![/green]\n\n"
                f"[cyan]ID:[/cyan] {credential.id}\n"
                f"[cyan]Site:[/cyan] {site}\n"
                f"[cyan]Username:[/cyan] {username}",
                title="[green]ADDED[/green]",
                border_style="green"
            ))
            
        except VaultLockedError:
            console.print("[red]Vault is locked. Unlock first.[/red]")
        except VaultError as e:
            console.print(f"[red]Error: {e}[/red]")
    
    def get_entry(self, credential_id: str, copy_password: bool = False) -> None:
        """Get and display a credential."""
        try:
            credential = self.vault.get(credential_id)
            
            if not credential:
                console.print(f"[red]Credential not found: {credential_id}[/red]")
                return
            
            # Create table for display
            table = Table(title=f"Credential: {credential.site}", show_header=False)
            table.add_column("Field", style="cyan")
            table.add_column("Value", style="white")
            
            table.add_row("ID", credential.id)
            table.add_row("Site", credential.site)
            table.add_row("Username", credential.username)
            table.add_row("Password", mask_string(credential.password))
            
            if credential.notes:
                table.add_row("Notes", credential.notes)
            
            if credential.tags:
                table.add_row("Tags", ", ".join(credential.tags))
            
            table.add_row("Created", credential.created_at)
            table.add_row("Updated", credential.updated_at)
            
            console.print(table)
            
            if copy_password:
                self.vault.copy_password(credential_id)
                console.print("\n[green]Password copied to clipboard (auto-clears in 10s)[/green]")
            
        except VaultLockedError:
            console.print("[red]Vault is locked. Unlock first.[/red]")
    
    def list_entries(self, search: Optional[str] = None) -> None:
        """List all credentials."""
        try:
            if search:
                entries = self.vault.search(search)
                title = f"Search results for: {search}"
            else:
                entries = self.vault.list_all()
                title = "All Credentials"
            
            if not entries:
                console.print("[yellow]No credentials found.[/yellow]")
                return
            
            table = Table(title=title, show_header=True, header_style="bold cyan")
            table.add_column("Site", style="white")
            table.add_column("Username", style="white")
            table.add_column("Tags", style="dim")
            table.add_column("Updated", style="dim")
            
            for entry in entries:
                tags = ", ".join(entry.tags) if entry.tags else "-"
                table.add_row(
                    entry.site,
                    entry.username,
                    tags,
                    entry.updated_at[:10]
                )
            
            console.print(table)
            console.print(f"\n[dim]Total: {len(entries)} entries[/dim]")
            
        except VaultLockedError:
            console.print("[red]Vault is locked. Unlock first.[/red]")
    
    def delete_entry(self, credential_id: str) -> bool:
        """Delete a credential."""
        try:
            credential = self.vault.get(credential_id)
            if not credential:
                console.print(f"[red]Credential not found: {credential_id}[/red]")
                return False
            
            if not Confirm.ask(f"[red]Delete credential for '{credential.site}'?[/red]", default=False):
                console.print("[yellow]Cancelled.[/yellow]")
                return False
            
            self.vault.delete(credential_id)
            logger.entry_deleted(credential.site)
            
            console.print(Panel(
                f"[green]Deleted: {credential.site}[/green]",
                title="[green]DELETED[/green]",
                border_style="green"
            ))
            return True
            
        except VaultLockedError:
            console.print("[red]Vault is locked. Unlock first.[/red]")
            return False
    
    def show_stats(self) -> None:
        """Show vault statistics."""
        try:
            stats = self.vault.get_stats()
            
            if not stats:
                console.print("[yellow]No vault found.[/yellow]")
                return
            
            table = Table(title="Vault Statistics", show_header=False)
            table.add_column("Property", style="cyan")
            table.add_column("Value", style="white")
            
            for key, value in stats.items():
                table.add_row(key.replace("_", " ").title(), str(value))
            
            console.print(table)
            
        except VaultLockedError:
            console.print("[red]Vault is locked. Unlock first.[/red]")
    
    @property
    def is_unlocked(self) -> bool:
        return self.vault.is_unlocked()


class CrackCommands:
    """Hash cracking commands."""
    
    def __init__(self):
        self.cracker = HashCracker()
    
    def detect_hash(self, hash_value: str) -> None:
        """Detect hash type."""
        hash_type = HashType.detect(hash_value)
        
        if hash_type:
            info = HashType.PATTERNS[hash_type]
            console.print(Panel(
                f"[green]Detected:[/green] [cyan]{info['name']}[/cyan]\n"
                f"[dim]Length:[/dim] {info['length']} chars",
                title="[green]HASH DETECTED[/green]",
                border_style="green"
            ))
        else:
            console.print(Panel(
                "[yellow]Could not detect hash type.[/yellow]\n"
                "[dim]Supported: MD5, SHA1, SHA256[/dim]",
                title="[yellow]UNKNOWN[/yellow]",
                border_style="yellow"
            ))
    
    def crack_wordlist(self, hash_value: str, wordlist_path: str, 
                      algorithm: Optional[str] = None) -> None:
        """Crack hash using wordlist."""
        if not Path(wordlist_path).exists():
            console.print(f"[red]Wordlist not found: {wordlist_path}[/red]")
            return
        
        logger.crack_started(algorithm or "auto", "wordlist")
        
        console.print(f"\n[cyan]Target Hash:[/cyan] {hash_value}")
        console.print(f"[cyan]Wordlist:[/cyan] {wordlist_path}")
        if algorithm:
            console.print(f"[cyan]Algorithm:[/cyan] {algorithm}")
        console.print()
        
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
            console=console
        ) as progress:
            task = progress.add_task("[cyan]Cracking...", total=None)
            
            try:
                result = self.cracker.crack_wordlist_with_progress(
                    hash_value=hash_value,
                    wordlist_path=wordlist_path,
                    algorithm=algorithm,
                    progress_callback=lambda done, total: progress.update(
                        task, description=f"[cyan]Checked {done:,} words..."
                    )
                )
            except ValueError as e:
                console.print(f"[red]Error: {e}[/red]")
                return
        
        self._display_result(result)
    
    def crack_bruteforce(self, hash_value: str, min_length: int, 
                        max_length: int, charset: str,
                        algorithm: Optional[str] = None) -> None:
        """Crack hash using brute-force."""
        logger.crack_started("auto", f"bruteforce({charset})")
        
        console.print(f"\n[cyan]Target Hash:[/cyan] {hash_value}")
        console.print(f"[cyan]Charset:[/cyan] {charset}")
        console.print(f"[cyan]Length:[/cyan] {min_length}-{max_length}")
        console.print()
        
        console.print("[yellow]WARNING: Brute-force can be extremely slow![/yellow]\n")
        
        with console.status("[cyan]Cracking...[/cyan]") as status:
            try:
                result = self.cracker.crack_bruteforce(
                    hash_value=hash_value,
                    min_length=min_length,
                    max_length=max_length,
                    charset=charset,
                    algorithm=algorithm
                )
            except ValueError as e:
                console.print(f"[red]Error: {e}[/red]")
                return
        
        self._display_result(result)
    
    def benchmark(self, algorithm: Optional[str] = None) -> None:
        """Run benchmark."""
        if algorithm:
            console.print(f"[cyan]Benchmarking {algorithm}...[/cyan]")
            results = [self.cracker.benchmark(algorithm)]
        else:
            console.print("[cyan]Benchmarking all algorithms...[/cyan]")
            results = self.cracker.benchmark_all()
        
        table = Table(title="Benchmark Results")
        table.add_column("Algorithm", style="cyan")
        table.add_column("Hashes/sec", style="green")
        table.add_column("Time/hash", style="yellow")
        
        for result in results:
            table.add_row(
                result["algorithm"].upper(),
                f"{result['hashes_per_second']:,}",
                f"{result['time_per_hash_ms']:.4f}ms"
            )
        
        console.print(table)
    
    def _display_result(self, result: CrackResult) -> None:
        """Display crack result."""
        logger.crack_completed(result.success, result.duration, result.attempts)
        
        if result.success and result.cracked_value:
            console.print(Panel(
                f"[green]Hash cracked![/green]\n\n"
                f"[cyan]Plaintext:[/cyan] [bold]{result.cracked_value}[/bold]\n\n"
                f"[dim]Method:[/dim] {result.method}\n"
                f"[dim]Duration:[/dim] {format_duration(result.duration)}\n"
                f"[dim]Attempts:[/dim] {result.attempts:,}",
                title="[green]SUCCESS[/green]",
                border_style="green"
            ))
        else:
            console.print(Panel(
                "[red]Hash NOT cracked[/red]\n\n"
                f"[dim]Duration:[/dim] {format_duration(result.duration)}\n"
                f"[dim]Attempts:[/dim] {result.attempts:,}",
                title="[red]FAILED[/red]",
                border_style="red"
            ))

