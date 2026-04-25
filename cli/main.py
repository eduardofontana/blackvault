"""
BlackVault CLI Main Module

Main CLI entry point with all commands and options.
"""

import sys
import getpass
from typing import Optional, List

import click
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich import print as rprint

from cli.commands import VaultCommands, CrackCommands
from core.utils import Banner, Colors, SafeLogger, format_duration, format_bytes


console = Console()
logger = SafeLogger()


def _prompt_master_password(master_password: Optional[str]) -> str:
    """Return the provided master password or prompt securely."""
    return master_password or getpass.getpass("Enter master password: ")


def _unlock_for_command(cmd: VaultCommands, master_password: Optional[str]) -> bool:
    """Unlock vault for a single CLI command."""
    return cmd.unlock(_prompt_master_password(master_password), quiet=True)


def print_banner():
    """Print the BLACKVAULT ASCII banner with colors."""
    from rich.console import Console
    from rich.style import Style
    
    console_local = Console()
    
    # Print each banner with styles
    banner_text = Banner.blackvault()
    subtitle_text = Banner.subtitle()
    tagline_text = Banner.tagline()
    
    # Style definitions
    cyan_style = Style(color="cyan", bold=True)
    green_style = Style(color="green", bold=True)
    dim_style = Style(dim=True)
    
    console_local.print(banner_text, style=cyan_style)
    console_local.print(subtitle_text, style=green_style)
    console_local.print(tagline_text, style=dim_style)
    console_local.print()  # Blank line


@click.group(invoke_without_command=True)
@click.option('--version', is_flag=True, help='Show version information')
@click.pass_context
def main(ctx, version):
    """BLACKVAULT - Encrypt. Store. Break."""
    if version:
        show_version()
        return
    
    if ctx.invoked_subcommand is None:
        print_banner()
        console.print(Panel(
            "[cyan]Welcome to BLACKVAULT![/cyan]\n\n"
            "A secure password vault and hash cracking utility.\n\n"
            "[yellow]Quick Start:[/yellow]\n"
            "  [green]vault init[/green]     - Initialize a new vault\n"
            "  [green]vault unlock[/green]   - Unlock your vault\n"
            "  [green]crack detect[/green]   - Detect hash type\n\n"
            "Type [cyan]--help[/cyan] on any command for more info.",
            title="[cyan]BLACKVAULT[/cyan]",
            border_style="cyan"
        ))


def show_version():
    """Show version information."""
    console.print("[cyan]BLACKVAULT v1.0.0[/cyan]")
    console.print("[dim]A secure password vault and hash cracking utility[/dim]")
    console.print("[dim]Built with AES-256-GCM + Argon2id[/dim]")


# ============================================================================
# VAULT COMMANDS
# ============================================================================

@main.group(name='vault')
def vault():
    """Password vault management commands."""
    pass


@vault.command(name='init')
@click.option('--password', '-p', help='Master password (prompts if not provided)')
def vault_init(password):
    """Initialize a new password vault."""
    if not password:
        password = getpass.getpass("Enter master password: ")
        confirm = getpass.getpass("Confirm password: ")
        if password != confirm:
            console.print("[red]Passwords do not match![/red]")
            sys.exit(1)
    
    if len(password) < 8:
        console.print("[yellow]Warning: Master password should be at least 8 characters.[/yellow]")
    
    cmd = VaultCommands()
    cmd.init(password)


@vault.command(name='unlock')
@click.option('--password', '-p', help='Master password (prompts if not provided)')
def vault_unlock(password):
    """Unlock the password vault."""
    if not password:
        password = getpass.getpass("Enter master password: ")
    
    cmd = VaultCommands()
    if cmd.unlock(password):
        sys.exit(0)
    else:
        sys.exit(1)


@vault.command(name='lock')
def vault_lock():
    """Lock the password vault."""
    console.print("[yellow]No persistent CLI session is kept between commands.[/yellow]")


@vault.command(name='add')
@click.option('--site', '-s', required=True, help='Website or service name')
@click.option('--username', '-u', required=True, help='Username or email')
@click.option('--password', '-p', help='Password (prompts if not provided)')
@click.option('--master-password', '-m', help='Master password (prompts if not provided)')
@click.option('--notes', '-n', default='', help='Additional notes')
@click.option('--tags', '-t', multiple=True, help='Tags for organization')
def vault_add(site, username, password, master_password, notes, tags):
    """Add a new credential to the vault."""
    if not password:
        password = getpass.getpass("Enter password: ")
    
    cmd = VaultCommands()
    if not _unlock_for_command(cmd, master_password):
        sys.exit(1)
    
    cmd.add_entry(site, username, password, notes, list(tags))


@vault.command(name='get')
@click.argument('credential_id')
@click.option('--copy', '-c', is_flag=True, help='Copy password to clipboard')
@click.option('--master-password', '-m', help='Master password (prompts if not provided)')
def vault_get(credential_id, copy, master_password):
    """Get a credential by ID."""
    cmd = VaultCommands()
    if not _unlock_for_command(cmd, master_password):
        sys.exit(1)
    
    cmd.get_entry(credential_id, copy_password=copy)


@vault.command(name='list')
@click.option('--search', '-s', help='Search by site, username, or tags')
@click.option('--master-password', '-m', help='Master password (prompts if not provided)')
def vault_list(search, master_password):
    """List all credentials in the vault."""
    cmd = VaultCommands()
    if not _unlock_for_command(cmd, master_password):
        sys.exit(1)
    
    cmd.list_entries(search)


@vault.command(name='delete')
@click.argument('credential_id')
@click.option('--master-password', '-m', help='Master password (prompts if not provided)')
def vault_delete(credential_id, master_password):
    """Delete a credential by ID."""
    cmd = VaultCommands()
    if not _unlock_for_command(cmd, master_password):
        sys.exit(1)
    
    if cmd.delete_entry(credential_id):
        sys.exit(0)
    else:
        sys.exit(1)


@vault.command(name='stats')
@click.option('--master-password', '-m', help='Master password (prompts if not provided)')
def vault_stats(master_password):
    """Show vault statistics."""
    cmd = VaultCommands()
    if not _unlock_for_command(cmd, master_password):
        sys.exit(1)
    
    cmd.show_stats()


@vault.command(name='generate')
@click.option('--length', '-l', default=16, help='Password length')
@click.option('--special', is_flag=True, default=True, help='Include special characters')
def vault_generate(length, special):
    """Generate a secure random password."""
    import secrets
    import string
    
    chars = string.ascii_letters + string.digits
    if special:
        chars += "!@#$%^&*"
    
    password = ''.join(secrets.choice(chars) for _ in range(length))
    
    console.print(Panel(
        f"[bold cyan]{password}[/bold cyan]\n\n"
        f"[dim]Length: {length}[/dim]\n"
        f"[dim]Special chars: {'Yes' if special else 'No'}[/dim]",
        title="[green]Generated Password[/green]",
        border_style="green"
    ))


# ============================================================================
# CRACK COMMANDS
# ============================================================================

@main.group(name='crack')
def crack():
    """Hash cracking commands."""
    pass


@crack.command(name='detect')
@click.argument('hash_value')
def crack_detect(hash_value):
    """Detect hash type."""
    cmd = CrackCommands()
    cmd.detect_hash(hash_value)


@crack.command(name='wordlist')
@click.option('--hash', '-h', required=True, help='Hash to crack')
@click.option('--wordlist', '-w', required=True, help='Path to wordlist file')
@click.option('--algorithm', '-a', help='Hash algorithm (md5, sha1, sha256)')
def crack_wordlist(hash, wordlist, algorithm):
    """Crack hash using wordlist attack."""
    cmd = CrackCommands()
    cmd.crack_wordlist(hash, wordlist, algorithm)


@crack.command(name='brute')
@click.option('--hash', '-h', required=True, help='Hash to crack')
@click.option('--min', default=4, help='Minimum password length')
@click.option('--max', default=8, help='Maximum password length')
@click.option('--charset', default='alphanum', 
              help='Character set (lowercase, uppercase, alphanum, all)')
@click.option('--algorithm', '-a', help='Hash algorithm')
def crack_brute(hash, min, max, charset, algorithm):
    """Crack hash using brute-force attack."""
    cmd = CrackCommands()
    cmd.crack_bruteforce(hash, min, max, charset, algorithm)


@crack.command(name='benchmark')
@click.option('--algorithm', '-a', 
              type=click.Choice(['md5', 'sha1', 'sha256', 'all']),
              default='all', help='Algorithm to benchmark')
def crack_benchmark(algorithm):
    """Benchmark hash generation speed."""
    cmd = CrackCommands()
    if algorithm == 'all':
        cmd.benchmark()
    else:
        cmd.benchmark(algorithm)


@crack.command(name='hash')
@click.argument('text')
@click.option('--algorithm', '-a', 
              type=click.Choice(['md5', 'sha1', 'sha256']),
              default='sha256', help='Hash algorithm')
def crack_hash(text, algorithm):
    """Generate hash of a string."""
    from core.cracker import HashType
    
    hash_value = HashType.hash(text, algorithm)
    
    console.print(Panel(
        f"[cyan]{hash_value}[/cyan]\n\n"
        f"[dim]Algorithm:[/dim] {algorithm.upper()}\n"
        f"[dim]Input:[/dim] {text}",
        title="[green]Hash Generated[/green]",
        border_style="green"
    ))


# ============================================================================
# HELP COMMAND
# ============================================================================

@main.command(name='help-cmd')
def help_cmd():
    """Show detailed help for commands."""
    console.print(Panel(
        """
[cyan]VAULT COMMANDS:[/cyan]
  vault init      - Create a new encrypted vault
  vault unlock    - Unlock vault with master password
  vault lock      - Lock vault immediately
  vault add       - Add new credential
  vault get       - Retrieve credential
  vault list      - List all credentials
  vault delete    - Delete credential
  vault stats     - Show vault statistics
  vault generate  - Generate random password

[cyan]CRACK COMMANDS:[/cyan]
  crack detect    - Detect hash type
  crack wordlist  - Wordlist attack
  crack brute     - Brute-force attack
  crack benchmark - Benchmark algorithms
  crack hash      - Generate hash from text

[yellow]SECURITY:[/yellow]
  - Never share your master password
  - Use long, unique passwords
  - Enable clipboard auto-clear
  - Lock vault when away
        """,
        title="[cyan]Command Reference[/cyan]",
        border_style="cyan"
    ))


if __name__ == '__main__':
    main()
