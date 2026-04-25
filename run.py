"""
BlackVault - CLI Entry Point

Encrypt. Store. Break.
"""

import sys
import os
from pathlib import Path

# Add parent directory to path
SCRIPT_DIR = Path(__file__).parent.absolute()
sys.path.insert(0, str(SCRIPT_DIR))

# Initialize colorama for Windows
try:
    import colorama
    colorama.init(autoreset=True)
except ImportError:
    pass


def show_banner(style: str = "default"):
    """Display the BLACKVAULT ASCII banner."""
    from core.utils import Banner, Colors
    
    # Available banner styles
    styles = {
        "default": Banner.blackvault,
        "v2": Banner.blackvault_v2,
        "minimal": Banner.blackvault_minimal,
        "matrix": Banner.blackvault_matrix,
        "elite": Banner.blackvault_elite,
        "strike": Banner.blackvault_strike,
        "random": Banner.get_random,
    }
    
    get_banner = styles.get(style, styles["default"])
    banner = get_banner() if callable(get_banner) else get_banner
    
    # Colorize the banner
    if Colors.is_enabled():
        # Create colored banner
        CYAN = Colors.CYAN
        BRIGHT_CYAN = Colors.BRIGHT_CYAN
        RESET = Colors.RESET
        BOLD = Colors.BOLD
        
        print(f"{CYAN}{banner}{RESET}")
        print(f"{BRIGHT_CYAN}{BOLD}{Banner.subtitle()}{RESET}")
        print(f"{Colors.DIM}{Banner.tagline()}{RESET}")
    else:
        print(banner)
        print(Banner.subtitle())
        print(Banner.tagline())


def main():
    """Main entry point for BlackVault CLI."""
    # Check if --banner flag is passed
    if len(sys.argv) > 1 and sys.argv[1] == "--banner":
        style = sys.argv[2] if len(sys.argv) > 2 else "default"
        show_banner(style)
        return
    
    try:
        from cli.main import main
        main()
    except ImportError as e:
        print(f"Import error: {e}")
        print("Make sure all dependencies are installed: pip install -r requirements.txt")
        sys.exit(1)
    except KeyboardInterrupt:
        print("\n\n[Interrupted by user]")
        sys.exit(0)
    except Exception as e:
        print(f"Error: {e}")
        sys.exit(1)


if __name__ == '__main__':
    main()