"""
BlackVault Demo Script - Complete Vault Workflow
"""

import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.vault import Vault

def main():
    print("\n" + "=" * 70)
    print(" BLACKVAULT - COMPLETE DEMO")
    print("=" * 70)
    
    vault = Vault()
    password = "TestPassword123"
    
    # 1. Initialize or unlock
    print("\n[1] VAULT SETUP")
    print("-" * 70)
    if vault.exists():
        print("Vault exists. Unlocking...")
        vault.unlock(password)
        print("  Unlocked!")
    else:
        print("Creating new vault...")
        vault.init(password)
        print("  Vault created!")
    
    # 2. Add credentials
    print("\n[2] ADDING CREDENTIALS")
    print("-" * 70)
    
    entries = [
        ("github.com", "dev@email.com", "GhP@ssw0rd!XYZ"),
        ("aws.amazon.com", "admin@corp.io", "AwsSecret#456"),
        ("gmail.com", "me@gmail.com", "GmailPass%789"),
        ("netflix.com", "family@netflix.com", "Netflix2024$"),
        ("slack.com", "team@company.com", "Slack#Team2024"),
    ]
    
    for site, user, pwd in entries:
        vault.add(site, user, pwd)
        print(f"  Added: {site}")
    
    # 3. List all
    print("\n[3] LISTING ALL CREDENTIALS")
    print("-" * 70)
    all_entries = vault.list_all()
    
    print(f"\n{'SITE':<25} {'USERNAME':<30} {'PASSWORD'}")
    print("-" * 70)
    for e in all_entries:
        masked_pwd = "*" * len(e.password)
        print(f"{e.site:<25} {e.username:<30} {masked_pwd}")
    print(f"\n  Total: {len(all_entries)} entries")
    
    # 4. Search
    print("\n[4] SEARCHING FOR 'github'")
    print("-" * 70)
    results = vault.search("github")
    for e in results:
        print(f"  Found: {e.site} - {e.username}")
    
    # 5. Get specific
    print("\n[5] GETTING SPECIFIC CREDENTIAL")
    print("-" * 70)
    entry = vault.get(all_entries[0].id)
    if entry:
        print(f"  ID: {entry.id}")
        print(f"  Site: {entry.site}")
        print(f"  Username: {entry.username}")
        print(f"  Password: {entry.password}")
    
    # 6. Stats
    print("\n[6] VAULT STATISTICS")
    print("-" * 70)
    stats = vault.get_stats()
    for key, value in stats.items():
        print(f"  {key}: {value}")
    
    # 7. Lock
    print("\n[7] LOCKING VAULT")
    print("-" * 70)
    vault.lock()
    print("  Vault locked!")
    
    print("\n" + "=" * 70)
    print(" DEMO COMPLETE!")
    print("=" * 70 + "\n")


if __name__ == "__main__":
    main()