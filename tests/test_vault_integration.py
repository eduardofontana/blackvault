import json

from click.testing import CliRunner
import pytest


def test_vault_persists_and_unlocks_from_new_instance(tmp_path):
    from core.vault import Vault

    vault_path = tmp_path / "vault.bv"
    master_password = "CorrectHorseBatteryStaple"

    first = Vault(vault_path=str(vault_path))
    first.init(master_password)
    credential = first.add("example.com", "user@example.com", "s3cret")
    first.lock()

    second = Vault(vault_path=str(vault_path))
    assert second.unlock(master_password)

    entries = second.list_all()
    assert len(entries) == 1
    assert entries[0].id == credential.id
    assert entries[0].password == "s3cret"


def test_vault_rejects_wrong_password_after_persistence(tmp_path):
    from core.vault import AuthenticationError, Vault

    vault_path = tmp_path / "vault.bv"
    vault = Vault(vault_path=str(vault_path))
    vault.init("right-password")
    vault.add("example.com", "user@example.com", "s3cret")
    vault.lock()

    with pytest.raises(AuthenticationError):
        Vault(vault_path=str(vault_path)).unlock("wrong-password")


def test_vault_file_is_valid_json_after_save(tmp_path):
    from core.vault import Vault

    vault_path = tmp_path / "vault.bv"
    vault = Vault(vault_path=str(vault_path))
    vault.init("master-password")
    vault.add("example.com", "user@example.com", "s3cret")

    with open(vault_path, "r", encoding="utf-8") as f:
        data = json.load(f)

    assert Vault.HEADER_KEY in data


def test_cli_commands_unlock_per_command(tmp_path, monkeypatch):
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    monkeypatch.setenv("HOME", str(tmp_path))

    from cli.main import main

    runner = CliRunner()
    init_result = runner.invoke(main, ["vault", "init", "-p", "master-password"])
    assert init_result.exit_code == 0, init_result.output

    add_result = runner.invoke(
        main,
        [
            "vault",
            "add",
            "-s",
            "example.com",
            "-u",
            "user@example.com",
            "-p",
            "s3cret",
            "-m",
            "master-password",
        ],
    )
    assert add_result.exit_code == 0, add_result.output

    list_result = runner.invoke(
        main,
        ["vault", "list", "-m", "master-password"],
    )
    assert list_result.exit_code == 0, list_result.output
    assert "example.com" in list_result.output


def test_core_password_generator_uses_allowed_charset():
    from core.crypto import generate_password

    password = generate_password(128, use_special=False)

    assert len(password) == 128
    assert password.isalnum()


def test_cracker_rejects_invalid_bruteforce_parameters():
    from core.cracker import HashCracker

    cracker = HashCracker()

    with pytest.raises(ValueError):
        cracker.crack_bruteforce("0" * 32, min_length=0, max_length=1, algorithm="md5")

    with pytest.raises(ValueError):
        cracker.crack_bruteforce("0" * 32, min_length=1, max_length=9, algorithm="md5")

    with pytest.raises(ValueError):
        cracker.crack_bruteforce("0" * 32, min_length=1, max_length=1, algorithm="unknown")
