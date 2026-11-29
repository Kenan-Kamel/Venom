import subprocess
import sys
import pytest


def test_module_help():
    r = subprocess.run(
        [sys.executable, "-m", "venom", "--help"],
        capture_output=True, text=True,
    )
    assert r.returncode == 0
    assert "Venom" in r.stdout or "venom" in r.stdout
    assert "scan" in r.stdout
    assert "browse" in r.stdout


def test_scan_help():
    r = subprocess.run(
        [sys.executable, "-m", "venom", "scan", "--help"],
        capture_output=True, text=True,
    )
    assert r.returncode == 0
    assert "--html" in r.stdout
    assert "--no-llm" in r.stdout


def test_no_subcommand_noninteractive():
    r = subprocess.run(
        [sys.executable, "-m", "venom"],
        capture_output=True, text=True,
        stdin=subprocess.DEVNULL,
    )
    # Shows help, exits 0
    assert r.returncode == 0
    assert "venom" in r.stdout.lower()


def test_scan_nonexistent_target():
    r = subprocess.run(
        [sys.executable, "-m", "venom", "scan", "/nonexistent/path"],
        capture_output=True, text=True,
    )
    assert r.returncode != 0
    assert "not found" in r.stderr


def test_setup_runs():
    r = subprocess.run(
        [sys.executable, "-m", "venom", "setup"],
        capture_output=True, text=True,
    )
    assert r.returncode == 0
    assert "Setup" in r.stdout or "analyzer" in r.stdout.lower()


def test_list_runs():
    r = subprocess.run(
        [sys.executable, "-m", "venom", "list", "analyzers"],
        capture_output=True, text=True,
    )
    assert r.returncode == 0
    assert "Tier" in r.stdout


def test_version_importable():
    from venom import __version__
    assert __version__ == "0.1.0"
