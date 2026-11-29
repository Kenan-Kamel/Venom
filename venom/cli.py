#!/usr/bin/env python3
"""Venom: LLM-Assisted Unified Static Analyzer for C/C++ Bug Detection."""

import argparse
import json
import os
import shutil
import subprocess
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path

VENOM_HOME = Path(os.environ.get("VENOM_HOME", Path.home() / ".venom"))
REPOS_DIR = VENOM_HOME / "repos"
SCANS_DIR = VENOM_HOME / "scans"


def main():
    parser = argparse.ArgumentParser(
        prog="venom",
        description="Venom — LLM-assisted unified static analyzer for C/C++",
    )
    sub = parser.add_subparsers(dest="command")

    # ── venom setup ──
    p_setup = sub.add_parser("setup", help="Check/install analyzers and dependencies")
    p_setup.add_argument("--install", action="store_true", help="Attempt to install missing analyzers")

    # ── venom add ──
    p_add = sub.add_parser("add", help="Add a target codebase to scan")
    p_add.add_argument("source", help="Git URL, local path, or name (mruby, quickjs, sqlite, lua, tinycc)")
    p_add.add_argument("--name", help="Short name for this target (auto-detected if omitted)")
    p_add.add_argument("--branch", default=None, help="Git branch to clone")
    p_add.add_argument("--subdir", default=None, help="Subdirectory within the repo to scan (e.g. 'src')")

    # ── venom scan ──
    p_scan = sub.add_parser("scan", help="Run the analysis pipeline on a target")
    p_scan.add_argument("target", help="Target name (from 'venom add') or path to directory")
    p_scan.add_argument("-o", "--output", default=None, help="Output directory (default: scans/<name>-<timestamp>)")
    p_scan.add_argument("-k", "--top-k", type=int, default=50, help="Top candidates for LLM triage")
    p_scan.add_argument("--no-llm", action="store_true", help="Skip LLM triage")
    p_scan.add_argument("--no-preprocess", action="store_true", help="Skip preprocessing (file classification, call graph)")
    p_scan.add_argument("--analyzers", nargs="+", help="Run only these analyzers")
    p_scan.add_argument("--exclude", nargs="+", help="Exclude these analyzers")
    p_scan.add_argument("--tiers", nargs="+", type=int, choices=[1, 2, 3, 4],
                        help="Run only these tiers (1-4)")
    p_scan.add_argument("--severity", choices=["critical", "high", "medium", "low"],
                        help="Minimum severity to report")
    p_scan.add_argument("--model", default=None, help="LLM model for triage")
    p_scan.add_argument("--confirm", action="store_true", help="Run sanitizer confirmation")
    p_scan.add_argument("--evaluate", action="store_true", help="Generate precision@k evaluation")
    p_scan.add_argument("--html", action="store_true", help="Generate HTML viewer")
    p_scan.add_argument("--json", action="store_true", help="Output JSON to stdout")
    p_scan.add_argument("--sarif", action="store_true", help="Output SARIF to stdout")
    p_scan.add_argument("-v", "--verbose", action="store_true", help="Verbose output")

    # ── venom browse ──
    p_browse = sub.add_parser("browse", help="Browse findings in the TUI")
    p_browse.add_argument("target", nargs="?", help="Results file, scan directory, or target name")

    # ── venom list ──
    p_list = sub.add_parser("list", help="List targets and scans")
    p_list.add_argument("what", nargs="?", choices=["targets", "scans", "analyzers"], default="targets",
                        help="What to list (default: targets)")

    # ── venom serve ──
    p_serve = sub.add_parser("serve", help="Start web viewer for scan results")
    p_serve.add_argument("target", nargs="?", help="Scan directory or target name")
    p_serve.add_argument("-p", "--port", type=int, default=8891, help="Port (default: 8891)")

    # ── backward compat: bare target path ──
    # If first arg looks like a path or none of the subcommands match, treat as legacy scan
    args = parser.parse_args()

    if args.command is None:
        # No subcommand — show help or launch TUI
        if sys.stdin.isatty():
            _cmd_interactive(args)
        else:
            parser.print_help()
        return

    dispatch = {
        "setup": _cmd_setup,
        "add": _cmd_add,
        "scan": _cmd_scan,
        "browse": _cmd_browse,
        "list": _cmd_list,
        "serve": _cmd_serve,
    }
    dispatch[args.command](args)


# ── Well-known targets ──

KNOWN_TARGETS = {
    "mruby": {"url": "https://github.com/mruby/mruby", "subdir": "src"},
    "quickjs": {"url": "https://github.com/nicovank/quickjs", "subdir": None},
    "sqlite": {"url": "https://github.com/nicovank/sqlite-src", "subdir": "src"},
    "lua": {"url": "https://github.com/lua/lua", "subdir": None},
    "tinycc": {"url": "https://repo.or.cz/tinycc.git", "subdir": None},
    "binutils": {"url": "https://sourceware.org/git/binutils-gdb.git", "subdir": "bfd"},
}


# ═══════════════════════════════════════════════════
# venom setup
# ═══════════════════════════════════════════════════

def _cmd_setup(args):
    print("=" * 60)
    print("  VENOM — Setup & Analyzer Status")
    print("=" * 60)
    print()

    # Ensure directories exist
    VENOM_HOME.mkdir(parents=True, exist_ok=True)
    REPOS_DIR.mkdir(parents=True, exist_ok=True)
    SCANS_DIR.mkdir(parents=True, exist_ok=True)

    do_install = args.install

    # Phase 1: System packages needed by analyzers
    if do_install:
        print("  [1/4] Installing system dependencies...")
        _install_system_deps()
        print()

    # Phase 2: Python deps
    print("  Python dependencies:")
    py_missing = []
    py_missing += _check_python_dep("anthropic", "LLM triage")
    py_missing += _check_python_dep("tree_sitter", "Call graph (tree-sitter)")
    py_missing += _check_python_dep("semgrep", "Semgrep analyzer")
    if do_install and py_missing:
        print("\n  Installing Python packages...")
        _install_python_deps(py_missing)
    print()

    # Phase 3: Check/install analyzers
    print("  Static analyzers:")
    from venom.analyzers import get_all_analyzers, ANALYZER_TIERS

    installed = 0
    total = 0
    missing = []
    for tier_num in sorted(ANALYZER_TIERS.keys()):
        info = ANALYZER_TIERS[tier_num]
        print(f"\n  Tier {tier_num}: {info['name']}")
        print(f"    {info['description']}")
        instances = {a.name: a for a in get_all_analyzers()}
        for name in info["analyzers"]:
            total += 1
            a = instances.get(name)
            if a and a.is_available():
                installed += 1
                ver = ""
                try:
                    ver = a.version[:40] if hasattr(a, 'version') else ""
                except Exception:
                    pass
                print(f"    \033[32m✓\033[0m {name:20s} {ver}")
            else:
                print(f"    \033[31m✗\033[0m {name:20s} not installed")
                missing.append(name)

    print(f"\n  {installed}/{total} analyzers available")

    if do_install and missing:
        print(f"\n  Installing {len(missing)} missing analyzers...")
        _install_missing_analyzers(missing)
        # Re-check after install
        print("\n  Re-checking...")
        instances = {a.name: a for a in get_all_analyzers()}
        newly_installed = 0
        for name in missing:
            a = instances.get(name)
            if a and a.is_available():
                newly_installed += 1
                print(f"    \033[32m✓\033[0m {name} now available")
            else:
                print(f"    \033[31m✗\033[0m {name} still missing")
        installed += newly_installed
        print(f"\n  {installed}/{total} analyzers available")

    # Phase 4: API key
    print()
    if os.environ.get("ANTHROPIC_API_KEY"):
        print("  \033[32m✓\033[0m ANTHROPIC_API_KEY is set (LLM triage enabled)")
    else:
        print("  \033[33m!\033[0m ANTHROPIC_API_KEY not set")
        print("    Set it to enable LLM-assisted preprocessing and triage:")
        print("    export ANTHROPIC_API_KEY=sk-ant-...")

    # Quick start
    print(f"\n{'=' * 60}")
    if missing and not do_install:
        print(f"  To install missing analyzers:")
        print(f"    venom setup --install")
        print()
    print("  Quick start:")
    print("    venom add mruby              # add a target")
    print("    venom scan mruby             # run analysis")
    print("    venom browse mruby           # view results in TUI")
    print("    venom serve mruby            # view results in browser")
    print(f"{'=' * 60}")


# ── Installer helpers ──

# Maps analyzer name → install method
_APT_ANALYZERS = {
    "cppcheck": ["cppcheck"],
    "sparse": ["sparse"],
    "clang-tidy": ["clang-tidy"],
    "clang-sa": ["clang", "clang-tools"],
    "gcc-fanalyzer": ["gcc"],
    "coccinelle": ["coccinelle"],
}

_OPAM_ANALYZERS = {
    "frama-c-eva": "frama-c",
    "goblint": "goblint",
}

_PIP_ANALYZERS = {
    "semgrep": "semgrep",
    "flawfinder": "flawfinder",
}

_SYSTEM_DEPS = [
    "autoconf", "libgmp-dev", "libboost-all-dev", "libsqlite3-dev",
    "libtbb-dev", "libz-dev", "pkg-config", "m4",
]


def _run_quiet(cmd, timeout=300):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return r.returncode == 0
    except (subprocess.TimeoutExpired, FileNotFoundError):
        return False


def _install_system_deps():
    missing = []
    for pkg in _SYSTEM_DEPS:
        r = subprocess.run(["dpkg", "-s", pkg], capture_output=True, text=True)
        if r.returncode != 0:
            missing.append(pkg)
    if not missing:
        print("    All system dependencies present")
        return
    print(f"    Need: {' '.join(missing)}")
    ok = _run_quiet(["sudo", "apt-get", "install", "-y", "-qq"] + missing, timeout=120)
    if ok:
        print("    \033[32m✓\033[0m System dependencies installed")
    else:
        print(f"    \033[33m!\033[0m Could not auto-install. Run manually:")
        print(f"      sudo apt-get install -y {' '.join(missing)}")


def _install_python_deps(missing_modules):
    pip_map = {
        "anthropic": ["anthropic"],
        "tree_sitter": ["tree-sitter", "tree-sitter-c"],
        "semgrep": ["semgrep"],
    }
    pkgs = []
    for m in missing_modules:
        pkgs.extend(pip_map.get(m, [m]))
    if not pkgs:
        return
    cmd = [sys.executable, "-m", "pip", "install", "--user"] + pkgs
    print(f"    pip install {' '.join(pkgs)}")
    ok = _run_quiet(cmd, timeout=120)
    if ok:
        print("    \033[32m✓\033[0m Python packages installed")
    else:
        # Try with --break-system-packages for externally-managed envs
        cmd.append("--break-system-packages")
        ok = _run_quiet(cmd, timeout=120)
        if ok:
            print("    \033[32m✓\033[0m Python packages installed")
        else:
            print(f"    \033[33m!\033[0m Install manually: pip install {' '.join(pkgs)}")


def _install_missing_analyzers(missing):
    # Group by install method
    apt_pkgs = []
    opam_pkgs = []
    pip_pkgs = []
    source_builds = []

    for name in missing:
        if name in _APT_ANALYZERS:
            apt_pkgs.extend(_APT_ANALYZERS[name])
        elif name in _OPAM_ANALYZERS:
            opam_pkgs.append(_OPAM_ANALYZERS[name])
        elif name in _PIP_ANALYZERS:
            pip_pkgs.append(_PIP_ANALYZERS[name])
        elif name == "smatch":
            source_builds.append("smatch")
        elif name == "ikos":
            source_builds.append("ikos")
        elif name == "saber-svf":
            source_builds.append("svf")
        elif name == "codeql":
            source_builds.append("codeql")
        elif name == "knighter":
            source_builds.append("knighter")
        else:
            print(f"    \033[33m!\033[0m {name}: no auto-installer available")

    # APT packages
    if apt_pkgs:
        print(f"    [apt] {' '.join(apt_pkgs)}")
        _run_quiet(["sudo", "apt-get", "install", "-y", "-qq"] + apt_pkgs, timeout=120)

    # pip packages
    if pip_pkgs:
        print(f"    [pip] {' '.join(pip_pkgs)}")
        cmd = [sys.executable, "-m", "pip", "install", "--user"] + pip_pkgs
        if not _run_quiet(cmd, timeout=120):
            cmd.append("--break-system-packages")
            _run_quiet(cmd, timeout=120)

    # opam packages (frama-c, goblint)
    if opam_pkgs:
        opam_bin = shutil.which("opam")
        if opam_bin:
            for pkg in opam_pkgs:
                print(f"    [opam] {pkg} (this may take a few minutes)...")
                ok = _run_quiet(
                    ["bash", "-c", f"eval $(opam env) && opam install {pkg} -y --confirm-level=unsafe-yes"],
                    timeout=600,
                )
                if ok:
                    print(f"      \033[32m✓\033[0m {pkg} installed")
                else:
                    print(f"      \033[31m✗\033[0m {pkg} failed — try: eval $(opam env) && opam install {pkg} -y")
        else:
            print("    \033[33m!\033[0m opam not found — needed for frama-c and goblint")
            print("      Install: bash -c \"sh <(curl -fsSL https://opam.ocaml.org/install.sh)\"")

    # Source builds
    for tool in source_builds:
        if tool == "smatch":
            _install_smatch()
        elif tool == "ikos":
            _install_ikos()
        elif tool == "svf":
            _install_svf()
        elif tool == "codeql":
            _install_codeql()
        elif tool == "knighter":
            _install_knighter()


def _install_smatch():
    print("    [source] smatch...")
    build_dir = Path("/tmp/smatch-build")
    if not build_dir.exists():
        ok = _run_quiet(["git", "clone", "--depth", "1", "https://repo.or.cz/smatch.git", str(build_dir)], timeout=60)
        if not ok:
            print("      \033[31m✗\033[0m clone failed")
            return
    ok = _run_quiet(["make", "-C", str(build_dir), "-j4"], timeout=300)
    if ok:
        _run_quiet(["sudo", "make", "-C", str(build_dir), "install"], timeout=60)
        print("      \033[32m✓\033[0m smatch installed")
    else:
        print("      \033[31m✗\033[0m build failed — try: cd /tmp/smatch-build && make && sudo make install")


def _install_ikos():
    print("    [source] ikos (requires LLVM, boost, GMP)...")
    src_dir = Path("/tmp/ikos-src")
    if not src_dir.exists():
        ok = _run_quiet(["git", "clone", "--depth", "1", "https://github.com/NASA-SW-VnV/ikos.git", str(src_dir)], timeout=120)
        if not ok:
            print("      \033[31m✗\033[0m clone failed")
            return
    build_dir = src_dir / "build"
    build_dir.mkdir(exist_ok=True)
    llvm_config = shutil.which("llvm-config")
    ok = _run_quiet([
        "cmake", f"-S{src_dir}", f"-B{build_dir}",
        f"-DCMAKE_INSTALL_PREFIX={Path.home() / '.local'}",
        f"-DLLVM_CONFIG_EXECUTABLE={llvm_config or 'llvm-config'}",
        "-DCMAKE_POLICY_VERSION_MINIMUM=3.5",
    ], timeout=120)
    if not ok:
        print("      \033[31m✗\033[0m cmake configure failed — check boost/GMP/LLVM deps")
        return
    ok = _run_quiet(["cmake", "--build", str(build_dir), "-j4"], timeout=600)
    if ok:
        _run_quiet(["cmake", "--install", str(build_dir)], timeout=60)
        print("      \033[32m✓\033[0m ikos installed to ~/.local")
    else:
        print("      \033[31m✗\033[0m build failed")


def _install_svf():
    print("    [source] SVF/Saber (requires LLVM)...")
    print("      \033[33m!\033[0m SVF requires matching LLVM build — manual install recommended:")
    print("        https://github.com/SVF-tools/SVF")


def _install_codeql():
    print("    [binary] CodeQL...")
    dest = Path.home() / ".local" / "bin" / "codeql"
    if dest.exists():
        print("      Already present")
        return
    import platform
    arch = platform.machine()
    if arch == "x86_64":
        arch = "linux64"
    else:
        arch = "linux64"
    url = "https://github.com/github/codeql-cli-binaries/releases/latest/download/codeql-linux64.zip"
    tmp = Path("/tmp/codeql-download")
    tmp.mkdir(exist_ok=True)
    zip_path = tmp / "codeql.zip"
    ok = _run_quiet(["curl", "-fsSL", "-o", str(zip_path), url], timeout=120)
    if not ok:
        print("      \033[31m✗\033[0m download failed")
        return
    ok = _run_quiet(["unzip", "-qo", str(zip_path), "-d", str(tmp)], timeout=60)
    if ok and (tmp / "codeql" / "codeql").exists():
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(str(tmp / "codeql" / "codeql"), str(dest))
        dest.chmod(0o755)
        print("      \033[32m✓\033[0m codeql installed")
        _run_quiet([str(dest), "pack", "download", "codeql/cpp-queries"], timeout=120)
    else:
        print("      \033[31m✗\033[0m unzip failed")


def _install_knighter():
    print("    [docker] KNighter...")
    if shutil.which("docker"):
        ok = _run_quiet(["docker", "pull", "knighterhub/knighter"], timeout=300)
        if ok:
            print("      \033[32m✓\033[0m knighter pulled")
        else:
            print("      \033[31m✗\033[0m docker pull failed")
    else:
        print("      \033[33m!\033[0m Docker not installed — needed for KNighter")


def _check_python_dep(module, label):
    try:
        __import__(module)
        print(f"    \033[32m✓\033[0m {label}")
        return []
    except ImportError:
        print(f"    \033[31m✗\033[0m {label}")
        return [module]


# ═══════════════════════════════════════════════════
# venom add
# ═══════════════════════════════════════════════════

def _cmd_add(args):
    source = args.source
    name = args.name
    subdir = args.subdir

    # Check if it's a well-known target
    if source.lower() in KNOWN_TARGETS:
        info = KNOWN_TARGETS[source.lower()]
        source = info["url"]
        if not name:
            name = args.source.lower()
        if subdir is None and info.get("subdir"):
            subdir = info["subdir"]

    # If it's a local path, just register it
    if os.path.isdir(source):
        source = os.path.abspath(source)
        if not name:
            name = os.path.basename(source)
        _register_target(name, source, subdir=subdir, is_local=True)
        return

    # It's a git URL — clone it
    if not name:
        # Extract name from URL
        name = source.rstrip("/").split("/")[-1].replace(".git", "")

    dest = REPOS_DIR / name
    if dest.exists():
        print(f"  Target '{name}' already exists at {dest}")
        print(f"  Pulling latest changes...")
        subprocess.run(["git", "-C", str(dest), "pull", "--ff-only"],
                       capture_output=True, text=True)
        _register_target(name, str(dest), subdir=subdir)
        return

    print(f"  Cloning {source} → {dest}")
    clone_cmd = ["git", "clone", "--depth", "1", source, str(dest)]
    if args.branch:
        clone_cmd = ["git", "clone", "--depth", "1", "-b", args.branch, source, str(dest)]

    r = subprocess.run(clone_cmd, capture_output=True, text=True)
    if r.returncode != 0:
        print(f"  Error cloning: {r.stderr.strip()}", file=sys.stderr)
        sys.exit(1)

    _register_target(name, str(dest), subdir=subdir)


def _register_target(name, path, subdir=None, is_local=False):
    targets_file = VENOM_HOME / "targets.json"
    targets = {}
    if targets_file.exists():
        try:
            targets = json.loads(targets_file.read_text())
        except (json.JSONDecodeError, IOError):
            pass

    scan_path = path
    if subdir:
        scan_path = os.path.join(path, subdir)

    targets[name] = {
        "path": path,
        "scan_path": scan_path,
        "subdir": subdir,
        "is_local": is_local,
    }
    targets_file.write_text(json.dumps(targets, indent=2))

    # Count C files
    c_count = 0
    if os.path.isdir(scan_path):
        for root, dirs, files in os.walk(scan_path):
            dirs[:] = [d for d in dirs if not d.startswith(".")]
            c_count += sum(1 for f in files if f.endswith((".c", ".h", ".cpp", ".cc")))

    print(f"\n  \033[32m✓\033[0m Target '{name}' added")
    print(f"    Path: {scan_path}")
    print(f"    C/C++ files: {c_count}")
    print(f"\n  Next: venom scan {name}")


def _resolve_target(name_or_path):
    """Resolve a target name or path to an absolute directory path."""
    # Direct path
    if os.path.isdir(name_or_path):
        return os.path.abspath(name_or_path)

    # Check targets.json
    targets_file = VENOM_HOME / "targets.json"
    if targets_file.exists():
        try:
            targets = json.loads(targets_file.read_text())
            if name_or_path in targets:
                return targets[name_or_path]["scan_path"]
        except (json.JSONDecodeError, IOError):
            pass

    # Check repos dir directly
    repo_path = REPOS_DIR / name_or_path
    if repo_path.exists():
        # Check known targets for subdir
        if name_or_path.lower() in KNOWN_TARGETS:
            sd = KNOWN_TARGETS[name_or_path.lower()].get("subdir")
            if sd:
                sub = repo_path / sd
                if sub.exists():
                    return str(sub)
        return str(repo_path)

    return None


# ═══════════════════════════════════════════════════
# venom scan
# ═══════════════════════════════════════════════════

def _cmd_scan(args):
    target = _resolve_target(args.target)
    if not target:
        print(f"Error: target '{args.target}' not found", file=sys.stderr)
        print(f"  Add it first: venom add {args.target}", file=sys.stderr)
        sys.exit(1)

    target_name = args.target if not os.path.isdir(args.target) else os.path.basename(args.target)

    # Determine output directory
    if args.output:
        output_dir = os.path.abspath(args.output)
    else:
        ts = time.strftime("%Y%m%d-%H%M%S")
        output_dir = str(SCANS_DIR / f"{target_name}-{ts}")

    os.makedirs(output_dir, exist_ok=True)

    print(f"{'='*60}")
    print(f"  VENOM — Unified Static Analyzer for C/C++")
    print(f"{'='*60}")
    print(f"  Target: {target}")
    print(f"  Output: {output_dir}")
    print()

    # Phase 0: Preprocessing
    preprocess_result = None
    call_graph_obj = None
    if os.path.isdir(target) and not args.no_preprocess:
        print("[0/6] Preprocessing — classifying files and building call graph...")
        from venom.preprocess import Preprocessor

        use_llm = not args.no_llm
        preprocessor = Preprocessor(
            api_key=None if not use_llm else None,
            model=args.model, verbose=args.verbose,
        )
        if not use_llm:
            preprocessor.client = None
        preprocess_result = preprocessor.preprocess(target)
        core_count = len(preprocess_result.core_files)
        total = len(preprocess_result.file_classification)
        print(f"  Files: {total} total, {core_count} core library")
        if preprocess_result.export_pattern:
            print(f"  Export pattern: {preprocess_result.export_pattern}")
        if preprocess_result.entry_points:
            print(f"  Entry points: {len(preprocess_result.entry_points)}")
        if preprocess_result.taint_sources:
            print(f"  Taint sources: {len(preprocess_result.taint_sources)}")

        print("\n  Building call graph (tree-sitter)...")
        from venom.callgraph import CallGraph

        call_graph_obj = CallGraph()
        call_graph_obj.build(preprocess_result.core_files, verbose=args.verbose)
        print(f"  Functions: {len(call_graph_obj.functions)}, "
              f"Call edges: {sum(len(v) for v in call_graph_obj.calls.values())}")

    # Phase 1: Tiered Alarm Collection
    print("\n[1/6] Alarm Collection — running static analyzers...")
    from venom.analyzers import get_analyzers_by_tier, ANALYZER_TIERS

    tiers = get_analyzers_by_tier()
    active_tiers = args.tiers or sorted(tiers.keys())

    all_findings = []
    available_analyzers = []
    hotspot_files = set()

    for tier_num in sorted(active_tiers):
        tier_info = tiers.get(tier_num)
        if not tier_info:
            continue

        tier_analyzers = tier_info["analyzers"]
        if args.analyzers:
            tier_analyzers = [a for a in tier_analyzers if a.name in args.analyzers]
        if args.exclude:
            tier_analyzers = [a for a in tier_analyzers if a.name not in args.exclude]
        if not tier_analyzers:
            continue

        print(f"\n  ── Tier {tier_num}: {tier_info['name']} ──")
        if args.verbose:
            print(f"     {tier_info['description']}")

        findings_this_tier = []
        for analyzer in tier_analyzers:
            if not analyzer.is_available():
                print(f"  [{analyzer.name}] not installed — skipping")
                continue
            print(f"  [{analyzer.name}] running...", end=" ", flush=True)
            t0 = time.time()
            findings = analyzer.analyze(target)
            dt = time.time() - t0
            findings_this_tier.extend(findings)
            available_analyzers.append(analyzer.name)
            print(f"{len(findings)} findings ({dt:.1f}s)")

        all_findings.extend(findings_this_tier)
        for f in findings_this_tier:
            if f.get("file"):
                hotspot_files.add(f["file"])

        if tier_num < max(active_tiers) and hotspot_files and args.verbose:
            print(f"     Hotspot files from Tier {tier_num}: {len(hotspot_files)} files flagged")

    if not all_findings:
        print("\n  No findings from any analyzer.")
        _write_empty_output(output_dir, target, available_analyzers, args)
        sys.exit(0)

    print(f"\n  Total raw findings: {len(all_findings)}")
    print(f"  Analyzers used: {', '.join(dict.fromkeys(available_analyzers))}")

    # Phase 2: SARIF Normalization & Deduplication
    print("\n[2/6] Normalizing and deduplicating findings...")
    from venom.sarif import SarifNormalizer

    normalizer = SarifNormalizer()
    normalizer.ingest(all_findings)
    unified = normalizer.deduplicate()
    print(f"  Unified findings after dedup: {len(unified)}")

    # Phase 3: Interface Modeling
    print("\n[3/6] Interface modeling — identifying taint sources and sinks...")
    from venom.interface import InterfaceModeler

    modeler = InterfaceModeler()
    if os.path.isdir(target):
        modeler.analyze_directory(target)
    else:
        modeler.analyze_file(target)
    interface_ctx = modeler.file_interfaces
    n_sources = sum(len(v.get("sources", [])) for v in interface_ctx.values())
    n_sinks = sum(len(v.get("sinks", [])) for v in interface_ctx.values())
    print(f"  Files modeled: {len(interface_ctx)}")
    print(f"  Taint sources: {n_sources}, Taint sinks: {n_sinks}")

    # Phase 4: Ranking
    print("\n[4/6] Building evidence graph and ranking candidates...")
    from venom.ranking import EvidenceGraph, CandidateRanker

    graph = EvidenceGraph()
    graph.build_from_interface(modeler)
    if call_graph_obj:
        for fname, info in call_graph_obj.functions.items():
            graph.add_function(fname, info.file)
        for caller, callees in call_graph_obj.calls.items():
            for callee in callees:
                graph.add_call(caller, callee)

    print(f"  Functions: {len(graph.function_files)}, Calls: {sum(len(v) for v in graph.call_graph.values())}")

    ranker = CandidateRanker(graph, modeler,
                             call_graph=call_graph_obj,
                             preprocess_result=preprocess_result)
    ranked = ranker.rank(unified)

    if call_graph_obj:
        reachable_count = sum(1 for f in ranked if f.get("reachable"))
        print(f"  Reachable from entry points: {reachable_count}/{len(ranked)}")
    print(f"  Ranked candidates: {len(ranked)}")

    if args.severity:
        sev_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        min_sev = sev_order[args.severity]
        ranked = [f for f in ranked if sev_order.get(f.get("severity", "low"), 3) <= min_sev]
        print(f"  After severity filter (>= {args.severity}): {len(ranked)}")

    # Phase 5: LLM Triage
    if not args.no_llm:
        print(f"\n[5/6] LLM triage — assessing top {min(args.top_k, len(ranked))} candidates...")
        from venom.triage import LLMTriager

        triager = LLMTriager(interface_modeler=modeler, evidence_graph=graph,
                             model=args.model, verbose=args.verbose)
        if triager.available:
            print(f"  Model: {triager.model} (agentic)")
            ranked = triager.triage_batch(ranked, top_k=args.top_k)
            confirmed = sum(1 for f in ranked if f.get("triage", {}).get("verdict") == "confirmed")
            likely = sum(1 for f in ranked if f.get("triage", {}).get("verdict") == "likely")
            total_turns = sum(f.get("triage", {}).get("agent_turns", 0) for f in ranked)
            print(f"  LLM verdicts: {confirmed} confirmed, {likely} likely bugs")
            print(f"  Agent investigation: {total_turns} tool calls across {min(args.top_k, len(ranked))} findings")
        else:
            print("  No ANTHROPIC_API_KEY set — skipping LLM triage")
            print("  export ANTHROPIC_API_KEY=sk-ant-... to enable")
    else:
        print("\n[5/6] LLM triage — skipped (--no-llm)")

    # Phase 5b: Sanitizer confirmation
    if args.confirm:
        print(f"\n[5b] Sanitizer confirmation — validating top candidates...")
        from venom.confirm import SanitizerConfirmer

        confirmer = SanitizerConfirmer(target, verbose=args.verbose)
        top_for_confirm = [f for f in ranked
                           if f.get("triage", {}).get("verdict") in ("confirmed", "likely", "untriaged")]
        confirmed_list, all_crashes = confirmer.confirm_findings(top_for_confirm[:args.top_k])
        print(f"  Sanitizer crashes detected: {len(all_crashes)}")
        print(f"  Findings matched to crashes: {len(confirmed_list)}")
        confirmer.cleanup()

    # Evaluation
    if args.evaluate:
        print(f"\n[eval] Generating evaluation report...")
        from venom.evaluate import VenomEvaluator

        evaluator = VenomEvaluator(ranked, metadata={
            "target": target,
            "analyzers_used": list(dict.fromkeys(available_analyzers)),
            "tiers_run": active_tiers,
        })
        eval_path = os.path.join(output_dir, "venom-evaluation.json")
        evaluator.generate_report(eval_path)
        evaluator.print_summary()

    # Generate outputs
    print(f"\n{'='*60}")
    print("  Generating reports...")
    from venom.report import ReportGenerator

    metadata = {
        "target": target,
        "target_name": target_name,
        "analyzers_used": list(dict.fromkeys(available_analyzers)),
        "tiers_run": active_tiers,
    }
    generator = ReportGenerator(ranked, metadata, evidence_graph=graph, interface_modeler=modeler)

    generator.generate_json(os.path.join(output_dir, "venom-results.json"))
    print(f"  JSON:  {output_dir}/venom-results.json")

    generator.generate_sarif(os.path.join(output_dir, "venom-results.sarif"))
    print(f"  SARIF: {output_dir}/venom-results.sarif")

    base = target if os.path.isdir(target) else os.path.dirname(target)
    generator.generate_html_data(os.path.join(output_dir, "venom-data.json"), base_path=base)
    print(f"  Data:  {output_dir}/venom-data.json")

    if args.html:
        _copy_viewer(output_dir)
        print(f"  HTML:  {output_dir}/index.html")

    # Summary
    print(f"\n{'='*60}")
    _print_summary(ranked, active_tiers)
    print(f"{'='*60}")

    # Save scan record
    _save_scan_record(target_name, target, output_dir, ranked, available_analyzers)

    print(f"\n  Next steps:")
    print(f"    venom browse {target_name}         # view in TUI")
    if args.html:
        print(f"    venom serve {target_name}          # view in browser")

    if args.json:
        json.dump(ranked, sys.stdout, indent=2)
    if args.sarif:
        json.dump(generator._build_sarif(), sys.stdout, indent=2)


# ═══════════════════════════════════════════════════
# venom browse
# ═══════════════════════════════════════════════════

def _cmd_browse(args):
    if not sys.stdout.isatty():
        print("Error: browse requires an interactive terminal", file=sys.stderr)
        sys.exit(1)

    results_file = _find_results(args.target)
    if not results_file:
        print(f"Error: no results found for '{args.target}'", file=sys.stderr)
        print(f"  Run a scan first: venom scan {args.target or '<target>'}", file=sys.stderr)
        sys.exit(1)

    import curses
    from venom.tui import _load_findings_from_file, _browse_findings, init_colors
    findings, meta = _load_findings_from_file(results_file)
    if not findings:
        print(f"Error: no findings in '{results_file}'", file=sys.stderr)
        sys.exit(1)

    def _run(stdscr):
        curses.curs_set(0)
        init_colors()
        _browse_findings(stdscr, findings, meta, results_file)
    curses.wrapper(_run)


# ═══════════════════════════════════════════════════
# venom list
# ═══════════════════════════════════════════════════

def _cmd_list(args):
    if args.what == "targets":
        _list_targets()
    elif args.what == "scans":
        _list_scans()
    elif args.what == "analyzers":
        _list_analyzers()


def _list_targets():
    targets_file = VENOM_HOME / "targets.json"
    targets = {}
    if targets_file.exists():
        try:
            targets = json.loads(targets_file.read_text())
        except (json.JSONDecodeError, IOError):
            pass

    # Also check repos dir for unregistered targets
    if REPOS_DIR.exists():
        for d in sorted(REPOS_DIR.iterdir()):
            if d.is_dir() and d.name not in targets:
                targets[d.name] = {"path": str(d), "scan_path": str(d), "subdir": None}

    if not targets:
        print("  No targets added yet.")
        print(f"\n  Add one:")
        print(f"    venom add mruby")
        print(f"    venom add https://github.com/user/repo")
        print(f"    venom add /path/to/source")
        print(f"\n  Known targets: {', '.join(KNOWN_TARGETS.keys())}")
        return

    print(f"  {'Name':<15s} {'Path':<50s} {'Scans'}")
    print(f"  {'─'*15} {'─'*50} {'─'*5}")
    for name, info in sorted(targets.items()):
        path = info.get("scan_path", info.get("path", "?"))
        # Count scans for this target
        scan_count = len(_find_all_scans(name))
        print(f"  {name:<15s} {path:<50s} {scan_count}")

    print(f"\n  Known targets available to add: {', '.join(k for k in KNOWN_TARGETS if k not in targets)}")


def _list_scans():
    scans = []
    if SCANS_DIR.exists():
        for d in sorted(SCANS_DIR.iterdir(), reverse=True):
            if d.is_dir() and (d / "venom-results.json").exists():
                try:
                    data = json.loads((d / "venom-results.json").read_text())
                    n = len(data.get("findings", []))
                    meta = data.get("metadata", {})
                    scans.append((d.name, n, meta.get("target_name", "?")))
                except (json.JSONDecodeError, IOError):
                    scans.append((d.name, "?", "?"))

    if not scans:
        print("  No scans yet. Run: venom scan <target>")
        return

    print(f"  {'Scan':<40s} {'Target':<15s} {'Findings'}")
    print(f"  {'─'*40} {'─'*15} {'─'*8}")
    for name, count, target_name in scans[:20]:
        print(f"  {name:<40s} {target_name:<15s} {count}")


def _list_analyzers():
    sys.path.insert(0, str(Path(__file__).parent.parent))
    from venom.analyzers import get_all_analyzers, ANALYZER_TIERS

    instances = {a.name: a for a in get_all_analyzers()}
    for tier_num in sorted(ANALYZER_TIERS.keys()):
        info = ANALYZER_TIERS[tier_num]
        print(f"\n  Tier {tier_num}: {info['name']}")
        for name in info["analyzers"]:
            a = instances.get(name)
            status = "\033[32m✓\033[0m" if (a and a.is_available()) else "\033[31m✗\033[0m"
            print(f"    {status} {name}")


# ═══════════════════════════════════════════════════
# venom serve
# ═══════════════════════════════════════════════════

def _cmd_serve(args):
    scan_dir = _find_scan_dir(args.target)
    if not scan_dir:
        print(f"Error: no scan results found for '{args.target}'", file=sys.stderr)
        sys.exit(1)

    # Ensure viewer is there
    viewer_html = os.path.join(scan_dir, "index.html")
    if not os.path.exists(viewer_html):
        _copy_viewer(scan_dir)

    if not os.path.exists(os.path.join(scan_dir, "venom-data.json")):
        print(f"Error: no venom-data.json in {scan_dir}", file=sys.stderr)
        print(f"  Re-run scan with --html: venom scan {args.target} --html", file=sys.stderr)
        sys.exit(1)

    print(f"  Serving {scan_dir}")
    print(f"  Open: http://localhost:{args.port}")
    print(f"  Press Ctrl+C to stop\n")

    import http.server
    import functools

    handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=scan_dir)
    with http.server.HTTPServer(("", args.port), handler) as httpd:
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            print("\n  Stopped.")


# ═══════════════════════════════════════════════════
# venom (no subcommand — interactive)
# ═══════════════════════════════════════════════════

def _cmd_interactive(args):
    print(f"{'='*60}")
    print(f"  VENOM — Unified Static Analyzer for C/C++")
    print(f"{'='*60}")
    print()
    print("  Commands:")
    print("    venom setup                   Check tool installation")
    print("    venom add <target>            Add a codebase to analyze")
    print("    venom scan <target>           Run the analysis pipeline")
    print("    venom browse [target]         Browse findings in TUI")
    print("    venom serve [target]          View findings in browser")
    print("    venom list [targets|scans]    List targets or past scans")
    print()
    print("  Known targets: " + ", ".join(KNOWN_TARGETS.keys()))
    print()
    print("  Example:")
    print("    venom add mruby && venom scan mruby --html && venom serve mruby")
    print()


# ═══════════════════════════════════════════════════
# Helpers
# ═══════════════════════════════════════════════════

def _find_results(target_or_path):
    """Find a venom-results.json for the given target, path, or scan name."""
    if not target_or_path:
        # Find most recent scan
        if SCANS_DIR.exists():
            for d in sorted(SCANS_DIR.iterdir(), reverse=True):
                f = d / "venom-results.json"
                if f.exists():
                    return str(f)
        return None

    # Direct file path
    if os.path.isfile(target_or_path) and target_or_path.endswith(".json"):
        return target_or_path

    # Directory containing results
    if os.path.isdir(target_or_path):
        f = os.path.join(target_or_path, "venom-results.json")
        if os.path.exists(f):
            return f

    # Target name — find most recent scan
    scans = _find_all_scans(target_or_path)
    if scans:
        return str(scans[0] / "venom-results.json")

    return None


def _find_scan_dir(target_or_path):
    """Find a scan output directory for the given target."""
    if not target_or_path:
        if SCANS_DIR.exists():
            for d in sorted(SCANS_DIR.iterdir(), reverse=True):
                if (d / "venom-results.json").exists():
                    return str(d)
        return None

    if os.path.isdir(target_or_path):
        if os.path.exists(os.path.join(target_or_path, "venom-results.json")):
            return target_or_path

    scans = _find_all_scans(target_or_path)
    if scans:
        return str(scans[0])

    return None


def _find_all_scans(target_name):
    """Find all scan directories for a target name, most recent first."""
    results = []
    if SCANS_DIR.exists():
        for d in sorted(SCANS_DIR.iterdir(), reverse=True):
            if d.name.startswith(target_name) and (d / "venom-results.json").exists():
                results.append(d)
    return results


def _save_scan_record(target_name, target_path, output_dir, findings, analyzers):
    record = {
        "target_name": target_name,
        "target_path": target_path,
        "output_dir": output_dir,
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "findings_count": len(findings),
        "analyzers": list(dict.fromkeys(analyzers)),
    }
    history_file = VENOM_HOME / "scan-history.json"
    history = []
    if history_file.exists():
        try:
            history = json.loads(history_file.read_text())
        except (json.JSONDecodeError, IOError):
            pass
    history.append(record)
    history_file.write_text(json.dumps(history, indent=2))


def _print_summary(findings, tiers_run=None):
    severities = Counter(f.get("severity", "unknown") for f in findings)
    print("  Summary:")
    for sev in ["critical", "high", "medium", "low"]:
        if severities[sev]:
            print(f"    {sev.upper():10s}: {severities[sev]}")

    if tiers_run:
        from venom.analyzers import ANALYZER_TIERS
        tier_labels = ", ".join(f"T{t} ({ANALYZER_TIERS[t]['name']})" for t in tiers_run)
        print(f"\n  Tiers run: {tier_labels}")

    cwes = Counter(f.get("cwe_id") for f in findings if f.get("cwe_id"))
    if cwes:
        print(f"\n  Top CWEs:")
        for cwe_id, count in cwes.most_common(10):
            name = ""
            for f in findings:
                if f.get("cwe_id") == cwe_id:
                    name = f.get("cwe_name", "")
                    break
            print(f"    CWE-{str(cwe_id):4s}: {count:3d}  ({name})")

    analyzers = Counter()
    for f in findings:
        for a in f.get("analyzers", [f.get("analyzer", "unknown")]):
            analyzers[a] += 1
    if analyzers:
        print(f"\n  By analyzer:")
        for name, count in analyzers.most_common():
            print(f"    {name:20s}: {count}")

    llm_verdicts = Counter(f.get("triage", {}).get("verdict") for f in findings if f.get("triage", {}).get("verdict"))
    if llm_verdicts:
        print(f"\n  LLM verdicts:")
        for verdict, count in llm_verdicts.most_common():
            print(f"    {verdict:15s}: {count}")


def _write_empty_output(output_dir, target, available_analyzers, args):
    from venom.report import ReportGenerator
    gen = ReportGenerator([], {"target": target, "analyzers_used": available_analyzers})
    gen.generate_json(os.path.join(output_dir, "venom-results.json"))
    gen.generate_sarif(os.path.join(output_dir, "venom-results.sarif"))
    gen.generate_html_data(os.path.join(output_dir, "venom-data.json"))
    if args.html:
        _copy_viewer(output_dir)


def _copy_viewer(output_dir):
    viewer_src = os.path.join(os.path.dirname(os.path.dirname(__file__)), "viewer", "index.html")
    if os.path.exists(viewer_src):
        shutil.copy2(viewer_src, os.path.join(output_dir, "index.html"))


if __name__ == "__main__":
    main()
