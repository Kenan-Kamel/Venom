import json
import os
import re
import shutil
import subprocess


def detect_build_system(target_dir):
    checks = [
        ("compile_commands.json", "compile_commands"),
        ("CMakeLists.txt", "cmake"),
        ("Makefile", "make"),
        ("configure", "autotools"),
        ("meson.build", "meson"),
        ("setup.py", "setuptools"),
        ("Cargo.toml", "cargo"),
    ]
    for filename, system in checks:
        if os.path.exists(os.path.join(target_dir, filename)):
            return system
    return "none"


def generate_compile_commands(target_dir, output_dir=None):
    output_dir = output_dir or target_dir
    cc_path = os.path.join(output_dir, "compile_commands.json")

    if os.path.exists(os.path.join(target_dir, "compile_commands.json")):
        return os.path.join(target_dir, "compile_commands.json")

    build_system = detect_build_system(target_dir)

    if build_system == "cmake":
        return _capture_cmake(target_dir, output_dir, cc_path)
    elif build_system == "make" and shutil.which("bear"):
        return _capture_bear(target_dir, cc_path)
    elif build_system == "autotools":
        _run_configure(target_dir)
        if shutil.which("bear"):
            return _capture_bear(target_dir, cc_path)

    return _synthesize_compile_commands(target_dir, cc_path)


def _capture_cmake(target_dir, output_dir, cc_path):
    build_dir = os.path.join(output_dir, "_venom_build")
    os.makedirs(build_dir, exist_ok=True)
    try:
        subprocess.run(
            ["cmake", target_dir, "-DCMAKE_EXPORT_COMPILE_COMMANDS=ON"],
            cwd=build_dir, capture_output=True, text=True, timeout=120,
        )
        generated = os.path.join(build_dir, "compile_commands.json")
        if os.path.exists(generated):
            shutil.copy2(generated, cc_path)
            return cc_path
    except (subprocess.TimeoutExpired, OSError):
        pass
    return _synthesize_compile_commands(target_dir, cc_path)


def _capture_bear(target_dir, cc_path):
    try:
        subprocess.run(
            ["bear", "--", "make", "-j4", "-k"],
            cwd=target_dir, capture_output=True, text=True, timeout=300,
        )
        generated = os.path.join(target_dir, "compile_commands.json")
        if os.path.exists(generated):
            if generated != cc_path:
                shutil.copy2(generated, cc_path)
            return cc_path
    except (subprocess.TimeoutExpired, OSError):
        pass
    return _synthesize_compile_commands(target_dir, cc_path)


def _run_configure(target_dir):
    configure = os.path.join(target_dir, "configure")
    if os.path.exists(configure):
        try:
            subprocess.run(
                [configure], cwd=target_dir,
                capture_output=True, text=True, timeout=120,
            )
        except (subprocess.TimeoutExpired, OSError):
            pass


def _synthesize_compile_commands(target_dir, cc_path):
    commands = []
    exts = {".c", ".cpp", ".cc", ".cxx"}
    includes = _find_include_dirs(target_dir)
    include_flags = " ".join(f"-I{d}" for d in includes)

    for root, _dirs, files in os.walk(target_dir):
        for fname in sorted(files):
            ext = os.path.splitext(fname)[1].lower()
            if ext not in exts:
                continue
            fpath = os.path.join(root, fname)
            compiler = "cc" if ext == ".c" else "c++"
            commands.append({
                "directory": target_dir,
                "file": fpath,
                "command": f"{compiler} -c {include_flags} {fpath}",
            })

    with open(cc_path, "w") as fp:
        json.dump(commands, fp, indent=2)
    return cc_path


def _find_include_dirs(target_dir):
    dirs = {target_dir}
    for root, subdirs, files in os.walk(target_dir):
        for f in files:
            if f.endswith(".h") or f.endswith(".hpp"):
                dirs.add(root)
                break
        if len(dirs) > 50:
            break
    return sorted(dirs)
