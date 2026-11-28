import json
import os
import re
import shutil
import subprocess
import tempfile
from collections import defaultdict


SANITIZER_FLAGS = {
    "asan": ["-fsanitize=address", "-fno-omit-frame-pointer", "-g", "-O1"],
    "ubsan": ["-fsanitize=undefined", "-fno-omit-frame-pointer", "-g", "-O1"],
    "msan": ["-fsanitize=memory", "-fno-omit-frame-pointer", "-g", "-O1"],
}

CRASH_PATTERNS = {
    "heap-buffer-overflow": re.compile(r"heap-buffer-overflow", re.I),
    "stack-buffer-overflow": re.compile(r"stack-buffer-overflow", re.I),
    "heap-use-after-free": re.compile(r"heap-use-after-free", re.I),
    "double-free": re.compile(r"double-free|attempting free on", re.I),
    "null-deref": re.compile(r"SEGV on unknown address.*0x0+\b|null pointer", re.I),
    "out-of-bounds": re.compile(r"out of bounds|buffer-overflow", re.I),
    "use-of-uninitialized": re.compile(r"use-of-uninitialized", re.I),
    "integer-overflow": re.compile(r"integer overflow|signed integer overflow|unsigned integer overflow", re.I),
    "shift-exponent": re.compile(r"shift exponent", re.I),
    "divide-by-zero": re.compile(r"division by zero", re.I),
    "memory-leak": re.compile(r"detected memory leaks|SUMMARY.*leak", re.I),
}


class SanitizerConfirmer:
    def __init__(self, target_dir, build_dir=None, compiler="gcc", verbose=False):
        self.target_dir = os.path.abspath(target_dir)
        self.build_dir = build_dir or tempfile.mkdtemp(prefix="venom-confirm-")
        self.compiler = compiler
        self.verbose = verbose
        self._built = {}

    def build_with_sanitizer(self, sanitizer="asan", extra_flags=None):
        flags = list(SANITIZER_FLAGS.get(sanitizer, SANITIZER_FLAGS["asan"]))
        if extra_flags:
            flags.extend(extra_flags)

        c_files = []
        for root, _dirs, files in os.walk(self.target_dir):
            for f in sorted(files):
                if f.endswith((".c", ".cpp", ".cc")):
                    c_files.append(os.path.join(root, f))

        if not c_files:
            return None

        out_dir = os.path.join(self.build_dir, sanitizer)
        os.makedirs(out_dir, exist_ok=True)

        objects = []
        for src in c_files:
            obj = os.path.join(out_dir, os.path.basename(src) + ".o")
            cmd = [self.compiler] + flags + ["-c", src, "-o", obj,
                   "-I", self.target_dir, "-w"]
            try:
                subprocess.run(cmd, capture_output=True, text=True, timeout=60)
                if os.path.exists(obj):
                    objects.append(obj)
            except (subprocess.TimeoutExpired, OSError):
                continue

        if not objects:
            return None

        binary = os.path.join(out_dir, "venom-test")
        has_main = False
        for src in c_files:
            try:
                with open(src, errors="replace") as fh:
                    if re.search(r"\bmain\s*\(", fh.read()):
                        has_main = True
                        break
            except OSError:
                continue

        if has_main:
            cmd = [self.compiler] + flags + objects + ["-o", binary, "-lm"]
            try:
                result = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
                if result.returncode == 0 and os.path.exists(binary):
                    self._built[sanitizer] = binary
                    return binary
            except (subprocess.TimeoutExpired, OSError):
                pass

        self._built[sanitizer] = None
        return None

    def run_with_input(self, sanitizer="asan", stdin_data=None, args=None, timeout=10):
        binary = self._built.get(sanitizer)
        if not binary or not os.path.exists(binary):
            return None

        env = dict(os.environ)
        if sanitizer == "asan":
            env["ASAN_OPTIONS"] = "detect_leaks=1:halt_on_error=0:print_stats=1"
        elif sanitizer == "ubsan":
            env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=0"

        cmd = [binary] + (args or [])
        try:
            result = subprocess.run(
                cmd,
                input=stdin_data,
                capture_output=True,
                text=True,
                timeout=timeout,
                env=env,
            )
            return {
                "returncode": result.returncode,
                "stdout": result.stdout[:5000],
                "stderr": result.stderr[:10000],
                "signal": -result.returncode if result.returncode < 0 else None,
            }
        except subprocess.TimeoutExpired:
            return {"returncode": -1, "stdout": "", "stderr": "TIMEOUT", "signal": None}
        except OSError as e:
            return {"returncode": -1, "stdout": "", "stderr": str(e), "signal": None}

    def parse_sanitizer_output(self, output):
        if not output:
            return []

        stderr = output.get("stderr", "")
        stdout = output.get("stdout", "")
        combined = stderr + "\n" + stdout

        crashes = []
        for crash_type, pattern in CRASH_PATTERNS.items():
            if pattern.search(combined):
                file_match = re.search(r"(\S+\.[ch](?:pp|xx|c)?):(\d+)", combined)
                crashes.append({
                    "type": crash_type,
                    "file": file_match.group(1) if file_match else "",
                    "line": int(file_match.group(2)) if file_match else 0,
                    "returncode": output.get("returncode", 0),
                    "detail": _extract_asan_summary(combined),
                })

        return crashes

    def confirm_findings(self, findings, sanitizers=None, test_inputs=None):
        sanitizers = sanitizers or ["asan", "ubsan"]
        test_inputs = test_inputs or [None, b"", b"A" * 256, b"A" * 4096,
                                       b"\x00" * 64, b"%s%s%s%s%s%n"]
        results = []

        for san in sanitizers:
            if self.verbose:
                print(f"  Building with {san}...", end=" ", flush=True)
            binary = self.build_with_sanitizer(san)
            if not binary:
                if self.verbose:
                    print("failed (no main or compile error)")
                continue
            if self.verbose:
                print("ok")

            for inp in test_inputs:
                output = self.run_with_input(san, stdin_data=inp)
                crashes = self.parse_sanitizer_output(output)
                for crash in crashes:
                    crash["sanitizer"] = san
                    crash["input"] = repr(inp)[:100] if inp else "none"
                    results.append(crash)

        confirmed = self._match_findings(findings, results)
        return confirmed, results

    def _match_findings(self, findings, crashes):
        confirmed = []
        for f in findings:
            f_file = os.path.basename(f.get("file", ""))
            f_line = f.get("line", 0)
            f_cwe = f.get("cwe_id", 0)

            for crash in crashes:
                c_file = os.path.basename(crash.get("file", ""))
                if not c_file:
                    continue

                if f_file == c_file and abs(f_line - crash.get("line", 0)) <= 10:
                    f["confirmed"] = {
                        "sanitizer": crash["sanitizer"],
                        "crash_type": crash["type"],
                        "detail": crash.get("detail", ""),
                        "input": crash.get("input", ""),
                    }
                    confirmed.append(f)
                    break
                elif _cwe_matches_crash(f_cwe, crash["type"]):
                    if f_file == c_file:
                        f["confirmed"] = {
                            "sanitizer": crash["sanitizer"],
                            "crash_type": crash["type"],
                            "detail": crash.get("detail", ""),
                            "input": crash.get("input", ""),
                            "match": "cwe-type",
                        }
                        confirmed.append(f)
                        break

        return confirmed

    def cleanup(self):
        if self.build_dir and os.path.exists(self.build_dir):
            shutil.rmtree(self.build_dir, ignore_errors=True)


def _extract_asan_summary(text):
    lines = text.split("\n")
    summary_lines = []
    capture = False
    for line in lines:
        if "ERROR:" in line or "SUMMARY:" in line:
            capture = True
        if capture:
            summary_lines.append(line.strip())
            if len(summary_lines) >= 10:
                break
    return "\n".join(summary_lines) if summary_lines else ""


def _cwe_matches_crash(cwe_id, crash_type):
    cwe_crash_map = {
        119: {"heap-buffer-overflow", "stack-buffer-overflow", "out-of-bounds"},
        120: {"heap-buffer-overflow", "stack-buffer-overflow"},
        121: {"stack-buffer-overflow"},
        122: {"heap-buffer-overflow"},
        125: {"out-of-bounds", "heap-buffer-overflow"},
        787: {"out-of-bounds", "heap-buffer-overflow", "stack-buffer-overflow"},
        415: {"double-free"},
        416: {"heap-use-after-free"},
        476: {"null-deref"},
        190: {"integer-overflow"},
        191: {"integer-overflow"},
        369: {"divide-by-zero"},
        457: {"use-of-uninitialized"},
        401: {"memory-leak"},
    }
    return crash_type in cwe_crash_map.get(cwe_id, set())
