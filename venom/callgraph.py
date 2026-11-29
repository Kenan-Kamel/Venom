"""Venom Call Graph — tree-sitter-based cross-file call graph and taint reachability.

Parses C/C++ files with tree-sitter to extract function definitions, call sites,
and #include directives. Builds a whole-program call graph and computes taint
reachability via BFS from entry points.
"""

import os
import re
from collections import defaultdict
from dataclasses import dataclass, field

try:
    import tree_sitter_c as tsc
    from tree_sitter import Language, Parser
    HAS_TREE_SITTER = True
except ImportError:
    HAS_TREE_SITTER = False

_INCLUDE_RE = re.compile(r'^\s*#\s*include\s*"([^"]+)"', re.MULTILINE)


@dataclass
class FuncInfo:
    name: str
    file: str
    line: int
    end_line: int = 0
    is_static: bool = False
    params: list = field(default_factory=list)


class CallGraph:
    """Cross-file call graph built from tree-sitter parsing."""

    def __init__(self):
        self.functions: dict[str, FuncInfo] = {}
        self.calls: dict[str, set] = defaultdict(set)
        self.reverse: dict[str, set] = defaultdict(set)
        self.include_graph: dict[str, set] = defaultdict(set)
        self._parser = None

    def _get_parser(self):
        if self._parser is None and HAS_TREE_SITTER:
            self._parser = Parser(Language(tsc.language()))
        return self._parser

    def build(self, files, verbose=False):
        parser = self._get_parser()
        if parser is None:
            if verbose:
                print("  tree-sitter not available, falling back to regex")
            self._build_regex(files)
            return

        for fpath in files:
            try:
                with open(fpath, "rb") as f:
                    source = f.read()
                tree = parser.parse(source)
                self._extract_from_tree(tree.root_node, source, fpath)
                self._extract_includes(source.decode("utf-8", errors="replace"), fpath)
            except (OSError, Exception) as e:
                if verbose:
                    print(f"  Warning: failed to parse {fpath}: {e}")

    def _extract_from_tree(self, root, source, fpath):
        for node in self._walk(root):
            if node.type == "function_definition":
                self._process_function_def(node, source, fpath)

    def _process_function_def(self, node, source, fpath):
        declarator = node.child_by_field_name("declarator")
        if declarator is None:
            return

        func_name = self._find_identifier(declarator)
        if not func_name:
            return

        is_static = False
        for child in node.children:
            if child.type == "storage_class_specifier" and self._node_text(child, source) == "static":
                is_static = True
                break

        params = self._extract_params(declarator, source)

        info = FuncInfo(
            name=func_name,
            file=fpath,
            line=node.start_point[0] + 1,
            end_line=node.end_point[0] + 1,
            is_static=is_static,
            params=params,
        )

        key = f"{fpath}:{func_name}" if is_static else func_name
        self.functions[key] = info
        if not is_static:
            self.functions[func_name] = info

        body = node.child_by_field_name("body")
        if body:
            self._extract_calls(key if is_static else func_name, body, source)

    def _extract_calls(self, caller, body_node, source):
        for node in self._walk(body_node):
            if node.type == "call_expression":
                func_node = node.child_by_field_name("function")
                if func_node:
                    callee = self._node_text(func_node, source)
                    if callee and callee.isidentifier():
                        self.calls[caller].add(callee)
                        self.reverse[callee].add(caller)

    def _extract_includes(self, content, fpath):
        for m in _INCLUDE_RE.finditer(content):
            included = m.group(1)
            self.include_graph[fpath].add(included)

    def _extract_params(self, declarator, source):
        params = []
        param_list = None
        for child in declarator.children:
            if child.type == "parameter_list":
                param_list = child
                break
        if param_list is None:
            return params
        for child in param_list.children:
            if child.type == "parameter_declaration":
                name = self._find_param_name(child, source)
                type_text = self._node_text(child, source)
                params.append({"name": name or "", "type": type_text})
        return params

    def _find_param_name(self, param_node, source):
        decl = param_node.child_by_field_name("declarator")
        if decl:
            return self._find_identifier(decl)
        return None

    def _find_identifier(self, node):
        if node.type == "identifier":
            return node.text.decode("utf-8")
        for child in node.children:
            result = self._find_identifier(child)
            if result:
                return result
        return None

    def _node_text(self, node, source):
        return source[node.start_byte:node.end_byte].decode("utf-8", errors="replace")

    def _walk(self, node):
        yield node
        for child in node.children:
            yield from self._walk(child)

    # ── Regex fallback ──

    def _build_regex(self, files):
        func_def_re = re.compile(
            r"^[ \t]*(?:static\s+|inline\s+|extern\s+|__attribute__\S+\s+)*"
            r"(?:(?:unsigned|signed|long|short|const|volatile|struct|enum|union)\s+)*"
            r"\w+[\s*]+(\w+)\s*\([^)]*\)\s*\{",
            re.MULTILINE,
        )
        call_re = re.compile(r"\b(\w+)\s*\(")

        for fpath in files:
            try:
                with open(fpath, "r", errors="replace") as f:
                    content = f.read()
            except OSError:
                continue

            funcs = []
            for m in func_def_re.finditer(content):
                name = m.group(1)
                line = content[:m.start()].count("\n") + 1
                is_static = "static" in content[max(0, m.start() - 50):m.start()]
                self.functions[name] = FuncInfo(name=name, file=fpath, line=line, is_static=is_static)
                funcs.append((name, m.start()))

            for i, (fname, start) in enumerate(funcs):
                end = funcs[i + 1][1] if i + 1 < len(funcs) else len(content)
                body = content[start:end]
                for m in call_re.finditer(body):
                    callee = m.group(1)
                    if callee != fname and callee.isidentifier():
                        self.calls[fname].add(callee)
                        self.reverse[callee].add(fname)

            self._extract_includes(content, fpath)

    # ── Query API ──

    def get_callers(self, func_name, depth=1):
        visited = set()
        frontier = {func_name}
        for _ in range(depth):
            next_frontier = set()
            for f in frontier:
                for caller in self.reverse.get(f, set()):
                    if caller not in visited:
                        visited.add(caller)
                        next_frontier.add(caller)
            frontier = next_frontier
        return visited

    def get_callees(self, func_name, depth=1):
        visited = set()
        frontier = {func_name}
        for _ in range(depth):
            next_frontier = set()
            for f in frontier:
                for callee in self.calls.get(f, set()):
                    if callee not in visited:
                        visited.add(callee)
                        next_frontier.add(callee)
            frontier = next_frontier
        return visited

    def compute_reachability(self, entry_points):
        """BFS from entry points through call graph. Returns set of reachable functions."""
        reachable = set()
        queue = list(entry_points)
        while queue:
            func = queue.pop(0)
            if func in reachable:
                continue
            reachable.add(func)
            for callee in self.calls.get(func, set()):
                if callee not in reachable:
                    queue.append(callee)
        return reachable

    def taint_reachability(self, entry_points, findings):
        """For each finding, determine if its function is reachable from an entry point.

        Returns dict mapping finding_id -> {"reachable": bool, "path": list[str]}
        """
        reachable = self.compute_reachability(entry_points)

        result = {}
        for f in findings:
            func = f.get("function", "")
            fid = f.get("id", "")
            if func in reachable:
                path = self._find_path(entry_points, func)
                result[fid] = {"reachable": True, "path": path}
            else:
                result[fid] = {"reachable": False, "path": []}
        return result

    def _find_path(self, sources, target, max_depth=10):
        """BFS shortest path from any source to target."""
        from collections import deque
        queue = deque()
        for s in sources:
            if s == target:
                return [s]
            queue.append((s, [s]))
        visited = set(sources)

        while queue:
            current, path = queue.popleft()
            if len(path) > max_depth:
                continue
            for callee in self.calls.get(current, set()):
                if callee == target:
                    return path + [callee]
                if callee not in visited:
                    visited.add(callee)
                    queue.append((callee, path + [callee]))
        return []
