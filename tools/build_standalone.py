"""Assemble the dependency-free IDA plugin without importing IDA or Qt."""

import argparse
import ast
import base64
from pathlib import Path

PACKAGE = Path(__file__).resolve().parents[1] / "src" / "sigmaker"
UI_MODULES = ("_project_ui", "_editor", "_window")


def _check_import(node, exports):
    available = exports.get(node.module, ())
    for alias in node.names:
        if node.level != 1 or alias.asname or alias.name not in available:
            raise ValueError(f"Unresolved standalone import: {ast.unparse(node)}")


def _ui_body(name, exports, shared_imports):
    """Drop the import header. Each dependency must already exist in the bundle."""
    path = PACKAGE / f"{name}.py"
    source = path.read_text(encoding="utf-8")
    body = ast.parse(source, filename=str(path)).body
    end = 0
    for node in body:
        if not isinstance(node, (ast.Import, ast.ImportFrom)):
            break
        if isinstance(node, ast.ImportFrom) and node.level:
            _check_import(node, exports)
        elif ast.dump(node) not in shared_imports:
            raise ValueError(f"Missing shared import in __init__.py: {ast.unparse(node)}")
        end = node.end_lineno
    exports[name] = {n.name for n in body if isinstance(n, (ast.ClassDef, ast.FunctionDef))}
    return "".join(source.splitlines(keepends=True)[end:]).strip() + "\n"


def build_standalone() -> str:
    """Inline UI modules at their re-exports, preserving the engine boundary."""
    path = PACKAGE / "__init__.py"
    source = path.read_text(encoding="utf-8")
    lines = source.splitlines(keepends=True)
    shared_imports = set()
    package = set()
    exports = {None: package}
    for node in ast.parse(source, filename=str(path)).body:
        if isinstance(node, (ast.ClassDef, ast.FunctionDef)):
            package.add(node.name)
        elif isinstance(node, (ast.Assign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            package.update(t.id for t in targets if isinstance(t, ast.Name))
        elif isinstance(node, ast.ImportFrom) and node.level:
            if node.module not in UI_MODULES or node.module in exports:
                raise ValueError(f"Unexpected UI import: {ast.unparse(node)}")
            body = _ui_body(node.module, exports, shared_imports)
            if node.module == "_window":
                logo = base64.b64encode((PACKAGE / "about.png").read_bytes())
                body = body.replace("_ABOUT_LOGO = None", f"_ABOUT_LOGO = {logo!r}")
            _check_import(node, exports)
            start, end = node.lineno - 1, node.end_lineno
            lines[start:end] = [body + "\n\n"] + [""] * (end - start - 1)
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            shared_imports.add(ast.dump(node))

    missing = set(UI_MODULES) - exports.keys()
    if missing:
        raise ValueError(f"Missing UI modules: {sorted(missing)}")
    source = "".join(lines)
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.ImportFrom) and node.level:
            raise ValueError(f"Relative import left at line {node.lineno}")
    compile(source, "sigmaker.py", "exec")
    return source


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", nargs="?", type=Path, default=Path("dist/sigmaker.py"))
    output = parser.parse_args().output
    source = build_standalone()
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_bytes(source.encode("utf-8"))
