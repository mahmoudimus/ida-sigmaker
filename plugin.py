"""HCLI entry point for the source package shipped beside this file."""

import importlib.util
from pathlib import Path
import sys


def _clear_package(name):
    # IDA may reload this entry point without unloading the UI modules.
    for key in tuple(sys.modules):
        if key == name or key.startswith(name + "."):
            del sys.modules[key]


def _load_plugin():
    # The installed sigmaker wheel supplies optional native extensions. IDA
    # must load the Python plugin from this checkout, even with a wheel present.
    source = Path(__file__).resolve().parent / "src/sigmaker/__init__.py"
    spec = importlib.util.spec_from_file_location("_sigmaker_hcli", source)
    package = importlib.util.module_from_spec(spec)
    _clear_package(spec.name)
    sys.modules[spec.name] = package
    try:
        spec.loader.exec_module(package)
    except BaseException:
        _clear_package(spec.name)
        raise
    return package.PLUGIN_ENTRY


_package_entry = _load_plugin()


def PLUGIN_ENTRY():
    # IDAPython runs this code with plugin.py's globals. A normal call here
    # lets the package entry point resolve SigMakerPlugin in its own globals.
    return _package_entry()
