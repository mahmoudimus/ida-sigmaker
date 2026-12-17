"""
sigmaker.py - IDA Python Signature Maker
https://github.com/mahmoudimus/ida-sigmaker

by @mahmoudimus (Mahmoud Abdelkader)
"""

from __future__ import annotations

import array
import contextlib
import contextvars
import csv
import dataclasses
import difflib
import enum
import functools
import io
import itertools
import json
import logging
import os
import pathlib
import re
import string
import sys
import time
import traceback
import types
import typing
import weakref

import ida_allins
import ida_registry
import idaapi
import idc

_IDA_IS_IDAQ = getattr(idaapi, "is_idaq", None)
_IDA_WARNING = getattr(idaapi, "warning", None)

__author__ = "mahmoudimus"
__version__ = "1.17.2"

PLUGIN_NAME: str = "Signature Maker (py)"
PLUGIN_VERSION: str = __version__
PLUGIN_AUTHOR: str = __author__


WILDCARD_POLICY_CTX: contextvars.ContextVar["WildcardPolicy"] = contextvars.ContextVar(
    "wildcard_policy"
)
_UI_SERVICES_CTX: contextvars.ContextVar["UIServices"] = contextvars.ContextVar(
    "ui_services"
)
_SPEEDUPS_CTX: contextvars.ContextVar["_Speedups"] = contextvars.ContextVar(
    "speedups"
)


@contextlib.contextmanager
def _null_progress(*args, **kwargs) -> typing.Iterator[None]:
    """Provide a headless progress context."""
    yield


def _never_cancel() -> bool:
    return False


def _ignore_progress_message(message: str) -> None:
    """Discard progress updates when the host has no UI."""


@dataclasses.dataclass(frozen=True, slots=True)
class UIServices:
    """Context-local UI hooks selected for the current IDA host."""

    #: Factory for the progress context used while loading and searching.
    progress: typing.Callable[..., typing.ContextManager[object]] = _null_progress
    #: Cheap predicate polled periodically by long-running search loops.
    cancel_requested: typing.Callable[[], bool] = _never_cancel
    #: Update the message shown by the current progress scope, when there is one.
    replace_progress_message: typing.Callable[[str], None] = _ignore_progress_message
    #: Whether a nested operation may open its own progress scope.
    allow_nested_progress: bool = True
    _ctx = _UI_SERVICES_CTX

    @classmethod
    def current(cls) -> "UIServices":
        return cls._ctx.get(_DEFAULT_UI_SERVICES)

    @classmethod
    @contextlib.contextmanager
    def use(cls, services: "UIServices") -> typing.Iterator["UIServices"]:
        token = cls._ctx.set(services)
        try:
            yield services
        finally:
            cls._ctx.reset(token)


_HEADLESS_UI = UIServices()
_DEFAULT_UI_SERVICES = _HEADLESS_UI


class _SimdSignatureProtocol(typing.Protocol):
    """Native signature shape used by the optional scan extension."""

    size_bytes: int


class _SpeedupsModule(typing.Protocol):
    """Structurally validated entry points exposed by the native extension."""

    def Signature(self, ida_signature: str) -> _SimdSignatureProtocol: ...

    def scan_bytes(
        self,
        data_mv: memoryview,
        sig: _SimdSignatureProtocol,
    ) -> int: ...

    def build_byte_index(
        self, data_mv: memoryview
    ) -> tuple["array.array", "array.array"]: ...

    def seed_offsets(
        self,
        bucket: "array.array",
        anchor_offset: int,
        pattern_size: int,
        buffer_size: int,
    ) -> tuple["array.array", int]: ...

    def refine_offsets(
        self,
        data_mv: memoryview,
        candidates: "array.array",
        count: int,
        index: int,
        value: int,
        mask: int,
    ) -> int: ...

    def filter_offsets_by_search_ranges(
        self,
        candidates: "array.array",
        count: int,
        pattern_size: int,
        range_starts: typing.Sequence[int],
        range_ends: typing.Sequence[int],
    ) -> int: ...


@dataclasses.dataclass(frozen=True, slots=True)
class _Speedups:
    """One validated optional native backend and its local UI state."""

    REQUIRED_API: typing.ClassVar[int] = 1
    REQUIRED_SYMBOLS: typing.ClassVar[tuple[str, ...]] = (
        "Signature",
        "scan_bytes",
        "build_byte_index",
        "seed_offsets",
        "refine_offsets",
        "filter_offsets_by_search_ranges",
    )

    module: typing.Optional[_SpeedupsModule] = None
    diagnostic: typing.Optional[str] = None
    path: typing.Optional[pathlib.Path] = None
    notice_shown: bool = False

    @property
    def available(self) -> bool:
        return self.module is not None

    @classmethod
    def current(cls) -> "_Speedups":
        return _SPEEDUPS_CTX.get(_DEFAULT_SPEEDUPS)

    @classmethod
    @contextlib.contextmanager
    def use(cls, speedups: "_Speedups") -> typing.Iterator["_Speedups"]:
        token = _SPEEDUPS_CTX.set(speedups)
        try:
            yield speedups
        finally:
            _SPEEDUPS_CTX.reset(token)

    @classmethod
    def from_module(cls, module: object) -> "_Speedups":
        """Return enabled or disabled state after validating ``module``.

        Marker-less extensions predate the API-range declaration. They remain
        eligible when they satisfy the complete callable contract.
        """
        module_path = getattr(module, "__file__", None)
        path = pathlib.Path(module_path) if isinstance(module_path, str) else None
        marker_missing = object()
        api_min = getattr(module, "SPEEDUPS_API_MIN", marker_missing)
        api_max = getattr(module, "SPEEDUPS_API_MAX", marker_missing)
        if api_min is not marker_missing or api_max is not marker_missing:
            if (
                api_min is marker_missing
                or api_max is marker_missing
                or type(api_min) is not int
                or type(api_max) is not int
            ):
                return cls(
                    diagnostic=(
                        "the loaded extension has an incomplete or invalid "
                        "speedups API declaration"
                    ),
                    path=path,
                )
            if api_min > api_max:
                return cls(
                    diagnostic="the loaded extension declares an invalid speedups API range",
                    path=path,
                )
            if not api_min <= cls.REQUIRED_API <= api_max:
                return cls(
                    diagnostic=(
                        "the loaded SIMD speedups extension is out of date; "
                        "update SigMaker"
                    ),
                    path=path,
                )
        for name in cls.REQUIRED_SYMBOLS:
            if not callable(getattr(module, name, None)):
                return cls(
                    diagnostic=f"the loaded extension is missing required callable {name}",
                    path=path,
                )
        native = typing.cast(_SpeedupsModule, module)
        # Pre-#103 builds advertise API 1 but can skip NEON lanes or the
        # upper half of an AVX2 block. Probe default dispatch at startup.
        try:
            signature = native.Signature("AB CD")
            for first in (3, 20):
                data = bytes(first) + b"\xab\xcd" + bytes(3) + b"\xab\xcd" + bytes(64)
                hit = native.scan_bytes(memoryview(data), signature)
                if hit != first:
                    raise ValueError(f"expected offset {first}, got {hit}")
        except Exception as exc:
            return cls(
                diagnostic=f"SIMD first-match check failed ({exc}). Update or rebuild the extension",
                path=path,
            )
        return cls(module=native, path=path)

    @classmethod
    def configure(cls, module: object) -> bool:
        """Validate and install the optional speedups extension."""
        speedups = cls.from_module(module)
        _SPEEDUPS_CTX.set(speedups)
        return speedups.available

    @staticmethod
    def ida_python_interpreter() -> typing.Optional[pathlib.Path]:
        """Find an executable under IDA's Python prefix, if one is exposed."""
        prefix = pathlib.Path(sys.exec_prefix)
        names = (
            ("python.exe", "python3.exe")
            if os.name == "nt"
            else ("python3", "python")
        )
        candidates = [prefix / name for name in names]
        candidates.extend(prefix / "bin" / name for name in names)
        for candidate in candidates:
            if candidate.is_file():
                return candidate
        return None

    def remediation_message(self) -> str:
        """Describe how to update this incompatible extension."""
        reason = self.diagnostic or "the extension is incompatible"
        extension_path = str(self.path) if self.path else "unavailable"
        lines = [
            "SigMaker disabled optional SIMD speedups.",
            "",
            f"Reason: {reason}",
            f"Loaded extension: {extension_path}",
            "",
            "Update the installation, then restart IDA:",
            "- Installed with HCLI: hcli plugin upgrade SigMaker",
        ]
        interpreter = self.ida_python_interpreter()
        if interpreter is not None:
            lines.append(
                "- Installed manually: "
                f'"{interpreter}" -m pip install --upgrade "sigmaker=={PLUGIN_VERSION}"'
            )
        lines.extend(
            (
                "",
                "If the problem remains after updating, report it at:",
                "https://github.com/mahmoudimus/ida-sigmaker/issues",
            )
        )
        return "\n".join(lines)

    @classmethod
    def log_remediation(cls) -> None:
        """Log one startup diagnostic when the optional extension is stale."""
        speedups = cls.current()
        if speedups.diagnostic is not None:
            LOGGER.warning("%s", speedups.remediation_message())

    @classmethod
    def show_remediation(cls) -> bool:
        """Show one GUI-only update prompt for an incompatible extension."""
        speedups = cls.current()
        if (
            speedups.notice_shown
            or speedups.available
            or speedups.diagnostic is None
            or not _is_graphical_ida()
        ):
            return False
        if not callable(_IDA_WARNING):
            return False
        try:
            _IDA_WARNING(speedups.remediation_message())
        except Exception:
            LOGGER.warning("Unable to display the SIMD speedups update prompt")
            return False
        _SPEEDUPS_CTX.set(dataclasses.replace(speedups, notice_shown=True))
        return True


_DEFAULT_SPEEDUPS = _Speedups()

# Context-local state does not cross into a fresh threading.Thread. Its work
# stays correct with Python fallbacks until the embedding code binds a snapshot.


SIMD_SPEEDUP_AVAILABLE = False
with contextlib.suppress(ImportError):
    from sigmaker._speedups import simd_scan

    _SimdSignature = simd_scan.Signature
    _simd_scan_bytes = simd_scan.scan_bytes
    _Speedups.configure(simd_scan)


def _load_speedups_sibling() -> bool:
    """Load the compiled _speedups extension that sits next to this file.

    The package-level `from sigmaker._speedups import simd_scan` above
    resolves to whatever `sigmaker` is first on sys.path. In a dev or
    symlink layout (e.g. IDA loading this file from a source tree while a
    pip-installed `sigmaker` namespace package without a matching compiled
    extension shadows it), that import yields nothing. When this file lives
    in a real package directory with a sibling `_speedups/`, load the
    extension by path instead. Returns True on success.

    No-ops for the shipped single-file `sigmaker.py`, which has no sibling
    `_speedups/` directory and relies on the pip-installed extension.
    """
    global simd_scan, _SimdSignature, _simd_scan_bytes

    import importlib.machinery
    import importlib.util

    speedups_dir = pathlib.Path(__file__).resolve().parent / "_speedups"
    if not speedups_dir.is_dir():
        return False
    for suffix in importlib.machinery.EXTENSION_SUFFIXES:
        candidate = speedups_dir / f"simd_scan{suffix}"
        if not candidate.exists():
            continue
        # The spec name's final component must be "simd_scan" so the C
        # extension loader finds its PyInit_simd_scan export.
        spec = importlib.util.spec_from_file_location(
            "sigmaker._speedups.simd_scan", candidate
        )
        if spec is None or spec.loader is None:
            continue
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        simd_scan = module
        _SimdSignature = simd_scan.Signature
        _simd_scan_bytes = simd_scan.scan_bytes
        return _Speedups.configure(simd_scan)
    return False


if not _Speedups.current().available:
    with contextlib.suppress(Exception):
        _load_speedups_sibling()

SIMD_SPEEDUP_AVAILABLE = _Speedups.current().available


# How many matches a scan loop processes between cancellation polls.
# idaapi.user_cancelled() is not a cheap predicate: it pumps the UI event
# loop, so each call costs on the order of a millisecond. A short, common
# pattern can match tens of millions of positions, so polling too often makes
# the poll itself a multi-second cost (observed: 4,755 polls = 6.7s at an 8192
# stride). Polling every 65536 matches keeps that overhead near a second while
# leaving cancel responsive: the inter-poll scan work is only tens of
# milliseconds.
_CANCEL_POLL_STRIDE: int = 65536


def configure_logging(
    logger=None,
    logging_name="sigmaker",
    level=logging.INFO,
    handler_filters=None,
    fmt_str="[%(levelname)s] @ %(message)s",
):
    if logger is None:
        logger = logging.getLogger(logging_name)

    logger.propagate = False
    logger.setLevel(level)
    formatter = logging.Formatter(fmt_str)
    handler = logging.StreamHandler()
    handler.setFormatter(formatter)
    handler.setLevel(level)

    # Add the custom filter if every_n is specified.
    if handler_filters is not None:
        for _filter in handler_filters:
            handler.addFilter(_filter)

    for existing_handler in logger.handlers[:]:
        logger.removeHandler(existing_handler)
        existing_handler.close()

    if not logger.handlers:
        logger.addHandler(handler)
    return logger


LOGGER = configure_logging()

# Set to True to enable verbose debug logging for progress reporter initialization
DEBUGGING_MODE = False

_IDA_USER_CANCELLED = getattr(idaapi, "user_cancelled", None)


def _is_graphical_ida() -> bool:
    """Return whether this IDAPython host has the interactive IDA UI."""
    if not callable(_IDA_IS_IDAQ):
        return False
    try:
        return _IDA_IS_IDAQ() is True
    except Exception:
        return False


_Speedups.log_remediation()


def idaapi_user_canceled() -> bool:
    """Poll IDA cancellation when its UI API is available."""
    if not callable(_IDA_USER_CANCELLED):
        return False
    try:
        return bool(_IDA_USER_CANCELLED())
    except Exception:
        return False


def _load_qmessage_box_cls():
    """Load QMessageBox class compatible with IDA's Qt version.

    Returns the QMessageBox class for the Qt version in use, or None if unavailable.
    """
    try:
        if ida_version() < (9, 2):
            from PyQt5.QtWidgets import QMessageBox  # type: ignore
            return QMessageBox
        else:
            from PySide6.QtWidgets import QMessageBox  # type: ignore
            return QMessageBox
    except ImportError:
        return None


class UserCanceledError(Exception):
    """Exception raised when user cancels a long-running operation."""


class ProgressReporter(typing.Protocol):
    """Protocol for objects that can report progress and allow cancellation.

    This protocol defines the interface for progress reporting during long-running
    operations. Implementations can provide UI feedback, check for cancellation,
    and track progress metadata.
    """

    @property
    def elapsed_time(self) -> float:
        """Return the elapsed time since the operation started."""
        ...

    def should_cancel(self) -> bool:
        """Check if the operation should be canceled.

        Returns:
            True if the operation should be canceled, False otherwise
        """
        ...

    def enabled(self) -> bool:
        """Check if progress reporting is enabled.

        Returns:
            True if progress reporting is enabled, False otherwise
        """
        ...


@dataclasses.dataclass
class ExponentialBackoffTimer:
    """Manages exponential backoff timing for periodic prompts.

    This timer works with elapsed time (seconds since start) rather than
    absolute timestamps, making it easy to test without mocking time functions.

    The timer implements exponential backoff: after each prompt is acknowledged,
    the interval doubles. For example, with initial_interval=10:
    - First prompt at 10 seconds
    - User responds at 13 seconds → next prompt at 13 + 20 = 33 seconds
    - User responds at 36 seconds → next prompt at 36 + 40 = 76 seconds

    Attributes:
        initial_interval: Initial interval in seconds before first prompt
    """

    initial_interval: float
    _current_interval: float = dataclasses.field(init=False)
    _next_prompt_at: float = dataclasses.field(init=False)  # Elapsed time when next prompt should show

    def __post_init__(self):
        """Initialize timer with first prompt scheduled at initial_interval."""
        self._current_interval = self.initial_interval
        self._next_prompt_at = self.initial_interval

    def should_prompt(self, elapsed_time: float) -> bool:
        """Check if it's time to show a prompt given elapsed time since start.

        Args:
            elapsed_time: Seconds elapsed since the operation started

        Returns:
            True if elapsed_time >= next scheduled prompt time
        """
        return elapsed_time >= self._next_prompt_at

    def acknowledge_prompt(self, current_elapsed_time: float) -> None:
        """User responded to prompt. Schedule next one with doubled interval.

        Args:
            current_elapsed_time: Current elapsed time when user responded
        """
        self._current_interval *= 2
        self._next_prompt_at = current_elapsed_time + self._current_interval

    @property
    def current_interval(self) -> float:
        """Get the current backoff interval in seconds."""
        return self._current_interval

    @property
    def next_prompt_at(self) -> float:
        """Get when (in elapsed seconds) the next prompt should occur."""
        return self._next_prompt_at


@dataclasses.dataclass
class CheckContinuePrompt:
    """Progress reporter that prompts the user to continue when work takes too long.

    This class implements the ProgressReporter protocol and provides exponential
    backoff prompting. It can be used to wrap long-running operations and give
    users the ability to cancel if the operation takes too long.

    Attributes:
        metadata: Static metadata to display in prompts
        cancel_func: Function to call when user cancels (returns its value)
        enable_prompt: Whether to enable prompting (default: True)
        prompt_interval: Initial interval in seconds before first prompt (default: 120)
        logger: Optional logger for debug messages
    """

    metadata: typing.Optional[dict[str, typing.Any]] = None
    cancel_func: typing.Optional[typing.Callable[[], typing.Any]] = None
    enable_prompt: bool = True
    prompt_interval: int = 120
    logger: typing.Optional[logging.Logger] = None

    start_time: float = dataclasses.field(init=False)
    _timer: ExponentialBackoffTimer = dataclasses.field(init=False)
    _user_canceled: bool = dataclasses.field(default=False, init=False, repr=False)

    def __post_init__(self) -> None:
        self.start_time = time.time()
        self._timer = ExponentialBackoffTimer(initial_interval=float(self.prompt_interval))
        if DEBUGGING_MODE and self.logger is not None:
            self.logger.info(
                "CheckContinuePrompt initialized: enable_prompt=%s, prompt_interval=%d seconds",
                self.enable_prompt,
                self.prompt_interval,
            )

    @property
    def elapsed_time(self) -> float:
        """Return the elapsed time since the operation started."""
        return time.time() - self.start_time

    def should_cancel(self) -> bool:
        """Check if the operation should be canceled.

        This method checks both if the user has already canceled and if
        it's time to prompt the user again based on elapsed time.

        Returns:
            True if the operation should be canceled, False otherwise

        Raises:
            UserCanceledError: If user cancels and no cancel_func is provided
        """
        # Already canceled
        if self._user_canceled:
            return True

        # Wait-box cancel: propagate regardless of whether prompts are enabled.
        if idaapi_user_canceled():
            self._user_canceled = True
            if self.logger is not None:
                self.logger.info(
                    "Wait-box cancel detected at %.1fs", self.elapsed_time
                )
            return True

        # Check if it's time to prompt
        if self._should_prompt() and self._timer.should_prompt(self.elapsed_time):
            if self.logger is not None:
                self.logger.info(
                    "Showing continue prompt at %.1f seconds (threshold: %.1f)",
                    self.elapsed_time,
                    self._timer.next_prompt_at,
                )
            message = self._format_message()
            if not self._ask_to_continue(message):
                self._user_canceled = True
                if self.logger is not None:
                    self.logger.info("User canceled operation")
                if self.cancel_func is None:
                    raise UserCanceledError("User canceled")
                return True

            # User chose to continue - update timer for next prompt with exponential backoff
            self._timer.acknowledge_prompt(self.elapsed_time)
            if self.logger is not None:
                self.logger.info(
                    "User chose to continue. Next prompt in %.1f seconds at %.1f seconds total (%.1f minutes)",
                    self._timer.current_interval,
                    self._timer.next_prompt_at,
                    self._timer.next_prompt_at / 60.0,
                )

        return False

    def _format_message(self, func_name: str = "Operation") -> str:
        """Format the prompt message with current progress information."""
        minutes = int(self.elapsed_time // 60)
        seconds = int(self.elapsed_time % 60)
        time_str = f"{minutes}m {seconds}s" if minutes else f"{seconds}s"
        message_lines = [f"{func_name} has been running for {time_str}.", ""]

        if self.metadata:
            for key, value in self.metadata.items():
                message_lines.append(f"{key}: {value}")
            message_lines.append("")

        message_lines.append("Continue?")
        return "\n".join(message_lines)

    def _ask_to_continue(self, message: str) -> bool:
        """Prompt the user to continue with Qt dialog or IDA fallback."""
        qmessagebox = _load_qmessage_box_cls()
        if qmessagebox is not None:
            reply = qmessagebox.question(
                None,
                "Continue execution?",
                message,
                qmessagebox.Yes | qmessagebox.No,
                qmessagebox.No,
            )
            return reply == qmessagebox.Yes

        # Fallback to IDA's built-in dialog
        reply = idaapi.ask_yn(idaapi.ASKBTN_NO, message)
        return reply == idaapi.ASKBTN_YES

    def _should_prompt(self) -> bool:
        """Check if prompting is enabled and configured."""
        return self.enable_prompt and self.prompt_interval > 0

    def enabled(self) -> bool:
        """Check if progress reporting is enabled.

        Returns:
            True if progress reporting is enabled, False otherwise
        """
        return self.enable_prompt


class Unexpected(Exception):
    """Exception type used throughout the module to indicate unexpected errors."""


@functools.total_ordering
@dataclasses.dataclass(frozen=True)
class IDAVersionInfo:
    major: int
    minor: int
    sdk_version: int

    def __eq__(self, other):
        if isinstance(other, IDAVersionInfo):
            return (self.major, self.minor) == (other.major, other.minor)
        if isinstance(other, tuple):
            return (self.major, self.minor) == tuple(other[:2])
        return NotImplemented

    def __lt__(self, other):
        if isinstance(other, IDAVersionInfo):
            return (self.major, self.minor) < (other.major, other.minor)
        if isinstance(other, tuple):
            return (self.major, self.minor) < tuple(other[:2])
        return NotImplemented

    @staticmethod
    @functools.cache
    def ida_version():
        """
        Returns an IDAVersionInfo instance for the current IDA kernel version.

        The returned object supports comparison with tuples, e.g.:
            if IDAVersionInfo.ida_version() >= (9, 2):
                ...
        """
        version_str: str = idaapi.get_kernel_version()  # e.g. "9.1"
        sdk_version: int = idaapi.IDA_SDK_VERSION
        major, minor = map(int, version_str.split("."))
        return IDAVersionInfo(major, minor, sdk_version)


ida_version = IDAVersionInfo.ida_version


def is_address_marked_as_code(ea: int) -> bool:
    """Returns True if the specified address (ea) is marked as code in the disassembled binary."""
    return idaapi.is_code(idaapi.get_flags(ea))


# Buffer used to cache the entire database when scanning for signatures.
@dataclasses.dataclass(slots=True)
class InMemoryBuffer:
    """
    Provides fast access to the IDA database as a contiguous buffer, supporting
    both segment-based and input-file-based loading. Also provides helpers to
    translate between file offsets and IDA addresses.
    """

    class LoadMode(enum.Enum):
        SEGMENTS = "segments"
        FILE = "file"

    file_path: pathlib.Path
    mode: LoadMode = dataclasses.field(default=LoadMode.SEGMENTS)
    _buffer: bytearray = dataclasses.field(
        default_factory=bytearray, init=False, repr=False
    )
    # (buffer_offset, seg_start_ea, size) per loaded segment, in buffer order.
    # Segments are concatenated tightly, so a buffer offset does not equal an
    # address once segments are non-contiguous (e.g. an extra binary loaded at a
    # distant address). This maps a match offset back to its real address (#68).
    _segments: list = dataclasses.field(
        default_factory=list, init=False, repr=False
    )

    @property
    def file_size(self) -> int:
        return idaapi.retrieve_input_file_size()

    @property
    def imagebase(self) -> int:
        return idaapi.get_imagebase()

    def _load_segments(self):
        """Load all IDA segments into a single contiguous bytearray buffer,
        recording each segment's buffer offset so a match offset can be mapped
        back to its real address (segments need not be contiguous, #68)."""
        buf = self._buffer
        seg = idaapi.get_first_seg()
        previous_start: typing.Optional[int] = None
        while seg:
            start_ea = int(seg.start_ea)
            if previous_start is not None and start_ea <= previous_start:
                raise RuntimeError(
                    "IDA segment iteration did not advance: "
                    f"0x{start_ea:X} after 0x{previous_start:X}"
                )
            previous_start = start_ea
            size = int(seg.end_ea) - start_ea
            data = idaapi.get_bytes(start_ea, size)
            if data:
                self._segments.append((len(buf), start_ea, len(data)))
                buf.extend(data)
            seg = idaapi.get_next_seg(start_ea)

    def offset_mapper(self) -> typing.Callable[[int], int]:
        """Return a callable that maps ASCENDING buffer offsets to real IDA
        addresses. Segments are concatenated tightly even when their addresses
        are not contiguous, so ``imagebase + offset`` is wrong past the first
        non-contiguous segment (#68). The callable walks the segment map with a
        forward cursor, so mapping a run of ascending match offsets costs
        amortized O(1) each (vs a per-match binary search). Falls back to
        ``imagebase + offset`` when there is no segment map (FILE mode).
        """
        segs = self._segments
        if not segs:
            imagebase = self.imagebase
            return lambda offset: imagebase + offset
        state = [0]

        def _map(offset: int) -> int:
            i = state[0]
            while i + 1 < len(segs) and segs[i + 1][0] <= offset:
                i += 1
            state[0] = i
            buf_off, seg_ea, _size = segs[i]
            return seg_ea + (offset - buf_off)

        return _map

    def _search_ranges(
        self,
        scope: typing.Optional[tuple[int, int]] = None,
    ) -> typing.Iterator[tuple[int, int]]:
        """Yield ranges contiguous in both buffer offsets and IDA addresses."""
        segments = self._segments or (
            (0, self.imagebase, len(self._buffer)),
        )
        pending_start: typing.Optional[int] = None
        pending_end = 0
        pending_ea_end = 0
        for offset, segment_ea, size in segments:
            start_ea = segment_ea
            end_ea = segment_ea + size
            if scope is not None:
                start_ea = max(start_ea, scope[0])
                end_ea = min(end_ea, scope[1])
                if start_ea >= end_ea:
                    continue

            start = offset + start_ea - segment_ea
            end = offset + end_ea - segment_ea
            if (
                pending_start is not None
                and pending_end == start
                and pending_ea_end == start_ea
            ):
                pending_end = end
                pending_ea_end = end_ea
                continue

            if pending_start is not None:
                yield pending_start, pending_end
            pending_start = start
            pending_end = end
            pending_ea_end = end_ea

        if pending_start is not None:
            yield pending_start, pending_end

    def _load_single_segment(self, ea: int):
        """Load only the segment containing ``ea`` (issue #64), recording it in
        the segment map so offset_mapper resolves match addresses correctly.

        Falls back to loading all segments when ``ea`` is not inside any
        segment, so callers never end up with an empty corpus by accident.
        """
        seg = idaapi.getseg(ea)
        if seg is None:
            self._load_segments()
            return
        data = idaapi.get_bytes(seg.start_ea, seg.end_ea - seg.start_ea)
        if data:
            self._segments.append((len(self._buffer), int(seg.start_ea), len(data)))
            self._buffer.extend(data)

    def _load_input_file(self):
        """Load the original input file into a buffer."""
        if not self.file_path.exists():
            raise RuntimeError(f"Input file {self.file_path} does not exist.")
        with self.file_path.open("rb") as f:
            self._buffer = bytearray(f.read())

    @classmethod
    def load(
        cls,
        file_path: str | pathlib.Path | None = None,
        mode: "InMemoryBuffer.LoadMode" = LoadMode.SEGMENTS,
        scope_ea: typing.Optional[int] = None,
    ) -> "InMemoryBuffer":
        """
        Load the buffer using the specified mode.
        mode: _LoadMode.SEGMENTS (default) or _LoadMode.FILE
        scope_ea: in SEGMENTS mode, load only the segment containing this
            address instead of all segments (issue #64). Ignored in FILE mode.
        """
        if file_path is None:
            file_path = idaapi.get_input_file_path()
        if isinstance(file_path, str):
            file_path = pathlib.Path(file_path)
        instance = cls(file_path=file_path, mode=mode)
        if mode == cls.LoadMode.FILE:
            instance._load_input_file()
        elif scope_ea is not None:
            instance._load_single_segment(scope_ea)
        else:
            instance._load_segments()
        return instance

    def data(self) -> memoryview:
        """
        Return a memoryview of the buffer, loading if necessary.
        mode: _LoadMode.SEGMENTS or _LoadMode.FILE
        """
        return memoryview(self._buffer)

    def clear(self):
        """Clear the buffer (for testing or reloading)."""
        self._buffer.clear()

    # Address translation helpers

    def file_offset_to_ida_addr(self, file_offset: int) -> int:
        """
        Convert a file offset (from the input file) to an IDA address.
        Only valid in 'file' mode.
        """
        if self.mode != self.LoadMode.FILE:
            raise RuntimeError("file_offset_to_ida_addr is only valid in 'file' mode.")
        return self.imagebase + file_offset

    def ida_addr_to_file_offset(self, ida_addr: int) -> int:
        """
        Convert an IDA address to a file offset (from the input file).
        Only valid in 'file' mode.
        """
        if self.mode != self.LoadMode.FILE:
            raise RuntimeError("ida_addr_to_file_offset is only valid in 'file' mode.")
        return ida_addr - self.imagebase

    def segment_offset_to_ida_addr(self, seg_offset: int) -> int:
        """
        Convert a segment buffer offset to an IDA address.
        Only valid in 'segments' mode.
        """
        if self.mode != self.LoadMode.SEGMENTS:
            raise RuntimeError(
                "segment_offset_to_ida_addr is only valid in 'segments' mode."
            )
        return self.imagebase + seg_offset

    def ida_addr_to_segment_offset(self, ida_addr: int) -> int:
        """
        Convert an IDA address to a segment buffer offset.
        Only valid in 'segments' mode.
        """
        if self.mode != self.LoadMode.SEGMENTS:
            raise RuntimeError(
                "ida_addr_to_segment_offset is only valid in 'segments' mode."
            )
        return ida_addr - self.imagebase


@dataclasses.dataclass
class SigMakerConfig:
    """Configuration for SigMaker operations.

    This class holds all the configuration parameters needed for
    SigMaker operations.
    """

    output_format: SignatureType
    wildcard_operands: bool
    continue_outside_of_function: bool
    wildcard_optimized: bool
    enable_continue_prompt: bool = False
    ask_longer_signature: bool = True
    print_top_x: int = 5
    max_single_signature_length: int = 100
    max_xref_signature_length: int = 250
    # Seconds before first prompt. -1 (or 0) disables the periodic
    # "Continue?" popup -- the wait-box Cancel button still works.
    prompt_interval: int = -1
    # Issue #22: when True, cancelling a unique-signature search emits the
    # partial signature with its match count instead of nothing. Default off.
    output_partial_on_cancel: bool = False
    # Issue #64: when True, scope uniqueness to the segment containing the
    # anchor instead of the whole database. Lets you sign functions that are
    # duplicated across segments (e.g. a boot section and a main section) as
    # long as the eventual search is scoped to the same segment. Default off.
    scope_to_segment: bool = False
    # Issue #97: on AArch64, wildcard only the bytes holding move-wide
    # immediates and non-SP load/store displacements (struct member offsets),
    # and/or only the bytes holding register fields. Default off.
    wildcard_struct_offsets: bool = False
    wildcard_register_fields: bool = False

    @classmethod
    def quick_defaults(cls) -> "SigMakerConfig":
        """What the right-click actions use before the dialog has ever run:
        the dialog's own defaults."""
        return cls(
            output_format=SignatureType.IDA,
            wildcard_operands=True,
            continue_outside_of_function=False,
            wildcard_optimized=True,
        )


@dataclasses.dataclass(slots=True, frozen=True, repr=False)
class Match:
    """Container for a single match.

    Acts like an int, but can also carry optional derived address metadata.
    """

    #: Effective address of the match.
    address: int
    #: Imagebase-relative offset for this match, when known.
    rva: typing.Optional[int] = dataclasses.field(
        default=None, kw_only=True, compare=False, hash=False, repr=False
    )
    #: Input-file offset for this match, when IDA can resolve it.
    file_offset: typing.Optional[int] = dataclasses.field(
        default=None, kw_only=True, compare=False, hash=False, repr=False
    )

    def __repr__(self) -> str:
        return f"Match(address={hex(self.address)})"

    def __str__(self) -> str:
        return hex(self.address)

    def __int__(self) -> int:
        return self.address

    __index__ = __int__

    def __hash__(self) -> int:
        return hash((self.address,))

    def __format__(self, format_spec: str) -> str:
        """Format address metadata for this hit.

        Supported named fields:
            - '' / 'ea' / 'address': effective address
            - 'rva': imagebase-relative offset
            - 'fileoffset' / 'file_offset' / 'file': input-file offset

        A nested integer format can follow a colon, e.g. ``rva:x``. If a
        requested optional field is unavailable, formatting returns
        ``repr(self)`` so output still shows the hit EA.
        """
        if not format_spec:
            return str(self)

        field, separator, nested_spec = format_spec.partition(":")
        normalized = field.lower().replace("_", "").replace("-", "")
        value: typing.Optional[int]
        if normalized in {"ea", "address"}:
            value = self.address
        elif normalized == "rva":
            value = self.rva
        elif normalized in {"fileoffset", "file"}:
            value = self.file_offset
        else:
            return format(self.address, format_spec)

        if value is None:
            return repr(self)
        if separator:
            return format(value, nested_spec)
        return f"0x{value:X}"

class SignatureType(enum.Enum):
    """Enumeration representing the various supported signature output formats."""

    IDA = "ida"
    x64Dbg = "x64dbg"
    Mask = "mask"
    BitMask = "bitmask"

    @classmethod
    def at(cls, index: int) -> "SignatureType":
        """Return the enum member at a given index (definition order)."""
        return list(cls.__members__.values())[index]


class Action(enum.IntEnum):
    """SigMaker verbs, kept as a stable enum for library consumers.

    Historically bound to the launcher dialog's radio-group order; the
    dialog is gone (each verb is a registered IDA action now) but the
    values stay frozen for compatibility.
    """

    CREATE_UNIQUE = 0
    FIND_XREF = 1
    COPY_RANGE = 2
    SEARCH = 3
    FIND_FUNCTION_SIG = 4


_SETTINGS_UNSET_MASK = -1
_MAX_CACHE_MIB = 2**31 - 1  # Signed decimal input in the IDA settings form.


@dataclasses.dataclass
class SigMakerSettings:
    """Durable user preferences backing the zero-dialog actions.

    Field defaults must stay identical to the v1.13.0 launcher-dialog
    defaults; TestSettingsConfigBridge locks that parity.
    ``wildcard_policy_mask`` uses ``_SETTINGS_UNSET_MASK`` as a sentinel for
    "never customized": the architecture-default WildcardPolicy stays in
    effect, so a mask captured on x86 is never misapplied to an ARM database.
    """

    wildcard_operands: bool = True
    wildcard_optimized: bool = True
    continue_outside_of_function: bool = False
    scope_to_segment: bool = False
    enable_continue_prompt: bool = False
    output_partial_on_cancel: bool = False
    preferred_format: SignatureType = SignatureType.IDA
    print_top_x: int = 5
    max_single_signature_length: int = 100
    max_xref_signature_length: int = 250
    prompt_interval: int = -1
    wildcard_policy_mask: int = _SETTINGS_UNSET_MASK
    wildcard_struct_offsets: bool = False
    wildcard_register_fields: bool = False
    show_operands: bool = False
    project_cache_mib: int = 128

    def with_policy(self, policy: "WildcardPolicy") -> "SigMakerSettings":
        return dataclasses.replace(
            self,
            wildcard_policy_mask=policy.to_mask(),
            wildcard_struct_offsets=policy.aarch64_struct_offsets,
            wildcard_register_fields=policy.aarch64_register_fields,
        )

    def operand_policy(self) -> "WildcardPolicy":
        if self.wildcard_policy_mask == _SETTINGS_UNSET_MASK:
            return WildcardPolicy.current()
        return dataclasses.replace(
            WildcardPolicy.from_mask(self.wildcard_policy_mask),
            aarch64_struct_offsets=self.wildcard_struct_offsets,
            aarch64_register_fields=self.wildcard_register_fields,
        )

    def to_json(self) -> str:
        payload = dataclasses.asdict(self)
        payload["preferred_format"] = self.preferred_format.value
        return json.dumps(payload)

    @classmethod
    def from_json(cls, text) -> "SigMakerSettings":
        try:
            payload = json.loads(text)
        except (TypeError, ValueError):
            return cls()
        if not isinstance(payload, dict):
            return cls()
        kwargs = {}
        for field in dataclasses.fields(cls):
            if field.name not in payload:
                continue
            value = payload[field.name]
            if field.name == "project_cache_mib" and (
                type(value) is not int or not 0 <= value <= _MAX_CACHE_MIB
            ):
                continue
            if field.name == "preferred_format":
                try:
                    value = SignatureType(value)
                except ValueError:
                    continue
            kwargs[field.name] = value
        try:
            return cls(**kwargs)
        except TypeError:
            return cls()

    def to_config(
        self,
        output_format: typing.Optional[SignatureType] = None,
    ) -> SigMakerConfig:
        """Per-invocation config, exactly as the old launcher dialog built it.

        Also routes the limit fields that the old ConfigureOptionsForm wrote
        to class attributes (which never reached instances) through the
        instance, fixing that defect.
        """
        return SigMakerConfig(
            output_format=output_format or self.preferred_format,
            wildcard_struct_offsets=self.wildcard_struct_offsets,
            wildcard_register_fields=self.wildcard_register_fields,
            wildcard_operands=self.wildcard_operands,
            continue_outside_of_function=self.continue_outside_of_function,
            wildcard_optimized=self.wildcard_optimized,
            enable_continue_prompt=self.enable_continue_prompt,
            output_partial_on_cancel=self.output_partial_on_cancel,
            scope_to_segment=self.scope_to_segment,
            print_top_x=self.print_top_x,
            max_single_signature_length=self.max_single_signature_length,
            max_xref_signature_length=self.max_xref_signature_length,
            prompt_interval=self.prompt_interval,
        )


@dataclasses.dataclass
class RecentSignatures:
    """Session-scoped list of recently generated signatures, newest first."""

    limit: int = 10
    _entries: typing.List[typing.Tuple[int, str]] = dataclasses.field(
        default_factory=list
    )

    def add(self, address: int, text: str) -> None:
        self._entries = [e for e in self._entries if e[0] != address]
        self._entries.insert(0, (address, text))
        del self._entries[self.limit :]

    def entries(self) -> typing.List[typing.Tuple[int, str]]:
        return list(self._entries)


class SettingsStore(typing.Protocol):
    """Persistence seam for SigMakerSettings."""

    def load(self) -> SigMakerSettings: ...

    def save(self, settings: SigMakerSettings) -> None: ...


@dataclasses.dataclass
class InMemorySettingsStore:
    """Non-persistent store for tests and headless use."""

    settings: SigMakerSettings = dataclasses.field(default_factory=SigMakerSettings)

    def load(self) -> SigMakerSettings:
        return dataclasses.replace(self.settings)

    def save(self, settings: SigMakerSettings) -> None:
        self.settings = dataclasses.replace(settings)


_SETTINGS_REGISTRY_VALUE = "SigMakerSettings.v1"


@dataclasses.dataclass
class RegistrySettingsStore:
    """Persist settings as one JSON blob in the IDA registry."""

    value_name: str = _SETTINGS_REGISTRY_VALUE

    def load(self) -> SigMakerSettings:
        try:
            raw = ida_registry.reg_read_string(self.value_name)
        except Exception:
            return SigMakerSettings()
        if not raw or not isinstance(raw, str):
            return SigMakerSettings()
        return SigMakerSettings.from_json(raw)

    def save(self, settings: SigMakerSettings) -> None:
        try:
            ida_registry.reg_write_string(self.value_name, settings.to_json())
        except Exception:
            LOGGER.warning("Could not persist SigMaker settings", exc_info=True)


def settings_summary(settings: SigMakerSettings) -> str:
    """Short provenance line for results, e.g. 'wildcards on, segment scope'."""
    parts = [
        "wildcards on" if settings.wildcard_operands else "wildcards off"
    ]
    if settings.wildcard_optimized:
        parts.append("combined-instr wildcards")
    if settings.continue_outside_of_function:
        parts.append("continues past function")
    if settings.scope_to_segment:
        parts.append("segment scope")
    if settings.wildcard_policy_mask != _SETTINGS_UNSET_MASK:
        parts.append("custom operand types")
    return ", ".join(parts)


_FORMAT_LABELS: typing.Dict[SignatureType, str] = {
    SignatureType.IDA: "IDA",
    SignatureType.x64Dbg: "x64Dbg",
    SignatureType.Mask: "C + mask",
    SignatureType.BitMask: "C + bitmask",
}


def render_all_formats(
    signature: "Signature",
) -> typing.List[typing.Tuple[str, str]]:
    """Render a signature in every supported output format."""
    return [
        (_FORMAT_LABELS[fmt], format(signature, fmt.value))
        for fmt in SignatureType
    ]


def defined_byte_count(signature_text: str) -> int:
    """Number of fully defined (non-wildcard) bytes in a signature string.

    Nibble wildcards like ``4?`` count as wildcards. Unparseable input
    counts zero, so callers can use this as an is-it-worth-searching gate.
    """
    try:
        _, pattern = SigText.normalize(signature_text)
    except Exception:
        return 0
    return sum(1 for _value, is_wildcard in pattern if not is_wildcard)


class GenerationStatus(enum.Enum):
    """How a GeneratedSignature should be interpreted."""

    UNIQUE = "unique"
    PARTIAL_ON_CANCEL = "partial_on_cancel"


@dataclasses.dataclass(frozen=True)
class GenerationPolicy:
    """Behavioral knobs passed into generator strategies.

    Callers pick the policy that matches their tolerance for non-unique
    signatures. The default is strict (legacy behavior: cancel raises).
    """

    return_partial_on_cancel: bool = False

    @classmethod
    def strict(cls) -> "GenerationPolicy":
        """Cancel raises UserCanceledError (legacy behavior)."""
        return cls(return_partial_on_cancel=False)

    @classmethod
    def permissive(cls) -> "GenerationPolicy":
        """Cancel returns a partial GeneratedSignature instead of raising."""
        return cls(return_partial_on_cancel=True)


@dataclasses.dataclass(slots=True)
class _CancelToPartial:
    """Context manager that converts UserCanceledError into a partial result.

    If ``policy.return_partial_on_cancel`` is True and a UserCanceledError
    is raised inside the ``with`` block, calls ``build_partial()`` and
    stashes the result in ``.partial``, suppressing the original exception.
    If ``build_partial()`` itself raises UserCanceledError (the empty-sig
    case where there's nothing useful to return), the original
    UserCanceledError is allowed to propagate, not this new one.
    """

    policy: GenerationPolicy
    build_partial: typing.Callable[[], "GeneratedSignature"]
    partial: typing.Optional["GeneratedSignature"] = None

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        if exc_type is UserCanceledError and self.policy.return_partial_on_cancel:
            try:
                self.partial = self.build_partial()
            except UserCanceledError:
                return False  # propagate the ORIGINAL UserCanceledError
            return True  # suppress; partial is ready
        return False


class SignatureByte(typing.NamedTuple):
    """Container representing a single byte in a signature.

    The ``value`` attribute holds the byte value and ``is_wildcard`` indicates
    whether this byte should be treated as a wildcard in comparisons and output.
    """

    value: int
    is_wildcard: bool


class Signature(list[SignatureByte]):
    """
    A data container for a sequence of signature bytes.

    This class is responsible for storing and manipulating the raw data of a
    signature. It does not handle formatting into string representations.
    """

    def add_byte_to_signature(self, address: int, is_wildcard: bool) -> None:
        """Appends a single byte from the IDA database to the signature."""
        byte_value = idaapi.get_byte(address)
        self.append(SignatureByte(byte_value, is_wildcard))

    def add_bytes_to_signature(
        self, address: int, count: int, is_wildcard: bool
    ) -> None:
        """Appends multiple bytes from the IDA database to the signature."""
        # Using get_bytes is more efficient than a loop of get_byte
        bytes_data = idaapi.get_bytes(address, count)
        if bytes_data:
            self.extend(SignatureByte(b, is_wildcard) for b in bytes_data)

    def trim_signature(self) -> None:
        """Removes trailing wildcard bytes from the signature in-place."""
        n = len(self)
        while n > 0 and self[n - 1].is_wildcard:
            n -= 1
        # Efficiently truncate the list
        del self[n:]

    def __str__(self) -> str:
        """
        Provides the default string representation.
        This is equivalent to format(self, '').
        """
        return self.__format__("")

    def __format__(self, format_spec: str) -> str:
        """
        Formats the signature according to the provided format specifier.

        This method allows the Signature object to be used with f-strings
        and the format() built-in function.

        Supported format_spec values:
            - '' (default) or 'ida': "55 8B ? EC"
            - 'x64dbg': "55 8B ?? EC"
            - 'mask': "\\x55\\x8B\\x00\\xEC xx?x"
            - 'bitmask': "0x55, 0x8B, 0x00, 0xEC 0b1101"
        """
        # Use .lower() to make specifiers case-insensitive. An empty spec is
        # the documented default IDA representation used by str(signature).
        spec = format_spec.lower() or SignatureType.IDA.value
        try:
            formatter = FORMATTER_MAP[SignatureType(spec)]
        except (KeyError, ValueError):
            raise ValueError(
                f"Unknown format code '{format_spec}' for object of type 'Signature'"
            ) from None
        return formatter.format(self)


class SignatureFormatter(typing.Protocol):
    """
    A protocol for objects that can format a Signature into a string.
    """

    def format(self, signature: "Signature") -> str:
        """Formats the given Signature object into a string."""
        ...


@dataclasses.dataclass(frozen=True, slots=True)
class IdaFormatter:
    """
    Formats a signature into the IDA style ('DE AD ? EF').
    The wildcard character can be configured.
    """

    wildcard_byte: str = "?"

    def format(self, signature: "Signature") -> str:
        parts = []
        for byte in signature:
            if byte.is_wildcard:
                parts.append(self.wildcard_byte)
            else:
                parts.append(f"{byte.value:02X}")
        return " ".join(parts)


@dataclasses.dataclass(frozen=True, slots=True)
class X64DbgFormatter(IdaFormatter):
    """
    Formats a signature for x64Dbg by specializing IdaFormatter
    to use '??' as the wildcard.
    """

    wildcard_byte: str = "??"


@dataclasses.dataclass(frozen=True, slots=True)
class MaskedBytesFormatter:
    """Formats into a C-style byte array and a mask string ('\\xDE\\xAD', 'xx?')."""

    wildcard_byte: str = "\\x00"
    mask: str = "x"
    wildcard_mask: str = "?"

    @staticmethod
    def build_signature_parts(
        signature: "Signature",
        byte_format: str,
        wildcard_byte: str,
        mask_char: str,
        wildcard_mask_char: str,
    ) -> tuple[list[str], list[str]]:
        """
        Iterates over a signature and builds lists of its pattern and mask parts.
        This is the common logic shared by multiple masked byte formatters.
        """
        pattern_parts = []
        mask_parts = []
        for byte in signature:
            if byte.is_wildcard:
                pattern_parts.append(wildcard_byte)
                mask_parts.append(wildcard_mask_char)
            else:
                pattern_parts.append(byte_format.format(byte.value))
                mask_parts.append(mask_char)
        return pattern_parts, mask_parts

    def format(self, signature: "Signature") -> str:
        pattern_parts, mask_parts = self.build_signature_parts(
            signature,
            "\\x{:02X}",
            self.wildcard_byte,
            self.mask,
            self.wildcard_mask,
        )
        return "".join(pattern_parts) + " " + "".join(mask_parts)


@dataclasses.dataclass(frozen=True, slots=True)
class ByteArrayBitmaskFormatter:
    """Formats into a C-style byte array and a bitmask ('0xDE,', '0b1101')."""

    wildcard_byte: str = "0x00"
    mask: str = "1"
    wildcard_mask: str = "0"

    def format(self, signature: "Signature") -> str:
        pattern_parts, mask_parts = MaskedBytesFormatter.build_signature_parts(
            signature,
            "0x{:02X}",
            self.wildcard_byte,
            self.mask,
            self.wildcard_mask,
        )
        pattern_str = ", ".join(pattern_parts)
        mask_str = "".join(mask_parts)[::-1]
        return f"{pattern_str} 0b{mask_str}"


FORMATTER_MAP: typing.Dict[SignatureType, SignatureFormatter] = {
    SignatureType.IDA: IdaFormatter(),
    SignatureType.x64Dbg: X64DbgFormatter(),
    SignatureType.Mask: MaskedBytesFormatter(),
    SignatureType.BitMask: ByteArrayBitmaskFormatter(),
}


@dataclasses.dataclass(slots=True, frozen=True)
class WildcardPolicy:
    """
    Policy for which operand types are wildcardable.
    Stores allowed IDA operand type codes (ints).
    """

    allowed_types: frozenset[int]
    # Issue #97: opt-in AArch64 field masks; see _aarch64_field_range.
    aarch64_struct_offsets: bool = False
    aarch64_register_fields: bool = False
    _ctx = WILDCARD_POLICY_CTX

    class RarelyWildcardable(enum.IntEnum):
        VOID = idaapi.o_void
        REG = idaapi.o_reg

    # Base operand types common to all architectures
    class BaseKind(enum.IntEnum):
        MEM = idaapi.o_mem
        PHRASE = idaapi.o_phrase
        DISPL = idaapi.o_displ
        IMM = idaapi.o_imm
        FAR = idaapi.o_far
        NEAR = idaapi.o_near

    # Architecture-specific operand types
    class X86Kind(enum.IntEnum):
        TRREG = idaapi.o_idpspec0  # Trace register
        DBREG = idaapi.o_idpspec1  # Debug register
        CRREG = idaapi.o_idpspec2  # Control register
        FPREG = idaapi.o_idpspec3  # Floating point register
        MMX = idaapi.o_idpspec4  # MMX register
        XMM = idaapi.o_idpspec5  # XMM register
        YMM = idaapi.o_idpspec5 + 1  # YMM register
        ZMM = idaapi.o_idpspec5 + 2  # ZMM register
        KREG = idaapi.o_idpspec5 + 3  # K register (mask)

    class ARMKind(enum.IntEnum):
        REGLIST = idaapi.o_idpspec1  # Register list (LDM/STM)
        CREGLIST = idaapi.o_idpspec2  # Coprocessor register list (CDP)
        CREG = idaapi.o_idpspec3  # Coprocessor register (LDC/STC)
        FPREGLIST = idaapi.o_idpspec4  # Floating point register list
        TEXT = idaapi.o_idpspec5  # Arbitrary text
        COND = idaapi.o_idpspec5 + 1  # ARM condition

    class MIPSKind(enum.IntEnum):
        # MIPS doesn't have specific operand types in the example
        pass

    class PPCKind(enum.IntEnum):
        SPR = idaapi.o_idpspec0  # Special purpose register
        TWOFPR = idaapi.o_idpspec1  # Two FPRs
        SHMBME = idaapi.o_idpspec2  # SH & MB & ME
        CRF = idaapi.o_idpspec3  # CR field
        CRB = idaapi.o_idpspec4  # CR bit
        DCR = idaapi.o_idpspec5  # Device control register

    # Hoisted context manager class
    @dataclasses.dataclass(slots=True)
    class _Use:
        """Context manager to temporarily override current policy."""

        policy: "WildcardPolicy"
        policy_class: type["WildcardPolicy"]
        token: contextvars.Token | None = None

        def __enter__(self):
            self.token = self.policy_class.set_current(self.policy)
            return self.policy

        def __exit__(self, exc_type, exc, tb):
            if self.token is not None:
                self.policy_class.reset_current(self.token)

    # construction helpers
    @classmethod
    def for_x86(cls) -> "WildcardPolicy":
        # Exclude BaseKind.IMM. An immediate like the 0x13371338 in
        # `mov rcx, 0x13371338` is a literal value baked into the
        # instruction encoding; it does not shift between binary builds,
        # so wildcarding it only removes bytes that would have made the
        # signature unique. MEM/FAR/NEAR still get wildcarded because
        # those operands DO encode addresses that move between builds.
        x86_base = frozenset(cls.BaseKind) - {cls.BaseKind.IMM}
        return cls(x86_base | frozenset(cls.X86Kind))

    @classmethod
    def for_arm(cls) -> "WildcardPolicy":
        # Default to address-bearing operands only: direct memory references,
        # displacements, immediates, and near/far branch targets. IDA also uses
        # o_imm and o_displ for stable constants (#0x40) and stack slots
        # ([SP,#var]), so the ARM evaluator normally requires is_off() for those
        # ambiguous types. The combined Thumb MOVS/LSLS form is the narrow
        # exception. Register lists, coprocessor registers, ARM conditions,
        # arbitrary text, and plain registers stay exact unless explicitly
        # selected in the operand-wildcard dialog.
        return cls(frozenset({
            cls.BaseKind.MEM,
            cls.BaseKind.DISPL,
            cls.BaseKind.IMM,
            cls.BaseKind.NEAR,
            cls.BaseKind.FAR,
        }))

    @classmethod
    def for_mips(cls) -> "WildcardPolicy":
        # Immediate and displacement operands are eligible because MIPS
        # relocations encode their varying value in a 16-bit instruction field.
        # The MIPS evaluator still requires is_off(), keeping literal constants
        # exact and preserving their value as a useful signature anchor.
        return cls(
            frozenset(
                {
                    cls.BaseKind.MEM,
                    cls.BaseKind.DISPL,
                    cls.BaseKind.IMM,
                    cls.BaseKind.FAR,
                    cls.BaseKind.NEAR,
                }
            )
        )

    @classmethod
    def for_ppc(cls) -> "WildcardPolicy":
        return cls(frozenset(cls.BaseKind) | frozenset(cls.PPCKind))

    @classmethod
    def default_generic(cls) -> "WildcardPolicy":
        return cls(frozenset(cls.BaseKind))

    @classmethod
    def detect_from_processor(cls) -> "WildcardPolicy":
        arch = idaapi.ph_get_id()
        if arch == idaapi.PLFM_386:
            return cls.for_x86()
        if arch == idaapi.PLFM_ARM:
            return cls.for_arm()
        if arch == idaapi.PLFM_MIPS:
            return cls.for_mips()
        if arch == idaapi.PLFM_PPC:
            return cls.for_ppc()
        return cls.default_generic()

    # ---- queries / adapters ----
    def allows_type(self, op_type: int) -> bool:
        return op_type in self.allowed_types

    def to_mask(self) -> int:
        """Compatibility bitmask: 1 << op.type for each allowed type."""
        return sum(1 << int(t) for t in self.allowed_types)

    @classmethod
    def from_mask(cls, mask: int) -> "WildcardPolicy":
        types = {t for t in range(0, 64) if (mask >> t) & 1}
        return cls(frozenset(types))

    @classmethod
    def current(cls) -> "WildcardPolicy":
        """Get an explicit policy override or detect one for this processor."""
        try:
            return cls._ctx.get()
        except LookupError:
            return cls.detect_from_processor()

    @classmethod
    def _current_or(cls, fallback: "WildcardPolicy") -> "WildcardPolicy":
        """Return an explicit policy override or a caller-owned fallback."""
        return cls._ctx.get(fallback)

    @classmethod
    def set_current(cls, policy: "WildcardPolicy") -> contextvars.Token:
        """Override current policy (returns token for reset)."""
        return cls._ctx.set(policy)

    @classmethod
    def reset_current(cls, token: contextvars.Token) -> None:
        cls._ctx.reset(token)

    @classmethod
    def use(cls, policy: "WildcardPolicy") -> "WildcardPolicy._Use":
        """Context manager to temporarily override current policy.

        Example:
        ```
        with WildcardPolicy.use(WildcardPolicy.for_x86()):
            sig = SignatureMaker().make_signature(anchor_ea, ctx)
            assert any(b.is_wildcard for b in sig.signature)
        ```
        """
        return cls._Use(policy, cls)


def _cfg_policy_scope(cfg: SigMakerConfig) -> typing.ContextManager[typing.Any]:
    """Apply SigMakerConfig's opt-in AArch64 field flags to the current policy.

    Config flags only enable; a flag already on in the current policy (for
    example from the operand-type dialog) stays on.
    """
    if not (cfg.wildcard_struct_offsets or cfg.wildcard_register_fields):
        return contextlib.nullcontext()
    current = WildcardPolicy.current()
    return WildcardPolicy.use(
        dataclasses.replace(
            current,
            aarch64_struct_offsets=(
                current.aarch64_struct_offsets or cfg.wildcard_struct_offsets
            ),
            aarch64_register_fields=(
                current.aarch64_register_fields or cfg.wildcard_register_fields
            ),
        )
    )


def _func_name_suffix(ea: int) -> str:
    """Return ' (funcname)' when ``ea`` lies inside a named function, else ''.

    Labels addresses in human-facing output with the containing function name
    when one is available, falling back to the bare address. The isinstance
    guard keeps the suffix empty when idaapi.get_func_name returns a non-string
    (e.g. under a mocked idaapi in tests) or nothing.
    """
    with contextlib.suppress(BaseException):
        name = idaapi.get_func_name(ea)
        if isinstance(name, str) and name:
            return f" ({name})"
    return ""


@dataclasses.dataclass(slots=True, frozen=True)
class GeneratedSignature:
    """Result container for signature generation operations."""

    signature: Signature
    address: Match | None = None
    status: GenerationStatus = GenerationStatus.UNIQUE
    match_count: int | None = None

    def display(self, cfg: SigMakerConfig) -> None:
        """Display the signature result to the user.

        UNIQUE: prints the formatted signature and copies to the clipboard.
        PARTIAL_ON_CANCEL: prints the partial with its match count; does NOT
        touch the clipboard so an accidental cancel cannot clobber the
        user's clipboard contents.
        """
        if not self.signature:
            idaapi.msg("Error: Empty signature\n")
            return
        t = cfg.output_format.value
        fmted = format(self.signature, t)

        if self.status == GenerationStatus.PARTIAL_ON_CANCEL:
            count_str = (
                f"{self.match_count} matches"
                if self.match_count is not None
                else "match count unavailable"
            )
            if self.address is not None:
                prefix = (
                    f"Partial signature (NOT unique, {count_str}) for "
                    f"{self.address}{_func_name_suffix(int(self.address))}"
                )
            else:
                prefix = f"Partial signature (NOT unique, {count_str})"
            idaapi.msg(f"{prefix}: {fmted}\n")
            return

        if self.address is not None:
            idaapi.msg(
                f"Signature for {self.address}"
                f"{_func_name_suffix(int(self.address))}: {fmted}\n"
            )
        else:
            idaapi.msg(f"Signature: {fmted}\n")

        if not Clipboard.set_text(fmted):
            idaapi.msg("Failed to copy to clipboard!")

    def _wildcard_count(self) -> int:
        """Number of wildcard bytes in this signature."""
        return sum(1 for b in self.signature if b.is_wildcard)

    def __lt__(self, other) -> bool:
        if not isinstance(other, GeneratedSignature):
            return NotImplemented
        return (len(self.signature), self._wildcard_count()) < (
            len(other.signature),
            other._wildcard_count(),
        )


@dataclasses.dataclass(slots=True)
class XrefGeneratedSignature:
    """Result container for XREF signature finding operations."""

    signatures: list[GeneratedSignature]

    def display(self, cfg: SigMakerConfig) -> None:
        """Display the XREF signatures to the user."""
        if not self.signatures:
            idaapi.msg("No XREFs have been found for your address\n")
            return
        t = cfg.output_format.value
        top_length = min(cfg.print_top_x, len(self.signatures))
        idaapi.msg(
            f"Top {top_length} Signatures out of {len(self.signatures)} xrefs:\n"
        )
        for i, generated_signature in enumerate(self.signatures[:top_length], start=1):
            address = generated_signature.address
            signature = generated_signature.signature
            fmted = format(signature, t)
            idaapi.msg(
                f"XREF Signature #{i} @ {address}"
                f"{_func_name_suffix(int(address))}: {fmted}\n"
            )
            if i == 1:
                Clipboard.set_text(fmted)


class SigText:
    """Signature normalizer with wildcard support ('?' per nibble)."""

    _HEX_SET = frozenset(string.hexdigits)
    _TRANS = str.maketrans(
        {
            ",": " ",
            ";": " ",
            ":": " ",
            "|": " ",
            "_": " ",
            "-": " ",
            "\t": " ",
            "\n": " ",
            "\r": " ",
            ".": "?",  # '.' → '?' (optional)
        }
    )

    @staticmethod
    def _tok_is_hex(s: str) -> bool:
        return len(s) > 0 and all(c in SigText._HEX_SET for c in s)

    @staticmethod
    def _split_hex_pairs(s: str) -> list[str]:
        # Split an even-length pure-hex string into HH pairs
        return [s[i : i + 2].upper() for i in range(0, len(s), 2)]

    @staticmethod
    def normalize(sig_str: str) -> tuple[str, list[tuple[int, bool]]]:
        if not sig_str:
            return "", []
        # 1) normalize separators -> spaces; remove 0x prefixes token-wise
        s = sig_str.translate(SigText._TRANS)
        raw = [t for t in s.split() if t]
        toks: list[str] = []
        for t in raw:
            t = t.strip()
            if t.startswith(("0x", "0X")):
                t = t[2:]
            if not t:
                continue
            toks.append(t)

        out: list[str] = []
        i = 0
        while i < len(toks):
            t = toks[i]

            # Fast path: canonical tokens we already accept
            if t == "??":
                out.append("??")
                i += 1
                continue

            if len(t) == 2 and SigText._tok_is_hex(t):
                out.append(t.upper())
                i += 1
                continue

            # Single hex nibble -> 'H?'
            if len(t) == 1 and t in SigText._HEX_SET:
                out.append((t + "?").upper())
                i += 1
                continue

            # Single '?'
            if t == "?":
                out.append("??")
                i += 1
                continue

            # Long pure-hex strings (must be even length)
            if SigText._tok_is_hex(t):
                if (len(t) & 1) != 0:
                    # odd-length => split into pairs and pad last nibble with '?' as high nibble
                    pairs = SigText._split_hex_pairs(t)
                    pairs_len = len(pairs)
                    # Last pair will be single character, make it '?X'
                    if pairs and len(pairs[pairs_len - 1]) == 1:
                        pairs[pairs_len - 1] = "?" + pairs[pairs_len - 1]
                    out.extend(pairs)
                    i += 1
                    continue
                else:
                    out.extend(SigText._split_hex_pairs(t))
                    i += 1
                    continue

            # Mixed 2-char forms with nibble wildcards: '?F', 'F?', '??'
            if len(t) == 2:
                hi, lo = t[0], t[1]
                if (hi in SigText._HEX_SET or hi == "?") and (
                    lo in SigText._HEX_SET or lo == "?"
                ):
                    out.append((hi + lo).upper())
                    i += 1
                    continue

            # Unrecognized token format
            raise ValueError(f"invalid signature token: {t!r}")

        # Build (value, wildcard) list
        pattern: list[tuple[int, bool]] = []
        for tok in out:
            hi, lo = tok[0], tok[1]
            wild = (hi == "?") or (lo == "?")
            hv = 0 if hi == "?" else int(hi, 16)
            lv = 0 if lo == "?" else int(lo, 16)
            pattern.append(((hv << 4) | lv, wild))

        return " ".join(out), pattern


class _WildcardCoverage(enum.Enum):
    """Semantic coverage selected for one policy-eligible operand.

    OperandProcessor converts the selected coverage into the concrete byte
    range written to the generated signature.
    """

    SKIP = enum.auto()
    OPERAND_BYTES = enum.auto()
    MIPS_IMMEDIATE = enum.auto()
    WHOLE_INSTRUCTION = enum.auto()


@dataclasses.dataclass(slots=True)
class _OperandEvaluation:
    """Lazily resolve generic IDA facts for one rule evaluation."""

    instruction: idaapi.insn_t
    operand: idaapi.op_t
    wildcard_optimized: bool
    _is_offset: bool | None = dataclasses.field(
        init=False, default=None, repr=False
    )

    def is_offset(self) -> bool:
        """Return and cache whether IDA resolved the operand as an address.

        IDA uses immediate and displacement operand types for both
        relocation-bearing references and stable constants. is_off() is the
        metadata boundary that lets architecture rules distinguish them.
        """
        if self._is_offset is None:
            flags = idaapi.get_flags(self.instruction.ea)
            self._is_offset = bool(idaapi.is_off(flags, self.operand.n))
        return self._is_offset


_OperandRuleExpression = typing.Callable[[_OperandEvaluation], bool]


def _always(_evaluation: _OperandEvaluation) -> bool:
    """Match the fallback rule for an eligible operand."""
    return True


def _is_offset(evaluation: _OperandEvaluation) -> bool:
    """Match operands IDA marks as offsets."""
    return evaluation.is_offset()


def _has_zero_offb_without_optimized_wildcarding(
    evaluation: _OperandEvaluation,
) -> bool:
    """Preserve the legacy non-ARM zero-offset exclusion."""
    return evaluation.operand.offb == 0 and not evaluation.wildcard_optimized


def _is_thumb_at(ea: int) -> bool:
    """Return whether IDA decodes the address in Thumb mode."""
    return idaapi.get_sreg(ea, idaapi.str2reg("T")) == 1


def _is_arm_thumb_movl_immediate(evaluation: _OperandEvaluation) -> bool:
    """Match IDA's non-offset combined Thumb MOVS/LSLS instruction.

    IDA folds the pair into ARM_movl and reports its combined immediate as a
    literal rather than an offset. The encoded value spans both original
    instructions, so this precise instruction-and-mode exception requires
    whole-instruction coverage while ordinary ARM literals remain exact.
    """
    if evaluation.instruction.itype != ida_allins.ARM_movl:
        return False
    if evaluation.is_offset():
        return False
    return _is_thumb_at(evaluation.instruction.ea)


@dataclasses.dataclass(frozen=True, slots=True)
class _OperandWildcardRule:
    """One precedence-ordered expression for operand byte coverage."""

    coverage: _WildcardCoverage
    expression: _OperandRuleExpression


@dataclasses.dataclass(frozen=True, slots=True)
class _OperandWildcardEvaluator:
    """Apply the first matching coverage rule for one processor family.

    Rules are immutable and ordered from architecture-specific exceptions to
    general fallbacks. Expensive IDA metadata is resolved lazily through the
    shared _OperandEvaluation.
    """

    rules_by_operand_type: typing.Mapping[int, tuple[_OperandWildcardRule, ...]]
    fallback_rules: tuple[_OperandWildcardRule, ...]

    def evaluate(
        self,
        policy: WildcardPolicy,
        instruction: idaapi.insn_t,
        operand: idaapi.op_t,
        *,
        wildcard_optimized: bool,
    ) -> _WildcardCoverage:
        if not policy.allows_type(operand.type):
            return _WildcardCoverage.SKIP

        rules = self.rules_by_operand_type.get(operand.type, self.fallback_rules)
        evaluation = _OperandEvaluation(instruction, operand, wildcard_optimized)
        for rule in rules:
            if rule.expression(evaluation):
                return rule.coverage
        return _WildcardCoverage.SKIP


# ARM branch targets and address immediates can encode offset bits in the high
# byte (for example Thumb-2 BL/BLX and AArch64 ADRP), so they require
# whole-instruction coverage (issue #61 follow-up). Address displacements use
# the ordinary ARM byte range and preserve the high opcode/condition byte.
_ARM_OPERAND_EVALUATOR = _OperandWildcardEvaluator(
    types.MappingProxyType(
        {
            idaapi.o_imm: (
                _OperandWildcardRule(
                    _WildcardCoverage.WHOLE_INSTRUCTION,
                    _is_arm_thumb_movl_immediate,
                ),
                _OperandWildcardRule(
                    _WildcardCoverage.WHOLE_INSTRUCTION,
                    _is_offset,
                ),
                _OperandWildcardRule(_WildcardCoverage.SKIP, _always),
            ),
            idaapi.o_displ: (
                _OperandWildcardRule(
                    _WildcardCoverage.OPERAND_BYTES,
                    _is_offset,
                ),
                _OperandWildcardRule(_WildcardCoverage.SKIP, _always),
            ),
            idaapi.o_near: (
                _OperandWildcardRule(_WildcardCoverage.WHOLE_INSTRUCTION, _always),
            ),
            idaapi.o_far: (
                _OperandWildcardRule(_WildcardCoverage.WHOLE_INSTRUCTION, _always),
            ),
        }
    ),
    (_OperandWildcardRule(_WildcardCoverage.OPERAND_BYTES, _always),),
)
_NON_ARM_FALLBACK_RULES = (
    _OperandWildcardRule(
        _WildcardCoverage.SKIP,
        _has_zero_offb_without_optimized_wildcarding,
    ),
    _OperandWildcardRule(_WildcardCoverage.OPERAND_BYTES, _always),
)
# A standard MIPS instruction stores its relocation-bearing immediate or
# displacement in one 16-bit field. OperandProcessor selects bytes 0..1 for a
# little-endian word and bytes 2..3 for a big-endian word, leaving opcode and
# register bits exact.
_MIPS_OPERAND_EVALUATOR = _OperandWildcardEvaluator(
    types.MappingProxyType(
        {
            idaapi.o_imm: (
                _OperandWildcardRule(_WildcardCoverage.MIPS_IMMEDIATE, _is_offset),
                _OperandWildcardRule(_WildcardCoverage.SKIP, _always),
            ),
            idaapi.o_displ: (
                _OperandWildcardRule(_WildcardCoverage.MIPS_IMMEDIATE, _is_offset),
                _OperandWildcardRule(_WildcardCoverage.SKIP, _always),
            ),
        }
    ),
    _NON_ARM_FALLBACK_RULES,
)
_NON_ARM_OPERAND_EVALUATOR = _OperandWildcardEvaluator(
    types.MappingProxyType({}),
    _NON_ARM_FALLBACK_RULES,
)

_AARCH64_SP = 31


def _bit_field_bytes(lo_bit: int, hi_bit: int) -> tuple[int, int]:
    """Return the (offset, length) byte span covering bits lo_bit..hi_bit."""
    return lo_bit // 8, hi_bit // 8 - lo_bit // 8 + 1


def _hull_byte_ranges(
    a: typing.Optional[tuple[int, int]],
    b: typing.Optional[tuple[int, int]],
) -> typing.Optional[tuple[int, int]]:
    """Return the smallest (offset, length) range covering both ranges."""
    if a is None:
        return b
    if b is None:
        return a
    lo = min(a[0], b[0])
    hi = max(a[0] + a[1], b[0] + b[1])
    return lo, hi - lo


def _aarch64_field_range(
    word: int, *, struct_offsets: bool, register_fields: bool
) -> typing.Optional[tuple[int, int]]:
    """Byte range holding the selected fields of one AArch64 instruction.

    Issue #97. Struct offsets are move-wide immediates and non-SP load/store
    displacements; register fields are Rd/Rt/Rn/Rm/Rt2. Branches, returns and
    unlisted encodings return None and keep the existing operand rules.
    """
    rn = (word >> 5) & 0x1F
    if word & 0x1F800000 == 0x12800000:  # MOVN / MOVZ / MOVK
        offsets, registers = _bit_field_bytes(5, 20), _bit_field_bytes(0, 4)
    elif word & 0x3B000000 == 0x39000000:  # LDR/STR (unsigned immediate)
        offsets = None if rn == _AARCH64_SP else _bit_field_bytes(10, 21)
        registers = _bit_field_bytes(0, 9)
    elif word & 0x3A000000 == 0x28000000:  # LDP/STP (all addressing forms)
        offsets = None if rn == _AARCH64_SP else _bit_field_bytes(15, 21)
        registers = _bit_field_bytes(0, 14)
    elif word & 0x1F000000 == 0x11000000:  # ADD/SUB (immediate), incl. CMN/CMP
        offsets, registers = None, _bit_field_bytes(0, 9)
    elif word & 0x1F000000 in (0x0A000000, 0x0B000000):  # shifted register
        offsets, registers = None, _bit_field_bytes(0, 20)
    else:
        return None
    selected = None
    if struct_offsets:
        selected = _hull_byte_ranges(selected, offsets)
    if register_fields:
        selected = _hull_byte_ranges(selected, registers)
    return selected


class OperandProcessor:
    """Select byte ranges according to the current operand wildcard policy."""

    def __init__(self):
        processor_id = idaapi.ph_get_id()
        self._default_policy = WildcardPolicy.detect_from_processor()
        self._uses_arm_ranges = processor_id == idaapi.PLFM_ARM
        self._uses_aarch64_fields = self._uses_arm_ranges and bool(
            idaapi.inf_is_64bit()
        )
        self._uses_mips_ranges = processor_id == idaapi.PLFM_MIPS
        self._mips_immediate_offset = (
            2 if self._uses_mips_ranges and idaapi.inf_is_be() else 0
        )
        self._evaluator = {
            idaapi.PLFM_ARM: _ARM_OPERAND_EVALUATOR,
            idaapi.PLFM_MIPS: _MIPS_OPERAND_EVALUATOR,
        }.get(processor_id, _NON_ARM_OPERAND_EVALUATOR)

    def get_operand(
        self,
        ins: idaapi.insn_t,
        off: typing.List[int],
        length: typing.List[int],
        wildcard_optimized: bool,
    ) -> bool:
        """Write the first selected operand's concrete wildcard byte range.

        The evaluator decides semantic coverage. Whole-instruction rules mask
        every byte; MIPS immediate rules mask the endian-correct 16-bit field;
        ordinary ARM operand coverage preserves the high opcode/condition byte
        by masking the low ins.size - 1 bytes. Generic coverage starts at the
        operand's IDA-reported offb and extends to the instruction end. On
        AArch64, opt-in field masks (issue #97) widen the result to cover the
        selected offset and register fields.
        """
        policy = WildcardPolicy._current_or(self._default_policy)
        selected = self._select_operand_range(ins, policy, wildcard_optimized)
        if self._uses_aarch64_fields and (
            policy.aarch64_struct_offsets or policy.aarch64_register_fields
        ):
            selected = _hull_byte_ranges(
                selected, self._aarch64_field_selection(ins, policy)
            )
        if selected is None:
            return False
        off[0], length[0] = selected
        return True

    def _select_operand_range(
        self,
        ins: idaapi.insn_t,
        policy: WildcardPolicy,
        wildcard_optimized: bool,
    ) -> typing.Optional[tuple[int, int]]:
        """Return the evaluator's (offset, length) for the first eligible operand."""
        for op in ins:
            if op.type == idaapi.o_void:
                continue
            coverage = self._evaluator.evaluate(
                policy,
                ins,
                op,
                wildcard_optimized=wildcard_optimized,
            )
            if coverage is _WildcardCoverage.SKIP:
                continue
            if coverage is _WildcardCoverage.WHOLE_INSTRUCTION:
                return 0, ins.size
            if coverage is _WildcardCoverage.MIPS_IMMEDIATE:
                return self._mips_immediate_offset, 2
            if self._uses_arm_ranges:
                return op.offb, ins.size - 1 if ins.size in (2, 4, 8) else 0
            return op.offb, ins.size - op.offb
        return None

    @staticmethod
    def _aarch64_field_selection(
        ins: idaapi.insn_t, policy: WildcardPolicy
    ) -> typing.Optional[tuple[int, int]]:
        """Return the opt-in field range for one 4-byte AArch64 instruction."""
        if ins.size != 4:
            return None
        raw = idaapi.get_bytes(ins.ea, 4)
        if not raw or len(raw) != 4:
            return None
        return _aarch64_field_range(
            int.from_bytes(raw, "little"),
            struct_offsets=policy.aarch64_struct_offsets,
            register_fields=policy.aarch64_register_fields,
        )


class InstructionProcessor:
    """Processes a single instruction to append its bytes to a signature."""

    def __init__(self, operand_processor: OperandProcessor):
        self.operand_processor = operand_processor

    def append_instruction_to_sig(
        self,
        sig: Signature,
        ea: int,
        ins: idaapi.insn_t,
        wildcard_operands: bool,
        wildcard_optimized: bool,
    ) -> None:
        """
        Appends instruction bytes to the signature, optionally wildcarding operands.
        """
        if not wildcard_operands:
            # Default case: add the whole instruction as-is
            sig.add_bytes_to_signature(ea, ins.size, is_wildcard=False)
            return

        off, length = [0], [0]
        has_operand = self.operand_processor.get_operand(
            ins, off, length, wildcard_optimized
        )
        if not has_operand or length[0] <= 0:
            sig.add_bytes_to_signature(ea, ins.size, is_wildcard=False)
            return

        # Add bytes before the operand
        if off[0] > 0:
            sig.add_bytes_to_signature(ea, off[0], is_wildcard=False)

        # Add the operand as a wildcard
        sig.add_bytes_to_signature(ea + off[0], length[0], is_wildcard=True)

        # Add bytes after the operand
        remaining_len = ins.size - (off[0] + length[0])
        if remaining_len > 0:
            sig.add_bytes_to_signature(
                ea + off[0] + length[0], remaining_len, is_wildcard=False
            )


@dataclasses.dataclass(slots=True, frozen=True)
class _DecodedInstruction:
    """Pre-decoded instruction data; produced once per function and reused
    across anchor growth loops in MinimalFunctionSignatureGenerator.

    operand_offb / operand_length describe the byte range to wildcard for
    this cfg's operand policy. Both are 0 when no operand should be
    wildcarded (e.g. wildcard_operands=False, or the instruction has no
    operand that matches the current WildcardPolicy).
    """
    ea: int
    size: int
    raw_bytes: bytes
    operand_offb: int
    operand_length: int


@dataclasses.dataclass(slots=True)
class InstructionWalker:
    """
    A stateful iterator for walking instructions within a given address range.

    This class encapsulates the logic of decoding instructions and tracks the
    current address (cursor), which remains available for inspection after
    the iteration is complete.
    """

    start_ea: int
    # Resolve BADADDR lazily so tests that patch `idaapi.BADADDR` at runtime
    # actually take effect. With `default=idaapi.BADADDR`, the value was
    # evaluated at class-definition (module import) time, which under the
    # unit-test mock of `idaapi` froze it as a MagicMock attribute.
    end_ea: int = dataclasses.field(default_factory=lambda: idaapi.BADADDR)

    # Internal state fields
    cursor: int = dataclasses.field(init=False)
    _instruction: idaapi.insn_t = dataclasses.field(
        init=False, repr=False, default_factory=idaapi.insn_t
    )

    def __post_init__(self):
        if self.start_ea == idaapi.BADADDR:
            raise ValueError("Invalid start address for InstructionWalker")
        # Initialize the cursor to the starting address
        self.cursor = self.start_ea

    def __iter__(self):
        # Reset cursor to allow for re-iteration if needed
        self.cursor = self.start_ea
        return self

    def __next__(self) -> tuple[int, idaapi.insn_t, int]:
        """Decodes and returns the next instruction, advancing the cursor."""
        if self.end_ea != idaapi.BADADDR and self.cursor >= self.end_ea:
            raise StopIteration

        if idaapi_user_canceled():
            raise UserCanceledError("Aborted by user during instruction walk")

        current_instruction_ea = self.cursor
        ins_len = idaapi.decode_insn(self._instruction, current_instruction_ea)

        if ins_len <= 0:
            raise StopIteration

        self.cursor += ins_len

        return current_instruction_ea, self._instruction, ins_len


class UniqueSignatureGenerator:
    """Strategy for generating a signature that is guaranteed to be unique."""

    def __init__(
        self,
        processor: InstructionProcessor,
        progress_reporter: typing.Optional[ProgressReporter] = None,
        buf: typing.Optional["InMemoryBuffer"] = None,
    ):
        self.processor = processor
        self.progress_reporter = progress_reporter
        self.buf = buf

    def generate(
        self,
        ea: int,
        cfg: SigMakerConfig,
        *,
        policy: GenerationPolicy = GenerationPolicy.strict(),
    ) -> GeneratedSignature:
        """Generate a unique signature starting at the given address.

        Args:
            ea: Starting address for signature generation
            cfg: Configuration for signature generation
            policy: Controls cancel-time behavior. Default strict() raises
                UserCanceledError on cancel (legacy contract). permissive()
                returns a partial GeneratedSignature with the most recently
                observed match count.

        Returns:
            A GeneratedSignature. status=UNIQUE on success;
            status=PARTIAL_ON_CANCEL when policy.return_partial_on_cancel
            is True and the user cancels after at least one byte has been
            appended.

        Raises:
            Unexpected: If signature cannot be made unique
            UserCanceledError: If user cancels and policy.return_partial_on_cancel
                is False, or if cancel happens before any byte is appended.
        """
        if not is_address_marked_as_code(ea):
            raise Unexpected("Cannot create code signature for data")

        speedups = _Speedups.current()
        use_speedups = speedups.available
        sig = Signature()
        start_fn = idaapi.get_func(ea)
        bytes_since_last_check = 0
        progress = _UniqueSigProgress(sig=sig)

        # SIMD path: scan the database once to seed a candidate-offset set,
        # then refine that set in memory as the pattern grows instead of
        # re-scanning per appended instruction. offsets is None until the
        # first scan; buf holds the segment buffer the offsets index into.
        offsets: typing.Optional["array.array"] = None
        offset_count = 0
        buf = self.buf
        search_ranges: typing.Optional[
            tuple["array.array", "array.array"]
        ] = None
        if cfg.scope_to_segment and buf is None:
            # Issue #64: scope uniqueness to the anchor's segment. Pre-load it so
            # the seed scan and every refinement stay within the segment.
            buf = InMemoryBuffer.load(
                mode=InMemoryBuffer.LoadMode.SEGMENTS, scope_ea=ea
            )

        def build_partial() -> GeneratedSignature:
            # Trim trailing wildcards, mirror the success path.
            sig.trim_signature()
            if len(sig) == 0:
                raise UserCanceledError("Signature generation canceled by user")
            return GeneratedSignature(
                sig,
                Match(ea),
                status=GenerationStatus.PARTIAL_ON_CANCEL,
                match_count=progress.last_match_count,
            )

        instructions: typing.Iterable[tuple[int, idaapi.insn_t, int]] = (
            InstructionWalker(ea)
        )
        if UIServices.current().allow_nested_progress:
            instructions = ProgressBox(
                instructions,
                initial_message=(
                    "Create unique signature (from cursor address)\n\n"
                    "Growing a pattern from the current address until it "
                    "matches exactly one place in the binary.\n\n"
                    "Press Cancel to stop"
                ),
                format_message=progress,
            )

        with _CancelToPartial(policy, build_partial) as cancel:
            for cur_ea, ins, ins_len in instructions:
                # Modal continue-prompt opt-in (issue #18) still goes through
                # the reporter. ProgressBox handles its own wait-box cancel;
                # composite operations retain their outer wait box instead.
                if (
                    self.progress_reporter is not None
                    and self.progress_reporter.should_cancel()
                ):
                    raise UserCanceledError("Signature generation canceled by user")

                # Check length constraint
                if bytes_since_last_check > cfg.max_single_signature_length:
                    if (
                        not cfg.ask_longer_signature
                        or idaapi.ask_yn(
                            idaapi.ASKBTN_NO,
                            f"Signature is already {len(sig)} bytes. Continue?",
                        )
                        != idaapi.ASKBTN_YES
                    ):
                        raise Unexpected("Signature not unique within length constraints")
                    bytes_since_last_check = 0  # Reset counter after user confirmation

                # Check function boundary constraint
                if (
                    not cfg.continue_outside_of_function
                    and start_fn
                    and cur_ea >= start_fn.end_ea
                ):
                    raise Unexpected("Signature left function scope without being unique")

                prev_len = len(sig)
                self.processor.append_instruction_to_sig(
                    sig, cur_ea, ins, cfg.wildcard_operands, cfg.wildcard_optimized
                )
                bytes_since_last_check += ins_len

                if not use_speedups:
                    # Non-SIMD builds have no in-memory buffer to refine
                    # against, so fall back to the per-step rescan.
                    count = SignatureSearcher.count_matches(f"{sig:ida}", buf=buf)
                elif offsets is None:
                    # Seed once: scan the whole database, keep every match
                    # offset. The candidate count is the exact match count.
                    found_offsets, buf = SignatureSearcher.find_all_offsets(
                        f"{sig:ida}", buf=buf
                    )
                    offsets = array.array("Q", found_offsets)
                    offset_count = len(offsets)
                    count = offset_count
                    if search_ranges is None:
                        search_ranges = _buffer_search_range_arrays(
                            buf, len(buf.data())
                        )
                else:
                    # Refine the surviving candidates in memory for each byte
                    # appended this iteration; no rescan of the database.
                    data_mv = buf.data()
                    if search_ranges is None:
                        raise RuntimeError("search ranges are unavailable")
                    offset_count = _refine_candidate_offsets(
                        data_mv,
                        offsets,
                        offset_count,
                        sig,
                        prev_len,
                        search_ranges,
                    )
                    count = offset_count
                # find_all_offsets polls idaapi_user_canceled inside its scan
                # loop and bails when set, returning whatever partial offsets
                # it had so far (often 0). When the call was interrupted, keep
                # last_match_count at its prior trustworthy value (issue #22):
                # the reported number is an upper bound on the partial's actual
                # match count rather than a meaningless 0. Refinement never
                # bails mid-pass, so its count is always trustworthy.
                if not idaapi_user_canceled():
                    progress.last_match_count = count
                    if count == 1:
                        result_signature = _validated_trimmed_signature(
                            sig,
                            buf,
                            search_ranges=search_ranges,
                        )
                        if result_signature is None:
                            continue
                        return GeneratedSignature(result_signature, Match(ea))

        if cancel.partial is not None:
            return cancel.partial
        raise Unexpected("Signature not unique (reached end of analysis)")


def _refine_offsets_into(
    data_mv: memoryview,
    cands: "array.array",
    count: int,
    j: int,
    value: int,
    mask: int,
) -> int:
    """Refine the first ``count`` unsigned candidates in place.

    Uses Cython when available and returns the new count. The function-sig
    path only reaches this on the SIMD path; the Python branch is a defensive
    fallback with identical in-place semantics.
    """
    module = _Speedups.current().module
    if module is not None:
        return module.refine_offsets(data_mv, cands, count, j, value, mask)
    n = len(data_mv)
    target = value & mask
    w = 0
    for r in range(count):
        c = cands[r]
        if c + j < n and (data_mv[c + j] & mask) == target:
            cands[w] = cands[r]
            w += 1
    return w


def _buffer_search_range_arrays(
    buf: "InMemoryBuffer",
    buffer_size: int,
) -> tuple["array.array", "array.array"]:
    """Materialize the buffer's contiguous search ranges for hot loops."""
    ranges = (
        tuple(buf._search_ranges())
        if isinstance(buf, InMemoryBuffer)
        else ((0, buffer_size),)
    )
    return (
        array.array("Q", (start for start, _end in ranges)),
        array.array("Q", (end for _start, end in ranges)),
    )


def _filter_offsets_into_search_ranges(
    cands: "array.array",
    count: int,
    pattern_size: int,
    range_starts: typing.Sequence[int],
    range_ends: typing.Sequence[int],
) -> int:
    """Compact sorted candidates whose full pattern fits one search range."""
    module = _Speedups.current().module
    if module is not None:
        return module.filter_offsets_by_search_ranges(
            cands,
            count,
            pattern_size,
            range_starts,
            range_ends,
        )

    if count < 0 or count > len(cands):
        raise ValueError("count is outside the candidate array")
    if pattern_size <= 0:
        raise ValueError("pattern_size must be positive")
    if not range_starts or len(range_starts) != len(range_ends):
        raise ValueError("search ranges must be non-empty pairs")
    previous_end: typing.Optional[int] = None
    for start, end in zip(range_starts, range_ends):
        if start > end or (previous_end is not None and start < previous_end):
            raise ValueError("search ranges must be ordered and non-overlapping")
        previous_end = end

    range_index = 0
    write_index = 0
    for read_index in range(count):
        start = cands[read_index]
        while range_index < len(range_ends) and start >= range_ends[range_index]:
            range_index += 1
        if range_index == len(range_ends):
            break
        if (
            start >= range_starts[range_index]
            and start + pattern_size <= range_ends[range_index]
        ):
            cands[write_index] = start
            write_index += 1
    return write_index


def _refine_candidate_offsets(
    data_mv: memoryview,
    candidates: "array.array",
    count: int,
    signature: Signature,
    start_index: int,
    search_ranges: tuple[typing.Sequence[int], typing.Sequence[int]],
) -> int:
    """Refine and range-compact one persistent candidate array."""
    module = _Speedups.current().module
    refine_offsets = (
        module.refine_offsets if module is not None else _refine_offsets_into
    )
    filter_offsets = (
        module.filter_offsets_by_search_ranges
        if module is not None
        else _filter_offsets_into_search_ranges
    )
    for index in range(start_index, len(signature)):
        signature_byte = signature[index]
        mask = 0x00 if signature_byte.is_wildcard else 0xFF
        count = refine_offsets(
            data_mv,
            candidates,
            count,
            index,
            signature_byte.value,
            mask,
        )

    return filter_offsets(
        candidates,
        count,
        len(signature),
        *search_ranges,
    )


@dataclasses.dataclass(frozen=True, slots=True)
class _ByteIndex:
    """A 2-byte bucket position index over the segment buffer.

    Wraps the validated native build_byte_index kernel. bucket_size is O(1)
    and candidates is O(bucket). Built once per generate() and discarded;
    reused across all anchors in that one search.
    """

    heads: "array.array"
    positions: "array.array"

    @classmethod
    def build(
        cls,
        data_mv: memoryview,
    ) -> typing.Optional["_ByteIndex"]:
        module = _Speedups.current().module
        if module is None or len(data_mv) < 2:
            return None
        heads, positions = module.build_byte_index(data_mv)
        return cls(heads, positions)

    def bucket_size(self, key: int) -> int:
        return self.heads[key + 1] - self.heads[key]

    def candidates(self, key: int) -> "array.array":
        # positions is array.array('I'), so slicing yields array.array('I').
        return self.positions[self.heads[key]:self.heads[key + 1]]

    def bucket_size1(self, b: int) -> int:
        # 1-byte bucket for b: all 2-byte keys (b<<8)..((b+1)<<8 - 1) telescope
        # into one contiguous range, so its size is heads[(b+1)<<8]-heads[b<<8].
        return self.heads[(b + 1) << 8] - self.heads[b << 8]

    def candidates1(self, b: int) -> "array.array":
        return self.positions[self.heads[b << 8]:self.heads[(b + 1) << 8]]


def _select_seed_run(
    sig: "Signature", index: "_ByteIndex"
) -> typing.Optional[tuple[int, int, int]]:
    """Pick the unmasked run (2-byte or single byte) with the smallest index
    bucket (Dynamic Seed Selection), returning (offset, width, key).

    Minimizing over both widths is a superset of the 2-byte-only choice, so
    the chosen bucket is always <= a 2-byte-only pick: C0 is strictly
    smaller-or-equal. A rare single byte can beat a common 2-byte run.
    Returns None only when sig has no exact byte at all.
    """
    best: typing.Optional[tuple[int, int, int, int]] = None  # (size, offset, width, key)
    m = len(sig)
    for j in range(m - 1):
        a = sig[j]
        b = sig[j + 1]
        if a.is_wildcard or b.is_wildcard:
            continue
        key = (a.value << 8) | b.value
        size = index.bucket_size(key)
        if best is None or size < best[0]:
            best = (size, j, 2, key)
    for j in range(m):
        sb = sig[j]
        if sb.is_wildcard:
            continue
        size = index.bucket_size1(sb.value)
        if best is None or size < best[0]:
            best = (size, j, 1, sb.value)
    if best is None:
        return None
    return best[1], best[2], best[3]


def _seed_via_index(
    sig: "Signature",
    index: typing.Optional["_ByteIndex"],
    buf: "InMemoryBuffer",
    search_ranges: typing.Optional[
        tuple[typing.Sequence[int], typing.Sequence[int]]
    ] = None,
) -> typing.Optional[tuple["array.array", int]]:
    """Seed the candidate set from the byte index instead of scanning.

    Picks the most selective unmasked run (1-byte or 2-byte) via Dynamic Seed
    Selection, maps its hits back to candidate pattern-starts, and refines
    against the rest of the pattern so the result equals matches(full pattern).
    Returns (candidates_array, count), or None if the index is unavailable or
    the pattern has no exact byte at all (caller falls back to a scan).
    """
    if index is None:
        return None
    module = _Speedups.current().module
    run = _select_seed_run(sig, index)
    if run is None:
        return None
    s, width, key = run
    data_mv = buf.data()
    n = len(data_mv)
    m = len(sig)
    raw = index.candidates(key) if width == 2 else index.candidates1(key)
    # Map each hit at offset p back to a pattern start p - s, keeping only
    # candidates whose full pattern fits in the buffer. The Cython kernel does
    # this in one nogil pass; the genexp is the defensive fallback.
    if module is not None:
        cands, count = module.seed_offsets(raw, s, m, n)
    else:
        cands = array.array(
            "I", (p - s for p in raw if p >= s and (p - s) + m <= n)
        )
        count = len(cands)
    # n-1 boundary: candidates1 is derived from 2-byte windows, which never see
    # offset n-1 as a window start, so a 1-byte hit at the final buffer byte is
    # missing. It can only yield a valid pattern start when the seed byte is the
    # pattern's last byte (s == m-1, giving start n-m). Add it explicitly and
    # let the refine validate. The kernel reserves one slot for it.
    if width == 1 and n >= 1 and data_mv[n - 1] == key:
        p = n - 1 - s
        if 0 <= p and p + m <= n:
            if count < len(cands):
                cands[count] = p
            else:
                cands.append(p)
            count += 1
    # Refine against every exact byte except the seed run's byte(s).
    seed_span = (s, s + 1) if width == 2 else (s,)
    refine_offsets = (
        module.refine_offsets if module is not None else _refine_offsets_into
    )
    filter_offsets = (
        module.filter_offsets_by_search_ranges
        if module is not None
        else _filter_offsets_into_search_ranges
    )
    for j in range(m):
        if j in seed_span:
            continue
        sb = sig[j]
        if sb.is_wildcard:
            continue
        count = refine_offsets(data_mv, cands, count, j, sb.value, 0xFF)
    if search_ranges is None:
        search_ranges = _buffer_search_range_arrays(buf, n)
    count = filter_offsets(cands, count, m, *search_ranges)
    return cands, count


def _validated_trimmed_signature(
    signature: Signature,
    buf: typing.Optional["InMemoryBuffer"],
    *,
    index: typing.Optional["_ByteIndex"] = None,
    search_ranges: typing.Optional[
        tuple[typing.Sequence[int], typing.Sequence[int]]
    ] = None,
) -> typing.Optional[Signature]:
    """Return a unique trimmed form, reusing unchanged signatures."""
    trim_at = len(signature)
    while trim_at > 0 and signature[trim_at - 1].is_wildcard:
        trim_at -= 1
    if trim_at == len(signature):
        return signature
    if trim_at == 0:
        return None

    trimmed = Signature(signature)
    del trimmed[trim_at:]
    if index is not None and buf is not None:
        seeded = _seed_via_index(
            trimmed,
            index,
            buf,
            search_ranges=search_ranges,
        )
        if seeded is not None:
            _offsets, count = seeded
            return trimmed if count == 1 else None
    if SignatureSearcher.is_unique(f"{trimmed:ida}", buf=buf):
        return trimmed
    return None


def _decode_function_for_anchors(
    pfn: "idaapi.func_t",
    processor: "InstructionProcessor",
    cfg: "SigMakerConfig",
) -> list[_DecodedInstruction]:
    """Decode a function's instructions once and capture per-instruction
    data for use across all anchor growth loops.

    Reads all function bytes via one idaapi.get_bytes call, then walks
    instructions via InstructionWalker. The operand wildcard decision is
    baked in based on cfg.wildcard_operands / cfg.wildcard_optimized;
    operand_offb / operand_length are both 0 when no operand should be
    wildcarded.
    """
    total = pfn.end_ea - pfn.start_ea
    if total <= 0:
        return []
    func_bytes = idaapi.get_bytes(pfn.start_ea, total)
    if not func_bytes:
        return []

    decoded: list[_DecodedInstruction] = []
    for ea, ins, ins_len in InstructionWalker(pfn.start_ea, pfn.end_ea):
        offset = ea - pfn.start_ea
        if offset < 0 or offset + ins_len > len(func_bytes):
            break
        raw = bytes(func_bytes[offset:offset + ins_len])

        operand_offb = 0
        operand_length = 0
        if cfg.wildcard_operands:
            off, length = [0], [0]
            if processor.operand_processor.get_operand(
                ins, off, length, cfg.wildcard_optimized
            ):
                operand_offb = off[0]
                operand_length = length[0]

        decoded.append(_DecodedInstruction(
            ea=ea,
            size=ins_len,
            raw_bytes=raw,
            operand_offb=operand_offb,
            operand_length=operand_length,
        ))
    return decoded


class MinimalFunctionSignatureGenerator:
    """Find the shortest unique signature anywhere within a function body.

    Decodes the function once at the start of generate(), then iterates
    every instruction as a possible anchor over the pre-decoded list,
    growing a signature from each until unique (bounded by function end
    and by the size of the best candidate found so far). Returns the
    smallest unique signature with the fewest wildcards. Raises
    Unexpected if no unique signature exists within the function.
    """

    MIN_USEFUL_SIG_BYTES = 5

    def __init__(
        self,
        processor: InstructionProcessor,
        progress_reporter: typing.Optional[ProgressReporter] = None,
    ):
        self.processor = processor
        self.progress_reporter = progress_reporter

    def generate(
        self, pfn: "idaapi.func_t", cfg: SigMakerConfig
    ) -> GeneratedSignature:
        """Search the function body for the shortest unique signature.

        Args:
            pfn: The function to search (idaapi.func_t).
            cfg: Configuration. Uses max_single_signature_length as the
                initial budget; the budget shrinks monotonically as
                better candidates are found.

        Returns:
            The best unique GeneratedSignature found.

        Raises:
            Unexpected: If the function has no instructions, if its bytes
                cannot be read, or if no start point produces a unique
                signature within the length budget (or all candidates are
                degenerate, < MIN_USEFUL_SIG_BYTES bytes).
            UserCanceledError: If the progress reporter signals cancel.
        """
        candidates: list[GeneratedSignature] = []
        progress = _FunctionSigProgress(
            pfn_start_ea=int(pfn.start_ea),
            pfn_end_ea=int(pfn.end_ea),
            candidates=candidates,
            best_size=cfg.max_single_signature_length,
        )

        decoded = _decode_function_for_anchors(pfn, self.processor, cfg)
        if not decoded:
            raise Unexpected("No unique signature within function")

        speedups = _Speedups.current()
        use_speedups = speedups.available
        # Load the segment buffer once and reuse it across every is_unique
        # call. Profiling against a real binary showed _load_segments was
        # 84% of generate() wall time when called per-is_unique.
        buf: typing.Optional["InMemoryBuffer"] = None
        index: typing.Optional["_ByteIndex"] = None
        search_ranges: typing.Optional[
            tuple["array.array", "array.array"]
        ] = None
        if use_speedups:
            with ProgressDialog("Please stand by, copying segments..."):
                buf = InMemoryBuffer.load(
                    mode=InMemoryBuffer.LoadMode.SEGMENTS,
                    scope_ea=int(pfn.start_ea) if cfg.scope_to_segment else None,
                )
            # Build the 2-byte position index once for the whole search so each
            # anchor seeds with an O(1) lookup instead of a full-buffer scan.
            data_mv = buf.data()
            index = _ByteIndex.build(data_mv)
            search_ranges = _buffer_search_range_arrays(buf, len(data_mv))

        # Iterate the pre-decoded anchors inside a ProgressBox so the wait
        # box shows live progress (issue #27). enumerate() keeps the index
        # for slicing while leaving the yielded item a non-int, so
        # _FunctionSigProgress falls back to current_anchor_ea for display.
        for anchor_idx, di in ProgressBox(
            enumerate(decoded),
            total=len(decoded),
            initial_message=(
                "Find shortest function signature\n\n"
                "Trying every instruction in the function as a start point; "
                "growing each until unique and keeping the shortest.\n\n"
                "Press Cancel to stop"
            ),
            format_message=progress,
        ):
            if (
                self.progress_reporter is not None
                and self.progress_reporter.should_cancel()
            ):
                raise UserCanceledError(
                    "Function signature search canceled by user"
                )

            # Reset the inner-state fields for this anchor so the wait-box
            # display starts fresh rather than showing the previous anchor's
            # final state.
            progress.current_anchor_ea = di.ea
            progress.inner_length = 0
            progress.inner_matches = None

            sig = self._grow_unique_from_decoded(
                decoded, anchor_idx, progress.best_size, cfg,
                buf=buf,
                progress=progress,
                index=index,
                search_ranges=search_ranges,
            )
            if sig is None:
                continue
            if len(sig) < self.MIN_USEFUL_SIG_BYTES:
                continue

            candidate = GeneratedSignature(sig, Match(di.ea))
            candidates.append(candidate)
            progress.best_size = min(progress.best_size, len(sig))

            wildcard_count = sum(1 for b in sig if b.is_wildcard)
            if len(sig) <= self.MIN_USEFUL_SIG_BYTES and wildcard_count == 0:
                break

        if not candidates:
            raise Unexpected("No unique signature within function")

        candidates.sort()
        return candidates[0]

    def _grow_unique_from_decoded(
        self,
        decoded: list[_DecodedInstruction],
        anchor_idx: int,
        max_len: int,
        cfg: SigMakerConfig,
        buf: typing.Optional["InMemoryBuffer"] = None,
        progress: typing.Optional["_FunctionSigProgress"] = None,
        index: typing.Optional["_ByteIndex"] = None,
        search_ranges: typing.Optional[
            tuple[typing.Sequence[int], typing.Sequence[int]]
        ] = None,
    ) -> typing.Optional[Signature]:
        """Grow a signature from ``decoded[anchor_idx]`` forward until unique.

        Reads all instruction data from the pre-decoded list. The ``buf``
        argument is the segment buffer loaded once in generate(); on the SIMD
        path it seeds an in-memory candidate-offset set that is refined per
        appended byte, so the database is scanned once per anchor rather than
        once per growth step. On non-SIMD builds (no in-memory buffer) it
        falls back to a per-step count_matches scan.

        The surviving candidate count is the exact match count, so if
        ``progress`` is supplied the per-iteration sig length and the exact
        match count are written into its ``inner_length`` / ``inner_matches``
        fields for the live wait-box display.
        """
        sig = Signature()
        use_speedups = _Speedups.current().available
        # SIMD seed-then-refine state: an unsigned candidate array plus a live
        # count, refined in place by the Cython refine_offsets.
        offsets: typing.Optional["array.array"] = None
        ocount = 0
        seed_buf = buf
        if search_ranges is None and seed_buf is not None:
            search_ranges = _buffer_search_range_arrays(
                seed_buf, len(seed_buf.data())
            )
        min_useful = self.MIN_USEFUL_SIG_BYTES
        for i in range(anchor_idx, len(decoded)):
            if (
                self.progress_reporter is not None
                and self.progress_reporter.should_cancel()
            ):
                raise UserCanceledError(
                    "Function signature search canceled by user"
                )

            prev_len = len(sig)
            self._append_decoded_to_sig(sig, decoded[i])

            if len(sig) > max_len:
                return None

            # Below MIN_USEFUL_SIG_BYTES the seed scan would enumerate every
            # match of a short, common prefix (e.g. a 1-byte instruction that
            # occurs hundreds of thousands of times) only for the caller to
            # discard the result for being too short. Probe uniqueness with a
            # cheap early-bail scan instead, and defer the (now selective)
            # seed-and-refine until the pattern is long enough to be a valid
            # answer. The early-bail probe preserves exact behavior: an anchor
            # that becomes unique below MIN still returns its short signature
            # here, which the caller discards, so the anchor contributes no
            # candidate, exactly as before.
            if len(sig) < min_useful:
                if progress is not None:
                    progress.inner_length = len(sig)
                    progress.inner_matches = None
                if SignatureSearcher.is_unique(f"{sig:ida}", buf=buf):
                    result_signature = _validated_trimmed_signature(
                        sig,
                        seed_buf,
                        index=index,
                        search_ranges=search_ranges,
                    )
                    if result_signature is not None:
                        return result_signature
                continue

            if not use_speedups or seed_buf is None:
                # Non-SIMD builds have no in-memory buffer to refine against,
                # so fall back to the per-step rescan.
                count = SignatureSearcher.count_matches(f"{sig:ida}", buf=buf)
            elif offsets is None:
                # Seed once. Prefer the byte index (Dynamic Seed Selection).
                seeded = _seed_via_index(
                    sig,
                    index,
                    seed_buf,
                    search_ranges=search_ranges,
                )
                if seeded is not None:
                    offsets, ocount = seeded
                    count = ocount
                elif index is not None:
                    # No exact byte yet: an all-wildcard pattern matches at
                    # ~every position, so it cannot be unique. Defer the seed
                    # (skip the O(N) full scan) until an exact byte appears on a
                    # later iteration, then seed via the index. The first length
                    # that can be unique is unchanged, so the signature is too.
                    if progress is not None:
                        progress.inner_length = len(sig)
                        progress.inner_matches = None
                    continue
                else:
                    # Index genuinely unavailable (e.g. buffer < 2 bytes): keep
                    # the scan fallback so no anchor is silently skipped.
                    lst, seed_buf = SignatureSearcher.find_all_offsets(
                        f"{sig:ida}", buf=seed_buf
                    )
                    offsets = array.array("I", lst)
                    ocount = len(offsets)
                    count = ocount
            else:
                # Refine the surviving candidates in place for each byte
                # appended this iteration; no rescan of the database.
                data_mv = seed_buf.data()
                if search_ranges is None:
                    raise RuntimeError("search ranges are unavailable")
                ocount = _refine_candidate_offsets(
                    data_mv,
                    offsets,
                    ocount,
                    sig,
                    prev_len,
                    search_ranges,
                )
                count = ocount

            if progress is not None:
                progress.inner_length = len(sig)
                progress.inner_matches = count
            if count == 1:
                result_signature = _validated_trimmed_signature(
                    sig,
                    seed_buf,
                    index=index,
                    search_ranges=search_ranges,
                )
                if result_signature is not None:
                    return result_signature

        return None

    def _append_decoded_to_sig(
        self, sig: Signature, di: _DecodedInstruction
    ) -> None:
        """Append a pre-decoded instruction's bytes to ``sig``, honoring its
        baked operand-wildcard decision.

        Mirrors InstructionProcessor.append_instruction_to_sig but reads
        from di.raw_bytes instead of calling idaapi.get_bytes.
        """
        raw = di.raw_bytes
        if di.operand_length <= 0:
            sig.extend(SignatureByte(b, False) for b in raw)
            return

        end_operand = di.operand_offb + di.operand_length
        sig.extend(SignatureByte(b, False) for b in raw[:di.operand_offb])
        sig.extend(SignatureByte(b, True) for b in raw[di.operand_offb:end_operand])
        sig.extend(SignatureByte(b, False) for b in raw[end_operand:])


class RangeSignatureGenerator:
    """Strategy for generating a signature for a fixed address range."""

    def __init__(
        self,
        processor: InstructionProcessor,
        progress_reporter: typing.Optional[ProgressReporter] = None,
    ):
        self.processor = processor
        self.progress_reporter = progress_reporter

    def generate(
        self,
        start_ea: int,
        end_ea: int,
        cfg: SigMakerConfig,
    ) -> Signature:
        """Generate a signature for a specific address range.

        Args:
            start_ea: Starting address
            end_ea: Ending address (exclusive)
            cfg: Configuration for signature generation

        Returns:
            A signature for the specified range

        Raises:
            UserCanceledError: If user cancels via progress reporter
        """
        sig = Signature()

        # Handle pure data ranges
        if not is_address_marked_as_code(start_ea):
            sig.add_bytes_to_signature(start_ea, end_ea - start_ea, is_wildcard=False)
            return sig

        # Iterate through instructions within the range
        walker = InstructionWalker(start_ea, end_ea)
        instruction_count = 0

        for cur_ea, ins, _ in walker:
            # Check for cancellation via progress reporter
            if self.progress_reporter is not None and self.progress_reporter.should_cancel():
                raise UserCanceledError("Signature generation canceled by user")

            instruction_count += 1

            self.processor.append_instruction_to_sig(
                sig, cur_ea, ins, cfg.wildcard_operands, cfg.wildcard_optimized
            )

        # Add any remaining bytes if the last instruction was partially in range
        # or if the range ended in a data block.
        if walker.cursor < end_ea:
            remaining_bytes = end_ea - walker.cursor
            sig.add_bytes_to_signature(
                walker.cursor, remaining_bytes, is_wildcard=False
            )

        sig.trim_signature()
        return sig


@dataclasses.dataclass(slots=True)
class SignatureMaker:
    """Generates unique or range-based signatures.

    This class uses a factory method pattern to create the appropriate signature
    generator (UniqueSignatureGenerator or RangeSignatureGenerator) based on the
    operation being performed.

    Note: SignatureMaker instances are ephemeral - a new instance is created for
    each user action from the IDA UI. Therefore, caching generators would provide
    no performance benefit, and we create them on-demand via factory method.
    """

    _operand_processor: OperandProcessor = dataclasses.field(
        default_factory=OperandProcessor
    )

    # Internal components built from dependencies
    _instruction_processor: InstructionProcessor = dataclasses.field(init=False)

    def __post_init__(self):
        """Initialize internal components after the main object is created."""
        self._instruction_processor = InstructionProcessor(self._operand_processor)

    def _create_generator(
        self,
        for_range: bool,
        progress_reporter: typing.Optional[ProgressReporter],
        buf: typing.Optional["InMemoryBuffer"] = None,
    ) -> UniqueSignatureGenerator | RangeSignatureGenerator:
        """Factory method to create the appropriate signature generator.

        This method encapsulates the logic for creating signature generators,
        abstracting away the concrete generator types from make_signature().

        Args:
            for_range: True to create RangeSignatureGenerator, False for UniqueSignatureGenerator
            progress_reporter: Progress reporter to pass to the generator

        Returns:
            The appropriate generator instance configured with the progress reporter
        """
        if for_range:
            return RangeSignatureGenerator(self._instruction_processor, progress_reporter)
        return UniqueSignatureGenerator(self._instruction_processor, progress_reporter, buf)

    def make_signature(
        self,
        ea: int | Match,
        cfg: SigMakerConfig,
        end: int | None = None,
        *,
        progress_reporter: typing.Optional[ProgressReporter] = None,
        policy: GenerationPolicy = GenerationPolicy.strict(),
        buf: typing.Optional["InMemoryBuffer"] = None,
    ) -> GeneratedSignature:
        """Creates a signature for a single address (unique) or an address range.

        See _make_signature for arguments. Applies cfg's opt-in wildcard
        flags (issue #97) for the duration of the call.
        """
        with _cfg_policy_scope(cfg):
            return self._make_signature(
                ea,
                cfg,
                end,
                progress_reporter=progress_reporter,
                policy=policy,
                buf=buf,
            )

    def _make_signature(
        self,
        ea: int | Match,
        cfg: SigMakerConfig,
        end: int | None = None,
        *,
        progress_reporter: typing.Optional[ProgressReporter] = None,
        policy: GenerationPolicy = GenerationPolicy.strict(),
        buf: typing.Optional["InMemoryBuffer"] = None,
    ) -> GeneratedSignature:
        """Creates a signature for a single address (unique) or an address range.

        Args:
            ea: Starting address for signature generation
            cfg: Configuration for signature generation
            end: Optional ending address for range-based signatures
            progress_reporter: Optional progress reporter for cancellation and updates.
                              If not provided, one will be created based on cfg.enable_continue_prompt.
            buf: Optional preloaded search buffer reused by the SIMD path.

        Returns:
            A GeneratedSignature containing the signature and metadata

        Raises:
            Unexpected: If address is invalid or end address is before start
            UserCanceledError: If user cancels via progress reporter
        """
        start_ea = int(ea)
        if start_ea == idaapi.BADADDR:
            raise Unexpected("Invalid start address")

        # Create progress reporter based on config if not provided
        if not progress_reporter:
            progress_reporter = CheckContinuePrompt(
                prompt_interval=cfg.prompt_interval,
                metadata={
                    "operation": "Signature generation",
                    "start_address": hex(start_ea),
                },
                logger=LOGGER,
                enable_prompt=cfg.enable_continue_prompt,
            )
            if DEBUGGING_MODE:
                LOGGER.info(
                    "Created CheckContinuePrompt: interval=%ds, enabled=%s",
                    cfg.prompt_interval,
                    cfg.enable_continue_prompt,
                )

        if end is None:
            # Create unique signature generator via factory method
            generator = self._create_generator(
                for_range=False,
                progress_reporter=progress_reporter,
                buf=buf,
            )
            # UniqueSignatureGenerator.generate returns a GeneratedSignature
            # directly so it can carry status + match_count on cancel.
            return generator.generate(start_ea, cfg, policy=policy)

        if end <= start_ea:
            raise Unexpected("End address must be after start address")

        # Create range signature generator via factory method.
        # Range generator returns a bare Signature; policy is not applicable.
        generator = self._create_generator(for_range=True, progress_reporter=progress_reporter)
        sig = generator.generate(start_ea, end, cfg)
        return GeneratedSignature(sig)


class _XrefSearchBuffers:
    """Own the reusable SIMD search buffers for one Xref operation."""

    def __init__(self, cfg: SigMakerConfig) -> None:
        self._scope_to_segment = cfg.scope_to_segment
        self._buffers: dict[typing.Optional[int], InMemoryBuffer] = {}

    def for_ea(self, ea: int) -> typing.Optional[InMemoryBuffer]:
        """Return the database or containing-segment buffer for ``ea``."""
        if not _Speedups.current().available:
            return None

        scope_ea: typing.Optional[int] = None
        if self._scope_to_segment:
            segment = idaapi.getseg(ea)
            if segment is not None:
                scope_ea = int(segment.start_ea)

        buf = self._buffers.get(scope_ea)
        if buf is None:
            if scope_ea is None:
                buf = InMemoryBuffer.load(mode=InMemoryBuffer.LoadMode.SEGMENTS)
            else:
                buf = InMemoryBuffer.load(
                    mode=InMemoryBuffer.LoadMode.SEGMENTS,
                    scope_ea=scope_ea,
                )
            self._buffers[scope_ea] = buf
        return buf


class XrefFinder:
    """Handles finding and generating signatures for XREF addresses."""

    def __init__(self):
        self.signature_maker = SignatureMaker()

    @classmethod
    def iter_code_xrefs_to(cls, ea: int) -> typing.Iterable[int]:
        """Yield code xref sources (xb.frm) that point *to* 'ea'."""
        xb = idaapi.xrefblk_t()
        if not xb.first_to(ea, idaapi.XREF_ALL):
            return

        while True:
            if is_address_marked_as_code(xb.frm):
                yield xb.frm
            if not xb.next_to():
                break

    @classmethod
    def count_code_xrefs_to(cls, ea: int) -> int:
        """Count code xrefs to 'ea' without duplicating traversal logic."""
        return sum(1 for _ in cls.iter_code_xrefs_to(ea))

    def find_xrefs(self, ea: int, cfg: SigMakerConfig) -> XrefGeneratedSignature:
        """Find XREF signatures to a given address."""
        with _cfg_policy_scope(cfg):
            return self._find_xrefs(ea, cfg)

    def _find_xrefs(self, ea: int, cfg: SigMakerConfig) -> XrefGeneratedSignature:
        """Find XREF signatures to a given address (see find_xrefs)."""
        xref_signatures: list[GeneratedSignature] = []
        ui = UIServices.current()
        shortest_len = cfg.max_xref_signature_length + 1
        buffers = _XrefSearchBuffers(cfg)

        # Keep one cancelable wait box for the full operation. Candidate
        # generation reuses it rather than nesting its normal wait box.
        with ui.progress(
            "Find shortest XREF signature\n\n"
            "Enumerating code XREFs...\n\n"
            "Press Cancel to stop"
        ):
            if ui.cancel_requested():
                return XrefGeneratedSignature([])
            xref_sources = iter(self.iter_code_xrefs_to(ea))
            first_xref = next(xref_sources, None)

            if first_xref is None:
                return XrefGeneratedSignature([])

            # Non-interactive during xref search
            cfg_no_prompt = dataclasses.replace(cfg, ask_longer_signature=False)

            candidate_ui = dataclasses.replace(ui, allow_nested_progress=False)
            with UIServices.use(candidate_ui):
                for index, frm_ea in enumerate(
                    itertools.chain((first_xref,), xref_sources), start=1
                ):
                    ui.replace_progress_message(
                        f"Find shortest XREF signature\n\n"
                        f"Processing XREF {index}...\n\n"
                        f"Suitable Signatures: {len(xref_signatures)}\n"
                        "Shortest Signature: "
                        f"{shortest_len if shortest_len <= cfg.max_xref_signature_length else 0} Bytes\n\n"
                        "Press Cancel to stop"
                    )
                    if ui.cancel_requested():
                        break

                    try:
                        # Public API: returns SignatureResult
                        result = self.signature_maker.make_signature(
                            frm_ea,
                            cfg_no_prompt,
                            buf=buffers.for_ea(frm_ea),
                        )
                        sig: typing.Optional[Signature] = result.signature
                    except UserCanceledError:
                        break
                    except Exception:
                        sig = None

                    if sig is None:
                        continue

                    shortest_len = min(shortest_len, len(sig))
                    xref_signatures.append(GeneratedSignature(sig, Match(frm_ea)))

            xref_signatures.sort()
            return XrefGeneratedSignature(xref_signatures)


@dataclasses.dataclass(slots=True)
class SearchResults:
    """Result container for one signature search operation.

    ``signature_str`` is kept for compatibility. New code should use
    ``search_pattern`` for the parsed SigMaker search pattern and
    ``raw_pattern`` for the exact extracted user input.
    """

    #: Matched addresses for this search.
    matches: list[Match]
    #: Parsed SigMaker search pattern, kept for compatibility.
    signature_str: str
    #: Exact user input extracted for this search entry.
    raw_pattern: str = ""
    #: Optional user-supplied pattern name.
    name: str = ""
    #: One-based source line in batch input, or zero when unknown.
    source_line: int = 0
    #: Per-entry parse or search error; empty when the entry succeeded.
    error: str = ""
    #: Canonical matcher/cache pattern, preserving supported wildcard detail.
    canonical_pattern: str = ""
    #: Lazily resolved file offsets, including unavailable values.
    _file_offset_cache: dict[int, typing.Optional[int]] = dataclasses.field(
        default_factory=dict,
        init=False,
        repr=False,
    )

    @property
    def search_pattern(self) -> str:
        """Parsed SigMaker search pattern, e.g. ``48 8B ? 4? ?F``."""
        return self.signature_str

    @property
    def normalized_signature(self) -> str:
        return self.canonical_pattern or self.signature_str

    @property
    def display_name(self) -> str:
        if self.name:
            return self.name
        if self.source_line:
            return f"Pattern line {self.source_line}"
        return "Pattern"

    @property
    def status(self) -> str:
        if self.error:
            return "error"
        if self.matches:
            return "matched"
        return "no_matches"

    @property
    def match_count(self) -> int:
        return len(self.matches)

    @staticmethod
    def current_imagebase(
        buf: typing.Optional["InMemoryBuffer"] = None,
    ) -> typing.Optional[int]:
        if buf is not None:
            imagebase = getattr(buf, "imagebase", None)
            if isinstance(imagebase, int):
                return imagebase
        with contextlib.suppress(BaseException):
            imagebase = idaapi.get_imagebase()
            if isinstance(imagebase, int):
                return imagebase
        return None

    @staticmethod
    def _file_offset_for_ea(ea: int) -> typing.Optional[int]:
        with contextlib.suppress(Exception):
            file_offset = idaapi.get_fileregion_offset(ea)
            if (
                isinstance(file_offset, int)
                and file_offset >= 0
                and file_offset != idaapi.BADADDR
            ):
                return file_offset
        return None

    def file_offset_for_match(self, hit: Match) -> typing.Optional[int]:
        if hit.file_offset is not None:
            return hit.file_offset
        ea = int(hit)
        if ea not in self._file_offset_cache:
            self._file_offset_cache[ea] = self._file_offset_for_ea(ea)
        return self._file_offset_cache[ea]

    def _match_record(self, hit: Match) -> dict[str, typing.Optional[int]]:
        return {
            "ea": int(hit),
            "rva": hit.rva,
            "file_offset": self.file_offset_for_match(hit),
        }

    def to_record(self) -> dict[str, typing.Any]:
        return {
            "name": self.name,
            "source_line": self.source_line,
            "raw_pattern": self.raw_pattern,
            "search_pattern": self.search_pattern,
            "normalized_signature": self.normalized_signature,
            "status": self.status,
            "match_count": self.match_count,
            "matches": [
                self._match_record(hit) for hit in self.matches
            ],
            "error": self.error,
        }

    def display(self) -> None:
        """Display the search results to the user."""
        idaapi.msg(f"Signature: {self.search_pattern}\n")

        if self.error:
            idaapi.msg(f"Error: {self.error}\n")
            return

        if not self.matches:
            idaapi.msg("Signature does not match!\n")
            return

        for ea in self.matches:
            fn_name = None
            with contextlib.suppress(BaseException):
                fn_name = idaapi.get_func_name(int(ea))
            if fn_name:
                idaapi.msg(f"Match @ {ea} in {fn_name}\n")
            else:
                idaapi.msg(f"Match @ {ea}\n")


@dataclasses.dataclass(slots=True)
class BatchSearchResults:
    """Result container for batch signature searches."""

    #: Per-entry search results, in input order.
    results: list[SearchResults]
    #: Imagebase shared by the batch search, when known.
    imagebase: typing.Optional[int] = None

    def __iter__(self) -> typing.Iterator[SearchResults]:
        return iter(self.results)

    def __len__(self) -> int:
        return len(self.results)

    def __getitem__(
        self,
        index: typing.Union[int, slice],
    ) -> typing.Union[SearchResults, list[SearchResults]]:
        return self.results[index]

    def __str__(self) -> str:
        return self.format()

    def __format__(self, format_spec: str) -> str:
        return self.format(format_spec or None)

    @property
    def matched_count(self) -> int:
        return sum(1 for result in self.results if result.matches)

    @property
    def error_count(self) -> int:
        return sum(1 for result in self.results if result.error)

    def format(
        self,
        formatter: typing.Optional[
            typing.Union[str, "BatchSearchFormatter"]
        ] = None,
    ) -> str:
        formatter = _batch_search_formatter(formatter)
        return formatter.format(self)

    def display(
        self,
        output: typing.Optional[
            typing.Union[typing.TextIO, typing.Callable[[str], typing.Any]]
        ] = None,
        formatter: typing.Optional[
            typing.Union[str, "BatchSearchFormatter"]
        ] = None,
    ) -> None:
        text = self.format(formatter)
        if output is None:
            idaapi.msg(text)
            return

        writer = getattr(output, "write", None)
        if writer is not None:
            writer(text)
            return
        output(text)

    def to_record(self) -> dict[str, typing.Any]:
        return {
            "entry_count": len(self.results),
            "matched_count": self.matched_count,
            "error_count": self.error_count,
            "imagebase": self.imagebase,
            "entries": [
                result.to_record()
                for result in self.results
            ],
        }


class BatchSearchFormatter(typing.Protocol):
    """Protocol for objects that can format batch search results."""

    @classmethod
    def register(
        cls,
        name: str,
        suffixes: typing.Iterable[str] = (),
        *,
        override: bool = False,
    ) -> typing.Callable[[typing.Any], typing.Any]:
        """Register a batch formatter class or formatter object.

        Used as:
            @BatchSearchFormatter.register("myfmt", suffixes=(".mine",))
            class MyFormatter:
                def format(self, results): ...

        Duplicate names or suffixes raise ValueError without changing either
        registry. Pass override=True only when intentionally replacing an
        existing name or rebinding a suffix.
        """

        def decorator(formatter: typing.Any) -> typing.Any:
            instance = formatter() if isinstance(formatter, type) else formatter
            _register_batch_search_formatter(
                name,
                instance,
                suffixes,
                override=override,
            )
            return formatter

        return decorator

    def format(self, results: BatchSearchResults) -> str:
        """Format the given batch search results."""
        ...


#: Registered batch-search formatter instances, keyed by lowercase name.
_BATCH_SEARCH_FORMATTERS: dict[str, BatchSearchFormatter] = {}
#: Mapping from lowercase file suffix to registered formatter name.
_BATCH_SEARCH_FORMAT_SUFFIXES: dict[str, str] = {}


def _register_batch_search_formatter(
    name: str,
    formatter: BatchSearchFormatter,
    suffixes: typing.Iterable[str] = (),
    *,
    override: bool = False,
) -> None:
    normalized_name = name.strip().lower()
    if not normalized_name:
        raise ValueError("Batch search formatter name cannot be empty")

    normalized_suffixes: list[str] = []
    for suffix in suffixes:
        normalized_suffix = suffix.strip().lower()
        if not normalized_suffix:
            continue
        if not normalized_suffix.startswith("."):
            normalized_suffix = "." + normalized_suffix
        if normalized_suffix not in normalized_suffixes:
            normalized_suffixes.append(normalized_suffix)

    collisions: list[str] = []
    if normalized_name in _BATCH_SEARCH_FORMATTERS:
        collisions.append(f"name {normalized_name!r}")
    for normalized_suffix in normalized_suffixes:
        existing_name = _BATCH_SEARCH_FORMAT_SUFFIXES.get(normalized_suffix)
        if existing_name is not None:
            collisions.append(
                f"suffix {normalized_suffix!r} registered to {existing_name!r}"
            )
    if collisions and not override:
        details = ", ".join(collisions)
        raise ValueError(
            "Batch search formatter registration conflicts with "
            f"{details}; pass override=True if you are sure you want to "
            "replace the existing registration"
        )

    _BATCH_SEARCH_FORMATTERS[normalized_name] = formatter
    for normalized_suffix in normalized_suffixes:
        _BATCH_SEARCH_FORMAT_SUFFIXES[normalized_suffix] = normalized_name


def _hex_or_none(value: typing.Optional[int]) -> typing.Optional[str]:
    if value is None:
        return None
    return f"0x{value:X}"


@BatchSearchFormatter.register("text", suffixes=(".txt",))
@dataclasses.dataclass(frozen=True, slots=True)
class BatchSearchTextFormatter:
    """Human-readable batch search summary."""

    #: Include IDA function names next to previewed matches.
    include_function_names: bool = False
    #: Maximum number of matches to preview for each batch entry.
    max_preview_matches: int = 3

    def _format_match(self, entry: SearchResults, hit: Match) -> str:
        label = str(hit)
        details: list[str] = []
        rva = _hex_or_none(hit.rva)
        if rva is not None:
            details.append(f"rva {rva}")
        file_offset = _hex_or_none(entry.file_offset_for_match(hit))
        if file_offset is not None:
            details.append(f"file {file_offset}")
        if self.include_function_names:
            with contextlib.suppress(BaseException):
                fn_name = idaapi.get_func_name(int(hit))
                if fn_name:
                    details.append(fn_name)
        if details:
            return f"{label} ({', '.join(details)})"
        return label

    def format(self, results: BatchSearchResults) -> str:
        lines = [
            f"Batch search finished: {results.matched_count}/"
            f"{len(results)} matched, {results.error_count} error(s)",
        ]
        imagebase = _hex_or_none(results.imagebase)
        if imagebase is not None:
            lines.append(f"Imagebase: {imagebase}")
        for entry in results:
            label = entry.display_name
            if entry.error:
                lines.append(f"[{label}] ERROR: {entry.error}")
                continue
            lines.append(
                f"[{label}] {entry.match_count} match(es) for "
                f"{entry.search_pattern}"
            )
            if entry.matches:
                preview_matches = entry.matches[: self.max_preview_matches]
                preview = ", ".join(
                    self._format_match(entry, hit) for hit in preview_matches
                )
                if entry.match_count > self.max_preview_matches:
                    preview += (
                        f", ... (+{entry.match_count - self.max_preview_matches} more)"
                    )
                lines.append(f"  {preview}")
        return "\n".join(lines).rstrip() + "\n"


@BatchSearchFormatter.register("csv", suffixes=(".csv",))
class BatchSearchCsvFormatter:
    """CSV batch search result renderer."""

    @classmethod
    def _format_matches(cls, hits: list[Match]) -> str:
        return " | ".join(str(hit) for hit in hits)

    @classmethod
    def _format_rvas(cls, entry: SearchResults, hits: list[Match]) -> str:
        return " | ".join(
            _hex_or_none(hit.rva) or ""
            for hit in hits
        )

    @classmethod
    def _format_file_offsets(
        cls,
        entry: SearchResults,
        hits: list[Match],
    ) -> str:
        return " | ".join(
            _hex_or_none(entry.file_offset_for_match(hit)) or ""
            for hit in hits
        )

    def format(self, results: BatchSearchResults) -> str:
        output = io.StringIO()
        output.write(
            "name,source_line,status,match_count,search_pattern,"
            "normalized_signature,raw_pattern,imagebase,match_eas,match_rvas,"
            "match_file_offsets,error\n"
        )
        writer = csv.writer(output, quoting=csv.QUOTE_ALL, lineterminator="\n")
        for entry in results:
            writer.writerow(
                [
                    entry.name,
                    entry.source_line,
                    entry.status,
                    entry.match_count,
                    entry.search_pattern,
                    entry.normalized_signature,
                    entry.raw_pattern,
                    _hex_or_none(results.imagebase) or "",
                    self._format_matches(entry.matches),
                    self._format_rvas(entry, entry.matches),
                    self._format_file_offsets(entry, entry.matches),
                    entry.error,
                ]
            )
        return output.getvalue()


@BatchSearchFormatter.register("json", suffixes=(".json",))
class BatchSearchJsonFormatter:
    """JSON batch search result renderer."""

    def format(self, results: BatchSearchResults) -> str:
        return json.dumps(results.to_record(), indent=2, ensure_ascii=True) + "\n"


def _batch_search_formatter(
    formatter: typing.Optional[typing.Union[str, BatchSearchFormatter]] = None,
) -> BatchSearchFormatter:
    if formatter is None:
        return _BATCH_SEARCH_FORMATTERS["text"]
    if not isinstance(formatter, str):
        return formatter
    name = formatter.strip().lower()
    try:
        return _BATCH_SEARCH_FORMATTERS[name]
    except KeyError:
        raise ValueError(f"Unknown batch search format: {formatter}") from None


def _batch_search_formatter_for_path(path: pathlib.Path) -> BatchSearchFormatter:
    format_name = _BATCH_SEARCH_FORMAT_SUFFIXES.get(path.suffix.lower(), "text")
    return _batch_search_formatter(format_name)


class SignatureParser:
    """Centralized, readable parsing for various signature input styles.

    Supported inputs (examples):
      - Mask notation:   bytes + mask string like "xxxx?x" or binary mask "0b10101"
      - Hex escapes:     "\x48\x8b\x05 ..."
      - 0x-prefixed:     "0x48 0x8B 0x05 ..."
      - Explicit tokens: "48 8B 05 ? ? 4? ?F"
      - Compact tokens:  "488B05??4??F"

    Output is a SigMaker search pattern string (space-separated, '?' for
    full-byte wildcards, nibble wildcards preserved), or an empty string on
    failure.
    """

    _ESCAPED_HEX = re.compile(r"\\x[0-9A-Fa-f]{2}")
    _RUN_0X = re.compile(r"(?:0x[0-9A-Fa-f]{2})+")
    _EXPLICIT_TOKEN = re.compile(
        r"(?:[0-9A-Fa-f]{2}|[0-9A-Fa-f]\?|\?[0-9A-Fa-f]|\?\??)"
    )
    _COMPACT_PATTERN = re.compile(r"(?:[0-9A-Fa-f?]{2})+")
    _ESCAPED_RUN = re.compile(r"(?:\\x[0-9A-Fa-f]{2})+")
    _ESCAPED_EXPRESSION = re.compile(r"(?:\\x[0-9A-Fa-f]{2}|[\s,;])+")
    _PREFIXED_EXPRESSION = re.compile(r"(?:0x[0-9A-Fa-f]{2}|[\s,;])+")

    # Regex to match a mask string consisting of 'x' and '?' characters, starting with 'x'
    _MASK_REGEX = re.compile(r"x(?:x|\?)+")
    # Regex to match a binary mask string, e.g., '0b10101'
    _BINARY_MASK_REGEX = re.compile(r"0b[01]+")

    @classmethod
    def parse(cls, input_str: str) -> str:
        text = cls._strip_outer_wrapper(input_str)
        if text is None:
            return ""

        mask_match = cls._MASK_REGEX.search(text)
        if mask_match is None:
            mask_match = cls._BINARY_MASK_REGEX.search(text)
        if mask_match is not None:
            masked_pattern = cls._parse_masked_pattern(text, mask_match)
            if masked_pattern:
                return masked_pattern
        if cls._COMPACT_PATTERN.fullmatch(text):
            cells = [
                text[index : index + 2] for index in range(0, len(text), 2)
            ]
            return " ".join(
                "?" if cell == "??" else cell.upper() for cell in cells
            )
        return cls._normalize_explicit_pattern(text)

    # ---- internals ----

    @classmethod
    def _strip_outer_wrapper(cls, input_str: str) -> typing.Optional[str]:
        text = input_str.strip()
        if len(text) >= 2 and (text[0], text[-1]) in {
            ("(", ")"),
            ("[", "]"),
        }:
            text = text[1:-1].strip()
        if any(ch in text for ch in "()[]"):
            return None
        return text

    @classmethod
    def _parse_masked_pattern(
        cls,
        text: str,
        mask_match: re.Match[str],
    ) -> str:
        if text[mask_match.end() :].strip():
            return ""

        byte_expression = text[: mask_match.start()].strip()
        byte_tokens: list[str]
        if cls._ESCAPED_EXPRESSION.fullmatch(byte_expression):
            byte_tokens = cls._ESCAPED_HEX.findall(byte_expression)
        elif cls._PREFIXED_EXPRESSION.fullmatch(byte_expression):
            byte_tokens = re.findall(r"0x[0-9A-Fa-f]{2}", byte_expression)
        else:
            return ""

        mask_text = mask_match.group(0)
        if mask_text.startswith("0b"):
            mask = "".join(
                "x" if bit == "1" else "?" for bit in mask_text[2:][::-1]
            )
        else:
            mask = mask_text
        if len(byte_tokens) != len(mask):
            idaapi.msg(
                f'Detected mask "{mask}" but failed to match corresponding bytes\n'
            )
            return ""
        return cls._masked_bytes_to_ida(byte_tokens, mask, slice_from=2)

    @staticmethod
    def _masked_bytes_to_ida(
        byte_tokens: list[str], mask: str, *, slice_from: int
    ) -> str:
        sig = Signature(
            [
                SignatureByte(int(tok[slice_from:], 16), mask[i] == "?")
                for i, tok in enumerate(byte_tokens)
            ]
        )
        return f"{sig:ida}"

    @classmethod
    def _normalize_explicit_pattern(cls, input_str: str) -> str:
        """Normalize a sequence of explicit byte and wildcard tokens."""
        tokens: list[str] = []
        for chunk in re.split(r"[\s,;]+", input_str):
            if not chunk:
                continue
            if cls._ESCAPED_RUN.fullmatch(chunk):
                tokens.extend(
                    token[2:].upper() for token in cls._ESCAPED_HEX.findall(chunk)
                )
            elif cls._RUN_0X.fullmatch(chunk):
                tokens.extend(
                    token[2:].upper()
                    for token in re.findall(r"0x[0-9A-Fa-f]{2}", chunk)
                )
            elif cls._EXPLICIT_TOKEN.fullmatch(chunk):
                tokens.append("?" if chunk in {"?", "??"} else chunk.upper())
            else:
                return ""
        return " ".join(tokens)


def _masked_signature_bytes(ida_signature: str) -> tuple[bytes, bytes]:
    """Return normalized pattern values and per-nibble comparison masks."""
    normalized, _ = SigText.normalize(ida_signature)
    values = bytearray()
    masks = bytearray()
    for token in normalized.split():
        values.append(int(token.replace("?", "0"), 16))
        masks.append(
            (0xF0 if token[0] != "?" else 0)
            | (0x0F if token[1] != "?" else 0)
        )
    return bytes(values), bytes(masks)


def _longest_exact_run(masks: bytes) -> tuple[int, int]:
    """Return ``(start, length)`` for the longest 0xFF mask run."""
    best_start = 0
    best_length = 0
    run_start = 0
    for index, mask in enumerate(masks):
        if mask == 0xFF:
            continue
        if index - run_start > best_length:
            best_start = run_start
            best_length = index - run_start
        run_start = index + 1
    if len(masks) - run_start > best_length:
        best_start = run_start
        best_length = len(masks) - run_start
    if best_length == 0:
        raise ValueError("Nibble wildcard search requires at least one exact byte")
    return best_start, best_length


def _load_search_buffer(
    scope: typing.Optional[tuple[int, int]] = None,
) -> InMemoryBuffer:
    message = (
        "Please stand by, copying the segment..."
        if scope is not None
        else "Please stand by, copying segments..."
    )
    scope_kwargs = {"scope_ea": scope[0]} if scope is not None else {}
    with UIServices.current().progress(message):
        return InMemoryBuffer.load(
            mode=InMemoryBuffer.LoadMode.SEGMENTS,
            **scope_kwargs,
        )


@dataclasses.dataclass(slots=True)
class SignatureSearcher:
    """Parses a signature string and searches the DB for matches."""

    input_signature: str = ""
    #: Optional user-supplied pattern name.
    name: typing.Optional[str] = dataclasses.field(default=None, kw_only=True)
    #: One-based source line in batch input, or zero when unknown.
    source_line: int = dataclasses.field(default=0, kw_only=True)

    _FENCE_RE: typing.ClassVar[re.Pattern[str]] = re.compile(r"^```")
    _NAMED_PATTERN_RE: typing.ClassVar[re.Pattern[str]] = re.compile(
        r"^([A-Za-z_]\w*)\s*(?::=|=)\s*(.+)$"
    )

    @classmethod
    def from_signature(
        cls,
        input_signature: str,
        *,
        name: typing.Optional[str] = None,
        source_line: int = 0,
    ) -> "SignatureSearcher":
        return cls(
            input_signature=input_signature,
            name=name,
            source_line=source_line,
        )

    @classmethod
    def from_many(cls, text: str) -> list["SignatureSearcher"]:
        """Create searchers from pasted named or unnamed signature lines."""
        searchers: list[SignatureSearcher] = []
        for source_line, statement in cls._split_statements(text):
            searcher = cls._from_statement(statement, source_line)
            if searcher is not None:
                searchers.append(searcher)
        return searchers

    @classmethod
    def _split_statements(cls, text: str) -> list[tuple[int, str]]:
        statements: list[tuple[int, str]] = []
        for source_line, raw_line in enumerate(text.splitlines(), start=1):
            statement = cls._strip_comments(raw_line).strip()
            if statement:
                statements.append((source_line, statement))
        return statements

    @classmethod
    def _from_statement(
        cls, statement: str, source_line: int
    ) -> typing.Optional["SignatureSearcher"]:
        line = statement.strip()
        if not line or cls._FENCE_RE.match(line):
            return None

        named_pattern = cls._NAMED_PATTERN_RE.match(line)
        if named_pattern:
            pattern = cls._strip_optional_quotes(named_pattern.group(2).strip())
            if pattern:
                return cls.from_signature(
                    pattern,
                    name=named_pattern.group(1),
                    source_line=source_line,
                )

        return cls.from_signature(line, source_line=source_line)

    @staticmethod
    def _strip_comments(line: str) -> str:
        in_quote = False
        escaped = False
        for idx, ch in enumerate(line):
            if ch == '"' and not escaped:
                in_quote = not in_quote
            if not in_quote:
                if ch == "#":
                    return line[:idx]
                if ch == "/" and idx + 1 < len(line) and line[idx + 1] == "/":
                    return line[:idx]
            escaped = ch == "\\" and not escaped
        return line

    @staticmethod
    def _strip_optional_quotes(pattern: str) -> str:
        if len(pattern) >= 2 and pattern[0] == '"' and pattern[-1] == '"':
            return pattern[1:-1].strip()
        return pattern

    @staticmethod
    def _has_nibble_wildcards(ida_signature: str) -> bool:
        normalized, _ = SigText.normalize(ida_signature)
        return any(
            len(token) == 2 and "?" in token and token != "??"
            for token in normalized.split()
        )

    @staticmethod
    def _scope_for_ea(
        scope_ea: typing.Optional[int],
    ) -> typing.Optional[tuple[int, int]]:
        if scope_ea is None:
            return None
        seg = idaapi.getseg(scope_ea)
        if seg is None:
            return None
        return int(seg.start_ea), int(seg.end_ea)

    @staticmethod
    def _parse_search_signature(input_signature: str) -> tuple[str, str]:
        """Return the display signature and canonical search signature."""
        try:
            sig_str = SignatureParser.parse(input_signature)
            if not sig_str:
                raise ValueError
            normalized, pattern = SigText.normalize(sig_str)
        except ValueError:
            raise ValueError("Unrecognized signature format") from None

        if not normalized or not any(
            not is_wildcard for _, is_wildcard in pattern
        ):
            raise ValueError("Unrecognized signature format")
        return sig_str, normalized

    def search(self, scope_ea: typing.Optional[int] = None) -> SearchResults:
        """Parse the signature and scan for matches.

        When ``scope_ea`` is given, the scan is limited to the segment
        containing it (issue #64: search a segment-scoped signature within the
        same segment). Falls back to the whole database when ``scope_ea`` is in
        no segment, so a scoped request never silently returns nothing.
        """
        try:
            sig_str, canonical_pattern = self._parse_search_signature(
                self.input_signature
            )
        except ValueError as exc:
            idaapi.msg("Unrecognized signature type\n")
            return SearchResults(
                [],
                "",
                raw_pattern=self.input_signature,
                name=self.name or "",
                source_line=self.source_line,
                error=str(exc),
            )

        scope = self._scope_for_ea(scope_ea)

        where = "the current segment" if scope else "the whole database"
        imagebase = SearchResults.current_imagebase()
        with UIServices.current().progress(
            "Search for a signature\n\n"
            f"Scanning {where} for your pattern.\n\n"
            "Press Cancel to stop"
        ):
            matches = self.find_all(
                canonical_pattern,
                scope=scope,
                imagebase=imagebase,
            )

        return SearchResults(
            matches,
            sig_str,
            raw_pattern=self.input_signature,
            name=self.name or "",
            source_line=self.source_line,
            canonical_pattern=canonical_pattern,
        )

    @staticmethod
    def _find_all_nibble_fallback(
        ida_signature: str,
        skip_more_than_one: bool = False,
        buf: typing.Optional["InMemoryBuffer"] = None,
        scope: typing.Optional[tuple[int, int]] = None,
        *,
        imagebase: typing.Optional[int] = None,
        raise_on_cancel: bool = False,
    ) -> list[Match]:
        values, masks = _masked_signature_bytes(ida_signature)
        anchor_start, anchor_size = _longest_exact_run(masks)
        pattern_size = len(values)
        anchor = values[anchor_start : anchor_start + anchor_size]

        if buf is None:
            buf = _load_search_buffer(scope)

        data_mv = buf.data()
        # Search the owned bytearray directly so bytearray.find stays in C and
        # the fallback does not duplicate the full segment buffer.
        haystack = buf._buffer
        checks = tuple(
            (index, mask, values[index] & mask)
            for index, mask in enumerate(masks)
            if mask != 0
            and not anchor_start <= index < anchor_start + anchor_size
        )
        to_addr = buf.offset_mapper()
        results: list[Match] = []
        since_poll = 0
        cancel_requested = UIServices.current().cancel_requested

        def stop_requested() -> bool:
            if not cancel_requested():
                return False
            LOGGER.info("Search canceled by user")
            if raise_on_cancel:
                raise UserCanceledError("Search canceled by user")
            return True

        if stop_requested():
            return results

        for range_start, range_end in buf._search_ranges(scope):
            if range_end - range_start < pattern_size:
                continue
            search_from = range_start + anchor_start
            search_end = range_end - pattern_size + anchor_start + anchor_size
            while search_from < search_end:
                anchor_hit = haystack.find(anchor, search_from, search_end)
                if anchor_hit < 0:
                    break
                candidate = anchor_hit - anchor_start
                matched = True
                for index, mask, target in checks:
                    if (data_mv[candidate + index] & mask) != target:
                        matched = False
                        break
                if matched:
                    address = to_addr(candidate)
                    results.append(
                        Match(
                            address,
                            rva=None if imagebase is None else address - imagebase,
                        )
                    )
                    if skip_more_than_one and len(results) > 1:
                        return results
                search_from = anchor_hit + 1
                since_poll += 1
                if since_poll >= _CANCEL_POLL_STRIDE:
                    since_poll = 0
                    if stop_requested():
                        return results
        return results

    @staticmethod
    def _find_all_simd(
        ida_signature: str,
        skip_more_than_one: bool = False,
        buf: typing.Optional["InMemoryBuffer"] = None,
        *,
        imagebase: typing.Optional[int] = None,
        raise_on_cancel: bool = False,
    ) -> list[Match]:
        module = _Speedups.current().module
        if module is None:
            raise RuntimeError("SIMD search requires an active speedups backend")
        simd_signature, _ = SigText.normalize(ida_signature)
        if buf is None:
            buf = _load_search_buffer()
        data_mv = buf.data()
        LOGGER.debug(
            "searching for %s starting from %s with size %s buf length: %s",
            simd_signature,
            hex(buf.imagebase),
            hex(buf.file_size),
            len(data_mv),
        )

        sig = module.Signature(simd_signature)
        base = idaapi.inf_get_min_ea()
        if sig.size_bytes == 0:
            return [
                Match(
                    base,
                    rva=None if imagebase is None else base - imagebase,
                )
            ]

        return typing.cast(
            list[Match],
            SignatureSearcher._scan_simd_ranges(
                sig,
                buf,
                offsets_only=False,
                imagebase=imagebase,
                skip_more_than_one=skip_more_than_one,
                raise_on_cancel=raise_on_cancel,
            ),
        )

    @staticmethod
    def _scan_simd_ranges(
        sig: _SimdSignatureProtocol,
        buf: "InMemoryBuffer",
        *,
        offsets_only: bool,
        imagebase: typing.Optional[int] = None,
        skip_more_than_one: bool = False,
        raise_on_cancel: bool = False,
    ) -> typing.Union[list[Match], list[int]]:
        """Scan contiguous ranges into either offsets or address matches."""
        module = _Speedups.current().module
        if module is None:
            raise RuntimeError("SIMD search requires an active speedups backend")
        data_mv = buf.data()
        ranges = (
            buf._search_ranges()
            if isinstance(buf, InMemoryBuffer)
            else ((0, len(data_mv)),)
        )
        offsets: list[int] = []
        matches: list[Match] = []
        to_addr = None if offsets_only else buf.offset_mapper()
        pattern_size = sig.size_bytes
        scan_bytes = module.scan_bytes
        append_offset = offsets.append
        append_match = matches.append
        since_poll = 0
        cancel_requested = UIServices.current().cancel_requested
        for range_start, range_end in ranges:
            off = range_start
            while off <= range_end - pattern_size:
                since_poll += 1
                if since_poll >= _CANCEL_POLL_STRIDE:
                    since_poll = 0
                    if cancel_requested():
                        if not offsets_only:
                            LOGGER.info("Search canceled by user")
                        if raise_on_cancel:
                            raise UserCanceledError("Search canceled by user")
                        return offsets if offsets_only else matches

                idx = scan_bytes(data_mv[off:range_end], sig)
                if idx < 0:
                    break
                off += idx
                if offsets_only:
                    append_offset(off)
                else:
                    address = to_addr(off)
                    append_match(
                        Match(
                            address,
                            rva=(
                                None
                                if imagebase is None
                                else address - imagebase
                            ),
                        )
                    )
                    if skip_more_than_one and len(matches) > 1:
                        return matches
                off += 1
        return offsets if offsets_only else matches

    @staticmethod
    def find_all_offsets(
        ida_signature: str,
        buf: typing.Optional["InMemoryBuffer"] = None,
    ) -> tuple[list[int], "InMemoryBuffer"]:
        """Return (offsets, buf): every match as a 0-based offset into
        buf.data(), plus the buffer used. The offsets seed an in-memory
        refinement; reusing the returned buf keeps subsequent refinement on
        the same bytes. SIMD path only.
        """
        module = _Speedups.current().module
        if module is None:
            raise RuntimeError("SIMD search requires an active speedups backend")
        simd_signature, _ = SigText.normalize(ida_signature)
        if buf is None:
            buf = _load_search_buffer()
        sig = module.Signature(simd_signature)
        offsets: list[int] = []
        k = sig.size_bytes
        if k == 0:
            return [0], buf
        offsets = typing.cast(
            list[int],
            SignatureSearcher._scan_simd_ranges(
                sig,
                buf,
                offsets_only=True,
            ),
        )
        return offsets, buf

    @staticmethod
    def find_all(
        ida_signature: str,
        buf: typing.Optional["InMemoryBuffer"] = None,
        skip_more_than_one: bool = False,
        scope: typing.Optional[tuple[int, int]] = None,
        *,
        imagebase: typing.Optional[int] = None,
        raise_on_cancel: bool = False,
    ) -> list[Match]:
        if _Speedups.current().available:
            if buf is None and scope is not None:
                # Scope the SIMD scan to one segment by loading only its bytes;
                # offset_mapper resolves the match offsets back to real
                # addresses (issue #64 search-scope, on top of #68).
                buf = _load_search_buffer(scope)
            return SignatureSearcher._find_all_simd(
                ida_signature,
                skip_more_than_one=skip_more_than_one,
                buf=buf,
                imagebase=imagebase,
                raise_on_cancel=raise_on_cancel,
            )
        if SignatureSearcher._has_nibble_wildcards(ida_signature):
            return SignatureSearcher._find_all_nibble_fallback(
                ida_signature,
                skip_more_than_one=skip_more_than_one,
                buf=buf,
                scope=scope,
                imagebase=imagebase,
                raise_on_cancel=raise_on_cancel,
            )
        binary = idaapi.compiled_binpat_vec_t()
        idaapi.parse_binpat_str(binary, idaapi.inf_get_min_ea(), ida_signature, 16)
        out: list[Match] = []
        if scope is not None:
            ea, max_ea = scope
        else:
            ea = idaapi.inf_get_min_ea()
            max_ea = idaapi.inf_get_max_ea()
        _bin_search = getattr(idaapi, "bin_search", None) or getattr(
            idaapi, "bin_search3"
        )
        flags = idaapi.BIN_SEARCH_NOCASE | idaapi.BIN_SEARCH_FORWARD
        cancel_requested = UIServices.current().cancel_requested
        previous_hit: typing.Optional[int] = None
        while True:
            # Check for user cancellation
            if cancel_requested():
                LOGGER.info("Search canceled by user")
                if raise_on_cancel:
                    raise UserCanceledError("Search canceled by user")
                break

            hit, _ = _bin_search(ea, max_ea, binary, flags)
            if hit == idaapi.BADADDR:
                break
            if previous_hit is not None and hit <= previous_hit:
                raise RuntimeError("IDA bin_search did not advance")
            previous_hit = hit
            out.append(
                Match(
                    hit,
                    rva=None if imagebase is None else hit - imagebase,
                )
            )
            # is_unique only needs to know if there is more than one match;
            # bail at 2 instead of enumerating every match in the database.
            if skip_more_than_one and len(out) > 1:
                break
            ea = hit + 1
        return out

    @classmethod
    def count_matches(
        cls,
        ida_signature: str,
        buf: typing.Optional["InMemoryBuffer"] = None,
    ) -> int:
        """Return the number of matches for the given IDA-format signature.

        Enumerates every match; callers that only need uniqueness should use
        is_unique (which bails at the second match).
        """
        return len(cls.find_all(ida_signature, buf=buf))

    @classmethod
    def is_unique(
        cls,
        ida_signature: str,
        buf: typing.Optional["InMemoryBuffer"] = None,
    ) -> bool:
        """Return True iff the signature matches exactly one location.

        Bails at the second match. Enumerating all matches of a short,
        common signature is catastrophic on a large binary (observed:
        110M+ scan iterations for one function-signature search), and
        uniqueness only depends on whether the count is 0, 1, or 2+.
        """
        matches = cls.find_all(ida_signature, buf=buf, skip_more_than_one=True)
        return len(matches) == 1


@dataclasses.dataclass(slots=True)
class BatchSignatureSearcher:
    """Search multiple pasted signatures in one operation."""

    #: Original pasted batch input.
    input_text: str
    #: Parsed per-entry signature searchers.
    searchers: list[SignatureSearcher] = dataclasses.field(default_factory=list)

    @classmethod
    def from_text(cls, input_text: str) -> "BatchSignatureSearcher":
        return cls(
            input_text=input_text,
            searchers=SignatureSearcher.from_many(input_text),
        )

    def search(
        self,
        *,
        buf: typing.Optional["InMemoryBuffer"] = None,
        scope_ea: typing.Optional[int] = None,
    ) -> BatchSearchResults:
        if buf is not None and scope_ea is not None:
            raise ValueError("buf and scope_ea cannot be provided together")

        searchers = self.searchers or SignatureSearcher.from_many(self.input_text)
        results: list[SearchResults] = []
        match_cache: dict[str, list[Match]] = {}
        scope = SignatureSearcher._scope_for_ea(scope_ea)
        active_buf = buf
        imagebase = SearchResults.current_imagebase(active_buf)
        speedups_available = _Speedups.current().available

        for searcher in searchers:
            try:
                signature_str, normalized = SignatureSearcher._parse_search_signature(
                    searcher.input_signature
                )

                matches = match_cache.get(normalized)
                if matches is None:
                    uses_buffer = speedups_available or (
                        SignatureSearcher._has_nibble_wildcards(normalized)
                    )
                    if uses_buffer and active_buf is None:
                        active_buf = _load_search_buffer(scope)
                        imagebase = SearchResults.current_imagebase(active_buf)

                    matches = SignatureSearcher.find_all(
                        normalized,
                        buf=active_buf,
                        scope=None if uses_buffer else scope,
                        imagebase=imagebase,
                        raise_on_cancel=True,
                    )
                    match_cache[normalized] = matches

                result = SearchResults(
                    matches=list(matches),
                    signature_str=signature_str,
                    raw_pattern=searcher.input_signature,
                    name=searcher.name or "",
                    source_line=searcher.source_line,
                    canonical_pattern=normalized,
                )
            except UserCanceledError:
                raise
            except ValueError as exc:
                result = SearchResults(
                    [],
                    "",
                    raw_pattern=searcher.input_signature,
                    name=searcher.name or "",
                    source_line=searcher.source_line,
                    error=str(exc),
                )
            results.append(result)

        return BatchSearchResults(
            results=results,
            imagebase=imagebase,
        )


_PROJECT_MAX_BYTES = 4 * 1024 * 1024
_PROJECT_NAME = re.compile(r"[A-Za-z_][A-Za-z_0-9]{0,254}")


def _project_context() -> tuple[str, str]:
    source = architecture = "Unknown"
    with contextlib.suppress(AttributeError, RuntimeError):
        source = idaapi.get_root_filename() or source
    with contextlib.suppress(AttributeError, RuntimeError):
        digest = idaapi.retrieve_input_file_md5()
        if isinstance(digest, bytes) and len(digest) == 16:
            source = f"{source} ({digest.hex()})"
    with contextlib.suppress(AttributeError, RuntimeError):
        architecture = _instruction_mode(idaapi.inf_get_min_ea()) or architecture
    return str(source), str(architecture)


@dataclasses.dataclass(frozen=True, slots=True)
class _ProjectEntry:
    name: str
    pattern: str


@dataclasses.dataclass(frozen=True, slots=True)
class _SignatureProject:
    name: str
    source: str
    architecture: str
    entries: tuple[_ProjectEntry, ...]

    def _validate(self) -> None:
        for field in (self.name, self.source, self.architecture):
            if (
                not isinstance(field, str)
                or len(field) > 512
                or not field.isprintable()
            ):
                raise ValueError("Invalid project metadata")
        if not self.name.strip() or len(self.entries) > 10000:
            raise ValueError("Expected a named project with at most 10000 entries")
        for i, entry in enumerate(self.entries, 1):
            if not isinstance(entry.name, str) or not _PROJECT_NAME.fullmatch(
                entry.name
            ):
                raise ValueError(f"Invalid name at entry {i}")
            pattern = entry.pattern
            if (
                not isinstance(pattern, str)
                or len(pattern) > 16384
                or not pattern.isprintable()
            ):
                raise ValueError(f"Invalid pattern at entry {i}")
            SignatureSearcher._parse_search_signature(pattern)

    def to_bytes(self) -> bytes:
        self._validate()
        data = json.dumps({"version": 1, **dataclasses.asdict(self)}, indent=2).encode()
        if len(data) > _PROJECT_MAX_BYTES:
            raise ValueError("Project exceeds 4 MiB")
        return data

    @classmethod
    def from_bytes(cls, data: bytes) -> "_SignatureProject":
        if len(data) > _PROJECT_MAX_BYTES:
            raise ValueError("Project exceeds 4 MiB")
        try:
            obj = json.loads(data.decode("utf-8-sig"))
        except RecursionError as exc:
            raise ValueError("Project nesting too deep") from exc
        if (
            not isinstance(obj, dict)
            or type(obj.get("version")) is not int
            or obj["version"] != 1
        ):
            raise ValueError("Expected a version 1 SigMaker project")
        entries = obj.get("entries")
        if not isinstance(entries, list) or len(entries) > 10000:
            raise ValueError("Invalid project entry list")
        source = obj.get("source")
        if type(source) is int:
            source = str(source)
        try:
            project = cls(
                obj["name"],
                source,
                obj["architecture"],
                tuple(_ProjectEntry(**e) for e in entries),
            )
        except (TypeError, KeyError) as exc:
            raise ValueError("Malformed project") from exc
        project._validate()
        return project

    @classmethod
    def from_table(cls, text: str) -> "_SignatureProject":
        if len(text.encode()) > _PROJECT_MAX_BYTES:
            raise ValueError("Table exceeds 4 MiB")
        entries = []
        for searcher in SignatureSearcher.from_many(text):
            if not searcher.name:
                raise ValueError(
                    f"Expected name = pattern on line {searcher.source_line}"
                )
            _, pattern = searcher._parse_search_signature(searcher.input_signature)
            entries.append(_ProjectEntry(searcher.name, pattern))
        if not entries:
            raise ValueError("No named signatures")
        project = cls("Imported", *_project_context(), tuple(entries))
        project._validate()
        return project

    def table(self) -> str:
        self._validate()
        return "\n".join(f"{e.name} = {e.pattern}" for e in self.entries)


@dataclasses.dataclass(frozen=True, slots=True)
class _ProjectRow:
    entry: _ProjectEntry
    matches: tuple[int, ...]
    current_name: str
    status: str
    reason: str
    target: tuple[str, str]

    def eligible(self, override: bool) -> bool:
        return self.status == "Unique" and (
            self.reason == "Ready" or (override and self.reason == "Keep existing name")
        )


_PROJECT_CHUNK_SIZE = 128 * 1024
_PROJECT_SNAPSHOT_SIZE = 4 * 1024 * 1024


@dataclasses.dataclass(slots=True)
class _ProjectScan:
    size: int
    anchor: bytes
    offset: int
    value: int
    mask: int
    hits: list[int] = dataclasses.field(default_factory=list)
    native: _SpeedupsModule | None = None
    signature: _SimdSignatureProtocol | None = None

    @classmethod
    def compile(
        cls, pattern: str, native: _SpeedupsModule | None = None
    ) -> "_ProjectScan":
        image, masks = _masked_signature_bytes(pattern)
        offset, length = _longest_exact_run(masks)
        return cls(
            len(image),
            anchor=image[offset : offset + length],
            offset=offset,
            value=int.from_bytes(image, "little"),
            mask=int.from_bytes(masks, "little"),
            native=native,
            signature=native.Signature(pattern) if native is not None else None,
        )

    def scan(
        self,
        data: bytes,
        base: int,
        overlap: int,
    ) -> typing.Iterator[str]:
        # Only consider matches ending in new bytes. Short patterns may have
        # already matched entirely inside the longest pattern's carry.
        start = max(0, overlap - self.size + 1)
        stop = len(data) - self.size + 1
        view = memoryview(data)
        # Limit work even for very long masks with a frequent exact anchor.
        stride = max(1, 1024 * 1024 // self.size)
        while start < stop and len(self.hits) < 2:
            end = min(stop, start + stride)
            if self.native is not None and self.signature is not None:
                # Bound even a pathological full-mask verification. Resume
                # one byte after the first hit to retain overlapping matches.
                while start < end and len(self.hits) < 2:
                    hit = self.native.scan_bytes(
                        view[start : end + self.size - 1], self.signature
                    )
                    if hit < 0:
                        start = end
                        break
                    self.hits.append(base + start + hit)
                    start += hit + 1
                yield f"Scanning {base + start:#x}"
                continue
            for _ in range(1024):
                idx = data.find(
                    self.anchor,
                    start + self.offset,
                    end + self.offset + len(self.anchor) - 1,
                )
                if idx < 0:
                    start = end
                    break
                pos = idx - self.offset
                start = pos + 1
                if len(self.anchor) != self.size:
                    candidate = int.from_bytes(view[pos : pos + self.size], "little")
                    if candidate & self.mask != self.value:
                        continue
                self.hits.append(base + pos)
                if len(self.hits) == 2:
                    break
            if start < stop and len(self.hits) < 2:
                yield f"Scanning {base + start:#x}"


@dataclasses.dataclass(slots=True)
class _ProjectChunk:
    """One immutable snapshot and the private scan state lent to its worker."""

    data: bytes
    address: int
    overlap: int
    active: list[_ProjectScan]

    def scan(self) -> typing.Iterator[str]:
        pending = []
        for i, scan in enumerate(self.active, 1):
            yield from scan.scan(self.data, self.address - self.overlap, self.overlap)
            if len(scan.hits) < 2:
                pending.append(scan)
            yield f"Scanning {self.address:#x}, signature {i}/{len(self.active)}"
        self.active = pending


def _project_snapshot(ea: int, end: int, tail: bytes, background: bool) -> bytes:
    # Amortize dispatch across adjacent reads without pinning the UI to a
    # large IDA call. Synchronous callers still advance one read at a time.
    limit = min(end, ea + (_PROJECT_SNAPSHOT_SIZE if background else _PROJECT_CHUNK_SIZE))
    deadline = time.monotonic() + 0.002
    blocks = [tail] if tail else []
    while ea < limit:
        size = min(limit - ea, _PROJECT_CHUNK_SIZE)
        chunk = idaapi.get_bytes(ea, size)
        if chunk is None or len(chunk) != size:
            raise RuntimeError(f"Cannot read {size} bytes at {ea:#x}")
        blocks.append(bytes(chunk))
        ea += size
        if time.monotonic() >= deadline:
            break
    return b"".join(blocks)


def _project_segments() -> typing.Iterator[tuple[int, int]]:
    seg = idaapi.get_first_seg()
    previous_end = None
    while seg:
        start, end = int(seg.start_ea), int(seg.end_ea)
        if end <= start or (previous_end is not None and start < previous_end):
            raise RuntimeError("Invalid IDA segment order")
        yield start, end
        previous_end = end
        seg = idaapi.get_next_seg(start)


@dataclasses.dataclass(slots=True)
class _ProjectSnapshot:
    """Raw segment bytes only. A cold job owns the blocks until it finishes."""

    revision: int
    layout: tuple[tuple[int, int], ...]
    blocks: dict[int, bytes] = dataclasses.field(default_factory=dict)
    complete: bool = False

    def fits(self, limit):
        return limit > 0 and sum(end - start for start, end in self.layout) <= limit

    def read(self, ea, end, tail):
        if not self.complete:
            block = _project_snapshot(ea, end, b"", True)
            self.blocks[ea] = block
            return tail + block

        # Rebuild overlap for this pattern set. Group adjacent short reads
        # from the cold pass to reduce Qt dispatches on subsequent scans.
        parts = [tail, self.blocks[ea]]
        limit = min(end, ea + _PROJECT_SNAPSHOT_SIZE)
        ea += len(parts[-1])
        while ea < limit and ea + len(self.blocks[ea]) <= limit:
            parts.append(self.blocks[ea])
            ea += len(parts[-1])
        return b"".join(parts)


def _project_resolution_steps(
    project: _SignatureProject,
    *,
    background: bool = False,
    snapshot: _ProjectSnapshot | None = None,
    native: _SpeedupsModule | None = None,
) -> typing.Generator[str | _ProjectChunk, None, list[_ProjectRow]]:
    """Advance on the IDA main thread. Closing discards the partial plan."""
    scans: dict[str, _ProjectScan] = {}
    ordered: list[_ProjectScan] = []
    carry = 0
    for i, entry in enumerate(project.entries, 1):
        _, pattern = SignatureSearcher._parse_search_signature(entry.pattern)
        if pattern not in scans:
            scans[pattern] = _ProjectScan.compile(pattern, native)
            carry = max(carry, scans[pattern].size - 1)
        ordered.append(scans[pattern])
        yield f"Preparing signatures {i}/{len(project.entries)}"

    active = list(scans.values())
    tail = b""
    previous_end = None
    segments = snapshot.layout if snapshot else _project_segments()
    for start, end in segments if active else ():
        if start != previous_end:
            tail = b""
        ea = start
        while ea < end:
            data = (
                snapshot.read(ea, end, tail)
                if snapshot else _project_snapshot(ea, end, tail, background)
            )
            work = _ProjectChunk(data, ea, len(tail), active)
            if background:
                # The caller must wait for the worker before resuming us.
                yield work
            else:
                yield f"Scanning {ea:#x}"
                yield from work.scan()
            active = work.active
            if not active:
                break
            ea += len(data) - len(tail)
            tail = data[-carry:] if carry else b""
        previous_end = end
        if not active:
            break
    if snapshot and not snapshot.complete:
        snapshot.complete = sum(map(len, snapshot.blocks.values())) == sum(
            end - start for start, end in snapshot.layout
        )

    return (
        yield from _classify_project(
            project, ((tuple(scan.hits), "") for scan in ordered)
        )
    )


def _resolve_project(project: _SignatureProject) -> list[_ProjectRow]:
    if not project.entries:
        return []
    batch = BatchSignatureSearcher(
        "",
        [
            SignatureSearcher.from_signature(e.pattern, name=e.name)
            for e in project.entries
        ],
    ).search()
    steps = _classify_project(
        project, ((tuple(m.address for m in r.matches), r.error) for r in batch.results)
    )
    while True:
        try:
            next(steps)
        except StopIteration as done:
            return done.value


def _classify_project(
    project: _SignatureProject,
    results: typing.Iterable[tuple[tuple[int, ...], typing.Optional[str]]],
) -> typing.Generator[str, None, list[_ProjectRow]]:
    names: dict[str, int] = {}
    addresses: dict[int, int] = {}
    collected = []
    for entry, (matches, error) in zip(project.entries, results, strict=True):
        collected.append((entry, matches, error))
        names[entry.name] = names.get(entry.name, 0) + 1
        if len(matches) == 1:
            ea = matches[0]
            addresses[ea] = addresses.get(ea, 0) + 1
        yield f"Checking conflicts {len(collected)}/{len(project.entries)}"

    target = _project_context()
    rows = []
    for entry, matches, error in collected:
        current = ""
        if error:
            status, reason = "Invalid", error
        elif not matches:
            status, reason = "Missing", "No matches"
        elif len(matches) > 1:
            status, reason = "Ambiguous", "Multiple matches"
        else:
            ea = matches[0]
            status = "Unique"
            flags = idaapi.get_full_flags(ea)
            current = idaapi.get_name(ea) or ""
            if names[entry.name] > 1:
                reason = "Duplicate name"
            elif addresses[ea] > 1:
                reason = "Address conflict"
            elif (
                ea == idaapi.BADADDR
                or not idaapi.is_mapped(ea)
                or idaapi.is_tail(flags)
            ):
                reason = "Invalid target"
            elif not _PROJECT_NAME.fullmatch(entry.name) or not idaapi.is_uname(
                entry.name
            ):
                reason = "Invalid name"
            elif current == entry.name:
                reason = "Already named"
            elif idaapi.get_name_ea(idaapi.BADADDR, entry.name) != idaapi.BADADDR:
                reason = "Name in use"
            elif idaapi.has_user_name(flags):
                reason = "Keep existing name"
            else:
                reason = "Ready"
        rows.append(_ProjectRow(entry, matches, current, status, reason, target))
        yield f"Checking names {len(rows)}/{len(collected)}"
    return rows


def _reviewed_rows(
    project: _SignatureProject,
    rows: list[_ProjectRow],
    indices: list[int],
    override: bool,
    *,
    verified_rows: typing.Optional[list[_ProjectRow]] = None,
) -> list[_ProjectRow]:
    if (
        not indices
        or len(set(indices)) != len(indices)
        or any(type(i) is not int or not 0 <= i < len(rows) for i in indices)
    ):
        raise ValueError("Select eligible project rows")
    selected = [rows[i] for i in indices]
    if any(not row.eligible(override) for row in selected):
        raise ValueError("Selection contains blocked renames")
    if verified_rows is None:
        verified_rows = _resolve_project(project)
    if rows != verified_rows:
        raise ValueError("Project results changed. Resolve and review again.")
    return selected


def _apply_project_renames(
    project: _SignatureProject,
    rows: list[_ProjectRow],
    indices: list[int],
    override: bool,
    *,
    verified_rows: typing.Optional[list[_ProjectRow]] = None,
) -> str:
    selected = _reviewed_rows(
        project, rows, indices, override, verified_rows=verified_rows
    )
    for count, row in enumerate(selected):
        ea = row.matches[0]
        if not idaapi.set_name(ea, row.entry.name, idaapi.SN_CHECK | idaapi.SN_NOWARN):
            return f"Renamed {count} of {len(selected)}. IDA rejected {row.entry.name} at {ea:#x}."
    return f"Renamed {len(selected)} of {len(selected)}."


def _project_script(
    project: _SignatureProject,
    rows: list[_ProjectRow],
    indices: list[int],
    override: bool,
    *,
    verified_rows: typing.Optional[list[_ProjectRow]] = None,
) -> str:
    selected = _reviewed_rows(
        project, rows, indices, override, verified_rows=verified_rows
    )
    digest = idaapi.retrieve_input_file_md5()
    if not isinstance(digest, bytes) or len(digest) != 16:
        raise ValueError("Cannot identify target input file")
    plan = []
    for row in selected:
        _, normalized = SignatureSearcher._parse_search_signature(row.entry.pattern)
        image, mask = _masked_signature_bytes(normalized)
        plan.append(
            (
                row.matches[0],
                row.entry.name,
                row.current_name,
                row.reason == "Keep existing name",
                image,
                mask,
            )
        )
    statements = ",\n    ".join(map(repr, plan))
    return f"""# SigMaker reviewed renames for IDAPython 9.x
# Each row records address, new name, previous name, explicit user-name
# replacement approval, signature bytes and bit mask. Review before running.
import idaapi as ida

plan = [
    {statements},
]
if ida.retrieve_input_file_md5() != {digest!r}:
    raise RuntimeError("Different input file")

# Preflight the entire selection before changing any names.
start, end = ida.inf_get_min_ea(), ida.inf_get_max_ea()
flags = ida.BIN_SEARCH_FORWARD | ida.BIN_SEARCH_CASE | ida.BIN_SEARCH_NOBREAK
search = getattr(ida, "bin_search", None) or ida.bin_search3
for ea, name, old, approved, image, mask in plan:
    # Compile whole-byte wildcards, then verify partial nibbles separately.
    pattern = " ".join(f"{{b:02X}}" if m == 255 else "?" for b, m in zip(image, mask))
    binary = ida.compiled_binpat_vec_t()
    ida.parse_binpat_str(binary, start, pattern, 16)
    if binary.empty():
        raise RuntimeError("Cannot compile signature: " + name)
    partial = [i for i, m in enumerate(mask) if m not in (0, 255)]
    cursor = start
    found = False
    while cursor < end:
        hit, _ = search(cursor, end, binary, flags)
        if hit == ida.BADADDR:
            break
        if hit < cursor or hit >= end:
            raise RuntimeError("Invalid search result: " + name)
        cursor = hit + 1
        if any(ida.get_byte(hit + i) & mask[i] != image[i] for i in partial):
            continue
        if hit != ea:
            raise RuntimeError("Signature moved or ambiguous: " + name)
        found = True
    if not found:
        raise RuntimeError("Signature no longer unique at reviewed address: " + name)
    state = ida.get_full_flags(ea)
    if (not ida.is_mapped(ea) or ida.is_tail(state) or not ida.is_uname(name)
            or (ida.get_name(ea) or "") != old or bool(ida.has_user_name(state)) != approved
            or ida.get_name_ea(ida.BADADDR, name) != ida.BADADDR):
        raise RuntimeError("Rename conflict: " + name)

for count, (ea, name, *_) in enumerate(plan):
    if not ida.set_name(ea, name, ida.SN_CHECK | ida.SN_NOWARN):
        raise RuntimeError(f"Stopped after {{count}} renames at {{ea:#x}}")
print(f"Renamed {{len(plan)}} entries")
"""


# ---------------------------------------------------------------------------
# Cross-build signatures (issue #100)
#
# Merge the same function from several builds into one signature: bytes that
# are identical in every build stay exact, fields that changed (offsets,
# registers, immediates) are wildcarded field by field, and instructions the
# compiler rescheduled are wildcarded whole. AArch64 only for now: its fixed
# 4-byte instructions line up slot by slot from the function start.
# ---------------------------------------------------------------------------


class CrossBuildVerdict(enum.Enum):
    """Why one instruction slot of a cross-build signature looks the way it does."""

    #: Identical in every build.
    EXACT = "exact"
    #: Same instruction in every build; only the fields that changed are wildcarded.
    FIELDS = "fields"
    #: The compiler moved this instruction between builds; wildcarded whole.
    MOVED = "moved"
    #: A different instruction at this slot in some build; wildcarded whole.
    CLASS = "class"


_A64_RT = (0, 4)
_A64_RN = (5, 9)
_A64_RM = (16, 20)

#: AArch64 encoding classes for the cross-build merge, first match wins:
#: (mask, value, name, fields). Fields are inclusive (lo_bit, hi_bit) ranges.
#: Bits outside every field are the opcode, so builds that differ there hold a
#: different instruction at that slot.
_AARCH64_ENCODINGS: tuple[
    tuple[int, int, str, tuple[tuple[int, int], ...]], ...
] = (
    (0x7C000000, 0x14000000, "B/BL", ((0, 25),)),
    (0xFF000010, 0x54000000, "B.cond", ((5, 23),)),
    (0x7E000000, 0x34000000, "CBZ/CBNZ", (_A64_RT, (5, 23))),
    (0x7E000000, 0x36000000, "TBZ/TBNZ", (_A64_RT, (5, 18), (19, 23))),
    (0x1F000000, 0x10000000, "ADR/ADRP", (_A64_RT, (5, 23), (29, 30))),
    (0x3B000000, 0x18000000, "LDR (literal)", (_A64_RT, (5, 23))),
    (0x1F800000, 0x12800000, "MOVN/MOVZ/MOVK", (_A64_RT, (5, 20))),
    (0x3B000000, 0x39000000, "LDR/STR (immediate)", (_A64_RT, _A64_RN, (10, 21))),
    (0x3B200C00, 0x38000000, "LDUR/STUR", (_A64_RT, _A64_RN, (12, 20))),
    (0x3B200C00, 0x38000400, "LDR/STR (post-index)", (_A64_RT, _A64_RN, (12, 20))),
    (0x3B200C00, 0x38000C00, "LDR/STR (pre-index)", (_A64_RT, _A64_RN, (12, 20))),
    (0x3B200C00, 0x38200800, "LDR/STR (register)", (_A64_RT, _A64_RN, _A64_RM)),
    (0x3A000000, 0x28000000, "LDP/STP", (_A64_RT, _A64_RN, (10, 14), (15, 21))),
    (0x1F000000, 0x11000000, "ADD/SUB (immediate)", (_A64_RT, _A64_RN, (10, 21))),
    (0x1F800000, 0x12000000, "logical (immediate)", (_A64_RT, _A64_RN, (10, 22))),
    (0x1F800000, 0x13000000, "bitfield", (_A64_RT, _A64_RN, (10, 21))),
    (0x1F000000, 0x0A000000, "logical (register)", (_A64_RT, _A64_RN, (10, 15), _A64_RM)),
    (0x1F000000, 0x0B000000, "ADD/SUB (register)", (_A64_RT, _A64_RN, (10, 15), _A64_RM)),
    (0x1F000000, 0x1B000000, "MADD/MSUB", (_A64_RT, _A64_RN, (10, 14), _A64_RM)),
    (0x1FE00000, 0x1A800000, "CSEL", (_A64_RT, _A64_RN, _A64_RM)),
    (0xFE1FFC1F, 0xD61F0000, "BR/BLR/RET", (_A64_RN,)),
)


#: Fields holding a PC-relative address, per encoding class. IDA does not
#: report ARM operand byte offsets, so the single-build policy wildcards these
#: instructions whole; the cross-build merge narrows that to the address field
#: and keeps the opcode (``? ? ? 34`` rather than ``? ? ? ?`` for a CBZ).
_AARCH64_ADDRESS_FIELDS: dict[str, tuple[tuple[int, int], ...]] = {
    "B/BL": ((0, 25),),
    "B.cond": ((5, 23),),
    "CBZ/CBNZ": ((5, 23),),
    "TBZ/TBNZ": ((5, 18),),
    "ADR/ADRP": ((5, 23), (29, 30)),
    "LDR (literal)": ((5, 23),),
}


def _narrow_to_address_fields(
    word: int, wildcards: typing.Sequence[bool]
) -> list[bool]:
    """Shrink a whole-instruction wildcard to the bytes of its address field.

    Leaves ``wildcards`` unchanged for instructions without a PC-relative
    address field, or when nothing is wildcarded.
    """
    encoding = _aarch64_encoding(word)
    if encoding is None or not any(wildcards):
        return list(wildcards)
    fields = _AARCH64_ADDRESS_FIELDS.get(encoding[0])
    if fields is None:
        return list(wildcards)
    masked = {
        index for lo, hi in fields for index in range(lo // 8, hi // 8 + 1)
    }
    return [index in masked for index in range(len(wildcards))]


def _aarch64_encoding(
    word: int,
) -> typing.Optional[tuple[str, tuple[tuple[int, int], ...]]]:
    """Return (class name, fields) for an AArch64 word, or None if unknown."""
    for mask, value, name, fields in _AARCH64_ENCODINGS:
        if word & mask == value:
            return name, fields
    return None


def _field_value(word: int, field: tuple[int, int]) -> int:
    lo, hi = field
    return (word >> lo) & ((1 << (hi - lo + 1)) - 1)


def _aarch64_slot_verdict(
    words: typing.Sequence[int],
) -> tuple[CrossBuildVerdict, tuple[bool, bool, bool, bool]]:
    """Merge one instruction slot across builds (first word is the reference).

    Returns the verdict and which of the slot's 4 bytes are wildcards.
    """
    reference = words[0]
    if all(word == reference for word in words):
        return CrossBuildVerdict.EXACT, (False, False, False, False)
    encoding = _aarch64_encoding(reference)
    whole = (True, True, True, True)
    if encoding is None:
        return CrossBuildVerdict.CLASS, whole
    name, fields = encoding
    field_bits = 0
    for lo, hi in fields:
        field_bits |= ((1 << (hi - lo + 1)) - 1) << lo
    opcode = reference & ~field_bits & 0xFFFFFFFF
    for word in words[1:]:
        other = _aarch64_encoding(word)
        if other is None or other[0] != name or word & ~field_bits & 0xFFFFFFFF != opcode:
            return CrossBuildVerdict.CLASS, whole
    masked: set[int] = set()
    for field in fields:
        values = {_field_value(word, field) for word in words}
        if len(values) > 1:
            lo, hi = field
            masked.update(range(lo // 8, hi // 8 + 1))
    wildcards = tuple(index in masked for index in range(4))
    return CrossBuildVerdict.FIELDS, typing.cast(
        tuple[bool, bool, bool, bool], wildcards
    )


@dataclasses.dataclass(frozen=True, slots=True)
class CrossBuildSlot:
    """One merged instruction slot."""

    #: Byte offset of the slot from the function start.
    offset: int
    verdict: CrossBuildVerdict
    #: Per-byte wildcard flags for the slot's 4 bytes.
    wildcards: tuple[bool, bool, bool, bool]


@dataclasses.dataclass(frozen=True, slots=True)
class CrossBuildMerge:
    """The same function from several builds, merged slot by slot.

    ``reference`` is the build open in IDA; ``others`` are the pasted builds.
    Every build is cut to the shortest one, so each slot exists in all of them.
    """

    SLOT_SIZE: typing.ClassVar[int] = 4

    reference: bytes
    others: tuple[bytes, ...]
    slots: tuple[CrossBuildSlot, ...]

    @classmethod
    def aarch64(
        cls, reference: bytes, others: typing.Sequence[bytes]
    ) -> "CrossBuildMerge":
        """Merge AArch64 builds of one function, each starting at the function start."""
        if not others:
            raise ValueError("Need at least one other build to merge with.")
        size = cls.SLOT_SIZE
        slot_count = min(len(build) for build in (reference, *others)) // size
        if slot_count == 0:
            raise ValueError("Every build needs at least one whole instruction.")
        builds = [reference, *others]
        words = [
            [
                int.from_bytes(build[i * size : (i + 1) * size], "little")
                for i in range(len(build) // size)
            ]
            for build in builds
        ]
        moved = cls._moved_slots(words[0], words[1:], slot_count)
        slots = []
        for index in range(slot_count):
            if index in moved:
                slots.append(
                    CrossBuildSlot(
                        index * size,
                        CrossBuildVerdict.MOVED,
                        (True, True, True, True),
                    )
                )
                continue
            verdict, wildcards = _aarch64_slot_verdict(
                [build_words[index] for build_words in words]
            )
            slots.append(CrossBuildSlot(index * size, verdict, wildcards))
        length = slot_count * size
        return cls(
            reference=bytes(reference[:length]),
            others=tuple(bytes(build[:length]) for build in others),
            slots=tuple(slots),
        )

    @staticmethod
    def _moved_slots(
        reference: list[int], others: list[list[int]], slot_count: int
    ) -> set[int]:
        """Slots holding an instruction the compiler rescheduled.

        Diff each build against the reference on exact instruction words. An
        identical run that the diff pairs up at a different slot was moved, so
        both the slots it left and the slots it landed on are wildcarded.
        """
        moved: set[int] = set()
        for other in others:
            matcher = difflib.SequenceMatcher(a=reference, b=other, autojunk=False)
            for a_start, b_start, run in matcher.get_matching_blocks():
                if run and a_start != b_start:
                    moved.update(range(a_start, a_start + run))
                    moved.update(range(b_start, b_start + run))
        return {index for index in moved if index < slot_count}

    @property
    def build_count(self) -> int:
        """Number of builds merged, including the reference."""
        return 1 + len(self.others)

    def wildcard_mask(self) -> list[bool]:
        """Per-byte wildcard flags over the merged length."""
        return [flag for slot in self.slots for flag in slot.wildcards]

    def verdict_counts(self) -> dict[CrossBuildVerdict, int]:
        counts = {verdict: 0 for verdict in CrossBuildVerdict}
        for slot in self.slots:
            counts[slot.verdict] += 1
        return counts

    def signature(
        self,
        slot_count: typing.Optional[int] = None,
        extra_wildcards: typing.Optional[typing.Sequence[bool]] = None,
    ) -> Signature:
        """The merged signature over the first ``slot_count`` slots.

        ``extra_wildcards`` adds per-byte wildcards on top of the merge (for
        example operands the single-build policy would wildcard anyway).
        Trailing wildcards are trimmed.
        """
        mask = self.wildcard_mask()
        if extra_wildcards is not None:
            mask = [a or bool(b) for a, b in zip(mask, extra_wildcards)]
        count = len(self.slots) if slot_count is None else slot_count
        length = count * self.SLOT_SIZE
        signature = Signature(
            SignatureByte(value, wildcard)
            for value, wildcard in zip(self.reference[:length], mask[:length])
        )
        signature.trim_signature()
        return signature

    @staticmethod
    def matches_at(data: bytes, signature: Signature) -> list[int]:
        """Every offset in ``data`` where ``signature`` matches."""
        width = len(signature)
        if width == 0:
            return []
        return [
            start
            for start in range(len(data) - width + 1)
            if all(
                byte.is_wildcard or data[start + i] == byte.value
                for i, byte in enumerate(signature)
            )
        ]


class CrossBuildText:
    """Parse pasted builds: raw hex, or IDA listing lines with opcode bytes.

    Builds are separated by a blank line or a line of ``---``/``===``. When the
    listing carries addresses (``__text:0000000000D63130 83 14 00 34 ...``), a
    blank line between contiguous addresses does not split the build, and a
    jump in addresses starts a new one.
    """

    _HEX_PAIR: typing.ClassVar[re.Pattern[str]] = re.compile(r"^[0-9A-Fa-f]{2}$")
    _HEX: typing.ClassVar[re.Pattern[str]] = re.compile(r"^(?:[0-9A-Fa-f]{2})+$")
    _SEGMENT_ADDRESS: typing.ClassVar[re.Pattern[str]] = re.compile(
        r"^[A-Za-z_.$@?][\w.$@?]*:([0-9A-Fa-f]+)$"
    )
    _SEPARATOR: typing.ClassVar[re.Pattern[str]] = re.compile(r"^(?:-{3,}|={3,})$")

    @classmethod
    def _line_bytes(cls, line: str) -> tuple[typing.Optional[int], bytes]:
        """(address or None, the line's leading opcode bytes)."""
        tokens = line.replace("|", " ").split()
        if not tokens:
            return None, b""
        address = None
        prefix = cls._SEGMENT_ADDRESS.match(tokens[0])
        if prefix:
            address = int(prefix.group(1), 16)
            tokens = tokens[1:]
        elif (
            len(tokens) > 1
            and len(tokens[0]) >= 8
            and cls._HEX.match(tokens[0])
            and cls._HEX_PAIR.match(tokens[1])
        ):
            # Bare address column: "0000000000D63130 83 14 00 34 ..."
            address = int(tokens[0], 16)
            tokens = tokens[1:]
        if len(tokens) == 1 and cls._HEX.match(tokens[0]):
            return address, bytes.fromhex(tokens[0])
        out = bytearray()
        for token in tokens:
            if not cls._HEX_PAIR.match(token):
                break
            out.append(int(token, 16))
        return address, bytes(out)

    @classmethod
    def parse(cls, text: str) -> list[bytes]:
        builds: list[bytearray] = []
        current: typing.Optional[bytearray] = None
        pending_break = False
        next_address: typing.Optional[int] = None
        for raw_line in text.splitlines():
            line = raw_line.strip()
            if not line:
                pending_break = True
                continue
            if cls._SEPARATOR.match(line):
                current = None
                next_address = None
                pending_break = False
                continue
            address, data = cls._line_bytes(line)
            if not data:
                continue
            contiguous = address is not None and address == next_address
            jumped = (
                address is not None
                and next_address is not None
                and address != next_address
            )
            if current is None or jumped or (pending_break and not contiguous):
                current = bytearray()
                builds.append(current)
            current.extend(data)
            pending_break = False
            next_address = None if address is None else address + len(data)
        return [bytes(build) for build in builds if build]


@dataclasses.dataclass(frozen=True, slots=True)
class CrossBuildSignature:
    """Result of a cross-build signature run."""

    signature: Signature
    #: Where the signature starts: the function start in the open database.
    address: Match
    merge: CrossBuildMerge
    #: Matches in the open database (search stops counting past 2).
    match_count: int

    @property
    def unique(self) -> bool:
        return self.match_count == 1

    def report_lines(self, cfg: SigMakerConfig, name: str = "") -> list[str]:
        """Human-readable summary for the Output window and the preview."""
        merge = self.merge
        counts = merge.verdict_counts()
        covered = (len(self.signature) + merge.SLOT_SIZE - 1) // merge.SLOT_SIZE
        shown = {
            verdict: sum(
                1 for slot in merge.slots[:covered] if slot.verdict is verdict
            )
            for verdict in CrossBuildVerdict
        }
        label = f"{self.address}{name}"
        lines = [
            f"Cross-build signature for {label} "
            f"(this database + {len(merge.others)} pasted "
            f"build{'s' if len(merge.others) != 1 else ''})",
            f"  merged {len(merge.slots)} instructions: "
            f"{counts[CrossBuildVerdict.EXACT]} identical, "
            f"{counts[CrossBuildVerdict.FIELDS]} with changed fields, "
            f"{counts[CrossBuildVerdict.MOVED]} moved, "
            f"{counts[CrossBuildVerdict.CLASS]} different",
            f"  signature covers {covered} instructions "
            f"({len(self.signature)} bytes, "
            f"{sum(1 for b in self.signature if not b.is_wildcard)} exact): "
            f"{shown[CrossBuildVerdict.EXACT]} identical, "
            f"{shown[CrossBuildVerdict.FIELDS]} with changed fields, "
            f"{shown[CrossBuildVerdict.MOVED]} moved, "
            f"{shown[CrossBuildVerdict.CLASS]} different",
        ]
        for index, build in enumerate(merge.others, start=1):
            hits = CrossBuildMerge.matches_at(build, self.signature)
            where = ", ".join(f"+{hit:#x}" for hit in hits) if hits else "miss"
            lines.append(f"  pasted build {index}: matches at {where}")
        if self.unique:
            lines.append("  this database: unique (1 match)")
        else:
            lines.append(
                "  this database: NOT unique "
                f"({'2 or more' if self.match_count > 1 else self.match_count} matches)"
            )
        lines.append(
            f"  {cfg.output_format.name}: {format(self.signature, cfg.output_format.value)}"
        )
        return lines


class CrossBuildSignatureMaker:
    """Build a cross-build signature for the function at ``ea`` (AArch64)."""

    @staticmethod
    def supported() -> bool:
        return idaapi.ph_get_id() == idaapi.PLFM_ARM and bool(idaapi.inf_is_64bit())

    def make(
        self,
        ea: int,
        builds: typing.Sequence[bytes],
        cfg: SigMakerConfig,
    ) -> CrossBuildSignature:
        if not self.supported():
            raise Unexpected("Cross-build signatures support AArch64 databases only for now.")
        pfn = idaapi.get_func(ea)
        if pfn is None:
            raise Unexpected("Place the cursor inside a function first.")
        if not builds:
            raise Unexpected("Paste at least one other build of this function.")
        start = int(pfn.start_ea)
        length = min(int(pfn.end_ea) - start, max(len(build) for build in builds))
        reference = idaapi.get_bytes(start, length) or b""
        try:
            merge = CrossBuildMerge.aarch64(reference, builds)
        except ValueError as exc:
            raise Unexpected(str(exc)) from exc

        extra = self._single_build_wildcards(pfn, merge, cfg)
        scope = (
            SignatureSearcher._scope_for_ea(start) if cfg.scope_to_segment else None
        )
        buf = _load_search_buffer(scope) if _Speedups.current().available else None
        imagebase = SearchResults.current_imagebase(buf)

        def count(slot_count: int) -> int:
            signature = merge.signature(slot_count, extra)
            if not any(not byte.is_wildcard for byte in signature):
                return 2
            matches = SignatureSearcher.find_all(
                format(signature, SignatureType.IDA.value),
                buf=buf,
                skip_more_than_one=True,
                scope=None if buf is not None else scope,
                imagebase=imagebase,
                raise_on_cancel=True,
            )
            return len(matches)

        total = len(merge.slots)
        best = total
        best_count = count(total)
        if best_count == 1:
            low, high = 1, total
            while low < high:
                middle = (low + high) // 2
                if count(middle) == 1:
                    high = middle
                else:
                    low = middle + 1
            best, best_count = low, 1
        return CrossBuildSignature(
            signature=merge.signature(best, extra),
            address=Match(start),
            merge=merge,
            match_count=best_count,
        )

    @staticmethod
    def _single_build_wildcards(
        pfn, merge: CrossBuildMerge, cfg: SigMakerConfig
    ) -> list[bool]:
        """Wildcards the normal single-build rules add on the reference.

        Address-bearing operands (calls, ADRP pages, far branches) can match by
        chance across a few builds and still move in the next one, so the
        single-build policy still applies. The exception is a direct branch
        to a target inside this function that is identical in every build:
        the builds are evidence that its displacement is stable.
        """
        start = int(pfn.start_ea)
        mask = [False] * (len(merge.slots) * merge.SLOT_SIZE)
        if not cfg.wildcard_operands:
            return mask
        processor = InstructionProcessor(OperandProcessor())
        with _cfg_policy_scope(cfg):
            for slot in merge.slots:
                ea = start + slot.offset
                insn = idaapi.insn_t()
                if idaapi.decode_insn(insn, ea) != merge.SLOT_SIZE:
                    continue
                if slot.verdict is CrossBuildVerdict.EXACT and _is_local_branch(
                    insn, start
                ):
                    continue
                signature = Signature()
                processor.append_instruction_to_sig(
                    signature, ea, insn, True, cfg.wildcard_optimized
                )
                word = int.from_bytes(
                    merge.reference[slot.offset : slot.offset + merge.SLOT_SIZE],
                    "little",
                )
                narrowed = _narrow_to_address_fields(
                    word,
                    [byte.is_wildcard for byte in signature[: merge.SLOT_SIZE]],
                )
                mask[slot.offset : slot.offset + len(narrowed)] = narrowed
        return mask


def _is_local_branch(insn, function_start: int) -> bool:
    """True for a direct, non-call branch whose target is in the same function."""
    if idaapi.is_call_insn(insn):
        return False
    for operand in insn.ops:
        if operand.type == idaapi.o_void:
            break
        if operand.type == idaapi.o_near:
            target = idaapi.get_func(operand.addr)
            return target is not None and int(target.start_ea) == function_start
    return False


_PROJECT_NODE = "$ SigMaker.Project"
_PROJECT_TIMEOUT = 120.0


def _project_idb_path() -> str:
    import ida_loader

    return ida_loader.get_path(ida_loader.PATH_TYPE_IDB) or ""


def _load_idb_project() -> _SignatureProject | None:
    import ida_netnode

    data = ida_netnode.netnode(_PROJECT_NODE, 0, False).getblob(0, "P")
    return _SignatureProject.from_bytes(bytes(data)) if data else None


def _save_idb_project(project: _SignatureProject) -> None:
    import ida_netnode

    data = project.to_bytes()
    if not ida_netnode.netnode(_PROJECT_NODE, 0, True).setblob(data, 0, "P"):
        raise OSError("Could not save the project in this IDB.")


def _load_json_project(path: str | pathlib.Path) -> _SignatureProject:
    with open(path, "rb") as stream:
        return _SignatureProject.from_bytes(stream.read(_PROJECT_MAX_BYTES + 1))


def _save_json_project(path: str | pathlib.Path, project: _SignatureProject) -> None:
    import tempfile

    data = project.to_bytes()
    target = pathlib.Path(path)
    if target.suffix.lower() != ".json":
        raise ValueError("Choose a .json file for the project.")
    stream = tempfile.NamedTemporaryFile(dir=target.parent, delete=False)
    try:
        with stream:
            stream.write(data)
        os.replace(stream.name, target)
    finally:
        pathlib.Path(stream.name).unlink(missing_ok=True)


def _project_python() -> str | None:
    """Find a candidate without spawning Python or loading IDALib into IDA."""
    override = os.environ.get("SIGMAKER_IDALIB_PYTHON")
    if override:
        path = pathlib.Path(override).expanduser()
        return (
            str(path)
            if path.is_absolute() and path.is_file() and os.access(path, os.X_OK)
            else None
        )
    roots = [os.environ.get("VIRTUAL_ENV"), sys.prefix, sys.exec_prefix]
    for name in ("IDA_INSTALL_DIR", "IDA_PREFIX"):
        if base := os.environ.get(name):
            roots.append(os.path.join(base, ".venv"))
    for root in roots:
        if not root or not os.path.isabs(root):
            continue
        prefix = pathlib.Path(root)
        if os.name == "nt":
            candidates = ("Scripts/python.exe", "python.exe")
            pattern = "Lib/site-packages/idapro"
        else:
            candidates = ("bin/python3", "bin/python")
            pattern = "lib/python*/site-packages/idapro"
        for candidate in candidates:
            path = prefix / candidate
            if path.is_file() and os.access(path, os.X_OK) and any(prefix.glob(pattern)):
                return str(path)
    return None


# Run in a fresh interpreter. Never import idapro or switch IDBs in the host.
_PROJECT_HELPER = (
    """
import sys, pathlib
try:
    import idapro
    import ida_netnode
except ImportError:
    sys.exit(2)
if idapro.open_database(sys.argv[1], False) != 0:
    sys.exit(3)
try:
    data = ida_netnode.netnode(%r, 0, False).getblob(0, "P")
    if not data:
        sys.exit(4)
    pathlib.Path(sys.argv[2]).write_bytes(data)
finally:
    idapro.close_database(False)
"""
    % _PROJECT_NODE
)


def _import_idb_project(
    path: str | pathlib.Path,
    cancelled: typing.Callable[[], bool],
    progress: typing.Callable[[str], None],
) -> _SignatureProject:
    """Worker only. Copy a closed IDB and reap the child before removing its files."""
    import subprocess
    import tempfile

    deadline = time.monotonic() + _PROJECT_TIMEOUT

    def check() -> None:
        if cancelled():
            raise InterruptedError("Import canceled.")
        if time.monotonic() >= deadline:
            raise TimeoutError("IDB import timed out. Try a JSON export.")

    source = pathlib.Path(path)

    def check_source() -> os.stat_result:
        if (
            source.suffix.lower() != ".i64"
            or source.is_symlink()
            or not source.is_file()
        ):
            raise ValueError("Choose an existing .i64 file, not a link.")
        sidecars = (
            ".id0",
            ".id1",
            ".id2",
            ".nam",
            ".til",
            ".lck",
            ".lock",
            ".i64.lock",
            ".i64.lck",
        )
        if any(source.with_suffix(ext).exists() for ext in sidecars):
            raise ValueError(
                "This IDB appears to be in use. Close it before importing."
            )
        return source.stat()

    check()
    before = check_source()
    python = _project_python()
    if not python:
        raise RuntimeError(
            "IDALib unavailable. Set SIGMAKER_IDALIB_PYTHON or use a JSON export."
        )
    with tempfile.TemporaryDirectory() as directory:
        copy = pathlib.Path(directory) / "private.i64"
        output = pathlib.Path(directory) / "project.json"
        progress("Copying the source IDB…")
        with source.open("rb") as src, copy.open("xb") as dst:
            if src.read(4) != b"IDA2":
                raise ValueError("Invalid .i64 database.")
            src.seek(0)
            while chunk := src.read(1024 * 1024):
                check()
                dst.write(chunk)
        after = check_source()
        if (
            not os.path.samestat(before, after)
            or before.st_mtime_ns != after.st_mtime_ns
            or before.st_size != copy.stat().st_size
            or after.st_size != before.st_size
        ):
            raise ValueError("Source IDB changed during import.")
        progress("Reading the project with IDALib…")
        check()
        keys = (
            "HOME",
            "PATH",
            "IDA_INSTALL_DIR",
            "IDA_PREFIX",
            "LANG",
            "LD_LIBRARY_PATH",
            "DYLD_LIBRARY_PATH",
            "SYSTEMROOT",
            "USERPROFILE",
            "APPDATA",
            "LOCALAPPDATA",
            "TEMP",
            "TMP",
        )
        with subprocess.Popen(
            [python, "-I", "-c", _PROJECT_HELPER, str(copy), str(output)],
            cwd=directory,
            env={key: os.environ[key] for key in keys if key in os.environ},
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        ) as child:
            try:
                while child.poll() is None:
                    check()
                    with contextlib.suppress(subprocess.TimeoutExpired):
                        child.wait(timeout=0.1)
            finally:
                if child.poll() is None:
                    child.kill()
        check()
        if child.returncode == 4:
            raise ValueError("No SigMaker project saved in this IDB.")
        if child.returncode == 2:
            raise RuntimeError(
                "IDALib unavailable in the selected Python. Use a JSON export."
            )
        if child.returncode != 0 or not output.is_file():
            raise RuntimeError("IDALib could not read this IDB. Try a JSON export.")
        return _load_json_project(output)


class Profiler:
    """Central holder for the optional cProfile session behind the Start/Stop
    Profiling actions.

    Encapsulates the single in-flight profile so there is no bare module global:
    inspect (``active``), flip (``start`` / ``stop``), and ``reset`` all live on
    one object. The module exposes a singleton ``_PROFILER``; ``start_profiling``
    and ``stop_profiling`` are thin console-facing wrappers around it.
    """

    def __init__(self) -> None:
        self._profile: typing.Any = None

    @property
    def active(self) -> bool:
        """True while a profiling session is running."""
        return self._profile is not None

    def start(self) -> None:
        """Begin a session, discarding any already-running one."""
        import cProfile

        if self._profile is not None:
            self._profile.disable()
            idaapi.msg("start_profiling: discarding previous active session\n")
        pr = cProfile.Profile()
        pr.enable()
        self._profile = pr
        idaapi.msg("start_profiling: profiling enabled\n")

    def stop(
        self,
        output_path: typing.Optional[str] = None,
        top_n: int = 30,
        sort_by: str = "cumulative",
    ) -> typing.Optional[str]:
        """Stop the active session, dump the result, and print a summary.

        Returns the .prof path on success, or None if no session was active.
        """
        import pstats
        import io as _io

        if self._profile is None:
            idaapi.msg(
                "stop_profiling: no active session; call start_profiling() first\n"
            )
            return None
        pr = self._profile
        self._profile = None
        pr.disable()

        if output_path is None:
            idausr = idaapi.get_user_idadir()
            output_path = os.path.join(idausr, "sigmaker_profile.prof")
        text_path = (
            output_path + ".txt" if not output_path.endswith(".txt") else output_path
        )

        pr.dump_stats(output_path)

        buf = _io.StringIO()
        pstats.Stats(pr, stream=buf).sort_stats(sort_by).print_stats(top_n)
        text = buf.getvalue()

        header = (
            f"stop_profiling:\n"
            f"  prof dump:   {output_path}\n"
            f"  text dump:   {text_path}\n"
            f"  sort by:     {sort_by}\n"
            f"  top {top_n}:\n"
        )
        with open(text_path, "w") as f:
            f.write(header)
            f.write(text)

        idaapi.msg(header)
        idaapi.msg(text)
        return output_path

    def reset(self) -> None:
        """Discard any active session without dumping (safety / tests)."""
        if self._profile is not None:
            self._profile.disable()
        self._profile = None


_PROFILER = Profiler()


def start_profiling() -> None:
    """Begin a cProfile session that captures whatever runs after this call.

    Intended for in-IDA diagnostics. Pair with stop_profiling().

        >>> import sigmaker
        >>> sigmaker.start_profiling()
        ... # run whatever (FIND_FUNCTION_SIG, FIND_XREF, etc.)
        >>> sigmaker.stop_profiling()    # dumps to {IDAUSR}/sigmaker_profile.*

    Calling start_profiling() twice without an intervening stop_profiling()
    discards the previous session and begins a fresh one.
    """
    _PROFILER.start()


def stop_profiling(
    output_path: typing.Optional[str] = None,
    top_n: int = 30,
    sort_by: str = "cumulative",
) -> typing.Optional[str]:
    """Stop the active cProfile session, dump the result, and print a summary.

    Args:
        output_path: Where to write the binary cProfile dump. None writes
            to {IDAUSR}/sigmaker_profile.prof. A .txt sibling with the
            top_n summary is always written next to the .prof file.
        top_n: How many functions to print in the text summary.
        sort_by: pstats sort key (cumulative, tottime, ncalls, ...).

    Returns:
        The .prof file path on success, or None if no profiling was active.
        Output is also printed via idaapi.msg so it appears in the IDA
        Output window.
    """
    return _PROFILER.stop(output_path=output_path, top_n=top_n, sort_by=sort_by)


class ProgressDialog:
    """Context manager wrapping IDA wait boxes.

    When used as a context manager the progress dialog will display a wait box
    on entry and hide it on exit.

    The message may be updated via `replace_message()` and cancelation can be
    tested with `user_canceled()` from this class or `idaapi_user_canceled()`
    from this module.
    """

    def __init__(self, message: str = "Please wait...", hide_cancel: bool = False):
        self._default_msg: str = message
        self.hide_cancel: bool = hide_cancel

    def _message(
        self,
        message: typing.Optional[str] = None,
        hide_cancel: typing.Optional[bool] = None,
    ) -> str:
        """Internal helper to assemble the full wait box message string."""
        display_msg = self._default_msg if message is None else message
        hide = self.hide_cancel if hide_cancel is None else hide_cancel
        prefix = "HIDECANCEL\n" if hide else ""
        return prefix + display_msg

    def configure(
        self, message: str = "Please wait...", hide_cancel: bool = False
    ) -> "ProgressDialog":
        """Configure the default message and cancel button visibility."""
        self._default_msg = message
        self.hide_cancel = hide_cancel
        return self

    __call__ = configure  # Allow calling instance to reconfigure.

    def __enter__(self) -> "ProgressDialog":
        idaapi.show_wait_box(self._message())
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        idaapi.hide_wait_box()

    def replace_message(self, new_message: str, hide_cancel: bool = False) -> None:
        """Replace the currently displayed message."""
        msg = self._message(message=new_message, hide_cancel=hide_cancel)
        idaapi.replace_wait_box(msg)

    def user_canceled(self) -> bool:
        """Return True if the user has canceled the wait box."""
        return idaapi_user_canceled()

    # Provide alias with alternative spelling for backwards compatibility.
    user_cancelled = user_canceled


def _ida_ui_services() -> UIServices:
    """Build the UI services installed by the interactive IDA plugin."""
    return UIServices(
        progress=ProgressDialog,
        cancel_requested=idaapi_user_canceled,
        replace_progress_message=idaapi.replace_wait_box,
    )


def _select_default_ui_services() -> UIServices:
    """Use IDA UI services only when IDAPython is hosted by the GUI."""
    return _ida_ui_services() if _is_graphical_ida() else _HEADLESS_UI


_DEFAULT_UI_SERVICES = _select_default_ui_services()


@dataclasses.dataclass(slots=True)
class ProgressBox:
    """Wait-box-backed iteration progress reporter.

    Wraps an iterable, opens an IDA wait box via ``dialog_factory`` on
    iteration start, calls ``format_message(idx, item, elapsed, total)``
    on each tick (throttled to ``throttle_seconds``), and exits the
    dialog context manager on completion or cancel. Cancel via the
    wait-box Cancel button raises ``UserCanceledError``.

    ``clock`` and ``dialog_factory`` are injection points for testing:
    the default ``clock=time.monotonic`` and ``dialog_factory=ProgressDialog``
    give production behavior; tests pass fakes to drive throttling
    deterministically and to record dialog calls without touching idaapi.
    """

    iterable: typing.Iterable
    total: typing.Optional[int] = None
    initial_message: str = "Executing..."
    format_message: typing.Optional[
        typing.Callable[[int, typing.Any, float, typing.Optional[int]], str]
    ] = None
    throttle_seconds: float = 1.0
    clock: typing.Callable[[], float] = dataclasses.field(default=time.monotonic)
    # default_factory (not default=ProgressDialog) so tests that monkey-patch
    # sigmaker.ProgressDialog after class definition are honored: the lambda
    # re-resolves the name from module scope at each ProgressBox() construction.
    dialog_factory: typing.Callable[[str], typing.Any] = dataclasses.field(
        default_factory=lambda: ProgressDialog
    )

    def __post_init__(self):
        if self.total is None and self.iterable is not None:
            try:
                self.total = len(self.iterable)
            except (TypeError, AttributeError):
                self.total = None
        if self.total == float("inf"):
            self.total = None

    def __iter__(self):
        with self.dialog_factory(self.initial_message) as dialog:
            start = self.clock()
            last_update = 0.0
            for idx, item in enumerate(self.iterable, start=1):
                if idaapi_user_canceled():
                    raise UserCanceledError("Canceled by user")
                now = self.clock()
                if now - last_update > self.throttle_seconds:
                    elapsed = now - start
                    if self.format_message is not None:
                        msg = self.format_message(idx, item, elapsed, self.total)
                    elif self.total:
                        msg = f"Processing ({idx}/{self.total}) | Elapsed: {int(elapsed)}s"
                    else:
                        msg = f"Processing ({idx}) | Elapsed: {int(elapsed)}s"
                    dialog.replace_message(msg)
                    last_update = now
                yield item


@dataclasses.dataclass(slots=True)
class _UniqueSigProgress:
    """Formatter for the CREATE_UNIQUE wait-box message.

    Holds a live reference to the generator's growing Signature plus the
    most recently observed match count. ``__call__`` renders the template
    using the current state on every invocation; the generator updates
    ``last_match_count`` per iteration so the wait box stays current.
    """

    sig: "Signature"
    last_match_count: typing.Optional[int] = None
    _TEMPLATE: typing.ClassVar[str] = (
        "Create unique signature (from cursor address)\n"
        "Growing a pattern from the current address until it matches\n"
        "exactly one place in the binary.\n\n"
        "Length:  {length} bytes\n"
        "Matches: {matches}\n"
        "Elapsed: {elapsed}s\n\n"
        "Press Cancel to stop"
    )

    def __call__(self, idx, item, elapsed, total) -> str:
        match_str = "?" if self.last_match_count is None else str(self.last_match_count)
        return self._TEMPLATE.format(
            length=len(self.sig),
            matches=match_str,
            elapsed=int(elapsed),
        )


@dataclasses.dataclass(slots=True)
class _FunctionSigProgress:
    """Formatter for the FIND_FUNCTION_SIG wait-box message.

    Holds live references to the function bounds, the candidates list,
    and the current best-size. The generator updates ``current_anchor_ea``
    at the top of every outer iteration; the inner ``_grow_unique_from``
    updates ``inner_length`` and ``inner_matches`` as the per-anchor
    search grows. ``__call__`` renders the template using whatever state
    is current at tick time (throttled by ProgressBox).
    """

    pfn_start_ea: int
    pfn_end_ea: int
    candidates: list
    best_size: int
    current_anchor_ea: int = 0
    inner_length: int = 0
    inner_matches: typing.Optional[int] = None
    _TEMPLATE: typing.ClassVar[str] = (
        "Find shortest function signature\n"
        "Trying every instruction as a start point; keeping the shortest unique one.\n"
        "\n"
        "Function:     {fn_bounds}  ({fn_size} bytes)\n"
        "Anchor (#{idx}): {anchor:#x}\n"
        "Inner search: {inner_bounds}  ({inner_length} bytes, {inner_matches_str})\n"
        "Best found:   {best}\n"
        "Candidates:   {candidates_count} unique so far\n"
        "Elapsed:      {elapsed}s\n"
        "\n"
        "Press Cancel to stop"
    )

    def __call__(self, idx, item, elapsed, total) -> str:
        fn_bounds = f"{self.pfn_start_ea:#x} .. {self.pfn_end_ea:#x}"
        fn_size = self.pfn_end_ea - self.pfn_start_ea
        anchor = item if isinstance(item, int) else self.current_anchor_ea
        inner_end = anchor + self.inner_length
        inner_bounds = f"{anchor:#x} .. {inner_end:#x}"
        if self.inner_matches is None:
            inner_matches_str = "scanning..."
        else:
            # Candidate-refinement tracks the exact surviving candidate count
            # at every step, so show the real number again (no "2+" cap).
            inner_matches_str = f"{self.inner_matches} matches so far"
        best = f"{self.best_size} bytes" if self.candidates else "-"
        return self._TEMPLATE.format(
            fn_bounds=fn_bounds,
            fn_size=fn_size,
            idx=idx,
            anchor=anchor,
            inner_bounds=inner_bounds,
            inner_length=self.inner_length,
            inner_matches_str=inner_matches_str,
            best=best,
            candidates_count=len(self.candidates),
            elapsed=int(elapsed),
        )


@dataclasses.dataclass(slots=True, frozen=True)
class _PseudocodeView:
    """A decompiler widget together with the cfunc it is displaying.

    The pseudocode right-click actions have to map a text selection back to
    addresses. Hex-Rays hands us one ctree item per (line, column) and every
    item carries the ea it was generated from, so a selection resolves to the
    span of the addresses its items name. The decompiler reorders code, so a
    contiguous block of pseudocode lines can cover scattered addresses; we sign
    the whole [min, max_end) span and the caller prints the resolved range so
    the extra bytes are never a surprise.

    The popup predicates and the widget checks are classmethods because the
    popup is populated before we know there is a cfunc to work with.
    """

    #: The decompiler view's TWidget. IDAPython exposes no Python-level name
    #: for it, so there is nothing more specific to say than "opaque handle".
    widget: typing.Any
    #: vdui_t.cfunc is a refcounted proxy, not a bare cfunc_t.
    cfunc: idaapi.cfuncptr_t

    # -- widget-level, no cfunc needed ------------------------------------

    @staticmethod
    def is_pseudocode_widget(widget) -> bool:
        """True for a decompiler view. A decompiler-less install never has one,
        so this doubles as the availability check."""
        return idaapi.get_widget_type(widget) == idaapi.BWN_PSEUDOCODE

    @classmethod
    def at(cls, widget) -> typing.Optional["_PseudocodeView"]:
        """Wrap a decompiler widget, or None when there is nothing decompiled."""
        if widget is None:
            return None
        vu = idaapi.get_widget_vdui(widget)
        if vu is None or vu.cfunc is None:
            return None
        return cls(widget, vu.cfunc)

    @classmethod
    def selected_lines(cls, widget) -> typing.Optional[tuple[int, int]]:
        """First and last selected line numbers in a text view, or None when
        the user has not selected anything."""
        p0, p1 = idaapi.twinpos_t(), idaapi.twinpos_t()
        if not idaapi.read_selection(widget, p0, p1):
            return None
        first, last = cls._line_number(p0), cls._line_number(p1)
        if first is None or last is None:
            return None
        return (first, last) if first <= last else (last, first)

    @classmethod
    def has_selection(cls, widget) -> bool:
        return cls.selected_lines(widget) is not None

    @classmethod
    def selection_popup_predicate(cls, widget, popup=None, ctx=None) -> bool:
        """Attach the selection action only when there is something selected."""
        return cls.is_pseudocode_widget(widget) and cls.has_selection(widget)

    @classmethod
    def function_popup_predicate(cls, widget, popup=None, ctx=None) -> bool:
        """Attach the whole-function action only when nothing is selected."""
        return cls.is_pseudocode_widget(widget) and not cls.has_selection(widget)

    # -- selection to addresses -------------------------------------------

    def line_eas(self, first_line: int, last_line: int) -> set[int]:
        """Addresses the ctree items on the given lines were generated from."""
        pfn = idaapi.get_func(self.entry_ea)
        pseudocode = self.cfunc.get_pseudocode()
        eas: set[int] = set()
        last = min(last_line, len(pseudocode) - 1)
        for lineno in range(max(first_line, 0), last + 1):
            line = pseudocode[lineno].line
            for x in range(self._visible_line_width(line)):
                item = idaapi.ctree_item_t()
                if not self.cfunc.get_line_item(line, x, True, None, item, None):
                    continue
                ea = self._item_ea(item)
                if ea is None:
                    continue
                if pfn is not None and not idaapi.func_contains(pfn, ea):
                    continue
                eas.add(ea)
        return eas

    @staticmethod
    def _item_ea(item) -> typing.Optional[int]:
        """The address a ctree item was generated from, or None.

        Deliberately not ctree_item_t.get_ea(): that answers obj_ea for a
        cot_obj, so the callee name in `sub_X(...)` reports the callee's entry
        point rather than the call site, and a selection spanning two calls
        resolves to the range between two unrelated functions. The item's own
        ea is the instruction it came from. The caller clamps to the
        decompiled function as a second line of defense.
        """
        if item.citype != idaapi.VDI_EXPR:
            return None
        ea = item.it.ea
        return None if ea == idaapi.BADADDR else int(ea)

    def selection_range(self) -> typing.Optional[tuple[int, int]]:
        """Address range [start, end) covered by the current selection."""
        lines = self.selected_lines(self.widget)
        if lines is None:
            return None
        eas = self.line_eas(*lines)
        if not eas:
            return None
        start_ea = min(eas)
        end_ea = int(idc.get_item_end(max(eas)))
        if end_ea <= start_ea:
            return None
        return start_ea, end_ea

    @property
    def entry_ea(self) -> int:
        return int(self.cfunc.entry_ea)

    # -- internals ---------------------------------------------------------

    @staticmethod
    def _visible_line_width(line: str) -> int:
        """Width of a line in display columns, color tags stripped."""
        return len(idaapi.tag_remove(line))

    @staticmethod
    def _line_number(pos) -> typing.Optional[int]:
        """Line number behind a twinpos_t sitting in a simpleline view.

        The cast returns None for a place that is not a simpleline place,
        which is how a non-text view answers."""
        place = getattr(pos, "at", None)
        if place is None:
            return None
        simpleline = idaapi.place_t_as_simpleline_place_t(place)
        if simpleline is None:
            return None
        return int(simpleline.n)


# no cover: start
# we do not cover the below because this is mainly executing IDA GUI functionality.
# any logic here should be pulled out into a separate class and tested separately.
class Clipboard:
    """Cross platform utilities for setting text on the system clipboard."""

    @staticmethod
    def _set_text_pyqt5(text: str) -> bool:
        """Set clipboard text via PyQt if available."""
        try:
            if ida_version() < (9, 2):
                from PyQt5.QtWidgets import QApplication  # type: ignore
            else:
                import PySide6
                from PySide6.QtGui import (
                    QGuiApplication as QApplication,  # type: ignore
                )

            QApplication.clipboard().setText(text)
            return True
        except (ImportError, Exception) as e:
            idaapi.msg(f"Error setting clipboard text: {e}")
            return False

    @classmethod
    def set_text(cls, text: str) -> bool:
        """Set the clipboard text on the current operating system.

        This method first attempts to use PyQt5 for cross-platform clipboard
        support and falls back to platform specific implementations.

        Parameters
        ----------
        text : str
            The text to place on the clipboard.

        Returns
        -------
        bool
            True on success, False on failure.
        """
        return cls._set_text_pyqt5(text)

    def __call__(self, text: str) -> bool:
        """Allow instances to be invoked directly as a function."""
        return self.set_text(text)


_SEARCH_DEBOUNCE_MS = 200
_SEARCH_MIN_DEFINED_BYTES = 4
_AUTO_SEARCH_MAX_DB_BYTES = 512 * 1024 * 1024


def _database_span_bytes() -> int:
    """Sum of segment sizes, used to gate auto-search on huge databases."""
    total = 0
    try:
        seg = idaapi.get_first_seg()
        while seg is not None:
            total += int(seg.end_ea) - int(seg.start_ea)
            seg = idaapi.get_next_seg(seg.start_ea)
    except Exception:
        return 0
    return total


def _load_qt():
    """Return (QtWidgets, QtGui, QtCore) for this IDA's Qt binding, or None."""
    try:
        if ida_version() < (9, 2):
            from PyQt5 import QtCore, QtGui, QtWidgets  # type: ignore
        else:
            from PySide6 import QtCore, QtGui, QtWidgets  # type: ignore
        return QtWidgets, QtGui, QtCore
    except ImportError:
        return None


@dataclasses.dataclass(frozen=True, slots=True)
class _InstructionGroup:
    offset: int
    size: int
    mnemonic: str
    operands: tuple[str, ...]
    spans: tuple[tuple[int, ...], ...]
    mode: str


def _instruction_mode(ea: int) -> str:
    processor = idaapi.ph_get_id()
    if processor == idaapi.PLFM_ARM:
        if idaapi.inf_is_64bit():
            return "AArch64"
        return "Thumb" if _is_thumb_at(ea) else "ARM"
    if processor == idaapi.PLFM_386:
        return "x86-64" if idaapi.inf_is_64bit() else "x86"
    return idaapi.inf_get_procname()


def _arm_operand_bytes(mode, raw, count):
    """Known little-endian fields only. Each operand can share opcode bytes."""
    if not raw or idaapi.inf_is_be():
        return ()
    word = int.from_bytes(raw, "little")
    if mode == "Thumb" and len(raw) == 2:
        if word & 0xE000 == 0x2000:  # MOV/CMP/ADD/SUB imm8
            return ((1,), (0,))
        if word & 0xF800 == 0xE000:  # B imm11
            return ((0, 1),)
    if len(raw) != 4:
        return ()
    if mode == "Thumb":
        # IDA can fold MOVS Rd, #imm8 followed by LSLS Rd, Rd, #shift.
        rd = (word >> 8) & 7
        shift = word >> 16
        if word & 0xF800 == 0x2000 and shift & 0xF83F == (rd << 3) | rd:
            return ((1, 2), (0, 2, 3))
        return ()
    if mode == "ARM":
        if word & 0x0FE00000 == 0x03A00000:  # MOV rotated immediate
            return ((1,), (0, 1))
        if word & 0x0E000000 == 0x0A000000:  # B/BL imm24
            return ((0, 1, 2),)
    if mode != "AArch64":
        return ()
    encoding = _aarch64_encoding(word)
    if encoding is None:
        return ()
    name, fields = encoding
    spans = tuple(tuple(range(lo // 8, hi // 8 + 1)) for lo, hi in fields)
    if name == "ADR/ADRP":
        return spans[0], spans[1] + spans[2]
    if name == "TBZ/TBNZ":
        return spans[0], spans[2] + (3,), spans[1]
    if name == "LDP/STP":
        return spans[0], spans[2], (0, 1, 2)
    if name.startswith(("LDR/STR", "LDUR/STUR")):
        if name == "LDR/STR (post-index)" and count == 3:
            return spans
        return spans[0], (0, 1, 2)
    if name in ("logical (register)", "ADD/SUB (register)"):
        if count == 2 and word & 0x7FE0FFE0 == 0x2A0003E0:  # MOV alias of ORR
            return spans[0], spans[3]
        return spans[0], spans[1], spans[3]
    if name in ("ADD/SUB (immediate)", "logical (immediate)") and count == 2:
        if word & 31 == 31 and word & (1 << 29):  # CMP/CMN/TST
            return spans[1:]
        return ()
    if name in ("bitfield", "MADD/MSUB"):
        return ()
    return spans


def _x86_operand_bytes(mode, raw, ops):
    """Split IDA field starts at the next field. Only known opcodes imply ModRM."""
    size = len(raw)
    starts = sorted({op.offb for op in ops if 0 < op.offb < size} | {size})
    spans = [set() for _ in ops]
    for span, op in zip(spans, ops):
        if 0 < op.offb < size:
            span.update(range(op.offb, next(end for end in starts if end > op.offb)))
    i = 0
    while i < size and raw[i] in (
        0x26,
        0x2E,
        0x36,
        0x3E,
        0x64,
        0x65,
        0x66,
        0x67,
        0xF0,
        0xF2,
        0xF3,
    ):
        i += 1
    rex = i < size and mode == "x86-64" and 0x40 <= raw[i] <= 0x4F
    if rex:
        i += 1
    if i >= size:
        return spans
    opcode = raw[i]
    if (
        (0x50 <= opcode <= 0x5F or 0xB0 <= opcode <= 0xBF)
        and ops
        and ops[0].type == idaapi.o_reg
    ):
        if rex and raw[i - 1] & 1:
            spans[0].add(i - 1)
        spans[0].add(i)
    elif i + 1 < size and (
        (opcode < 0x40 and opcode & 7 <= 3)
        or opcode
        in (
            0x69,
            0x6B,
            0x80,
            0x81,
            0x83,
            0x84,
            0x85,
            0x86,
            0x87,
            0x88,
            0x89,
            0x8A,
            0x8B,
            0x8D,
            0xC6,
            0xC7,
            0xFF,
        )
    ):
        for span, op in zip(spans, ops):
            if op.type in (idaapi.o_reg, idaapi.o_displ, idaapi.o_phrase, idaapi.o_mem):
                span.add(i + 1)
                if (
                    op.type != idaapi.o_reg
                    and raw[i + 1] & 7 == 4
                    and i + 2 < starts[0]
                ):
                    span.add(i + 2)  # SIB
    return spans


def _decode_group(ea: int, offset: int, size: int) -> _InstructionGroup | None:
    insn = idaapi.insn_t()
    if idaapi.decode_insn(insn, ea) != size:
        return None
    mode = _instruction_mode(ea)
    operands, ops = [], []
    for index, op in enumerate(insn):
        if op.type == idaapi.o_void:
            break
        text = idc.print_operand(ea, index)
        if text:
            operands.append(text)
            ops.append(op)
    raw = idaapi.get_bytes(ea, size)
    spans = ()
    if raw and len(raw) == size:
        if mode in ("ARM", "Thumb", "AArch64"):
            spans = _arm_operand_bytes(mode, raw, len(ops))
        elif mode in ("x86", "x86-64"):
            spans = _x86_operand_bytes(mode, raw, ops)
    if len(spans) != len(ops):
        spans = [()] * len(ops)
    return _InstructionGroup(
        offset,
        size,
        idc.print_insn_mnem(ea),
        tuple(operands),
        tuple(tuple(offset + i for i in sorted(span)) for span in spans),
        mode,
    )


def _instruction_groups(address: int | None, length: int) -> list[_InstructionGroup]:
    """Partition a signature at actual IDA item boundaries without decoding tails."""
    groups = []

    def append_raw(start, end):
        for pos in range(start, end, 16):
            groups.append(
                _InstructionGroup(pos, min(16, end - pos), "Bytes", (), (), "Raw")
            )

    offset = raw_start = 0
    while address is not None and offset < length:
        ea = address + offset
        try:
            head = idaapi.get_item_head(ea)
            if not isinstance(head, int) or head > ea:
                break
            size = idaapi.get_item_size(head)
            if not isinstance(size, int) or head + size <= ea:
                offset += 1
                continue
            if head + size > address + length:
                break
            if head == ea and is_address_marked_as_code(ea):
                group = _decode_group(ea, offset, size)
                if group is not None:
                    append_raw(raw_start, offset)
                    groups.append(group)
                    raw_start = offset + size
            offset = head + size - address
        except (AttributeError, TypeError, ValueError, RuntimeError, OverflowError):
            # A database can disappear while the floating window is still open.
            break
    append_raw(raw_start, length)
    return groups


class SigMakerContent:
    """Shared Create, Search and Project pages for the floating dialogs."""

    def __init__(self, plugin: "SigMakerPlugin", search_only: bool = False) -> None:
        self._plugin = plugin
        self._search_only = search_only
        self._tabs = self._result_tree = self._recent_tree = None
        self._search_edit = self._search_tree = None
        self._copy_button = None
        self._editor = None
        self._scope_anchor = None
        self._query_revision = 0
        self._unchecked_range = False

    def build(self, container) -> None:
        self._qt = _load_qt()
        if self._qt is None:
            return
        W, G, C = self._qt
        self._user_role = int(C.Qt.ItemDataRole.UserRole)
        self._mono = G.QFontDatabase.systemFont(G.QFontDatabase.SystemFont.FixedFont)
        if not G.QFontInfo(self._mono).fixedPitch():
            self._mono = G.QFont("monospace")
            self._mono.setStyleHint(G.QFont.StyleHint.Monospace)
        self._auto_search_ok = _database_span_bytes() <= _AUTO_SEARCH_MAX_DB_BYTES
        outer = W.QVBoxLayout(container)
        outer.setContentsMargins(10, 10, 10, 10)
        search = container
        if not self._search_only:
            self._tabs = W.QTabWidget()
            outer.addWidget(self._tabs)
            create = W.QWidget()
            search = W.QWidget()
            # The hidden match list should not force a tall empty Create page.
            search.setSizePolicy(W.QSizePolicy.Policy.Preferred, W.QSizePolicy.Policy.Ignored)
            self._tabs.addTab(create, "Create")
            self._tabs.addTab(search, "Search")
            project = W.QWidget()
            project.setSizePolicy(W.QSizePolicy.Policy.Ignored, W.QSizePolicy.Policy.Ignored)
            self._tabs.addTab(project, "Project")
            self._project_page = _ProjectPage(self, project)
            if isinstance(container, W.QDialog):
                container.finished.connect(self._project_page.close)
            settings = W.QToolButton()
            settings.setText("Settings…")
            simd = "SIMD" if SIMD_SPEEDUP_AVAILABLE else "no SIMD"
            settings.setToolTip(f"SigMaker v{PLUGIN_VERSION} · {simd}")
            settings.clicked.connect(lambda: self._plugin._action_settings())
            self._tabs.setCornerWidget(settings)
            self._build_create(W.QVBoxLayout(create))
            self._tabs.currentChanged.connect(self._page_changed)
        self._build_search(outer if self._search_only else W.QVBoxLayout(search), container)

    def _label(self, text):
        W, _, C = self._qt
        label = W.QLabel(text)
        label.setTextFormat(C.Qt.TextFormat.PlainText)
        label.setWordWrap(True)
        label.setSizePolicy(W.QSizePolicy.Policy.Ignored, W.QSizePolicy.Policy.Preferred)
        return label

    def _tree(self, left, right):
        W, _, C = self._qt

        class ResultTree(W.QTreeWidget):
            def keyPressEvent(self, event):
                # macOS does not consistently emit itemActivated on Return.
                if event.key() in (C.Qt.Key.Key_Return, C.Qt.Key.Key_Enter):
                    if self.selectedItems():
                        self.itemActivated.emit(self.selectedItems()[0], 0)
                    event.accept()
                    return
                super().keyPressEvent(event)

        class PaddedRows(W.QStyledItemDelegate):
            def sizeHint(self, option, index):
                return super().sizeHint(option, index) + C.QSize(10, 6)

        tree = ResultTree()
        tree.setItemDelegate(PaddedRows(tree))
        tree.setHeaderLabels([left, right])
        tree.setRootIsDecorated(False)
        tree.setAlternatingRowColors(True)
        tree.setUniformRowHeights(True)
        tree.header().setSectionResizeMode(0, W.QHeaderView.ResizeMode.ResizeToContents)
        tree.itemActivated.connect(self._on_row_activated)
        return tree

    def _button(self, text, handler):
        button = self._qt[0].QPushButton(text)
        button.setAutoDefault(False)
        button.clicked.connect(lambda _=False: handler())
        return button

    def _build_create(self, layout):
        W, G, C = self._qt
        actions = W.QHBoxLayout()
        self._source = self._label("")
        self._source.setTextFormat(C.Qt.TextFormat.RichText)
        self._source.setWordWrap(False)
        actions.addWidget(self._source, 1)
        self._recent_menu = W.QPushButton("Recent")
        self._recent_menu.setAutoDefault(False)
        self._recent_menu.setMenu(W.QMenu(self._recent_menu))
        self._recent_menu.hide()
        actions.addWidget(self._recent_menu)
        self._generate = W.QToolButton()
        self._generate.setPopupMode(W.QToolButton.ToolButtonPopupMode.MenuButtonPopup)
        menu = W.QMenu(self._generate)
        self._generate.setMenu(menu)
        for label, handler in (
            ("At cursor", self._plugin._action_create_cursor),
            ("In function", self._plugin._action_create_function),
            ("From xrefs", self._plugin._action_create_xrefs),
            ("Copy selection", self._plugin._action_copy_selection),
        ):
            menu.addAction(label).triggered.connect(lambda _=False, fn=handler: fn())
        self._generate.clicked.connect(self._generate_primary)
        actions.addWidget(self._generate)
        layout.addLayout(actions)
        self._create_layout = layout
        self._rows = W.QWidget()
        rows = W.QVBoxLayout(self._rows)
        rows.setContentsMargins(0, 0, 0, 0)
        self._status_label = self._label(
            "Ctrl-Alt-S   Open SigMaker.\n"
            "Ctrl-Alt-F   Search for a signature.\n\n"
            "Use the button menu for functions, references or a selection."
        )
        rows.addWidget(self._status_label)
        self._result_tree = self._tree("Format", "Signature")
        self._result_tree.hide()
        self._recent_tree = self._tree("Address", "Recent signatures")
        rows.addWidget(self._result_tree, 5)
        rows.addWidget(self._recent_tree, 4)
        footer = W.QHBoxLayout()
        self._feedback = self._label("Select a row to copy its full signature.")
        footer.addWidget(self._feedback, 1)
        self._copy_button = self._button("Copy selected", self._copy_selected)
        self._copy_button.setEnabled(False)
        footer.addWidget(self._copy_button)
        rows.addLayout(footer)
        layout.addWidget(self._rows, 1)
        self._update_context()

        class ActivationFilter(C.QObject):
            def eventFilter(inner, obj, event):
                if event.type() in (C.QEvent.Type.WindowActivate, C.QEvent.Type.FocusIn):
                    self._update_context()
                    if self._tabs.currentIndex() == 2:
                        self._project_page.open()
                return False

        self._activation = ActivationFilter(self._tabs)
        self._tabs.window().installEventFilter(self._activation)
        self._generate.installEventFilter(self._activation)
        for tree in (self._result_tree, self._recent_tree):
            tree.itemSelectionChanged.connect(
                lambda tree=tree: self._selection_changed(tree)
            )
            shortcut = getattr(G, "QShortcut", None) or W.QShortcut
            copy = shortcut(G.QKeySequence.StandardKey.Copy, tree)
            copy.setContext(self._qt[2].Qt.ShortcutContext.WidgetShortcut)
            copy.activated.connect(self._copy_selected)
        self._refresh_recent()
        if not self._recent_tree.topLevelItemCount():
            self._feedback.hide()
            self._copy_button.hide()

    def _update_context(self):
        selected = False
        with contextlib.suppress(Exception):
            selected, _, _ = idaapi.read_range_selection(idaapi.get_current_viewer())
        data = False
        with contextlib.suppress(Exception):
            ea = idaapi.get_screen_ea()
            if self._rows.isVisibleTo(self._tabs):
                self._describe_address(int(ea))
            if idaapi.is_mapped(ea):
                flags = idaapi.get_flags(ea)
                data = idaapi.is_data(flags) and not idaapi.is_code(flags)
        if selected:
            self._generate.setText("Copy selection")
            return self._plugin._action_copy_selection
        if data:
            self._generate.setText("From xrefs")
            return self._plugin._action_create_xrefs
        self._generate.setText("Generate at cursor")
        return self._plugin._action_create_cursor

    def _describe_address(self, ea, mode=""):
        from html import escape

        name = _func_name_suffix(ea).strip()[1:-1]
        self._source.setToolTip(name)
        short = self._source.fontMetrics().elidedText(
            name, self._qt[2].Qt.TextElideMode.ElideRight, 135
        )
        title = f"<b>{escape(short)}</b> &nbsp; " if name else ""
        suffix = f" &nbsp; · &nbsp; {escape(mode)}" if mode else ""
        self._source.setText(f"{title}{ea:#x}{suffix}")

    def _generate_primary(self):
        handler = self._update_context()
        handler()

    def _remember_operands(self, checked):
        store = self._plugin._settings_store
        store.save(dataclasses.replace(store.load(), show_operands=bool(checked)))

    def _find_edited(self, text, scope_ea):
        self.focus_search()
        self._search_edit.setText(text)
        self._segment_only.setChecked(scope_ea is not None)
        self._scope_anchor = scope_ea
        self._segment_only.setText(
            f"Segment containing {scope_ea:#x}" if scope_ea is not None else "Current segment only"
        )
        editor = self._editor
        signature = editor._signature if editor else None
        results = self.run_search(force=True)
        if (
            results is None
            or editor is None
            or editor.widget.isHidden()
            or signature is not editor._signature
            or editor._scope != scope_ea
            or format(signature, "ida") != text
        ):
            return
        count = results.match_count
        if count == 1:
            status = "Unique" if int(results.matches[0]) == editor._address else "1 match elsewhere"
        else:
            status = f"{count} matches"
        editor._status(status + editor._suffix())

    def _build_search(self, layout, container):
        W, _, C = self._qt
        self._search_edit = W.QLineEdit()
        self._search_edit.setPlaceholderText("Paste a signature in any supported format")
        self._search_edit.setFont(self._mono)
        self._search_edit.setClearButtonEnabled(True)
        row = W.QHBoxLayout()
        row.addWidget(self._search_edit, 1)
        row.addWidget(self._button("Search", lambda: self.run_search(force=True)))
        layout.addLayout(row)
        self._segment_only = W.QCheckBox("Current segment only")
        self._segment_only.setChecked(self._plugin._settings_store.load().scope_to_segment)
        layout.addWidget(self._segment_only)
        self._count_label = self._label("Enter a signature to find matches.")
        layout.addWidget(self._count_label)
        self._search_tree = self._tree("Address", "Function")
        layout.addWidget(self._search_tree, 1)
        layout.addWidget(self._label("Double-click a match or press Enter to jump."))
        self._search_timer = C.QTimer(container)
        self._search_timer.setSingleShot(True)
        self._search_timer.setInterval(_SEARCH_DEBOUNCE_MS)
        self._search_timer.timeout.connect(self.run_search)
        self._search_edit.textChanged.connect(self._schedule_search)
        self._segment_only.toggled.connect(self._schedule_search)
        self._search_edit.returnPressed.connect(lambda: self.run_search(force=True))

    def _page_changed(self, index):
        policy = self._qt[0].QSizePolicy.Policy
        self._tabs.widget(1).setSizePolicy(
            policy.Preferred, policy.Preferred if index == 1 else policy.Ignored
        )
        self._tabs.widget(2).setSizePolicy(
            policy.Preferred if index == 2 else policy.Ignored,
            policy.Preferred if index == 2 else policy.Ignored,
        )
        if index != 2 and self._project_page.busy():
            self._project_page.dismiss()
        if index == 2:
            window = self._tabs.window()
            window.resize(max(window.width(), 680), max(window.height(), 450))
            self._project_page.open()
        if index == 1:
            window = self._tabs.window()
            if window.height() < 350:
                window.resize(window.width(), 350)
            self._search_edit.setFocus()
        else:
            self._search_timer.stop()

    def focus_search(self) -> None:
        if self._tabs is not None:
            self._tabs.setCurrentIndex(1)
        if self._search_edit is not None:
            self._search_edit.setFocus()
            self._search_edit.selectAll()

    def _schedule_search(self, *_args):
        self._query_revision += 1
        self._scope_anchor = None
        self._segment_only.setText("Current segment only")
        self._search_timer.stop()
        self._search_tree.clear()
        text = self._search_edit.text().strip()
        self._count_label.setText("Press Enter to search." if text else "Enter a signature to find matches.")
        if text:
            self._search_timer.start()

    def run_search(self, force: bool = False) -> SearchResults | None:
        self._query_revision += 1
        revision = self._query_revision
        self._search_timer.stop()
        self._search_tree.clear()
        text = self._search_edit.text().strip()
        if not text:
            self._count_label.setText("Enter a signature to find matches.")
            return
        if not force:
            if not self._auto_search_ok:
                self._count_label.setText("Press Enter to search this large database.")
                return
            if defined_byte_count(text) < _SEARCH_MIN_DEFINED_BYTES:
                self._count_label.setText("Press Enter to search.")
                return
        try:
            scope_ea = self._scope_anchor
            if scope_ea is None and self._segment_only.isChecked():
                scope_ea = idaapi.get_screen_ea()
            if scope_ea is not None and SignatureSearcher._scope_for_ea(scope_ea) is None:
                self._count_label.setText("Segment unavailable")
                return
            # The library may return hits collected before cancellation. The
            # dialog needs a complete count before reporting uniqueness.
            services = UIServices.current()

            def check_cancel():
                if services.cancel_requested():
                    raise UserCanceledError("Search canceled")
                return False

            with UIServices.use(dataclasses.replace(services, cancel_requested=check_cancel)):
                results = SignatureSearcher.from_signature(text).search(scope_ea=scope_ea)
        except UserCanceledError:
            self._count_label.setText("Search canceled")
            return
        except Exception as exc:
            self._count_label.setText(f"Search error: {exc}")
            return
        if revision != self._query_revision:
            return
        if results.error:
            self._count_label.setText(results.error)
            return
        count = results.match_count
        message = "1 match" if count == 1 else f"{count} matches"
        if count > 200:
            message += " · showing the first 200"
        self._count_label.setText(message)
        for match in results.matches[:200]:
            ea = int(match)
            name = _func_name_suffix(ea).strip()
            self._add_row(self._search_tree, ea, f"{ea:#x}", name[1:-1] or "—", None)
        return results

    def _selection_changed(self, tree):
        if tree.selectedItems():
            other = self._recent_tree if tree is self._result_tree else self._result_tree
            other.clearSelection()
        item = self._selected_item()
        payload = item.data(0, self._user_role) if item else {}
        label = "Copy selected"
        if "copy" in payload:
            source = item.text(0)
            label = f"Copy signature at {source}" if source.startswith("0x") else f"Copy {source}"
        self._copy_button.setText(label)
        self._copy_button.setEnabled("copy" in payload)
        self._feedback.setText("Enter jumps to the address." if "jump" in payload else "")

    def _selected_item(self):
        for tree in (self._result_tree, self._recent_tree):
            selected = tree.selectedItems()
            if selected:
                return selected[0]
        return None

    def _on_row_activated(self, item, _column) -> None:
        payload = item.data(0, self._user_role)
        if "jump" in payload:
            idaapi.jumpto(payload["jump"])
        elif "copy" in payload:
            self._copy(payload["copy"])

    def _copy_selected(self) -> None:
        item = self._selected_item()
        if item is not None:
            text = item.data(0, self._user_role).get("copy")
            if text is not None:
                self._copy(text)

    def _copy(self, text):
        ok = Clipboard.set_text(text)
        self._feedback.setText("Copied to clipboard" if ok else "Could not copy to clipboard.")

    def _add_row(self, tree, ea, left, right, copy_text):
        item = self._qt[0].QTreeWidgetItem([str(left), str(right)])
        payload = {}
        if ea is not None:
            payload["jump"] = int(ea)
            item.setFont(0, self._mono)
        if copy_text is not None:
            payload["copy"] = copy_text
            item.setFont(1, self._mono)
        item.setToolTip(1, copy_text or str(right))
        item.setData(0, self._user_role, payload)
        tree.addTopLevelItem(item)

    def show_rows(self, status_text: str, rows) -> None:
        """Fill the Create page with format or xref rows."""
        if self._result_tree is None:
            return
        if self._editor is not None:
            self._editor.stop()
            self._editor.widget.hide()
        self._recent_menu.hide()
        self._rows.show()
        self._result_tree.show()
        self._feedback.show()
        self._copy_button.show()
        self._update_context()
        self._status_label.setText(status_text)
        tree = self._result_tree
        tree.clear()
        rows = list(rows)
        xrefs = any(ea is not None for ea, *_ in rows)
        tree.setHeaderLabels(["Address", "Reference"] if xrefs else ["Format", "Signature"])
        for row in rows:
            self._add_row(tree, *row)
        if tree.topLevelItemCount():
            tree.setCurrentItem(tree.topLevelItem(0))

    def show_signature_result(
        self, result: "GeneratedSignature", settings: "SigMakerSettings",
        *, unchecked_range: bool = False,
    ) -> None:
        if not result.signature or self._search_only:
            return
        self._unchecked_range = unchecked_range
        first = self._editor is None
        if first:
            self._editor = _SignatureEditor(self)
            self._create_layout.insertWidget(1, self._editor.widget, 1)
        self._rows.hide()
        self._editor.load(result, settings)
        if result.address is not None:
            groups = self._editor.groups
            self._describe_address(int(result.address), groups[0].mode if groups else "")
        else:
            self._source.setText("Selection")
        self._editor.widget.show()
        self._refresh_recent()
        self._recent_menu.setVisible(bool(self._recent_menu.menu().actions()))
        if first:
            self._editor.fit()

    def _refresh_recent(self) -> None:
        if self._recent_tree is None:
            return
        self._recent_tree.clear()
        self._recent_menu.setText("Recent")
        menu = self._recent_menu.menu()
        menu.clear()
        for ea, text in self._plugin._recent.entries():
            action = menu.addAction(f"{ea:#x}{_func_name_suffix(ea)}   {text[:40]}")
            action.triggered.connect(lambda _=False, value=text: self._copy_recent(value))
            self._add_row(self._recent_tree, None, f"{ea:#x}", text, text)

        self._recent_tree.setVisible(bool(self._recent_tree.topLevelItemCount()))

    def _copy_recent(self, text):
        ok = Clipboard.set_text(text)
        self._recent_menu.setText("Recent · Copied" if ok else "Recent · Copy failed")

    def _stop_editor(self):
        if self._editor is not None:
            self._editor.stop()


def _project_worker_types(C):
    """Build the Qt bridge lazily so standalone embedders need no Qt."""
    signal = getattr(C, "Signal", None) or C.pyqtSignal
    slot = getattr(C, "Slot", None) or C.pyqtSlot

    class Events(C.QObject):
        update = signal(object, object)

    class Receiver(C.QObject):
        def __init__(self, page):
            super().__init__(page.widget)
            self.page = page

        @slot(object, object)
        def receive(self, token, result):
            self.page.worker_update(token, result)

    class Worker(C.QRunnable):
        def __init__(self, work, token, events):
            super().__init__()
            self.work = work
            self.token = token
            self.events = events

        def run(self):
            # No IDA calls or widgets here. Only one chunk is in flight per
            # job, and only its owner may resume the corresponding generator.
            if self.token.is_set():
                return
            result = None
            try:
                deadline = time.monotonic() + 0.1
                for message in self.work.scan():
                    if self.token.is_set():
                        return
                    if time.monotonic() >= deadline:
                        self.events.update.emit(self.token, message)
                        deadline = time.monotonic() + 0.1
            except Exception as exc:
                result = exc
            if not self.token.is_set():
                self.events.update.emit(self.token, result)

    return Events, Receiver, Worker


@dataclasses.dataclass(frozen=True, slots=True)
class _ProjectRead:
    """Database state at the start of one resolution, including live reads."""

    revision: int | None
    generation: int
    snapshot: _ProjectSnapshot | None


class _ProjectCache:
    """Watch one open IDB and retain only complete, verified snapshots."""

    def __init__(self):
        self.snapshot = None
        self.limit = 0
        self.database_hooks = self.undo_hooks = None
        self.generation = 0

    @staticmethod
    def revision():
        counter = getattr(idaapi, "inf_get_database_change_count", None)
        if counter is None:
            with contextlib.suppress(ImportError):
                from ida_ida import inf_get_database_change_count as counter
        try:
            value = counter() if counter else None
            return value if type(value) is int else None
        except Exception:
            return None

    def invalidate(self):
        self.snapshot = None
        self.generation += 1

    def drop_hooks(self):
        self.invalidate()
        for hook in (self.database_hooks, self.undo_hooks):
            if hook is not None:
                with contextlib.suppress(Exception):
                    hook.unhook()
        self.database_hooks = self.undo_hooks = None

    def watch_database(self):
        if self.database_hooks is not None:
            return True
        try:
            from ida_idp import IDB_Hooks, IDP_Hooks

            if not all(
                callable(getattr(base, event, None))
                for base, event in (
                    (IDB_Hooks, "byte_patched"),
                    (IDB_Hooks, "closebase"),
                    (IDP_Hooks, "ev_replaying_undo"),
                    (IDP_Hooks, "ev_ending_undo"),
                )
            ):
                return False

            cache = self

            class DatabaseHooks(IDB_Hooks):
                def changed(self, *_):
                    cache.invalidate()

                byte_patched = closebase = allsegs_moved = changed
                segm_added = segm_deleted = segm_moved = changed
                segm_start_changed = segm_end_changed = changed
                segment_added = segment_deleted = segment_moved = changed
                segment_start_changed = segment_end_changed = changed

            class UndoHooks(IDP_Hooks):
                def ev_replaying_undo(self, *_):
                    cache.invalidate()
                    return 0

                ev_ending_undo = ev_replaying_undo

            self.database_hooks = DatabaseHooks()
            self.undo_hooks = UndoHooks()
            if self.database_hooks.hook() and self.undo_hooks.hook():
                return True
        except Exception:
            pass
        self.drop_hooks()
        return False

    @staticmethod
    def static_database():
        try:
            return not idaapi.is_debugger_on()
        except Exception:
            return False

    def set_limit(self, mib):
        self.limit = mib * 1024**2
        if self.snapshot and not self.snapshot.fits(self.limit):
            self.snapshot = None

    def begin(self, *, reuse_mib=None, restoring=False):
        revision = self.revision()
        snapshot = None
        if not restoring:
            # Apply and script preflights discard cached bytes and read live.
            self.set_limit(reuse_mib or 0)
            snapshot = self.prepare_snapshot(revision)
        return _ProjectRead(revision, self.generation, snapshot)

    def prepare_snapshot(self, revision):
        # Patches alone miss put_bytes and revert_byte. Undo can restore a
        # previous revision, so both a counter and notifications are required.
        if self.limit <= 0 or revision is None or not self.static_database() or not self.watch_database():
            self.snapshot = None
            return None
        layout = tuple(_project_segments())
        if self.snapshot and self.snapshot.revision == revision and self.snapshot.layout == layout:
            return self.snapshot
        self.snapshot = None
        snapshot = _ProjectSnapshot(revision, layout)
        return snapshot if snapshot.fits(self.limit) else None

    def validate(self, read, *, final=False, same_database=True):
        snapshot = read.snapshot
        if (
            not same_database
            or read.generation != self.generation
            or read.revision != self.revision()
            or (snapshot and not self.static_database())
            or (final and snapshot and snapshot.layout != tuple(_project_segments()))
        ):
            self.invalidate()
            raise ValueError("Database changed. Resolve and review again.")

    def retain(self, read):
        # Settings and database notifications can change during publication.
        snapshot = read.snapshot
        if (
            snapshot and snapshot.complete
            and snapshot.fits(self.limit)
            and read.generation == self.generation
        ):
            self.snapshot = snapshot


class _ProjectPage:
    """Session, import preview and explicit rename review in the Project tab."""

    def __init__(self, host, widget):
        W, _, C = host._qt
        self.host = host
        self.widget = widget
        self.project = self.incoming = self.stop = None
        self.rows = []
        self.key = None
        self.saved = self.reviewing = False
        self.timer = C.QTimer(widget)
        self.timer.timeout.connect(self.poll)
        Events, Receiver, self.Worker = _project_worker_types(C)
        self.events_out = Events()
        self.receiver = Receiver(self)
        self.events_out.update.connect(
            self.receiver.receive, C.Qt.ConnectionType.QueuedConnection
        )
        self.job = self.token = None
        self.cache = _ProjectCache()
        self.read = None
        self.scanning = False
        self.outcome = ""
        self.displayed = None
        self.closed = False
        widget.destroyed.connect(self.close)
        layout = W.QVBoxLayout(widget)

        def bar():
            line = W.QHBoxLayout()
            layout.addLayout(line)
            return line

        def action(line, label, callback):
            button = host._button(label, lambda: self.run(callback))
            line.addWidget(button)
            return button

        self.title = host._label("")
        font = self.title.font()
        font.setBold(True)
        self.title.setFont(font)
        layout.addWidget(self.title)
        self.empty = host._label(
            "Bring signatures forward from a previous build or start with a named table."
        )
        layout.addWidget(self.empty)
        line = bar()
        self.from_db = action(line, "Import from another IDB…", self.choose_idb)
        self.from_json = action(line, "Import JSON…", self.choose_json)
        self.table = action(line, "Named table…", self.edit_table)
        self.toolbar = line
        self.choices = W.QWidget()
        self.grid = W.QGridLayout(self.choices)
        self.grid.setContentsMargins(0, 4, 0, 4)
        self.grid.setVerticalSpacing(16)
        self.grid.setColumnStretch(0, 1)
        for i, (heading, detail) in enumerate(
            (
                (
                    "Previous IDA database",
                    "Read a saved project from a temporary copy of a trusted IDB.",
                ),
                ("Portable project", "Review signatures from a SigMaker JSON export."),
                (
                    "New session",
                    "Paste a table of names and patterns to start a project.",
                ),
            )
        ):
            group = W.QVBoxLayout()
            label = host._label(heading)
            label.setFont(font)
            group.addWidget(label)
            group.addWidget(host._label(detail))
            self.grid.addLayout(group, i, 0)
        layout.addWidget(self.choices)
        self.unavailable = host._label("IDALib unavailable. Use a JSON export instead.")
        layout.addWidget(self.unavailable)
        line = bar()
        self.filter = W.QComboBox()
        self.filter.currentIndexChanged.connect(self.filter_rows)
        line.addWidget(self.filter)
        line.addStretch()
        self.resolve = action(line, "Resolve all", self.refresh)
        self.tree = W.QTreeWidget()
        self.tree.setRootIsDecorated(False)
        self.tree.setAlternatingRowColors(True)
        self.tree.setUniformRowHeights(True)
        self.tree.setHeaderLabels(
            ["Signature", "Address", "Current name", "Match", "Decision"]
        )
        self.tree.currentItemChanged.connect(self.detail)
        self.tree.itemChanged.connect(self.count)
        layout.addWidget(self.tree, 1)
        self.pattern = W.QLineEdit()
        self.pattern.setReadOnly(True)
        self.pattern.setFont(host._mono)
        layout.addWidget(self.pattern)
        self.override = W.QCheckBox(
            "Allow replacing existing user names (select each separately)"
        )
        self.override.toggled.connect(self.permissions)
        layout.addWidget(self.override)
        self.progress = W.QProgressBar()
        self.progress.setRange(0, 0)
        layout.addWidget(self.progress)
        self.gap = W.QWidget()
        layout.addWidget(self.gap, 1)
        self.note = host._label("")
        layout.addWidget(self.note)
        line = bar()
        self.cancel = action(line, "Cancel", self.dismiss)
        self.save = action(line, "Save to IDB", self.persist)
        self.export = action(line, "Export JSON…", self.export_json)
        line.addStretch()
        self.review = action(line, "Review renames…", self.start_review)
        self.accept = action(line, "Import into session", self.commit_import)
        self.script = action(line, "Preview IDAPython…", self.export_script)
        self.apply = action(line, "Apply", self.rename)

    def busy(self):
        return self.job is not None or self.stop is not None

    def run(self, fn):
        if self.closed or (self.busy() and fn != self.dismiss):
            return
        try:
            if self.key != self.database():
                self.open()
                return
            fn()
        except Exception as exc:
            self.note.setText(str(exc))

    @staticmethod
    def database():
        return (_project_idb_path(), *_project_context())

    def open(self):
        try:
            key = self.database()
            if key == self.key:
                return
            self.abort()
            self.cache.drop_hooks()
            self.key = key
            self.reviewing = self.saved = False
            self.incoming = self.project = None
            session = vars(self.host._plugin).get("_project_session")
            if session and session[0] == key:
                _, self.project, self.saved, self.rows = session
                self.render()
            else:
                self.host._plugin._project_session = None
                self.rows = []
                try:
                    self.project = _load_idb_project()
                    self.saved = self.project is not None
                    self.render()
                    if self.project:
                        self.refresh()
                except Exception as exc:
                    self.render()
                    self.note.setText(f"Could not load saved signatures. {exc}")
        except Exception as exc:
            self.key = None
            self.abort()
            self.displayed = None
            self.tree.clear()
            self.note.setText(str(exc))

    def resolving(self, active):
        # Keep the previous table, filter and checked rows intact until publication.
        for control, enabled in self.controls:
            control.setEnabled(enabled and not active)
        self.progress.setVisible(active)
        self.cancel.setVisible(active or self.reviewing or self.incoming is not None)
        self.cancel.setText("Cancel resolution" if active else "Cancel")

    def begin(
        self, project, complete, *, table=False, review=False, cached=None, outcome=""
    ):
        if self.closed or self.job is not None or self.stop is not None:
            return
        if self.database() != self.key:
            self.open()
            return
        reuse_mib = None
        if table and cached is None:
            reuse_mib = self.host._plugin._settings_store.load().project_cache_mib
        self.read = self.cache.begin(reuse_mib=reuse_mib, restoring=cached is not None)
        self.controls = [
            (control, control.isEnabled())
            for control in (
                self.from_db,
                self.from_json,
                self.table,
                self.filter,
                self.resolve,
                self.tree,
                self.override,
                self.save,
                self.export,
                self.review,
                self.accept,
                self.script,
                self.apply,
            )
        ]
        import threading

        # Context-local backends must be captured here, before dispatch.
        native = _Speedups.current().module
        if getattr(native, "SCAN_BYTES_RELEASES_GIL", False) is not True:
            native = None
        self.token = threading.Event()
        self.outcome = outcome
        self.job = self.steps(project, table, review, cached, native)
        self.complete = complete
        self.resolving(True)
        self.note.setText(outcome + "Resolving signatures…")
        self.timer.start(1)

    def steps(self, project, table, review, cached, native):
        rows = cached
        if rows is None:
            rows = yield from _project_resolution_steps(
                project, background=True, native=native, snapshot=self.read.snapshot
            )
        if not table:
            return (rows,)
        items = []
        for i, row in enumerate(rows):
            items.append(self.make_item(row, review))
            yield f"Preparing results · {i+1} of {len(rows)}"
        return rows, items

    def worker_update(self, token, result):
        if self.closed or token is not self.token:
            return
        if isinstance(result, str):
            self.note.setText(self.outcome + result)
            return
        self.scanning = False
        if result is not None:
            self.failed(result)
            return
        self.poll()

    def advance(self):
        job = self.job
        if self.key != self.database():
            self.open()
            return
        self.cache.validate(self.read)
        # Only preparation, classification and widget creation are batched
        # on the main thread. Worker completion drives the next IDA read.
        deadline = time.monotonic() + 0.004
        for _ in range(64):
            try:
                message = next(job)
            except StopIteration as done:
                if self.job is not job:
                    return
                self.finish_resolution(done.value)
                return
            if self.job is not job:
                return
            if isinstance(message, _ProjectChunk):
                self.timer.stop()
                self.scanning = True
                self.note.setText(self.outcome + f"Scanning {message.address:#x}")
                worker = self.Worker(message, self.token, self.events_out)
                self.host._qt[2].QThreadPool.globalInstance().start(worker)
                return
            if time.monotonic() >= deadline:
                break
        self.note.setText(self.outcome + message)
        self.timer.start(1)

    def finish_resolution(self, results):
        read = self.read
        self.cache.validate(read, final=True, same_database=self.key == self.database())
        complete = self.complete
        self.abort()
        complete(*results)
        self.cache.retain(read)

    def set_project(self, project, saved=False, *, resolved=False):
        def publish(rows, items):
            self.rows = rows
            self.project = project
            self.saved = saved
            self.reviewing = False
            self.incoming = None
            self.render(items)

        if resolved:
            publish(self.rows, None)
        else:
            self.begin(project, publish, table=True)

    def refresh(self, message="", *, cached=None):
        def publish(rows, items):
            self.rows = rows
            self.render(items)
            if message:
                self.note.setText(message)

        self.begin(
            self.incoming or self.project,
            publish,
            table=True,
            cached=cached,
            outcome=f"{message} " if message else "",
        )

    @staticmethod
    def short(name):
        return re.sub(r" \([0-9a-f]{32}\)$", "", name)

    def render(self, items=None):
        if items is None and self.rows is not self.displayed and len(self.rows) > 128:
            # Restoring a session can require thousands of detached Qt items.
            cached, self.rows = self.rows, []
            self.render([])
            self.refresh(cached=cached)
            return
        self.render_controls()
        if self.rows is not self.displayed:
            self.render_rows(items)

    def heading(self, current):
        _, source, arch = self.key
        build = self.short(source)
        if self.stop is not None:
            return "Reading project", "Reading a temporary copy…"
        if self.incoming:
            ready = sum(row.eligible(False) for row in self.rows)
            return (
                f"Review import · {self.short(current.name)} · {self.short(current.source)} "
                f"({current.architecture}) → {build} ({arch})",
                f"{ready} of {len(self.rows)} ready for rename review. "
                "Import replaces the session only. Save to this IDB separately.",
            )
        if self.reviewing:
            return f"Rename preview · {build}", "Only unique, conflict-free matches can be renamed."
        if not current:
            return (
                f"No project saved in this IDB · {build} · {arch}",
                "Review matches before saving anything to this database.",
            )
        message = "Saved in this IDB." if self.saved else "Session only. Closing this IDB clears the working copy."
        return f"{self.short(current.name)} · {build} · {arch}", message

    def render_controls(self):
        current = self.incoming or self.project
        busy = self.stop is not None
        home = not (busy or self.reviewing or self.incoming)
        populated = current is not None and not busy
        empty = home and not current
        if home:
            self.host._plugin._project_session = (
                self.key,
                self.project,
                self.saved,
                self.rows,
            )
        source = self.key[1]
        title, message = self.heading(current)
        self.title.setToolTip(f"{current.source} → {source}" if current else source)
        self.title.setText(title)
        self.note.setText(message)
        self.empty.setVisible(empty)
        self.choices.setVisible(empty)
        self.gap.setVisible(not populated)
        for i, button in enumerate((self.from_db, self.from_json, self.table)):
            if empty:
                if self.grid.indexOf(button) < 0:
                    self.grid.addWidget(button, i, 1)
            elif self.toolbar.indexOf(button) < 0:
                self.toolbar.addWidget(button)
            button.setVisible(home)
        available = home and bool(_project_python())
        self.from_db.setEnabled(available)
        self.unavailable.setVisible(home and not available)
        for button in (self.save, self.export, self.review):
            button.setVisible(home and populated)
        self.resolve.setVisible(populated and not self.reviewing)
        self.filter.setVisible(populated and not self.reviewing)
        self.tree.setVisible(populated)
        self.pattern.setVisible(populated)
        self.progress.setVisible(busy)
        self.cancel.setVisible(not home)
        self.cancel.setText("Cancel import" if busy else "Cancel")
        self.accept.setVisible(self.incoming is not None)
        for button in (self.script, self.apply, self.override):
            button.setVisible(self.reviewing)

    def render_rows(self, items):
        self.displayed = self.rows
        self.tree.clear()
        self.tree.setHeaderLabel("Proposed name" if self.reviewing else "Signature")
        self.override.blockSignals(True)
        self.override.setChecked(False)
        self.override.blockSignals(False)
        self.tree.blockSignals(True)
        if items is None:
            items = [self.make_item(row, self.reviewing) for row in self.rows]
        self.tree.addTopLevelItems(items)
        self.tree.blockSignals(False)
        for col in range(5):
            self.tree.resizeColumnToContents(col)
            self.tree.setColumnWidth(col, min(self.tree.columnWidth(col) + 10, 245))
        self.filter.blockSignals(True)
        self.filter.clear()
        self.filter.addItem(f"All ({len(self.rows)})", "")
        for status in ("Unique", "Ambiguous", "Missing", "Invalid"):
            count = sum(r.status == status for r in self.rows)
            if count:
                self.filter.addItem(f"{status} ({count})", status)
        self.filter.blockSignals(False)
        if self.rows:
            self.tree.setCurrentItem(self.tree.topLevelItem(0))
        if self.reviewing:
            self.count()

    def make_item(self, row, review):
        W, _, C = self.host._qt
        address = hex(row.matches[0]) if len(row.matches) == 1 else "—"
        status = "Ambiguous (2+)" if len(row.matches) > 1 else row.status
        fields = [row.entry.name, address, row.current_name, status, row.reason]
        item = W.QTreeWidgetItem(fields)
        for col, text in enumerate(fields):
            item.setToolTip(col, text)
        if review:
            if row.eligible(False):
                item.setCheckState(0, C.Qt.CheckState.Checked)
            else:
                item.setFlags(item.flags() & ~C.Qt.ItemFlag.ItemIsUserCheckable)
        return item

    def filter_rows(self):
        status = self.filter.currentData()
        first = None
        for i, row in enumerate(self.rows):
            item = self.tree.topLevelItem(i)
            hidden = bool(status and row.status != status)
            item.setHidden(hidden)
            if first is None and not hidden:
                first = item
        self.tree.setCurrentItem(first)

    def detail(self, item, previous):
        index = self.tree.indexOfTopLevelItem(item)
        self.pattern.setText(self.rows[index].entry.pattern if index >= 0 else "")
        self.pattern.setCursorPosition(0)

    def preview(self, project):
        def publish(rows, items):
            self.incoming = project
            self.rows = rows
            self.render(items)

        self.begin(project, publish, table=True)

    def commit_import(self):
        self.set_project(self.incoming, resolved=True)

    def dismiss(self):
        if self.job is not None:
            outcome = self.outcome
            self.abort()
            self.note.setText(outcome + "Resolution cancelled.")
            return
        self.abort()
        self.reviewing = False
        self.incoming = None
        session = vars(self.host._plugin).get("_project_session")
        self.rows = session[3] if session and session[0] == self.key else []
        self.render()

    def add_signature(self):
        editor = self.host._editor
        pattern = format(editor._signature, "ida")
        name, ok = self.host._qt[0].QInputDialog.getText(
            self.widget, "Add to project", "Signature name"
        )
        if ok and name.strip():
            if self.job is not None or self.stop is not None:
                self.host._tabs.setCurrentIndex(2)
                self.note.setText(
                    "Finish or cancel the current operation before adding."
                )
                return
            self.host._tabs.setCurrentIndex(2)
            # Opening the tab may have started a scan of the saved project.
            self.abort()
            self.run(lambda: self.append(name.strip(), pattern))

    def append(self, name, pattern):
        if not _PROJECT_NAME.fullmatch(name):
            raise ValueError(
                "Use a name like ParseHeader, with letters, digits and underscores."
            )
        _, build, arch = self.key
        entries = self.project.entries if self.project else ()
        title = self.project.name if self.project else self.short(build)
        entry = _ProjectEntry(name, pattern)
        updated = _SignatureProject(title, build, arch, (*entries, entry))
        updated.to_bytes()
        self.set_project(updated)

    def edit_table(self):
        text, ok = self.host._qt[0].QInputDialog.getMultiLineText(
            self.widget,
            "Named signature table",
            "One per line, e.g. ParseHeader = 48 8B ? 90",
            self.project.table() if self.project else "",
        )
        if ok:
            self.preview(_SignatureProject.from_table(text))

    def choose_json(self):
        path, _ = self.host._qt[0].QFileDialog.getOpenFileName(
            self.widget, "Import project", "", "SigMaker JSON (*.json)"
        )
        if path:
            self.preview(_load_json_project(path))

    def choose_idb(self):
        path, _ = self.host._qt[0].QFileDialog.getOpenFileName(
            self.widget,
            "Choose a trusted IDB to read from a temporary copy",
            "",
            "IDA database (*.i64)",
        )
        if path:
            if os.path.samefile(path, self.key[0]):
                raise ValueError("Choose a different database.")
            self.read_idb(path)

    def read_idb(self, path):
        import queue
        import threading

        stop = self.stop = threading.Event()
        events = self.events = queue.SimpleQueue()

        def read():
            try:
                result = _import_idb_project(path, stop.is_set, events.put)
            except Exception as exc:
                result = exc
            events.put(result)

        self.render()
        threading.Thread(target=read, daemon=True).start()
        self.timer.start(80)

    def close(self, *_):
        self.closed = True
        self.cache.drop_hooks()
        self.abort()

    def abort(self):
        if self.job is not None:
            self.token.set()
            self.scanning = False
            self.read = None
            self.job = self.complete = self.token = None
            self.outcome = ""
            self.timer.stop()
            if not self.closed:
                self.resolving(False)
        if self.stop is not None:
            self.stop.set()
            self.stop = None
            self.timer.stop()

    def poll(self):
        try:
            if self.job is not None and not self.scanning:
                self.advance()
            elif self.stop is not None:
                self.drain_events()
        except Exception as exc:
            self.failed(exc)

    def failed(self, exc):
        outcome = self.outcome
        self.abort()
        if not self.closed:
            self.note.setText(outcome + str(exc))

    def drain_events(self):
        import queue

        if self.key != self.database():
            self.open()
            return
        while self.stop is not None:
            try:
                result = self.events.get_nowait()
            except queue.Empty:
                return
            if isinstance(result, str):
                self.note.setText(result)
                continue
            self.abort()
            self.render()
            if isinstance(result, Exception):
                self.note.setText(str(result))
            else:
                self.preview(result)

    def snapshot(self):
        _, build, arch = self.key
        return _SignatureProject(self.project.name, build, arch, self.project.entries)

    def persist(self):
        project = self.snapshot()
        _save_idb_project(project)
        self.set_project(project, True, resolved=True)

    def export_json(self):
        path, _ = self.host._qt[0].QFileDialog.getSaveFileName(
            self.widget, "Export portable project", "signatures.json", "JSON (*.json)"
        )
        if path:
            _save_json_project(path, self.snapshot())
            self.note.setText(f"Exported to {path}. IDB storage unchanged.")

    def start_review(self):
        def publish(rows, items):
            self.rows = rows
            self.reviewing = True
            self.render(items)

        self.begin(self.project, publish, table=True, review=True)

    def permissions(self):
        C = self.host._qt[2]
        allow = self.override.isChecked()
        self.tree.blockSignals(True)
        for i in range(self.tree.topLevelItemCount()):
            row = self.rows[i]
            item = self.tree.topLevelItem(i)
            if not row.eligible(False):
                item.setCheckState(0, C.Qt.CheckState.Unchecked)
                item.setText(4, "Replace name" if row.eligible(allow) else row.reason)
            flag = C.Qt.ItemFlag.ItemIsUserCheckable
            if row.eligible(allow):
                item.setFlags(item.flags() | flag)
            else:
                item.setFlags(item.flags() & ~flag)
                item.setData(0, C.Qt.ItemDataRole.CheckStateRole, None)
            item.setToolTip(4, item.text(4))
        self.tree.blockSignals(False)
        self.count()

    def selected(self):
        return [
            i
            for i, row in enumerate(self.rows)
            if row.eligible(self.override.isChecked())
            and self.tree.topLevelItem(i).checkState(0)
            == self.host._qt[2].Qt.CheckState.Checked
        ]

    def count(self, *_):
        count = len(self.selected())
        self.apply.setText(f"Apply {count}")
        self.apply.setEnabled(bool(count))
        self.script.setEnabled(bool(count))

    def rename(self):
        args = self.project, self.rows, self.selected(), self.override.isChecked()

        def apply(rows):
            result = _apply_project_renames(*args, verified_rows=rows)
            self.reviewing = False
            # The old table now contains stale names, even if refresh is cancelled.
            self.rows = []
            self.render()
            self.refresh(result)

        self.begin(self.project, apply)

    def export_script(self):
        args = self.project, self.rows, self.selected(), self.override.isChecked()
        self.begin(self.project, lambda rows: self.show_script(args, rows))

    def show_script(self, args, rows):
        W = self.host._qt[0]
        key = self.key
        text = _project_script(*args, verified_rows=rows)
        self.note.setText("Review the script before exporting.")
        dialog = W.QDialog(self.widget)
        dialog.setWindowTitle("IDAPython preview")
        layout = W.QVBoxLayout(dialog)
        code = W.QPlainTextEdit(text)
        code.setFont(self.host._mono)
        code.setReadOnly(True)
        layout.addWidget(code)
        layout.addWidget(self.host._button("Export script…", dialog.accept))
        dialog.resize(640, 420)
        if dialog.exec() and not self.closed:
            path, _ = W.QFileDialog.getSaveFileName(
                self.widget, "Export script", "rename.py", "Python (*.py)"
            )
            if path:
                if not path.lower().endswith(".py") or os.path.islink(path):
                    raise ValueError("Choose a Python script (.py) as the destination.")
                if self.closed or key != self.database() or self.rows is not args[1]:
                    raise ValueError(
                        "Project results changed. Resolve and review again."
                    )

                def write(verified):
                    if text != _project_script(*args, verified_rows=verified):
                        raise ValueError(
                            "Project results changed. Resolve and review again."
                        )
                    output = self.host._qt[2].QSaveFile(path)
                    data = text.encode("utf-8")
                    if (
                        not output.open(
                            self.host._qt[2].QIODevice.OpenModeFlag.WriteOnly
                        )
                        or output.write(data) != len(data)
                        or not output.commit()
                    ):
                        raise OSError(output.errorString())
                    self.note.setText(f"Exported to {path}.")

                self.begin(self.project, write)


class _SignatureEditor:
    """Edit a private mask over the original bytes. Only Copy writes the clipboard."""

    _PAGE_SIZE = 512

    def __init__(self, host):
        self._host = host
        W, G, C = host._qt
        self.widget = W.QWidget()
        layout = W.QVBoxLayout(self.widget)
        layout.setContentsMargins(0, 0, 0, 0)
        self._mono = G.QFont(host._mono)
        if self._mono.pointSizeF() > 0:
            self._mono.setPointSizeF(self._mono.pointSizeF() + 2)
        else:
            self._mono.setPixelSize(self._mono.pixelSize() + 2)
        palette = self.widget.palette()
        dark = (
            palette.window().color().lightness()
            < palette.windowText().color().lightness()
        )
        self._good = "#74d7ae" if dark else "#126443"
        self._accent = "#80c1ff" if dark else "#135da5"
        self._amber = "#ffc271" if dark else "#894600"
        self._shade = "#493826" if dark else "#fff1d7"
        self.groups = []
        self.cells = []
        self._timer = C.QTimer(self.widget)
        self._timer.setSingleShot(True)
        self._timer.setInterval(_SEARCH_DEBOUNCE_MS)
        self._timer.timeout.connect(self._check)

        def row():
            line = W.QHBoxLayout()
            layout.addLayout(line)
            return line

        top = row()
        self.status = W.QLabel()
        self.status.setWordWrap(True)
        self.info = W.QLabel()
        self.detail = W.QCheckBox("Show operands")
        self.detail.clicked.connect(self._expand)
        top.addWidget(self.status, 1)
        top.addWidget(self.info)
        top.addWidget(self.detail)

        editor = self

        class Scroll(W.QScrollArea):
            def resizeEvent(self, event):
                super().resizeEvent(event)
                if editor.groups and not editor.detail.isChecked():
                    editor._wrap()

        self._area = Scroll()
        self._area.setWidgetResizable(True)
        self._area.setFrameShape(W.QFrame.Shape.NoFrame)
        self._area.setMinimumHeight(78)
        self._area.setMaximumHeight(240)
        layout.addWidget(self._area, 1)
        self._pager = W.QWidget()
        pager = W.QHBoxLayout(self._pager)
        pager.setContentsMargins(0, 0, 0, 0)
        self.previous = self._button("Previous", self._previous_page)
        self.next = self._button("Next", self._next_page)
        self._page_label = W.QLabel()
        pager.addWidget(self._page_label, 1)
        pager.addWidget(self.previous)
        pager.addWidget(self.next)
        layout.addWidget(self._pager)
        tools = row()
        self.hint = W.QLabel()
        self.hint.setSizePolicy(
            W.QSizePolicy.Policy.Ignored, W.QSizePolicy.Policy.Preferred
        )
        tools.addWidget(self.hint, 1)
        self.undo = self._button("Undo", self._undo)
        self.reset = self._button("Reset", lambda: self._edit(self._initial))
        tools.addWidget(self.undo)
        tools.addWidget(self.reset)
        choices = row()
        self.formats = []
        self._buttons = W.QButtonGroup(self.widget)
        for fmt, label in _FORMAT_LABELS.items():
            button = self._button(label, lambda fmt=fmt: self._format(fmt))
            button.setCheckable(True)
            self._buttons.addButton(button)
            choices.addWidget(button)
            self.formats.append(button)
        choices.addStretch()
        self.output = W.QPlainTextEdit()
        self.output.setReadOnly(True)
        self.output.setFont(self._mono)
        self.output.setFixedHeight(self.output.fontMetrics().lineSpacing() * 3 + 14)
        layout.addWidget(self.output)
        actions = row()
        key = G.QKeySequence(G.QKeySequence.StandardKey.Copy)
        native = key.toString(G.QKeySequence.SequenceFormat.NativeText)
        self.feedback = W.QLabel(f"{native}   Copy signature")
        actions.addWidget(self.feedback, 1)
        self.find = self._button("Find matches", self._find)
        self.copy = self._button("Copy", self._copy)
        self.copy.setStyleSheet(
            "QPushButton {padding: 5px 12px; border-radius: 4px; font-weight: bold; "
            f"background: {self._accent}; color: palette(window);}}"
            "QPushButton:disabled {background: palette(mid); color: palette(windowText);}"
            "QPushButton:focus, QPushButton:hover {border: 1px solid palette(windowText);}"
        )
        self.add = self._button("Add to project…", host._project_page.add_signature)
        actions.addWidget(self.add)
        actions.addWidget(self.find)
        actions.addWidget(self.copy)
        shortcut = getattr(G, "QShortcut", None) or W.QShortcut
        for key, action in ((key, self._copy), (G.QKeySequence("Ctrl+Z"), self._undo)):
            binding = shortcut(key, self.widget)
            binding.setContext(C.Qt.ShortcutContext.WidgetWithChildrenShortcut)
            binding.activated.connect(action)

    def _button(self, label, action):
        button = self._host._qt[0].QPushButton(label)
        button.setAutoDefault(False)
        button.clicked.connect(lambda _=False: action())
        return button

    def stop(self):
        if self._timer.isActive():
            self._timer.stop()
            self._status("Edited · unchecked")

    def text(self):
        return self._text

    def load(self, result, settings):
        self.stop()
        self._address = int(result.address) if result.address is not None else None
        self._scope = self._address if settings.scope_to_segment else None
        self._count = result.match_count
        self._partial = result.status == GenerationStatus.PARTIAL_ON_CANCEL
        self._unchecked = self._address is None or getattr(
            self._host, "_unchecked_range", False
        )
        self._raw = bytes(b.value for b in result.signature)
        self._initial = frozenset(
            i for i, b in enumerate(result.signature) if b.is_wildcard
        )
        self._mask = self._initial
        self._trail = []
        self._anchor = None
        self._fmt = settings.preferred_format
        self.detail.setChecked(getattr(settings, "show_operands", False))
        self._pages = [0]
        self._pager.setVisible(len(self._raw) > self._PAGE_SIZE)
        self._show_page()
        self._render()

    def _next_page(self):
        self._pages.append(self._page_end)
        self._show_page()

    def _previous_page(self):
        self._pages.pop()
        self._show_page()

    def _show_page(self):
        # Decode one extra instruction so a page boundary does not turn a
        # complete instruction into a raw tail. Decoder offsets are page-local.
        start = self._pages[-1]
        address = self._address + start if self._address is not None else None
        length = min(len(self._raw) - start, self._PAGE_SIZE + 16)
        self.groups = []
        for group in _instruction_groups(address, length):
            if group.offset + group.size > self._PAGE_SIZE:
                break
            self.groups.append(group)
        if not self.groups and length:
            # An unusually large decoded item must still allow forward progress.
            self.groups = _instruction_groups(None, min(length, self._PAGE_SIZE))
        self._page_end = start + sum(group.size for group in self.groups)
        self._page_label.setText(
            f"Bytes {start + 1}–{self._page_end} of {len(self._raw)}"
        )
        self.previous.setEnabled(start > 0)
        self.next.setEnabled(self._page_end < len(self._raw))
        self._build()
        self._paint()
        self._area.verticalScrollBar().setValue(0)
        self._area.horizontalScrollBar().setValue(0)

    def _expand(self, checked):
        self._host._remember_operands(checked)
        self._build()
        self._paint()
        self.fit()

    def fit(self):
        """Size the floating dialog for the first result or a change of layout."""
        window = self.widget.window()
        if not self.groups or not self.widget.isVisible() or not window.layout():
            return
        window.layout().activate()
        height = self._grid.minimumSize().height() + 4
        if self._grid.minimumSize().width() > self._area.width():
            height += self._area.horizontalScrollBar().sizeHint().height()
        height = max(
            self._area.minimumHeight(), min(height, self._area.maximumHeight())
        )
        window.resize(
            window.width(), max(380, window.height() + height - self._area.height())
        )

    def _build(self):
        W, G, C = self._host._qt
        editor = self
        detailed = self.detail.isChecked()
        self.cells = []
        self._blocks = []
        panel = W.QWidget()
        panel.setStyleSheet(
            """
            QWidget {background-color: transparent;}
            QPushButton#byte { border: 1px solid palette(mid); border-radius: 4px;
                               color: palette(text); background: palette(base); padding: 0; }
            QPushButton#byte:checked { background: SHADE; color: AMBER; border-color: AMBER; }
            QPushButton#byte:hover, QPushButton#byte:focus, QPushButton#byte[span="true"] {
                border: 2px solid ACCENT; }
            QPushButton#mnemonic { border: none; color: ACCENT; font-weight: bold; padding: 0; }
            QPushButton#mnemonic:hover, QPushButton#mnemonic:focus { text-decoration: underline; }
        """.replace("ACCENT", self._accent)
            .replace("AMBER", self._amber)
            .replace("SHADE", self._shade)
        )
        self._grid = grid = W.QGridLayout(panel)
        grid.setContentsMargins(0, 0, 0, 0)
        grid.setVerticalSpacing(6)
        grid.setHorizontalSpacing(12)
        grid.setAlignment(C.Qt.AlignmentFlag.AlignTop)

        class Offset(W.QLabel):
            def mouseDoubleClickEvent(self, event):
                if editor._address is not None:
                    idaapi.jumpto(editor._address + self.offset)
                super().mouseDoubleClickEvent(event)

        class Operand(W.QLabel):
            def mark(self, on):
                for cell in self.targets:
                    cell.setProperty("span", on)
                    cell.style().unpolish(cell)
                    cell.style().polish(cell)
                    cell.update()

            def enterEvent(self, event):
                self.mark(True)
                super().enterEvent(event)

            def leaveEvent(self, event):
                self.mark(False)
                super().leaveEvent(event)

        class Byte(W.QPushButton):
            def enterEvent(self, event):
                editor.hint.setText(self.toolTip())
                super().enterEvent(event)

            def leaveEvent(self, event):
                editor._hint()
                super().leaveEvent(event)

        self._hint()
        for row, group in enumerate(self.groups):
            offset = self._pages[-1] + group.offset
            indices = range(offset, offset + group.size)
            title = self._button(group.mnemonic, lambda r=indices: self._toggle(r))
            title.setObjectName("mnemonic")
            title.setToolTip("Toggle the whole instruction")
            title.setFont(self._host._mono)
            off = Offset(f"+{offset:02X}")
            off.offset = offset
            off.setFont(self._host._mono)
            if self._address is not None:
                off.setToolTip(f"Double-click to jump to {self._address + offset:#x}")
            line = W.QHBoxLayout()
            line.setSpacing(3)
            for i in indices:
                cell = Byte()
                cell.setAutoDefault(False)
                cell.setCheckable(True)
                cell.setObjectName("byte")
                cell.setFont(self._mono)
                cell.setToolTip(
                    f"+{i:02X}   {self._raw[i]:02X}   ·   {group.mnemonic} {', '.join(group.operands)}"
                )
                cell.clicked.connect(lambda _=False, i=i: self._click(i))
                width = max(32, cell.fontMetrics().horizontalAdvance("00") + 12)
                cell.setFixedSize(width, 30 if detailed else 36)
                line.addWidget(cell)
                self.cells.append(cell)
            if detailed:
                line.addStretch()
                grid.addWidget(off, row, 0)
                grid.addLayout(line, row, 1)
                grid.addWidget(title, row, 2)
                operands = W.QHBoxLayout()
                for j, text in enumerate(group.operands):
                    item = Operand()
                    item.setTextFormat(C.Qt.TextFormat.PlainText)
                    item.setText(text + ("," if j + 1 < len(group.operands) else ""))
                    item.setFont(self._host._mono)
                    span = group.spans[j] if j < len(group.spans) else ()
                    item.targets = [self.cells[i] for i in span]
                    operands.addWidget(item)
                operands.addStretch()
                grid.addLayout(operands, row, 3)
                grid.setColumnStretch(3, 1)
            else:
                block = W.QWidget(panel)
                column = W.QVBoxLayout(block)
                column.setContentsMargins(0, 0, 0, 0)
                column.setSpacing(3)
                heading = W.QHBoxLayout()
                heading.setSpacing(9)
                heading.addWidget(title)
                heading.addWidget(off)
                heading.addStretch()
                column.addLayout(heading)
                column.addLayout(line)
                block.setFixedWidth(block.minimumSizeHint().width())
                self._blocks.append(block)
        if not detailed:
            self._wrap()
        self._area.setWidget(panel)

    def _wrap(self):
        # Each row owns its own horizontal layout so instructions can vary in width.
        while self._grid.count():
            self._grid.takeAt(0)
        width = self._area.width() - self._area.verticalScrollBar().sizeHint().width()
        used = 0
        for block in self._blocks:
            size = block.minimumSizeHint().width()
            if not used or used + size > width:
                line = self._host._qt[0].QHBoxLayout()
                line.setSpacing(12)
                self._grid.addLayout(line, self._grid.count(), 0)
                line.addStretch()
                used = 0
            line.insertWidget(line.count() - 1, block)
            used += size + line.spacing()
        self._grid.invalidate()

    def _hint(self):
        self.hint.setText("Click a byte to toggle it. Shift-click for a range.")

    def _click(self, index):
        W, _, C = self._host._qt
        first = index
        if (
            self._anchor is not None
            and W.QApplication.keyboardModifiers() & C.Qt.KeyboardModifier.ShiftModifier
        ):
            first = self._anchor
        self._anchor = index
        self._toggle(range(min(first, index), max(first, index) + 1))

    def _toggle(self, indices):
        selected = frozenset(indices)
        self._edit(
            self._mask - selected if selected <= self._mask else self._mask | selected
        )

    def _edit(self, mask):
        self._trail.append(self._mask)
        self._mask = mask
        self._render()

    def _undo(self):
        if self._trail:
            self._mask = self._trail.pop()
            self._anchor = None
            self._render()

    def _paint(self):
        for i, cell in enumerate(self.cells, self._pages[-1]):
            wildcard = i in self._mask
            cell.setChecked(wildcard)
            cell.setText("?" if wildcard else f"{self._raw[i]:02X}")
            cell.setAccessibleName(
                f"Byte {i + 1}, {self._raw[i]:02X}" + (", wildcard" if wildcard else "")
            )

    def _format(self, fmt):
        self._fmt = fmt
        self.formats[list(SignatureType).index(fmt)].setChecked(True)
        self._text = format(self._signature, fmt.value)
        preview = self._text if len(self._text) <= 8192 else self._text[:8192] + "…"
        self.output.setPlainText(preview)
        self.copy.setText("Copy " + _FORMAT_LABELS[fmt])

    def _render(self):
        self.stop()
        self._paint()
        self._signature = Signature(
            SignatureByte(v, i in self._mask) for i, v in enumerate(self._raw)
        )
        self._format(self._fmt)
        fixed = len(self._raw) - len(self._mask)
        n = len(self._mask)
        self.info.setText(
            f"{len(self._raw)} bytes  ·  {n} wildcard" + ("s" if n != 1 else "")
        )
        self.undo.setEnabled(bool(self._trail))
        self.reset.setEnabled(self._mask != self._initial)
        self.add.setEnabled(bool(fixed))
        self.copy.setEnabled(bool(fixed))
        self.find.setEnabled(bool(fixed))
        if not fixed:
            self._status("Keep a fixed byte")
        elif self._mask == self._initial:
            if self._partial:
                count = self._count
                self._status(
                    "Not unique"
                    if count is None
                    else f"{count} matches" + self._suffix()
                )
            elif self._unchecked:
                self._status("Unchecked selection")
            else:
                self._status("Unique" + self._suffix())
        elif (
            len(self._raw) > self._PAGE_SIZE
            or not self._host._auto_search_ok
            or fixed < _SEARCH_MIN_DEFINED_BYTES
        ):
            self._status("Use Find matches to check")
        else:
            self._status("Checking…")
            self._timer.start()

    def _suffix(self):
        return " in segment" if self._scope is not None else " in database"

    def _status(self, text):
        color = (
            self._good
            if text.startswith("Unique") and not self._partial
            else self._amber
        )
        self.status.setStyleSheet(f"color: {color}; font-weight: bold;")
        self.status.setText(("Partial · " if self._partial else "") + text)

    def _check(self):
        try:
            scope = SignatureSearcher._scope_for_ea(self._scope)
            if self._scope is not None and scope is None:
                self._status("Segment unavailable")
                return
            # Live checks cannot open a progress box on every edit.
            quiet = dataclasses.replace(
                UIServices.current(),
                progress=_null_progress,
                replace_progress_message=_ignore_progress_message,
            )
            with UIServices.use(quiet):
                hits = SignatureSearcher.find_all(
                    format(self._signature, "ida"),
                    scope=scope,
                    skip_more_than_one=True,
                    raise_on_cancel=True,
                )
        except Exception:
            self._status("Check unavailable")
            return
        if not hits:
            message = "0 matches"
        elif len(hits) > 1:
            message = "2+ matches"
        else:
            message = "Unique" if int(hits[0]) == self._address else "1 match elsewhere"
        self._status(message + self._suffix())

    def _find(self):
        self.stop()
        self._host._find_edited(format(self._signature, "ida"), self._scope)

    def _copy(self):
        if self.copy.isEnabled():
            self.copy.setText(
                "Copied" if Clipboard.set_text(self.text()) else "Copy failed"
            )


class SigMakerDialog:
    """The SigMaker window: a floating dialog hosting SigMakerContent.

    Esc dismisses it. Results publish into it only while it is open; the
    create verbs never open UI on their own.
    """

    _instance: typing.Optional["SigMakerDialog"] = None

    def __init__(self, plugin: "SigMakerPlugin") -> None:
        self._plugin = plugin
        self._dialog = None
        self._content = SigMakerContent(plugin)

    @classmethod
    def available(cls) -> bool:
        if _load_qt() is None:
            return False
        try:
            return callable(_IDA_IS_IDAQ) and _IDA_IS_IDAQ() is True
        except Exception:
            return False

    @classmethod
    def shown(cls) -> typing.Optional["SigMakerDialog"]:
        return cls._instance

    @classmethod
    def show(cls, plugin: "SigMakerPlugin") -> typing.Optional["SigMakerDialog"]:
        if not cls.available():
            return None
        if cls._instance is not None and cls._instance._dialog is not None:
            cls._instance._dialog.raise_()
            cls._instance._dialog.activateWindow()
            return cls._instance
        QtWidgets, QtGui, QtCore = _load_qt()
        modal = cls(plugin)
        dialog = QtWidgets.QDialog()
        dialog.setWindowTitle("SigMaker")
        attr = getattr(QtCore.Qt, "WA_DeleteOnClose", None)
        if attr is None:
            attr = QtCore.Qt.WidgetAttribute.WA_DeleteOnClose
        dialog.setAttribute(attr)
        modal._content.build(dialog)
        dialog.finished.connect(modal._content._search_timer.stop)
        dialog.finished.connect(modal._content._stop_editor)
        owner = weakref.ref(modal)
        dialog.finished.connect(lambda *_: cls._clear(owner()))
        dialog.destroyed.connect(lambda *_: cls._clear(owner()))
        dialog.resize(640, 320 if plugin._recent.entries() else 190)
        dialog.show()
        dialog.raise_()
        dialog.activateWindow()
        modal._dialog = dialog
        cls._instance = modal
        return modal

    @classmethod
    def _clear(cls, instance) -> None:
        if cls._instance is instance:
            cls._instance = None

    def show_rows(self, status_text: str, rows) -> None:
        self._content.show_rows(status_text, rows)

    def show_signature_result(
        self, result: "GeneratedSignature", settings: "SigMakerSettings",
        *, unchecked_range: bool = False,
    ) -> None:
        self._content.show_signature_result(result, settings, unchecked_range=unchecked_range)

    def focus_search(self) -> None:
        self._content.focus_search()


class SigMakerSearchDialog:
    """Focused search surface: input, live count, jumpable matches only."""

    _instance: typing.Optional["SigMakerSearchDialog"] = None

    def __init__(self, plugin: "SigMakerPlugin") -> None:
        self._plugin = plugin
        self._dialog = None
        self._content = SigMakerContent(plugin, search_only=True)

    @classmethod
    def shown(cls) -> typing.Optional["SigMakerSearchDialog"]:
        return cls._instance

    @classmethod
    def show(
        cls, plugin: "SigMakerPlugin"
    ) -> typing.Optional["SigMakerSearchDialog"]:
        if not SigMakerDialog.available():
            return None
        if cls._instance is not None and cls._instance._dialog is not None:
            cls._instance._dialog.raise_()
            cls._instance._dialog.activateWindow()
            return cls._instance
        QtWidgets, QtGui, QtCore = _load_qt()
        instance = cls(plugin)
        dialog = QtWidgets.QDialog()
        dialog.setWindowTitle("SigMaker search")
        attr = getattr(QtCore.Qt, "WA_DeleteOnClose", None)
        if attr is None:
            attr = QtCore.Qt.WidgetAttribute.WA_DeleteOnClose
        dialog.setAttribute(attr)
        instance._content.build(dialog)
        dialog.finished.connect(instance._content._search_timer.stop)
        owner = weakref.ref(instance)
        dialog.finished.connect(lambda *_: cls._clear(owner()))
        dialog.destroyed.connect(lambda *_: cls._clear(owner()))
        dialog.resize(560, 360)
        dialog.show()
        dialog.raise_()
        dialog.activateWindow()
        instance._dialog = dialog
        cls._instance = instance
        return instance

    @classmethod
    def _clear(cls, instance) -> None:
        if cls._instance is instance:
            cls._instance = None

    def focus_search(self) -> None:
        self._content.focus_search()


class ConfigureOperandWildcardBitmaskForm(idaapi.Form):
    """Interactive form to configure wildcardable operands using checkboxes."""

    def __init__(self) -> None:
        self._has_aarch64_fields = False
        F = idaapi.Form
        # Define the form layout
        form_text = """BUTTON YES* OK
BUTTON CANCEL Cancel
Wildcardable Operands
{FormChangeCb}
Select operand types that should be wildcarded:

<General Register (al, ax, es, ds...):{opt1}>
<Direct Memory Reference (DATA) :{opt2}>
<Memory Ref [Base Reg + Index Reg] :{opt3}>
<Memory Ref [Base Reg + Index Reg + Displacement] :{opt4}>
<Immediate Value :{opt5}>
<Immediate Far Address (CODE) :{opt6}>
<Immediate Near Address (CODE) :{opt7}>"""
        registers: typing.List[str] = [
            "opt1",
            "opt2",
            "opt3",
            "opt4",
            "opt5",
            "opt6",
            "opt7",
        ]

        # Processor-specific operand types
        proc_arch = idaapi.ph_get_id()
        if proc_arch == idaapi.PLFM_386:
            form_text += """
<Trace Register :{opt8}>
<Debug Register :{opt9}>
<Control Register :{opt10}>
<Floating Point Register :{opt11}>
<MMX Register :{opt12}>
<XMM Register :{opt13}>
<YMM Register :{opt14}>
<ZMM Register :{opt15}>
<Opmask Register :{opt16}>{cWildcardableOperands}>"""
            registers.extend(
                [
                    "opt8",
                    "opt9",
                    "opt10",
                    "opt11",
                    "opt12",
                    "opt13",
                    "opt14",
                    "opt15",
                    "opt16",
                ]
            )
        elif proc_arch == idaapi.PLFM_ARM:
            form_text += """
<(Unused) :{opt8}>
<Register list (for LDM/STM) :{opt9}>
<Coprocessor register list (for CDP) :{opt10}>
<Coprocessor register (for LDC/STC) :{opt11}>
<Floating point register list :{opt12}>
<Arbitrary text stored in the operand :{opt13}>
<ARM condition as an operand :{opt14}>{cWildcardableOperands}>"""
            registers.extend(
                ["opt8", "opt9", "opt10", "opt11", "opt12", "opt13", "opt14"]
            )
            if idaapi.inf_is_64bit():
                # Issue #97. No '#' inside form text: IDA uses it for hints.
                form_text += """

AArch64 field wildcards (opt-in, issue 97):
<#Wildcard only the bytes holding MOV/MOVK immediates and non-SP LDR/STR/LDP/STP offsets. Small MOV literals are masked too.#Struct offsets:{a64Offsets}>
<#Wildcard only the bytes holding register fields. Use instead of General Register for tighter patterns.#Register fields:{a64Registers}>{cAArch64Fields}>"""
                self._has_aarch64_fields = True
        elif proc_arch == idaapi.PLFM_PPC:
            form_text += """
<Special purpose register :{opt8}>
<Two FPRs :{opt9}>
<SH & MB & ME :{opt10}>
<crfield :{opt11}>
<crbit :{opt12}>
<Device control register :{opt13}>{cWildcardableOperands}>"""
            registers.extend(["opt8", "opt9", "opt10", "opt11", "opt12", "opt13"])
        else:
            form_text += """{cWildcardableOperands}>
"""
        # Skip o_void visually (>>1) by shifting the bitmask
        options = WildcardPolicy.current().to_mask() >> 1

        controls = {
            "FormChangeCb": F.FormChangeCb(self.OnFormChange),
            "cWildcardableOperands": F.ChkGroupControl(
                tuple(registers),
                value=options,
            ),
        }
        if self._has_aarch64_fields:
            current = WildcardPolicy.current()
            controls["cAArch64Fields"] = F.ChkGroupControl(
                ("a64Offsets", "a64Registers"),
                value=int(current.aarch64_struct_offsets)
                | (int(current.aarch64_register_fields) << 1),
            )
        super().__init__(form_text, controls)

    def OnFormChange(self, fid: int) -> int:
        """Callback invoked when the form state changes."""
        current = WildcardPolicy.current()
        if fid == self.cWildcardableOperands.id:  # type: ignore
            # re-shift b/c we skipped o_void
            mask = self.GetControlValue(self.cWildcardableOperands) << 1  # type: ignore
            WildcardPolicy.set_current(
                dataclasses.replace(
                    current,
                    allowed_types=WildcardPolicy.from_mask(mask).allowed_types,
                )
            )
        elif self._has_aarch64_fields and fid == self.cAArch64Fields.id:  # type: ignore
            bits = self.GetControlValue(self.cAArch64Fields)  # type: ignore
            WildcardPolicy.set_current(
                dataclasses.replace(
                    current,
                    aarch64_struct_offsets=bool(bits & 1),
                    aarch64_register_fields=bool(bits & 2),
                )
            )
        return 1


def _edit_operand_policy(form_factory, initial: WildcardPolicy) -> WildcardPolicy:
    """Keep live form callbacks local until the parent settings dialog accepts."""
    with WildcardPolicy.use(initial):
        form = form_factory()
        form.Compile()
        try:
            return WildcardPolicy.current() if form.Execute() == 1 else initial
        finally:
            form.Free()


class SettingsForm(idaapi.Form):
    """Persistent SigMaker settings: quality, scope, output, limits."""

    def __init__(self, store: "SettingsStore") -> None:
        F = idaapi.Form
        self._pending_settings = store.load()
        form_text = """BUTTON YES* OK
BUTTON CANCEL Cancel
SigMaker Settings
{FormChangeCb}
Signature quality:
<#Enable wildcarding for operands to improve signature stability#Wildcard operands:{cWildcardOperands}>
<#Wildcard the whole instruction when the operand is encoded into the operator#Wildcard combined instructions:{cWildcardOptimized}>{cQualityGroup}>
<Operand types...:{bOperandTypes}>

Scope:
<#Don't stop signature generation when reaching the end of the function#Continue past function end:{cContinueOutside}>
<#Scope uniqueness and search to the segment containing the anchor#Limit to containing segment:{cScopeSegment}>{cScopeGroup}>

Preferred output format (all formats are always printed; this one goes to the clipboard):
<#Example - E8 ? ? ? ? 45 33 F6#IDA:{rIDASig}>
<#Example - E8 ?? ?? ?? ?? 45 33 F6#x64Dbg:{rx64DbgSig}>
<#C byte array plus x/? string mask#C + mask:{rByteArrayMaskSig}>
<#C byte array plus bitmask#C + bitmask:{rRawBytesBitmaskSig}>{rPreferredFormat}>

Limits and prompts:
<#Print top X shortest signatures when generating xref signatures#Top X xref signatures:{nPrintTopX}>
<#Stop after reaching X bytes when generating a single signature#Max single signature length:{nMaxSingle}>
<#Stop after reaching X bytes when generating xref signatures#Max xref signature length:{nMaxXref}>
<#Seconds before the first 'Continue?' prompt fires; -1 disables it#Prompt interval (seconds):{nPromptInterval}>
<#Keep complete snapshots up to this size in memory. Larger databases use live reads.#Project cache (MiB, 0 = off):{nProjectCacheMiB}>
<#Show periodic 'Continue?' prompts while generating#Enable continue prompt:{cEnablePrompt}>
<#When canceling a unique-signature search, output the partial signature with match count#Output partial signature on cancel:{cOutputPartial}>{cPromptGroup}>
"""
        self.controls = {
            "FormChangeCb": F.FormChangeCb(self.OnFormChange),
            "cQualityGroup": F.ChkGroupControl(
                ("cWildcardOperands", "cWildcardOptimized")
            ),
            "cScopeGroup": F.ChkGroupControl(("cContinueOutside", "cScopeSegment")),
            "cPromptGroup": F.ChkGroupControl(("cEnablePrompt", "cOutputPartial")),
            "rPreferredFormat": F.RadGroupControl(
                (
                    "rIDASig",
                    "rx64DbgSig",
                    "rByteArrayMaskSig",
                    "rRawBytesBitmaskSig",
                )
            ),
            "nPrintTopX": F.NumericInput(tp=F.FT_DEC),
            "nMaxSingle": F.NumericInput(tp=F.FT_DEC),
            "nMaxXref": F.NumericInput(tp=F.FT_DEC),
            "nPromptInterval": F.NumericInput(tp=F.FT_DEC),
            "nProjectCacheMiB": F.NumericInput(tp=F.FT_DEC),
            "bOperandTypes": F.ButtonInput(self._on_operand_types),
        }
        super().__init__(form_text, self.controls)

    def OnFormChange(self, fid: int) -> int:
        return 1

    def _on_operand_types(self, code: int = 0) -> None:
        initial = self._pending_settings.operand_policy()
        policy = _edit_operand_policy(ConfigureOperandWildcardBitmaskForm, initial)
        if policy is not initial:
            self._pending_settings = self._pending_settings.with_policy(policy)

    @classmethod
    def edit(cls, store: "SettingsStore") -> bool:
        """Open the dialog seeded from the store; persist on OK."""
        form = cls(store)
        settings = form._pending_settings
        form.Compile()
        form.cQualityGroup.value = (1 if settings.wildcard_operands else 0) | (
            2 if settings.wildcard_optimized else 0
        )
        form.cScopeGroup.value = (
            1 if settings.continue_outside_of_function else 0
        ) | (2 if settings.scope_to_segment else 0)
        form.cPromptGroup.value = (1 if settings.enable_continue_prompt else 0) | (
            2 if settings.output_partial_on_cancel else 0
        )
        form.rPreferredFormat.value = list(SignatureType).index(
            settings.preferred_format
        )
        form.nPrintTopX.value = settings.print_top_x
        form.nMaxSingle.value = settings.max_single_signature_length
        form.nMaxXref.value = settings.max_xref_signature_length
        form.nPromptInterval.value = settings.prompt_interval
        form.nProjectCacheMiB.value = settings.project_cache_mib

        ok = form.Execute()
        while ok == 1 and not 0 <= form.nProjectCacheMiB.value <= _MAX_CACHE_MIB:
            idaapi.warning(f"Enter a Project cache size from 0 to {_MAX_CACHE_MIB} MiB.")
            ok = form.Execute()
        if ok == 1:
            store.save(
                dataclasses.replace(
                    form._pending_settings,
                    wildcard_operands=bool(form.cQualityGroup.value & 1),
                    wildcard_optimized=bool(form.cQualityGroup.value & 2),
                    continue_outside_of_function=bool(form.cScopeGroup.value & 1),
                    scope_to_segment=bool(form.cScopeGroup.value & 2),
                    enable_continue_prompt=bool(form.cPromptGroup.value & 1),
                    output_partial_on_cancel=bool(form.cPromptGroup.value & 2),
                    preferred_format=SignatureType.at(
                        int(form.rPreferredFormat.value)
                    ),
                    print_top_x=int(form.nPrintTopX.value),
                    max_single_signature_length=int(form.nMaxSingle.value),
                    max_xref_signature_length=int(form.nMaxXref.value),
                    prompt_interval=int(form.nPromptInterval.value),
                    project_cache_mib=int(form.nProjectCacheMiB.value),
                )
            )
            if form._pending_settings.wildcard_policy_mask != _SETTINGS_UNSET_MASK:
                WildcardPolicy.set_current(form._pending_settings.operand_policy())
        form.Free()
        return ok == 1


class _ActionHandler(idaapi.action_handler_t):
    """Internal helper bridging IDA UI actions to plugin methods."""

    def __init__(
        self,
        action_function,
        always_enabled: bool = False,
        widget_types: typing.Optional[typing.Tuple[int, ...]] = None,
    ):
        super().__init__()
        self.action_function = action_function
        self.always_enabled = always_enabled
        self.widget_types = widget_types or (idaapi.BWN_DISASM,)

    def activate(self, ctx: idaapi.action_ctx_base_t) -> int:
        self.action_function(ctx=ctx)
        return 1

    def update(self, ctx: idaapi.action_ctx_base_t) -> int:
        if self.always_enabled:
            return idaapi.AST_ENABLE_ALWAYS
        if ctx.widget_type in self.widget_types:
            return idaapi.AST_ENABLE_FOR_WIDGET
        return idaapi.AST_DISABLE_FOR_WIDGET


class _PopupHook(idaapi.UI_Hooks):
    """Hook attaching an ordered list of actions (with separators) to popups."""

    def __init__(
        self,
        action_names,
        predicate=None,
        widget_populator=None,
        category: typing.Optional[str] = None,
    ) -> None:
        super().__init__()
        if isinstance(action_names, str):
            action_names = (action_names,)
        #: Ordered action names; None entries request a menu separator.
        self.action_names = tuple(action_names)
        self.predicate = predicate or self.is_disassembly_widget
        self.widget_populator = widget_populator or self._default_populator
        self.category = category

    @classmethod
    def is_disassembly_widget(cls, widget, popup, ctx) -> bool:
        """Return True if the given widget is a disassembly view."""
        return idaapi.get_widget_type(widget) == idaapi.BWN_DISASM

    def term(self) -> None:
        for name in self.action_names:
            if name is not None:
                idaapi.unregister_action(name)

    @staticmethod
    def _default_populator(instance, widget, popup_handle, ctx) -> None:
        if not instance.predicate(widget, popup_handle, ctx):
            return
        path = f"{instance.category}/" if instance.category else None
        for name in instance.action_names:
            args = [widget, popup_handle, name]
            if path:
                args.append(path)
            # name=None attaches a separator at the given path. Guarded so an
            # API refusal degrades to grouped-without-separators instead of
            # breaking the whole popup.
            with contextlib.suppress(Exception):
                idaapi.attach_action_to_popup(*args)

    def finish_populating_widget_popup(self, widget, popup_handle, ctx=None) -> None:
        return self.widget_populator(self, widget, popup_handle, ctx)


class SigMakerPlugin(idaapi.plugin_t):
    """IDA Pro plugin class implementing signature generation and search."""

    flags = idaapi.PLUGIN_KEEP
    comment = f"{PLUGIN_NAME} v{PLUGIN_VERSION} for IDA Pro by {PLUGIN_AUTHOR}"
    help = "Ctrl-Alt-S opens SigMaker. Ctrl-Alt-F opens signature search."
    wanted_name = PLUGIN_NAME
    wanted_hotkey = "Ctrl-Alt-S"

    ACTION_CREATE_CURSOR: str = "pysigmaker:create_cursor"
    ACTION_CREATE_FUNCTION: str = "pysigmaker:create_function"
    ACTION_CREATE_XREFS: str = "pysigmaker:create_xrefs"
    ACTION_COPY_SELECTION: str = "pysigmaker:copy_selection"
    ACTION_SEARCH: str = "pysigmaker:search"
    ACTION_SETTINGS: str = "pysigmaker:settings"
    ACTION_SHOW: str = "pysigmaker:show"
    ACTION_START_PROFILING: str = "pysigmaker:start_profiling"
    ACTION_STOP_PROFILING: str = "pysigmaker:stop_profiling"
    ACTION_PSEUDOCODE_SELECTION_SIG: str = "pysigmaker:pseudocode_selection_sig"
    ACTION_PSEUDOCODE_FUNCTION_SIG: str = "pysigmaker:pseudocode_function_sig"
    ACTION_CROSS_BUILD_SIG: str = "pysigmaker:cross_build_sig"

    def init(self) -> int:
        _Speedups.show_remediation()
        self._recent = RecentSignatures()
        self._settings_store: SettingsStore = RegistrySettingsStore()
        stored = self._settings_store.load()
        if stored.wildcard_policy_mask != _SETTINGS_UNSET_MASK:
            WildcardPolicy.set_current(stored.operand_policy())
        self._register_actions()
        # Attach actions to the disassembly right-click popup via live UI
        # hooks rather than a one-shot attach_action_to_menu at init. The
        # static menu attach runs before IDA's menus are built and silently
        # no-ops; populating the popup on demand (as the main action already
        # does, and as d810 does for its submenu) is the reliable pattern.
        # The profiling actions live under a "SigMaker/" submenu.
        self._hooks = self._init_hooks(
            _PopupHook(
                (
                    self.ACTION_CREATE_CURSOR,
                    self.ACTION_CREATE_FUNCTION,
                    self.ACTION_CREATE_XREFS,
                    self.ACTION_COPY_SELECTION,
                    None,
                    self.ACTION_SEARCH,
                    None,
                    self.ACTION_SETTINGS,
                    self.ACTION_SHOW,
                    None,
                    self.ACTION_START_PROFILING,
                    self.ACTION_STOP_PROFILING,
                ),
                category="SigMaker",
            ),
            # Issue #100: only offered where it works (AArch64 for now).
            _PopupHook(
                self.ACTION_CROSS_BUILD_SIG,
                predicate=lambda widget, popup, ctx: (
                    _PopupHook.is_disassembly_widget(widget, popup, ctx)
                    and CrossBuildSignatureMaker.supported()
                ),
                category="SigMaker",
            ),
            # Pseudocode view: exactly one of the two attaches, decided by
            # whether the user has a selection, so the label always matches
            # what the action will do. Top level, not under "SigMaker/", to
            # keep these one click away.
            _PopupHook(
                self.ACTION_PSEUDOCODE_SELECTION_SIG,
                predicate=_PseudocodeView.selection_popup_predicate,
            ),
            _PopupHook(
                self.ACTION_PSEUDOCODE_FUNCTION_SIG,
                predicate=_PseudocodeView.function_popup_predicate,
            ),
        )
        return idaapi.PLUGIN_KEEP

    def _init_hooks(self, *hooks) -> typing.Tuple[idaapi.UI_Hooks, ...]:
        for hook in hooks:
            hook.hook()
        return hooks

    def _deinit_hooks(self, *hooks) -> None:
        for hook in hooks:
            hook.unhook()

    def _action_specs(self):
        """(id, label, hotkey, tooltip, handler, always_enabled)."""
        return (
            (
                self.ACTION_CREATE_CURSOR,
                "Signature at cursor",
                None,
                "Create a unique signature for the current address.",
                self._action_create_cursor,
                False,
            ),
            (
                self.ACTION_CREATE_FUNCTION,
                "Signature for function",
                None,
                "Shortest unique signature inside the current function.",
                self._action_create_function,
                False,
            ),
            (
                self.ACTION_CREATE_XREFS,
                "Xref signatures",
                None,
                "Shortest signatures referencing the current address.",
                self._action_create_xrefs,
                False,
            ),
            (
                self.ACTION_COPY_SELECTION,
                "Copy selection as signature",
                None,
                "Format the selected byte range as a signature.",
                self._action_copy_selection,
                False,
            ),
            (
                self.ACTION_SEARCH,
                "Search for signature...",
                "Ctrl-Alt-F",
                "Search the database for a signature in any supported format.",
                self._action_search,
                False,
            ),
            (
                self.ACTION_SETTINGS,
                "Settings...",
                None,
                "SigMaker preferences (persisted).",
                self._action_settings,
                True,
            ),
            (
                self.ACTION_SHOW,
                "Show SigMaker",
                None,
                "Open the SigMaker window.",
                self._action_show,
                True,
            ),
            (
                self.ACTION_START_PROFILING,
                "Start Profiling",
                None,
                "Start a cProfile session capturing subsequent SigMaker activity.",
                self._action_start_profiling,
                True,
            ),
            (
                self.ACTION_STOP_PROFILING,
                "Stop Profiling",
                None,
                "Stop the active cProfile session and write the dump to the user IDA dir.",
                self._action_stop_profiling,
                True,
            ),
        )

    def _register_actions(self) -> None:
        for surface in (SigMakerDialog.shown(), SigMakerSearchDialog.shown()):
            if surface is not None:
                surface._content._search_timer.stop()
                surface._dialog.close()
        self._deregister_actions()
        for name, label, hotkey, tooltip, handler, always in self._action_specs():
            idaapi.register_action(
                idaapi.action_desc_t(
                    name,
                    label,
                    _ActionHandler(handler, always_enabled=always),
                    hotkey,
                    tooltip,
                    154,
                )
            )
        # Outside the spec table: these two are gated to the decompiler
        # view, which the table has no column for.
        idaapi.register_action(
            idaapi.action_desc_t(
                self.ACTION_PSEUDOCODE_SELECTION_SIG,
                "SigMaker: signature for selection",
                _ActionHandler(
                    self._action_pseudocode_selection_sig,
                    widget_types=(idaapi.BWN_PSEUDOCODE,),
                ),
                None,
                "Create a signature for the code the selected pseudocode covers.",
                154,
            )
        )
        idaapi.register_action(
            idaapi.action_desc_t(
                self.ACTION_PSEUDOCODE_FUNCTION_SIG,
                "SigMaker: xref + shortest unique signature for function",
                _ActionHandler(
                    self._action_pseudocode_function_sig,
                    widget_types=(idaapi.BWN_PSEUDOCODE,),
                ),
                None,
                "Print the shortest unique signature inside this function and "
                "the shortest xref signatures into it.",
                154,
            )
        )
        idaapi.register_action(
            idaapi.action_desc_t(
                self.ACTION_CROSS_BUILD_SIG,
                "Cross-build signature for function...",
                _ActionHandler(self._action_cross_build_sig),
                None,
                "Merge this function with the same function pasted from other "
                "builds into one signature that matches all of them.",
                154,
            )
        )

    def _deregister_actions(self) -> None:
        for spec in self._action_specs():
            idaapi.unregister_action(spec[0])
        idaapi.unregister_action(self.ACTION_PSEUDOCODE_SELECTION_SIG)
        idaapi.unregister_action(self.ACTION_PSEUDOCODE_FUNCTION_SIG)
        idaapi.unregister_action(self.ACTION_CROSS_BUILD_SIG)

    def _action_settings(self, ctx=None) -> None:
        previous_scope = self._settings_store.load().scope_to_segment
        if not SettingsForm.edit(self._settings_store):
            return
        settings = self._settings_store.load()
        main = SigMakerDialog.shown()
        if main is not None:
            main._content._project_page.cache.set_limit(settings.project_cache_mib)
        scope = settings.scope_to_segment
        if scope != previous_scope:
            for surface in (main, SigMakerSearchDialog.shown()):
                if surface is not None:
                    surface._content._segment_only.setChecked(scope)

    def _action_start_profiling(self, ctx=None) -> None:
        start_profiling()

    def _action_stop_profiling(self, ctx=None) -> None:
        stop_profiling()

    def run(self, ctx) -> None:
        """Edit > Plugins entry point: opens the SigMaker window."""
        self._action_show()

    def _action_create_cursor(self, ctx=None) -> None:
        settings = self._settings_store.load()
        self._run_with_ui(self._do_create_unique, settings.to_config())
        self._append_settings_line(settings)

    def _action_create_function(self, ctx=None) -> None:
        settings = self._settings_store.load()
        self._run_with_ui(self._run_find_function_sig, settings.to_config())
        self._append_settings_line(settings)

    def _action_create_xrefs(self, ctx=None) -> None:
        settings = self._settings_store.load()

        def run_and_publish(cfg: SigMakerConfig) -> None:
            ea = idaapi.get_screen_ea()
            signatures = XrefFinder().find_xrefs(ea, cfg)
            signatures.display(cfg=cfg)
            panel = self._result_surface()
            if panel is not None:
                top = signatures.signatures[: cfg.print_top_x]
                rows = [
                    (
                        int(gen.address),
                        f"{int(gen.address):#x}",
                        f"{len(gen.signature)} bytes",
                        format(gen.signature, settings.preferred_format.value),
                    )
                    for gen in top
                    if gen.address is not None
                ]
                panel.show_rows(
                    f"Xref signatures into {ea:#x} "
                    f"({len(signatures.signatures)} found)",
                    rows,
                )

        self._run_with_ui(run_and_publish, settings.to_config())
        self._append_settings_line(settings)

    def _action_copy_selection(self, ctx=None) -> None:
        settings = self._settings_store.load()
        self._run_with_ui(self._do_copy_selection, settings.to_config())
        self._append_settings_line(settings)

    def _action_search(self, ctx=None) -> None:
        surface = (
            SigMakerDialog.show(self)
            if SigMakerDialog.shown() is not None
            else SigMakerSearchDialog.show(self)
        )
        if surface is not None:
            surface.focus_search()
            return
        settings = self._settings_store.load()
        self._run_with_ui(self._do_search, settings.to_config())

    def _action_show(self, ctx=None) -> None:
        if SigMakerDialog.show(self) is None:
            idaapi.msg(
                "SigMaker window unavailable (no GUI/Qt); "
                "use the right-click menu actions.\n"
            )

    def _result_surface(self):
        """The SigMaker window, only if it is already open.

        Create verbs never open UI on their own; results always reach the
        Output window and clipboard regardless.
        """
        return SigMakerDialog.shown()

    def _append_settings_line(self, settings: SigMakerSettings) -> None:
        idaapi.msg(f"  (settings: {settings_summary(settings)})\n")

    def _publish_to_panel(
        self, result: GeneratedSignature, settings: SigMakerSettings
    ) -> None:
        if (
            result.signature
            and result.address is not None
            and result.status == GenerationStatus.UNIQUE
        ):
            self._recent.add(
                int(result.address),
                format(result.signature, settings.preferred_format.value),
            )
        surface = self._result_surface()
        if surface is not None:
            surface.show_signature_result(result, settings)

    def _publish_range(self, result: GeneratedSignature, start: int) -> None:
        # Selections have an origin for decoding, but no uniqueness guarantee.
        surface = self._result_surface()
        if surface is not None:
            surface.show_signature_result(
                dataclasses.replace(result, address=Match(start)),
                self._settings_store.load(),
                unchecked_range=True,
            )

    def _print_other_formats(
        self, result: GeneratedSignature, cfg: SigMakerConfig
    ) -> None:
        """Print every format except the preferred one under the main line."""
        if not result.signature or result.status != GenerationStatus.UNIQUE:
            return
        for label, text in render_all_formats(result.signature):
            if label == _FORMAT_LABELS[cfg.output_format]:
                continue
            idaapi.msg(f"  {label}: {text}\n")

    def _run_with_ui(self, fn, cfg: SigMakerConfig) -> None:
        """Install interactive UI services and normalize error reporting."""
        with self._action_scope():
            fn(cfg)

    def _do_create_unique(self, cfg: SigMakerConfig) -> None:
        ea = idaapi.get_screen_ea()
        policy = (
            GenerationPolicy.permissive()
            if cfg.output_partial_on_cancel
            else GenerationPolicy.strict()
        )
        # ProgressBox inside UniqueSignatureGenerator.generate owns the
        # wait box; no outer wrapper needed.
        signature = SignatureMaker().make_signature(ea, cfg, policy=policy)
        signature.display(cfg)
        self._print_other_formats(signature, cfg)
        self._publish_to_panel(signature, self._settings_store.load())

    def _do_find_xrefs(self, cfg: SigMakerConfig) -> None:
        ea = idaapi.get_screen_ea()
        signatures = XrefFinder().find_xrefs(ea, cfg)
        signatures.display(cfg=cfg)

    def _do_copy_selection(self, cfg: SigMakerConfig) -> None:
        start, end = self.get_selected_addresses(idaapi.get_current_viewer())
        if start is not None and end is not None and end > start:
            with ProgressDialog(
                "Copy selected code\n\n"
                "Building a signature for the selected address "
                "range.\n\n"
                "Press Cancel to stop"
            ):
                signature = SignatureMaker().make_signature(start, cfg, end=end)
            signature.display(cfg)
            self._print_other_formats(signature, cfg)
            self._publish_range(signature, start)
        else:
            idaapi.msg("Select a range to copy the code!\n")

    def _do_search(self, cfg: SigMakerConfig) -> None:
        input_signature = idaapi.ask_str("", idaapi.HIST_SRCH, "Enter a signature")
        if input_signature:
            # Reuse the "containing segment" opt-in to scope the search
            # to the segment under the cursor (issue #64).
            scope_ea = idaapi.get_screen_ea() if cfg.scope_to_segment else None
            searcher = SignatureSearcher.from_signature(input_signature)
            results = searcher.search(scope_ea=scope_ea)
            results.display()
        else:
            idaapi.msg("No signature entered!\n")

    def _run_find_function_sig(self, config: SigMakerConfig) -> None:
        """Action.FIND_FUNCTION_SIG: shortest unique sig within the function,
        falling back to xref signatures if the function body is not unique."""
        ea = idaapi.get_screen_ea()
        pfn = idaapi.get_func(ea)
        if pfn is None:
            idaapi.msg("Place cursor inside a function first.\n")
            return

        result = self._print_shortest_function_signature(pfn, config)
        if result is not None:
            self._publish_to_panel(result, self._settings_store.load())
            return
        idaapi.msg(
            f"No unique signature inside function "
            f"{hex(pfn.start_ea)}; trying xref signatures...\n"
        )

        # XrefFinder opens its own bounded preflight wait box, then each
        # candidate generator owns its cancelable wait box.
        xref_result = XrefFinder().find_xrefs(pfn.start_ea, config)

        if xref_result.signatures:
            best = xref_result.signatures[0]
            idaapi.msg(
                f"Xref signature into {hex(pfn.start_ea)} (from {best.address}):\n"
            )
            best.display(config)
            self._publish_to_panel(best, self._settings_store.load())
        else:
            idaapi.msg(
                f"No unique signature found for function {hex(pfn.start_ea)} "
                f"(no unique sig within body and no usable xrefs)\n"
            )

    @contextlib.contextmanager
    def _action_scope(self) -> typing.Iterator[None]:
        """UI services plus the error handling every plugin action shares."""
        ui_token = _UI_SERVICES_CTX.set(_ida_ui_services())
        try:
            yield
        except Unexpected as e:
            idaapi.msg(f"Error: {str(e)}\n")
        except UserCanceledError:
            # User cancellation is expected, not an error
            idaapi.msg("Operation canceled by user\n")
        except Exception as e:
            LOGGER.error(
                "Exception occurred: %s%s%s", e, os.linesep, traceback.format_exc()
            )
        finally:
            _UI_SERVICES_CTX.reset(ui_token)

    def _quick_config(self) -> SigMakerConfig:
        """Config for the pseudocode right-click actions: the persisted
        settings, same as every other verb reads."""
        return self._settings_store.load().to_config()

    def _action_pseudocode_selection_sig(self, ctx=None) -> None:
        """Right-click with a pseudocode selection: signature for exactly the
        bytes those lines cover."""
        view = _PseudocodeView.at(idaapi.get_current_viewer())
        if view is None:
            idaapi.msg("No decompiled function under the cursor.\n")
            return
        selection = view.selection_range()
        if selection is None:
            idaapi.msg("Select one or more pseudocode lines first.\n")
            return

        start_ea, end_ea = selection
        config = self._quick_config()
        with self._action_scope():
            # The decompiler reorders code, so print the span we resolved: it
            # can be wider than the lines you highlighted.
            idaapi.msg(
                f"Selection covers 0x{start_ea:X} - 0x{end_ea:X} "
                f"({end_ea - start_ea} bytes)\n"
            )
            with ProgressDialog(
                "Signature for selection\n\n"
                "Building a signature for the selected pseudocode.\n\n"
                "Press Cancel to stop"
            ):
                signature = SignatureMaker().make_signature(
                    start_ea, config, end=end_ea
                )
            signature.display(config)
            self._print_other_formats(signature, config)
            self._publish_range(signature, start_ea)
            self._report_uniqueness(signature, config, scope_ea=start_ea)

    def _action_pseudocode_function_sig(self, ctx=None) -> None:
        """Right-click with no pseudocode selection: shortest unique signature
        inside the function plus the shortest xref signatures into it."""
        view = _PseudocodeView.at(idaapi.get_current_viewer())
        ea = idaapi.get_screen_ea() if view is None else view.entry_ea
        with self._action_scope():
            self._run_function_and_xref_sigs(ea, self._quick_config())

    _CROSS_BUILD_PROMPT: typing.ClassVar[str] = (
        "Paste the same function from your other builds, start of function first.\n"
        "Raw hex or IDA listing lines with opcode bytes.\n"
        "Separate builds with a blank line or a line of ---."
    )

    def _action_cross_build_sig(self, ctx=None) -> None:
        """Right-click: merge this function with pasted copies from other
        builds into one signature (issue #100)."""
        ea = idaapi.get_screen_ea()
        with self._action_scope():
            pfn = idaapi.get_func(ea)
            if pfn is None:
                idaapi.msg("Place cursor inside a function first.\n")
                return
            text = idaapi.ask_text(0, "", self._CROSS_BUILD_PROMPT)
            if not text:
                idaapi.msg("No builds pasted.\n")
                return
            builds = CrossBuildText.parse(text)
            if not builds:
                idaapi.msg("Found no opcode bytes in the pasted text.\n")
                return
            config = self._quick_config()
            with ProgressDialog(
                "Cross-build signature\n\n"
                "Merging the builds and checking uniqueness.\n\n"
                "Press Cancel to stop"
            ):
                result = CrossBuildSignatureMaker().make(
                    int(pfn.start_ea), builds, config
                )
            lines = result.report_lines(
                config, _func_name_suffix(int(pfn.start_ea))
            )
            for line in lines:
                idaapi.msg(f"{line}\n")
            question = "\n".join(lines[1:-1]) + "\n\nCopy the signature to the clipboard?"
            # ask_yn takes a printf-style format string.
            question = question.replace("%", "%%")
            if idaapi.ask_yn(idaapi.ASKBTN_YES, f"HIDECANCEL\n{question}") == idaapi.ASKBTN_YES:
                fmted = format(result.signature, config.output_format.value)
                if Clipboard.set_text(fmted):
                    idaapi.msg("Copied the cross-build signature to the clipboard.\n")

    @staticmethod
    def _report_uniqueness(
        signature: GeneratedSignature,
        config: SigMakerConfig,
        scope_ea: typing.Optional[int] = None,
    ) -> None:
        """Say whether a fixed-range signature actually matches one place."""
        if not signature.signature:
            return
        pattern = format(signature.signature, SignatureType.IDA.value)
        results = SignatureSearcher.from_signature(pattern).search(
            scope_ea=scope_ea if config.scope_to_segment else None
        )
        count = results.match_count
        if count == 1:
            idaapi.msg("Signature is unique (1 match).\n")
        else:
            idaapi.msg(f"Signature is NOT unique ({count} matches).\n")

    def _print_shortest_function_signature(
        self, pfn, config: SigMakerConfig
    ) -> typing.Optional[GeneratedSignature]:
        """Print the shortest unique signature inside a function body, or
        return None when the body has no unique signature."""
        try:
            # ProgressBox inside MinimalFunctionSignatureGenerator.generate
            # owns the wait box; no outer wrapper needed.
            generator = MinimalFunctionSignatureGenerator(
                InstructionProcessor(OperandProcessor())
            )
            result = generator.generate(pfn, config)
        except Unexpected:
            return None
        offset = int(result.address) - int(pfn.start_ea)
        idaapi.msg(
            f"Function signature (offset +{hex(offset)} into function "
            f"{hex(pfn.start_ea)}{_func_name_suffix(int(pfn.start_ea))}):\n"
        )
        result.display(config)
        return result

    def _run_function_and_xref_sigs(self, ea: int, config: SigMakerConfig) -> None:
        """Print both the shortest unique signature inside the function and the
        shortest xref signatures into it."""
        pfn = idaapi.get_func(ea)
        if pfn is None:
            idaapi.msg("Place cursor inside a function first.\n")
            return

        function_sig = self._print_shortest_function_signature(pfn, config)
        if function_sig is None:
            idaapi.msg(f"No unique signature inside function {hex(pfn.start_ea)}\n")
        else:
            self._publish_to_panel(function_sig, self._settings_store.load())

        # XrefFinder opens its own bounded preflight wait box, then each
        # candidate generator owns its cancelable wait box.
        XrefFinder().find_xrefs(pfn.start_ea, config).display(cfg=config)

        if function_sig is None:
            # Nothing from the body, so the xref display's own clipboard copy
            # stands.
            return
        # The xref display copied its #1; the function-body signature is the
        # one you usually want, so it wins the clipboard.
        fmted = format(function_sig.signature, config.output_format.value)
        if Clipboard.set_text(fmted):
            idaapi.msg("Copied the function signature to the clipboard.\n")

    def term(self) -> None:
        for surface in (SigMakerDialog.shown(), SigMakerSearchDialog.shown()):
            if surface is not None:
                surface._content._search_timer.stop()
                surface._dialog.close()
        self._deregister_actions()
        self._deinit_hooks(*self._hooks)

    @staticmethod
    def get_selected_addresses(
        ctx,
    ) -> typing.Tuple[typing.Optional[int], typing.Optional[int]]:
        """Return the start and end of the selection or current line."""
        is_selected, start_ea, end_ea = idaapi.read_range_selection(ctx)
        if is_selected:
            return start_ea, end_ea
        p0, p1 = idaapi.twinpos_t(), idaapi.twinpos_t()
        idaapi.read_selection(ctx, p0, p1)
        p0.place(ctx)
        p1.place(ctx)
        if p0.at and p1.at:
            start_ea = p0.at.toea()
            end_ea = p1.at.toea()
            if start_ea == end_ea:
                start_ea = idc.get_item_head(start_ea)
                end_ea = idc.get_item_end(start_ea)
                return start_ea, end_ea

        start_ea = idaapi.get_screen_ea()
        try:
            end_ea = idaapi.ask_addr(start_ea, "Enter end address for selection:")
        finally:
            idaapi.jumpto(start_ea)

        if end_ea and end_ea <= start_ea:
            idaapi.msg(
                f"Error: End address 0x{end_ea:X} must be greater than start address 0x{start_ea:X}."
            )
            end_ea = None
        if end_ea is None:
            end_ea = idc.get_item_end(start_ea)
            idaapi.msg(f"No end address selected, using line end: 0x{end_ea:X}")

        return start_ea, end_ea


def PLUGIN_ENTRY() -> SigMakerPlugin:
    """Entry point function required by IDA Pro to instantiate the plugin."""
    return SigMakerPlugin()


# no cover: stop
