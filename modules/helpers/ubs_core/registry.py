"""ubs_core.registry — analyzer registry and run context (bead A2).

Analyzers register under a (layer, language) pair; several analyzers may share
one (layer, language). `layer` is one of the subcommand names of
`python3 -m ubs_core`; `scan` aggregates every layer.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
import sys
from threading import RLock, get_ident
from types import ModuleType
from typing import Callable, Iterable, Iterator

LAYERS: tuple[str, ...] = (
    "taint",
    "guards",
    "narrowing",
    "lifecycle",
    "ctcompare",
    "regex",
    "prefilter",
)

LANGS: tuple[str, ...] = (
    "python",
    "javascript",
    "cpp",
    "rust",
    "go",
    "java",
    "ruby",
    "swift",
    "csharp",
    "kotlin",
    "elixir",
    "php",
)

Lang = str


@dataclass
class RunContext:
    """Inputs handed to every structured analyzer run."""

    lang: Lang
    files: list[Path] = field(default_factory=list)
    rules: dict = field(default_factory=dict)
    profile: dict = field(default_factory=dict)

    def rule_enabled(self, rule_id: str) -> bool:
        """Respect an optional profile suppression list."""
        disabled = self.profile.get("disabled_rules") or ()
        return rule_id not in disabled


Finder = Callable[[RunContext], Iterable[dict]]
SelfTest = Callable[[], None]


@dataclass(frozen=True)
class Analyzer:
    layer: str
    lang: Lang
    name: str
    run: Finder
    selftests: tuple[tuple[str, SelfTest], ...] = ()

    def __post_init__(self) -> None:
        if self.layer not in LAYERS:
            raise ValueError(f"unknown layer: {self.layer}")
        if self.lang not in LANGS:
            raise ValueError(f"unknown lang: {self.lang}")


_REGISTRY: dict[tuple[str, Lang], list[Analyzer]] = {}
_REGISTRATION_OWNERS: dict[int, tuple[Analyzer, str, ModuleType, int]] = {}
_REGISTRY_LOCK = RLock()


def _registration_module() -> tuple[str, ModuleType] | None:
    """Find the module publishing a registration, including through a helper.

    A registered callable may come from a successful dependency. Its
    ``__module__`` therefore cannot identify the import that owns the entry.
    Keep only the module object, never the frame, so failed imports can be
    retired without retaining their call stacks.
    """
    frame = sys._getframe(1)
    try:
        while frame is not None:
            if frame.f_code.co_name == "<module>":
                name = frame.f_globals.get("__name__")
                module = sys.modules.get(name)
                if isinstance(name, str) and module is not None and vars(module) is frame.f_globals:
                    return name, module
            frame = frame.f_back
    finally:
        del frame
    return None


def _discard_failed_registrations() -> None:
    """Remove only entries whose publishing import did not survive.

    Python removes a failed module from sys.modules but keeps successfully
    imported dependencies. Respect that distinction for nested failures and
    retries; rolling the entire registry back would lose those dependencies.
    """
    with _REGISTRY_LOCK:
        invalid = {identity for identity, (_, name, module, _) in _REGISTRATION_OWNERS.items()
                   if sys.modules.get(name) is not module}
        if not invalid:
            return
        for key, bucket in tuple(_REGISTRY.items()):
            retained = [analyzer for analyzer in bucket if id(analyzer) not in invalid]
            if retained:
                _REGISTRY[key] = retained
            else:
                _REGISTRY.pop(key, None)
        for identity in invalid:
            _REGISTRATION_OWNERS.pop(identity, None)


def _registration_available(analyzer: Analyzer) -> bool:
    """Read while holding the registry lock; never wait for an import lock.

    Same-thread queries from a module body remain reentrant. Another thread's
    unfinished retry must not publish a registration that could still fail.
    """
    owner = _REGISTRATION_OWNERS.get(id(analyzer))
    if owner is None:
        return True
    _, name, module, thread = owner
    if sys.modules.get(name) is not module:
        return False
    initializing = getattr(getattr(module, "__spec__", None), "_initializing", False)
    return thread == get_ident() or not initializing


def register(analyzer: Analyzer) -> Analyzer:
    owner = _registration_module()
    # Python may hand a failed module's import lock straight to a retrying
    # thread before the original discoverer reaches its finally block.
    with _REGISTRY_LOCK:
        _discard_failed_registrations()
        key = (analyzer.layer, analyzer.lang)
        bucket = _REGISTRY.setdefault(key, [])
        if any(existing.name == analyzer.name for existing in bucket):
            raise ValueError(f"duplicate analyzer name: {analyzer.name}")
        bucket.append(analyzer)
        if owner is not None:
            _REGISTRATION_OWNERS[id(analyzer)] = (analyzer, *owner, get_ident())
    return analyzer


def get(layer: str, lang: Lang, *, errors: list[str] | None = None) -> list[Analyzer]:
    from .analyzers import load

    load(lang, errors=errors)
    try:
        with _REGISTRY_LOCK:
            return [analyzer for analyzer in _REGISTRY[(layer, lang)]
                    if _registration_available(analyzer)]
    except KeyError:
        if errors:
            return []
        raise KeyError(f"no analyzer registered for layer={layer!r} lang={lang!r}") from None


def all_analyzers() -> Iterator[Analyzer]:
    from .analyzers import load

    load()
    with _REGISTRY_LOCK:
        selected = [analyzer for key in sorted(_REGISTRY) for analyzer in _REGISTRY[key]
                    if _registration_available(analyzer)]
    yield from selected


def analyzers_for_layer(layer: str) -> list[Analyzer]:
    return [a for a in all_analyzers() if a.layer == layer]


def analyzers_for_lang(lang: Lang, *, errors: list[str] | None = None) -> list[Analyzer]:
    from .analyzers import load

    load(lang, errors=errors)
    with _REGISTRY_LOCK:
        return [a for key in sorted(_REGISTRY) for a in _REGISTRY[key]
                if a.lang == lang and _registration_available(a)]


def _coerce_finding(raw: dict) -> dict:
    """Validate and normalize one finding record for NDJSON output."""
    for key in ("rule", "path", "line"):
        if key not in raw:
            raise ValueError(f"finding missing required key {key!r}: {raw!r}")
    finding = dict(raw)
    finding.setdefault("layer", "")
    finding.setdefault("lang", "")
    finding.setdefault("col", 1)
    finding.setdefault("severity", "warning")
    finding.setdefault("message", "")
    return finding


def _run_analyzer(
    analyzer: Analyzer, ctx: RunContext, errors: list[str] | None,
) -> Iterator[dict]:
    """Keep completed records and sibling analyzers when a caller collects errors."""
    try:
        for raw in analyzer.run(ctx):
            yield _coerce_finding(raw)
    except (Exception, SystemExit) as exc:
        if errors is None:
            raise
        scope = str(ctx.files[0]) if len(ctx.files) == 1 else f"{len(ctx.files)} selected files"
        errors.append(f"{analyzer.name} ({scope}): {type(exc).__name__}: {exc}")


def run_layer(layer: str, ctx: RunContext, *, errors: list[str] | None = None) -> Iterator[dict]:
    """Yield normalized findings for one layer; propagate failures by default."""
    for analyzer in get(layer, ctx.lang, errors=errors):
        yield from _run_analyzer(analyzer, ctx, errors)


def run_scan(ctx: RunContext, *, errors: list[str] | None = None) -> Iterator[dict]:
    """Yield every registered layer, optionally retaining failures separately."""
    for analyzer in analyzers_for_lang(ctx.lang, errors=errors):
        for finding in _run_analyzer(analyzer, ctx, errors):
            finding.setdefault("layer", analyzer.layer)
            yield finding
