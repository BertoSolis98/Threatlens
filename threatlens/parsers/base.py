"""Parser base class and registry.

Each parser converts one log source format into normalized Events.
New sources are added by subclassing BaseParser and registering it.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from pathlib import Path
from typing import Iterator, Optional, Type

from threatlens.models import Event

_REGISTRY: dict[str, Type["BaseParser"]] = {}


def register(name: str):
    """Class decorator: register a parser under a source name."""

    def wrapper(cls: Type["BaseParser"]) -> Type["BaseParser"]:
        _REGISTRY[name] = cls
        cls.source_name = name
        return cls

    return wrapper


def get_parser(name: str) -> "BaseParser":
    if name not in _REGISTRY:
        raise KeyError(f"No parser registered for source '{name}'. "
                       f"Available: {', '.join(sorted(_REGISTRY))}")
    return _REGISTRY[name]()


def available_parsers() -> list[str]:
    return sorted(_REGISTRY)


class BaseParser(ABC):
    """Converts raw log lines from one source format into Events."""

    source_name: str = "base"

    def parse_file(self, path: str | Path) -> Iterator[Event]:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.rstrip("\n")
                if not line.strip():
                    continue
                event = self.parse_line(line)
                if event is not None:
                    yield event

    @abstractmethod
    def parse_line(self, line: str) -> Optional[Event]:
        """Parse one raw line. Return None for lines that don't match."""
        raise NotImplementedError
