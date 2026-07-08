"""Detection base class and registry.

Detections are stateful analyzers: they receive the full (time-sorted)
event stream and emit Alerts. Thresholds and tunables are supplied from
YAML rule files, so analysts can tune without touching code — the same
separation SIEMs draw between detection content and the engine.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any, Iterable, Type

from threatlens.models import Alert, Event

_REGISTRY: dict[str, Type["BaseDetection"]] = {}


def register(rule_id: str):
    def wrapper(cls: Type["BaseDetection"]) -> Type["BaseDetection"]:
        _REGISTRY[rule_id] = cls
        cls.rule_id = rule_id
        return cls

    return wrapper


def all_detections() -> dict[str, Type["BaseDetection"]]:
    return dict(_REGISTRY)


class BaseDetection(ABC):
    """One detection rule. Subclasses set metadata and implement analyze()."""

    rule_id: str = "TL-000"
    rule_name: str = "Base Detection"
    default_config: dict[str, Any] = {}

    def __init__(self, config: dict[str, Any] | None = None):
        self.config = {**self.default_config, **(config or {})}

    @abstractmethod
    def analyze(self, events: list[Event]) -> Iterable[Alert]:
        """Consume the sorted event stream, yield alerts."""
        raise NotImplementedError
