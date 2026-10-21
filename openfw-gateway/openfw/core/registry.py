"""A tiny name -> factory registry so features self-register and the gateway can
look them up by name without importing each feature directly."""

from __future__ import annotations

from typing import Callable

from openfw.core.guard import Guard

Factory = Callable[..., Guard]


class Registry:
    def __init__(self) -> None:
        self._factories: dict[str, Factory] = {}

    def register(self, name: str, factory: Factory) -> None:
        if name in self._factories:
            raise ValueError(f"guard already registered: {name!r}")
        self._factories[name] = factory

    def create(self, name: str, **kwargs) -> Guard:
        if name not in self._factories:
            raise KeyError(f"unknown guard: {name!r}")
        return self._factories[name](**kwargs)

    def names(self) -> list[str]:
        return sorted(self._factories)


#: process-wide default registry
registry = Registry()
