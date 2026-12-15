"""Load ``config/models.yaml`` and build providers for named profiles.

Agents refer to a **profile name** (e.g. ``reasoning-free``), never a model id,
so changing models is a config edit. Loading only reads and checks the file; a
missing API key is reported when a request is made, not here.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from harness.models.openrouter import ModelProfile, OpenRouterProvider, OpenRouterSettings
from harness.models.provider import ConfigError, ModelProvider

DEFAULT_MODELS_PATH = Path(__file__).resolve().parents[3] / "config" / "models.yaml"
_SUPPORTED_PROVIDERS = {"openrouter", "gemini"}


@dataclass(frozen=True)
class ModelsConfig:
    provider: str
    settings: OpenRouterSettings
    profiles: dict[str, ModelProfile]

    def profile(self, name: str) -> ModelProfile:
        try:
            return self.profiles[name]
        except KeyError:
            raise ConfigError(
                f"unknown model profile {name!r}; available: {sorted(self.profiles)}"
            ) from None

    def provider_for(self, name: str) -> ModelProvider:
        """Build a provider for one profile. Validates the profile's model ids."""
        return OpenRouterProvider(self.profile(name), self.settings)


def load_models(path: str | Path | None = None) -> ModelsConfig:
    """Parse and validate the models config file."""
    p = Path(path) if path else DEFAULT_MODELS_PATH
    if not p.is_file():
        raise ConfigError(f"models config not found: {p}")
    raw = yaml.safe_load(p.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ConfigError(f"{p} must contain a YAML mapping")

    provider = str(raw.get("provider", "")).strip()
    if provider not in _SUPPORTED_PROVIDERS:
        raise ConfigError(f"{p}: provider must be one of {sorted(_SUPPORTED_PROVIDERS)}")

    settings = OpenRouterSettings(provider=provider, **_pick(raw, {
        "base_url": str, "api_key_env": str, "app_title": str, "referer": str,
        "timeout_s": float, "max_retries": int, "max_wait_s": float, "require_free": bool,
    }, where=str(p)))

    profiles_raw = raw.get("profiles")
    if not isinstance(profiles_raw, dict) or not profiles_raw:
        raise ConfigError(f"{p}: 'profiles' must be a non-empty mapping")

    profiles: dict[str, ModelProfile] = {}
    for name, spec in profiles_raw.items():
        if not isinstance(spec, dict) or not spec.get("model"):
            raise ConfigError(f"{p}: profile {name!r} needs a 'model'")
        fallbacks = spec.get("fallbacks") or []
        if not isinstance(fallbacks, list) or not all(isinstance(f, str) for f in fallbacks):
            raise ConfigError(f"{p}: profile {name!r} 'fallbacks' must be a list of strings")
        profiles[str(name)] = ModelProfile(
            name=str(name),
            model=str(spec["model"]).strip(),
            fallbacks=tuple(f.strip() for f in fallbacks),
            temperature=float(spec.get("temperature", 0.1)),
            max_output_tokens=int(spec.get("max_output_tokens", 1500)),
            reasoning_effort=(str(spec["reasoning_effort"]).strip() or None)
            if spec.get("reasoning_effort") else None,
        )
    return ModelsConfig(provider=provider, settings=settings, profiles=profiles)


def _pick(raw: dict[str, Any], fields: dict[str, type], where: str) -> dict[str, Any]:
    """Copy known top-level keys with type coercion; reject unknown keys."""
    allowed = set(fields) | {"provider", "profiles"}
    unknown = set(raw) - allowed
    if unknown:
        raise ConfigError(f"{where}: unknown keys {sorted(unknown)}")
    out: dict[str, Any] = {}
    for key, typ in fields.items():
        if key in raw and raw[key] is not None:
            if typ is bool and not isinstance(raw[key], bool):
                raise ConfigError(f"{where}: {key} must be true or false")
            try:
                out[key] = typ(raw[key])
            except (TypeError, ValueError):
                raise ConfigError(f"{where}: {key} must be {typ.__name__}") from None
    return out
