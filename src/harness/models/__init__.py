"""Model providers for the harness. Agents depend only on ``ModelProvider``."""

from harness.models.config import ModelsConfig, load_models
from harness.models.openrouter import ModelProfile, OpenRouterProvider, OpenRouterSettings
from harness.models.provider import (
    AuthError,
    ChatMessage,
    ChatResult,
    ConfigError,
    ModelProvider,
    ModelUnavailable,
    ProviderError,
    RateLimited,
    ToolCall,
    ToolSpec,
    Usage,
)

__all__ = [
    "AuthError",
    "ChatMessage",
    "ChatResult",
    "ConfigError",
    "ModelProfile",
    "ModelProvider",
    "ModelUnavailable",
    "ModelsConfig",
    "OpenRouterProvider",
    "OpenRouterSettings",
    "ProviderError",
    "RateLimited",
    "ToolCall",
    "ToolSpec",
    "Usage",
    "load_models",
]
