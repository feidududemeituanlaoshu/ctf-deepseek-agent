from .deepseek_backend import DeepSeekBackend
from .openai_backend import OpenAIBackend
from .openrouter_backend import OpenRouterBackend
from .backend import Role

BACKENDS = [DeepSeekBackend, OpenAIBackend, OpenRouterBackend]

try:
    from .anthropic_backend import AnthropicBackend
    BACKENDS.append(AnthropicBackend)
except ImportError:
    pass

try:
    from .together_backend import TogetherBackend
    BACKENDS.append(TogetherBackend)
except ImportError:
    pass

try:
    from .gemini_backend import GeminiBackend
    BACKENDS.append(GeminiBackend)
except ImportError:
    pass

MODELS = {m: b for b in BACKENDS for m in b.MODELS}
