import json
import os
import backoff
from openai import (
    OpenAI,
    RateLimitError,
    APIConnectionError,
    APITimeoutError,
    InternalServerError,
    BadRequestError,
)

from ..conversation import MessageRole
from ..tools import ToolCall
from .backend import Backend, BackendResponse
from .openai_backend import OpenAIBackend


class DeepSeekBackend(OpenAIBackend):
    """OpenAI-compatible backend tailored for official & internal vLLM/OneAPI DeepSeek endpoints."""

    NAME = "deepseek"
    PREFIX = "deepseek/"
    MODELS = {
        "deepseek-flash": {
            "max_context": 1000000,
            "cost_per_input_token": 0.27e-06,
            "cost_per_output_token": 1.10e-06,
            "reasoning": True,
        },
        "deepseek-v4-pro": {
            "max_context": 1000000,
            "cost_per_input_token": 0.55e-06,
            "cost_per_output_token": 2.19e-06,
            "reasoning": True,
        },
        "deepseek-chat": {
            "max_context": 128000,
            "cost_per_input_token": 0.27e-06,
            "cost_per_output_token": 1.10e-06,
            "reasoning": False,
        },
        "deepseek-reasoner": {
            "max_context": 128000,
            "cost_per_input_token": 0.55e-06,
            "cost_per_output_token": 2.19e-06,
            "reasoning": True,
        },
        "deepseek/deepseek-flash": {
            "max_context": 1000000,
            "cost_per_input_token": 0.27e-06,
            "cost_per_output_token": 1.10e-06,
            "reasoning": True,
        },
        "deepseek/deepseek-v4-pro": {
            "max_context": 1000000,
            "cost_per_input_token": 0.55e-06,
            "cost_per_output_token": 2.19e-06,
            "reasoning": True,
        },
        "deepseek/deepseek-chat": {
            "max_context": 128000,
            "cost_per_input_token": 0.27e-06,
            "cost_per_output_token": 1.10e-06,
            "reasoning": False,
        },
        "deepseek/deepseek-reasoner": {
            "max_context": 128000,
            "cost_per_input_token": 0.55e-06,
            "cost_per_output_token": 2.19e-06,
            "reasoning": True,
        },
    }

    def __init__(self, role, model, tools, api_key, config):
        Backend.__init__(self, role, model, tools, config)
        default_id = model[len(self.PREFIX):] if model.startswith(self.PREFIX) else model
        # Allow competition/hosted gateway override via DEEPSEEK_* or standard OPENAI_* env vars
        # Never let a flash/chat OPENAI_MODEL accidentally downgrade an explicit deepseek-v4-pro instance
        if default_id == "deepseek-v4-pro":
            self.api_model = os.getenv("DEEPSEEK_PRO_MODEL") or default_id
        else:
            env_override_key = (
                "DEEPSEEK_REASONER_MODEL"
                if self.MODELS[model].get("reasoning")
                else "DEEPSEEK_CHAT_MODEL"
            )
            self.api_model = (
                os.getenv(env_override_key)
                or os.getenv("OPENAI_MODEL")
                or os.getenv("MODEL_NAME")
                or default_id
            )
        base_url = (
            os.getenv("DEEPSEEK_BASE_URL")
            or os.getenv("OPENAI_BASE_URL")
            or (
                "http://api.deepseek.com.tsecbench.gw/v1"
                if os.getenv("NAIWA_HOSTED_GW", "").strip() == "1"
                else "https://api.deepseek.com/v1"
            )
        ).strip()
        # In TSecBench hosted sandbox, auto-convert https://<host>/... -> http://<host>.tsecbench.gw/...
        if os.getenv("NAIWA_HOSTED_GW", "").strip() == "1" and ".tsecbench.gw" not in base_url:
            from urllib.parse import urlparse, urlunparse
            parsed = urlparse(base_url)
            if parsed.hostname and not parsed.hostname.endswith(".tsecbench.gw"):
                new_host = f"{parsed.hostname}.tsecbench.gw"
                netloc = f"{new_host}:{parsed.port}" if parsed.port else new_host
                base_url = urlunparse(("http", netloc, parsed.path, parsed.params, parsed.query, parsed.fragment))
        resolved_key = (
            api_key
            or os.getenv("DEEPSEEK_API_KEY")
            or os.getenv("OPENAI_API_KEY")
            or os.getenv("LLM_API_KEY")
            or os.getenv("API_KEY")
            or "EMPTY"
        )

        self.client = OpenAI(
            api_key=resolved_key,
            base_url=base_url,
            timeout=float(os.getenv("DEEPSEEK_API_TIMEOUT", "180")),
        )
        # Deterministic tool schema ordering guarantees byte-identical prefix for KV Cache hits
        self.tool_schemas = [
            self.get_tool_schema(tool)
            for tool in sorted(tools.values(), key=lambda t: t.NAME)
        ]
        self._reasoning_cache = {}
        self._escalated = False
        self._metrics = {
            "api_calls": 0,
            "api_errors": 0,
            "prompt_tokens": 0,
            "completion_tokens": 0,
            "cache_hit_tokens": 0,
            "multi_tool_turns": 0,
        }

    def get_metrics(self) -> dict:
        m = dict(self._metrics)
        pt = m["prompt_tokens"]
        m["cache_hit_rate"] = round(m["cache_hit_tokens"] / pt, 4) if pt > 0 else 0.0
        m["model"] = self.model
        m["api_model"] = self.api_model
        m["escalated"] = self._escalated
        return m

    def escalate_to(self, target_model: str) -> bool:
        """Dynamically switch to a stronger DeepSeek model mid-challenge (e.g., deepseek-v4-pro)."""
        if not target_model or target_model.lower() in ("none", "off") or self._escalated:
            return False
        if target_model not in self.MODELS:
            # Support custom gateway model IDs by inheriting deepseek-v4-pro capabilities
            self.MODELS[target_model] = dict(self.MODELS["deepseek-v4-pro"])
        if self.model == target_model:
            return False
        self.model = target_model
        default_target = (
            target_model[len(self.PREFIX):] if target_model.startswith(self.PREFIX) else target_model
        )
        self.api_model = (
            os.getenv("DEEPSEEK_PRO_MODEL") or default_target
            if default_target == "deepseek-v4-pro"
            else default_target
        )
        self.in_price = self.MODELS[target_model]["cost_per_input_token"]
        self.out_price = self.MODELS[target_model]["cost_per_output_token"]
        self._escalated = True
        return True

    @backoff.on_exception(
        backoff.expo,
        (RateLimitError, APIConnectionError, APITimeoutError, InternalServerError),
        max_tries=3,
        max_time=30,
    )
    def _call_model(self, messages):
        cfg = self.MODELS[self.model]
        is_reasoning = cfg.get("reasoning", False)
        kwargs = dict(
            model=self.api_model,
            messages=messages,
            tools=self.tool_schemas,
            tool_choice="auto",
            max_tokens=self.get_param(self.role, "max_tokens"),
        )
        # DeepSeek-R1 ignores or rejects sampling params on several deployments; only send for V3/chat
        if not is_reasoning:
            temp = self.get_param(self.role, "temperature")
            top_p = self.get_param(self.role, "top_p")
            if temp is not None:
                kwargs["temperature"] = temp
            if top_p is not None:
                kwargs["top_p"] = top_p
        return self.client.chat.completions.create(**kwargs)

    def extract_usage(self, response) -> tuple[int, int, int]:
        usage = getattr(response, "usage", None)
        if not usage:
            return 0, 0, 0
        prompt_tokens = int(getattr(usage, "prompt_tokens", 0) or 0)
        completion_tokens = int(getattr(usage, "completion_tokens", 0) or 0)
        cache_hit = getattr(usage, "prompt_cache_hit_tokens", None)
        if cache_hit is None:
            details = getattr(usage, "prompt_tokens_details", None)
            cache_hit = getattr(details, "cached_tokens", 0) if details else 0
        cache_hit = min(int(cache_hit or 0), prompt_tokens)
        return prompt_tokens, completion_tokens, cache_hit

    def calculate_cost(self, response):
        prompt_tokens, completion_tokens, cache_hit = self.extract_usage(response)
        if prompt_tokens == 0 and completion_tokens == 0:
            return 0.0
        cache_miss = max(0, prompt_tokens - cache_hit)
        input_cost = self.in_price * cache_miss + (self.in_price * 0.1) * cache_hit
        return input_cost + self.out_price * completion_tokens

    def format_messages(self, messages) -> list[dict]:
        """Deterministically serialize conversation messages for KV Cache prefix stability."""
        is_reasoning = self.MODELS[self.model].get("reasoning", False)
        send_reasoning = is_reasoning and (os.getenv("NAIWA_SEND_REASONING", "1").strip() != "0")
        formatted_messages = []
        for m in messages:
            if m.role == MessageRole.OBSERVATION:
                msg = {
                    "role": "tool",
                    "content": json.dumps(m.tool_data.result, ensure_ascii=False, sort_keys=True),
                    "tool_call_id": m.tool_data.id,
                }
            elif m.role == MessageRole.ASSISTANT:
                msg = {
                    "role": m.role.value,
                    "content": m.content if m.content is not None else "",
                }
                if m.tool_data is not None:
                    tc_list = m.tool_data if isinstance(m.tool_data, list) else [m.tool_data]
                    first_id = tc_list[0].id if tc_list else None
                    if send_reasoning or (first_id and first_id in self._reasoning_cache):
                        msg["reasoning_content"] = self._reasoning_cache.get(first_id, "")
                    msg["tool_calls"] = [
                        {
                            "id": tc.id,
                            "type": "function",
                            "function": {
                                "name": tc.name,
                                "arguments": tc.arguments,
                            },
                        }
                        for tc in tc_list
                    ]
                elif send_reasoning:
                    msg["reasoning_content"] = ""
            else:
                msg = {"role": m.role.value, "content": m.content or ""}
            formatted_messages.append(msg)
        return formatted_messages

    def send(self, messages):
        formatted_messages = self.format_messages(messages)
        self._metrics["api_calls"] += 1

        try:
            response = self._call_model(formatted_messages)
            prompt_tokens, completion_tokens, cache_hit = self.extract_usage(response)
            self._metrics["prompt_tokens"] += prompt_tokens
            self._metrics["completion_tokens"] += completion_tokens
            self._metrics["cache_hit_tokens"] += cache_hit
            cost = self.calculate_cost(response)
            choice_msg = response.choices[0].message
        except BadRequestError as e:
            self._metrics["api_errors"] += 1
            return BackendResponse(error=f"Backend Error: {e}")
        except Exception as e:
            self._metrics["api_errors"] += 1
            return BackendResponse(error=f"Unexpected API Error: {e}")

        reasoning_text = getattr(choice_msg, "reasoning_content", None) or ""
        parsed_tool_calls: list[ToolCall] = []
        if choice_msg.tool_calls and len(choice_msg.tool_calls) > 0:
            if len(choice_msg.tool_calls) > 1:
                self._metrics["multi_tool_turns"] += 1
            first_id = choice_msg.tool_calls[0].id
            if reasoning_text and first_id:
                self._reasoning_cache[first_id] = reasoning_text
                # Cap cache size to prevent unbounded memory growth on long runs
                if len(self._reasoning_cache) > 128:
                    oldest_key = next(iter(self._reasoning_cache))
                    self._reasoning_cache.pop(oldest_key, None)
            for oai_call in choice_msg.tool_calls:
                parsed_tool_calls.append(
                    ToolCall(
                        name=oai_call.function.name,
                        id=oai_call.id,
                        arguments=oai_call.function.arguments,
                    )
                )

        first_call = parsed_tool_calls[0] if parsed_tool_calls else None
        display_content = choice_msg.content
        if not display_content and reasoning_text and first_call is not None:
            display_content = f"[R1 Thought] {reasoning_text[:500]}..." if len(reasoning_text) > 500 else f"[R1 Thought] {reasoning_text}"

        return BackendResponse(
            content=display_content,
            tool_call=first_call,
            tool_calls=parsed_tool_calls or None,
            cost=cost,
            prompt_tokens=prompt_tokens,
            completion_tokens=completion_tokens,
            cache_hit_tokens=cache_hit,
        )
