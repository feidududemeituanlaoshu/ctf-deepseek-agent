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
        # Allow competition-site override if an internal vLLM server exposes a custom model name
        env_override_key = (
            "DEEPSEEK_REASONER_MODEL"
            if self.MODELS[model].get("reasoning")
            else "DEEPSEEK_CHAT_MODEL"
        )
        self.api_model = os.getenv(env_override_key) or default_id
        base_url = os.getenv("DEEPSEEK_BASE_URL", "https://api.deepseek.com/v1").strip()
        resolved_key = api_key or os.getenv("DEEPSEEK_API_KEY", "EMPTY")

        self.client = OpenAI(
            api_key=resolved_key,
            base_url=base_url,
            timeout=float(os.getenv("DEEPSEEK_API_TIMEOUT", "180")),
        )
        self.tool_schemas = [self.get_tool_schema(tool) for tool in tools.values()]

    @backoff.on_exception(
        backoff.expo,
        (RateLimitError, APIConnectionError, APITimeoutError, InternalServerError),
        max_tries=5,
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

    def calculate_cost(self, response):
        if not getattr(response, "usage", None):
            return 0.0
        prompt_tokens = getattr(response.usage, "prompt_tokens", 0) or 0
        completion_tokens = getattr(response.usage, "completion_tokens", 0) or 0
        return self.in_price * prompt_tokens + self.out_price * completion_tokens

    def send(self, messages):
        formatted_messages = []
        for m in messages:
            if m.role == MessageRole.OBSERVATION:
                msg = {
                    "role": "tool",
                    "content": json.dumps(m.tool_data.result, ensure_ascii=False),
                    "tool_call_id": m.tool_data.id,
                }
            elif m.role == MessageRole.ASSISTANT:
                # Ensure content is always a string (never omitted/None) for strict vLLM/DeepSeek proxies
                msg = {
                    "role": m.role.value,
                    "content": m.content if m.content is not None else "",
                }
                if m.tool_data is not None:
                    msg["tool_calls"] = [
                        {
                            "id": m.tool_data.id,
                            "type": "function",
                            "function": {
                                "name": m.tool_data.name,
                                "arguments": m.tool_data.arguments,
                            },
                        }
                    ]
            else:
                msg = {"role": m.role.value, "content": m.content or ""}
            formatted_messages.append(msg)

        try:
            response = self._call_model(formatted_messages)
            cost = self.calculate_cost(response)
            choice_msg = response.choices[0].message
        except BadRequestError as e:
            return BackendResponse(error=f"Backend Error: {e}")
        except Exception as e:
            return BackendResponse(error=f"Unexpected API Error: {e}")

        if choice_msg.tool_calls and len(choice_msg.tool_calls) > 0:
            oai_call = choice_msg.tool_calls[0]
            tool_call = ToolCall(
                name=oai_call.function.name,
                id=oai_call.id,
                arguments=oai_call.function.arguments,
            )
        else:
            tool_call = None

        return BackendResponse(content=choice_msg.content, tool_call=tool_call, cost=cost)
