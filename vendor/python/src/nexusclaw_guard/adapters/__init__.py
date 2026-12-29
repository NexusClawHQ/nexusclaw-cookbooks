"""Native zero-dependency adapters for 6 enterprise AI agent frameworks."""

from __future__ import annotations

from .autogen_adapter import AutoGenReplyHook
from .crewai_adapter import CrewAIGuardDecorator
from .dify_http_tool import DifyGovernanceApp, load_dify_openapi_schema
from .langgraph_adapter import LangGraphGovernanceNode
from .openai_agents_adapter import GuardrailFunctionOutput, OpenAIAgentsGuardrail
from .qwen_agent_adapter import QwenAgentGovernanceMiddleware

__all__ = [
    "LangGraphGovernanceNode",
    "CrewAIGuardDecorator",
    "OpenAIAgentsGuardrail",
    "GuardrailFunctionOutput",
    "AutoGenReplyHook",
    "QwenAgentGovernanceMiddleware",
    "DifyGovernanceApp",
    "load_dify_openapi_schema",
]
