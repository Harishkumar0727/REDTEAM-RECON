from abc import ABC, abstractmethod
from app.ai.schemas import AiStructuredResponse


class AiProviderInterface(ABC):
    @abstractmethod
    def generate(
        self,
        *,
        intent: str,
        question: str,
        prompt_context: str,
        raw_context: dict,
        assessment_id: str,
        snapshot_id: str | None,
    ) -> AiStructuredResponse:
        raise NotImplementedError
