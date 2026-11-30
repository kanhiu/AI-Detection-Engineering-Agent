
import json
import re

from pydantic import BaseModel, Field
from langchain_ollama import ChatOllama
from langchain_core.messages import SystemMessage, HumanMessage


class DetectionRequest(BaseModel):
    behavior: str = Field(min_length=1)
    technique_id: str = ""
    product: str = "windows"
    category: str = "process_creation"
    service: str = "sysmon"
    event_id: int | None = None
    target: str = "wazuh"


model = ChatOllama(
    model="qwen3.5:4b",
    base_url="http://localhost:11434",
    temperature=0,
    reasoning=False,
    format="json",
    num_predict=1024
)

MAX_ATTEMPTS = 3


SYSTEM_PROMPT = """
You are a Detection Engineering analyst.

Extract detection requirements from the user request.

Return exactly one JSON object with these fields:

{
    "behavior": "target behavior",
    "technique_id": "",
    "product": "windows",
    "category": "process_creation",
    "service": "sysmon",
    "event_id": null,
    "target": "wazuh"
}

Rules:
- Preserve the original target behavior.
- Extract the MITRE ATT&CK ID if provided.
- Do not invent technique IDs or indicators.
- Extract the Event ID if provided.
- Use null for unknown Event IDs.
- Respect explicitly requested values.
- Use lowercase for product, category,
  service and target.
- Do not return Markdown.
- Do not explain your answer.
- Return valid JSON only.
"""


def extract_request(request: str) -> dict:

    if not isinstance(request, str) or not request.strip():
        raise ValueError("Request is empty")

    last_error = ""

    for attempt in range(1, MAX_ATTEMPTS + 1):

        print(f"Lan phan tich: {attempt}")

        try:
            prompt = request

            if last_error:
                prompt += (
                    "\nPrevious extraction failed. "
                    "Return a complete valid JSON object."
                )

            messages = [
                SystemMessage(content=SYSTEM_PROMPT),
                HumanMessage(content=prompt)
            ]

            response = model.invoke(messages)

            content = response.content

            if not isinstance(content, str):
                raise ValueError(
                    "Unexpected response content type"
                )

            content = content.strip()

            if not content:
                raise ValueError(
                    "LLM returned empty content"
                )

            content = re.sub(
                r"<think>.*?</think>",
                "",
                content,
                flags=re.DOTALL
            ).strip()

            content = re.sub(
                r"^```(?:json)?\s*",
                "",
                content,
                flags=re.IGNORECASE
            )

            content = re.sub(
                r"\s*```$",
                "",
                content
            ).strip()

            data = json.loads(content)

            if not isinstance(data, dict):
                raise ValueError(
                    "JSON output must be an object"
                )

            result = DetectionRequest.model_validate(data)

            result.behavior = result.behavior.strip()

            if not result.behavior:
                raise ValueError("Behavior is empty")

            result.technique_id = (
                result.technique_id.strip().upper()
            )

            result.product = result.product.strip().lower()
            result.category = result.category.strip().lower()
            result.service = result.service.strip().lower()
            result.target = result.target.strip().lower()

            return result.model_dump()

        except Exception as error:

            last_error = str(error)

            print("Loi:", last_error)

    raise RuntimeError(
        f"Extraction failed after {MAX_ATTEMPTS} attempts: "
        f"{last_error}"
    )
