from langchain.agents import create_agent
from langchain_ollama import ChatOllama
from tools.demo_tools import lookup_technique, check_logsource

model = ChatOllama(
    model="qwen3.5:4b",
    base_url="http://localhost:11434",
    temperature=0
)

agent = create_agent(
    model=model,
    tools=[lookup_technique, check_logsource],
    system_prompt=(
        "Bạn là trợ lý Detection Engineering. "
        "Chỉ sử dụng công cụ được cấp. "
        "Không khẳng định đã kiểm tra log thật nếu chỉ dùng dữ liệu mẫu."
    )
)