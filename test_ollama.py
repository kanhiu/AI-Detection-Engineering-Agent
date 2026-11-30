
from langchain_ollama import ChatOllama

model = ChatOllama(
    model="qwen3.5:4b",
    base_url="http://localhost:11434",
    temperature=0
)

try:
    response = model.invoke(
        "Hãy giải thích ngắn gọn vai trò của Detection Rule trong SOC."
    )

    print("Ket noi Ollama thanh cong")
    print(response.content)

except Exception as e:
    print("Loi ket noi Ollama:", e)
