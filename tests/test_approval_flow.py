from typing import TypedDict
from langgraph.graph import StateGraph, START, END
from langgraph.types import interrupt, Command
from langgraph.checkpoint.memory import InMemorySaver

class ApprovalState(TypedDict):
    action: str
    result: str

def ask_approval(state: ApprovalState):
    decision = interrupt({
        "message": "Xác nhận hành động trước khi thực hiện",
        "action": state["action"]
    })
    if decision is True:
        return {"result": "Đã phê duyệt"}
    return {"result": "Đã từ chối"}

builder = StateGraph(ApprovalState)
builder.add_node("approval", ask_approval)
builder.add_edge(START, "approval")
builder.add_edge("approval", END)
graph = builder.compile(checkpointer=InMemorySaver())

config = {"configurable": {"thread_id": "approval-demo-01"}}
first = graph.invoke(
    {"action": "Triển khai quy tắc Wazuh", "result": ""},
    config=config
)
print("Trạng thái khi tạm dừng:", first.get("__interrupt__"))
assert first.get("__interrupt__"), "Agent chưa tạm dừng"

finished = graph.invoke(Command(resume=False), config=config)
print("Kết quả:", finished["result"])
assert finished["result"] == "Đã từ chối"