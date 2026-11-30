
from langchain_core.tools import tool


@tool
def lookup_technique(technique_id: str) -> str:
    """Tra cứu mô tả kỹ thuật ATT&CK từ dữ liệu mẫu."""

    data = {
        "T1059.001": "Thực thi PowerShell",
        "T1033": "Tìm kiếm thông tin người dùng"
    }

    return data.get(
        technique_id,
        "Chưa có dữ liệu cho kỹ thuật này"
    )


@tool
def check_logsource(name: str) -> str:
    """Kiểm tra nguồn log trong cấu hình mẫu."""

    sources = {
        "sysmon_event_1",
        "windows_security"
    }

    if name in sources:
        return "Có cấu hình mẫu"

    return "Chưa có nguồn log mẫu"
