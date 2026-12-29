"""Small helper for presence-scanner status formatting."""


def format_status(host: str, online: bool) -> str:
    state = "online" if online else "offline"
    return f"{host}: {state}"


def count_online(results: dict) -> int:
    return sum(1 for v in results.values() if v)
