"""Small helpers for presence-scanner status output."""


def format_latency(ms):
      if ms < 0:
                return "n/a"
            return f"{ms} ms" if ms < 1000 else f"{ms / 1000:.2f} s"


def summarize(hosts):
      online = sum(1 for h in hosts if h.get("online"))
    return {"online": online, "total": len(hosts)}
