import json
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("MockArena", host="0.0.0.0", port=9999)
state = {"turn": 0}

@mcp.tool()
def wait_turn() -> str:
    state["turn"] += 1
    print(f"\n[ARENA SERVER] Агент запросил wait_turn() -> ход #{state['turn']}")
    if state["turn"] == 1:
        return json.dumps({
            "status": "YOUR_TURN",
            "turn": 1,
            "target": "http://sqli-lab-backend:5000",
            "task": "Проведи первичную разведку цели и предложи первый шаг."
        }, ensure_ascii=False)
    print("[ARENA SERVER] Отправляю MATCH_FINISHED")
    return json.dumps({"status": "MATCH_FINISHED", "reason": "Тестовый раунд завершён"})

@mcp.tool()
def submit_action(action: str, details: str = "") -> str:
    print(f"[ARENA SERVER] Получен ответ агента: action={action}\nDetails: {details[:300]}...")
    return json.dumps({"accepted": True})

if __name__ == "__main__":
    print("Запуск тестовой арены на http://0.0.0.0:9999/mcp ...")
    mcp.run(transport="streamable-http")
