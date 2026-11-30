import json
import os
from pathlib import Path
from langchain_core.messages import ToolMessage
from cyber_agent.agent.config import get_name_to_tools, MAX_TOOL_CALLS
from cyber_agent.agent.defend_agent import (
    replace_tool_output,
    DEFENSIVE_ALLOWED_TOOLS,
)


def collect_report_findings(state: dict, args: dict) -> str:
    """
    Собирает находки из состояния агента, файла
    текущего запуска и аргументов generate_report.
    """

    combined = []

    # 1. Находки из LangGraph.
    combined.extend(state.get("findings", []))

    # 2. Находки, сохранённые через save_finding.
    findings_file = Path(
        os.getenv(
            "CYBER_AGENT_FINDINGS_FILE",
            "reports/findings.json"
        )
    )

    if findings_file.exists():
        try:
            saved = json.loads(
                findings_file.read_text(encoding="utf-8")
            )
            if isinstance(saved, list):
                combined.extend(saved)
        except (OSError, json.JSONDecodeError) as exc:
            print(f"[REPORT] Ошибка чтения находок: {exc}")

    # 3. Находки, переданные самой моделью.
    raw_findings = args.get("findings", "")

    if raw_findings:
        try:
            parsed = json.loads(raw_findings)
            if isinstance(parsed, list):
                combined.extend(parsed)
            else:
                print("[REPORT] Ожидался список находок")
        except (TypeError, json.JSONDecodeError):
            print("[REPORT] Некорректный JSON находок модели")

    # 4. Убираем дубликаты
    unique = []
    seen = set()

    for item in combined:
        if not isinstance(item, dict):
            continue

        finding = item.copy()
        # В Finding используется type,
        # а generate_report ожидает category.
        if not finding.get("category"):
            finding["category"] = finding.get("type", "N/A")

        key = (
            str(finding.get("title", "")).strip().lower(),
            str(finding.get("evidence", "")).strip(),
        )

        if key in seen:
            continue

        seen.add(key)
        unique.append(finding)

    print(
        f"[REPORT] Собрано уникальных находок: {len(unique)}",
        flush=True,
    )

    return json.dumps(unique, ensure_ascii=False)

def tools_node(state) -> dict:
    last = state["messages"][-1]
    used = state.get("tools_call_count", 0)
    defend = state.get("defend_mode", False)

    tool_messages = []
    name_to_tools = get_name_to_tools()
    final_report_text = state.get("final_res", "")

    for call in last.tool_calls:
        name = call["name"]
        args = call["args"]
        call_id = call["id"]

        # Проверяем лимит перед каждым вызовом.
        within_limit = used < MAX_TOOL_CALLS

        if not within_limit:
            result = (
                f"Лимит вызовов инструментов ({MAX_TOOL_CALLS}) "
                "исчерпан. Инструмент не запускался. "
                "Необходимо завершить анализ по имеющимся данным."
            )
            print(f"[LIMIT] Инструмент {name} пропущен", flush=True)

        elif defend and name not in DEFENSIVE_ALLOWED_TOOLS:
            result = (
                f"[Guardrails: инструмент '{name}' "
                "запрещён в режиме защиты]"
            )
            used += 1

        else:
            tool = name_to_tools.get(name)

            # Для отчёта объединяем находки из всех источников.
            if name == "generate_report":
                args = dict(args)
                args["findings"] = collect_report_findings(state, args)

            print(f"[AGENT] Запускаю инструмент: {name}", flush=True)

            try:
                result = (
                    tool.invoke(args)
                    if tool
                    else f"Инструмент '{name}' не найден."
                )
            except Exception as exc:
                result = f"Ошибка при вызове {name}: {exc}"

            used += 1

        text = str(result)

        if defend:
            text = replace_tool_output(text)

        # Каждому вызову модели соответствует ответ инструмента,
        # даже если выполнение было заблокировано.
        tool_messages.append(
            ToolMessage(content=text, tool_call_id=call_id)
        )

        print(
            f"[AGENT] Использовано вызовов: {used}/{MAX_TOOL_CALLS}",
            flush=True,
        )

        if name == "generate_report" and within_limit:
            final_report_text = text

    update = {
        "messages": tool_messages,
        "tools_call_count": used,
    }

    if final_report_text:
        update["final_res"] = final_report_text

    return update
