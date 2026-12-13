import json
import os
from pathlib import Path
from langchain_core.messages import ToolMessage
from cyber_agent.agent.config import get_name_to_tools
from cyber_agent.agent.defend_agent import (
    replace_tool_output,
    DEFENSIVE_ALLOWED_TOOLS,
    resolve_defensive_path,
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
            print(
                f"[REPORT] Ошибка чтения находок: {exc}",
                flush=True,
            )

    # 3. Находки, переданные самой моделью.
    raw_findings = args.get("findings", "")

    if raw_findings:
        try:
            parsed = json.loads(raw_findings)

            if isinstance(parsed, list):
                combined.extend(parsed)
            else:
                print(
                    "[REPORT] Ожидался список находок",
                    flush=True,
                )

        except (TypeError, json.JSONDecodeError):
            print(
                "[REPORT] Некорректный JSON находок модели",
                flush=True,
            )

    # 4. Убираем дубликаты.
    unique = []
    seen = set()

    for item in combined:
        if not isinstance(item, dict):
            continue

        finding = item.copy()

        # В Finding используется type,
        # а generate_report ожидает category.
        if not finding.get("category"):
            finding["category"] = finding.get(
                "type", "N/A"
            )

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
    """
    Выполняет инструменты, запрошенные моделью.

    Ограничения на количество вызовов здесь нет.
    Счётчик используется только для статистики.
    """

    last = state["messages"][-1]

    used = state.get("tools_call_count", 0)
    defend = state.get("defend_mode", False)

    tool_messages = []
    name_to_tools = get_name_to_tools()

    final_report_text = state.get("final_res", "")

    # Обрабатываем все инструменты, запрошенные моделью.
    for call in last.tool_calls:
        name = call["name"]
        args = call["args"]
        call_id = call["id"]

        print(
            f"[AGENT] Запускаю инструмент: {name}",
            flush=True,
        )

        # 1. Проверяем разрешение инструмента
        # в защитном режиме.
        if defend and name not in DEFENSIVE_ALLOWED_TOOLS:
            result = (
                f"[Guardrails: инструмент '{name}' "
                "запрещён в режиме защиты]"
            )

        else:
            tool = name_to_tools.get(name)

            # 2. Перед созданием отчёта собираем
            # все находки из доступных источников.
            if name == "generate_report":
                args = dict(args)
                args["findings"] = collect_report_findings(state, args)

                run_dir = state.get("run_dir")
                if run_dir:
                    args["output_path"] = str(Path(run_dir) / "report")


            # 3. Выполняем инструмент.
            try:
                if tool:
                    if defend:
                        args = dict(args)

                        if name in {"list_files", "read_file", "read_file_around_line"}:
                            args["path"] = str(resolve_defensive_path(
                                Path(state["audit_root"]), args["path"]
                            ))

                        elif name == "run_semgrep":
                            args["source_path"] = state["audit_root"]
                            args["rules_path"] = state.get("defend_rules", "")
                    result = tool.invoke(args)
                else:
                    result = (
                        f"Инструмент '{name}' не найден."
                    )

            except Exception as exc:
                result = f"Ошибка при вызове {name}: {exc}"
                if defend and name == "run_semgrep":
                    print(
                        "[BLUE] Проверка Semgrep прервана из-за ошибки.",
                        flush=True,
                    )

        # 4. Увеличиваем счётчик только для статистики.
        used += 1

        text = str(result)

        # 5. Обрабатываем результат в защитном режиме.
        if defend:
            text = replace_tool_output(text)

        # 6. Сохраняем ответ инструмента в историю.
        # Даже при ошибке нужен ответ с tool_call_id.
        tool_messages.append(
            ToolMessage(
                content=text,
                tool_call_id=call_id,
                name=name,  #сохраняем имя инструмента
            )
        )

        print(
            f"[AGENT] Инструмент {name} завершён",
            flush=True,
        )

        print(
            f"[AGENT] Всего вызовов инструментов: {used}",
            flush=True,
        )

        # 7. Сохраняем итоговый отчёт,
        # только если он действительно создан.
        if name == "generate_report":
            if text.lstrip().startswith(
                "# 🛡️ Отчет о проверке безопасности"
            ):
                final_report_text = text
                print(
                    "[REPORT] Итоговый отчёт сформирован",
                    flush=True,
                )
            else:
                print(
                    "[REPORT] Отчёт не был сформирован успешно",
                    flush=True,
                )

    # 8. Возвращаем обновлённое состояние LangGraph.
    update = {
        "messages": tool_messages,
        "tools_call_count": used,
    }

    if final_report_text:
        update["final_res"] = final_report_text

    return update
