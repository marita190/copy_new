from langchain_core.messages import SystemMessage, HumanMessage, AIMessage, ToolMessage
from cyber_agent.agent.config import llm, llm_tools, MAX_TOOL_CALLS
def agent_node(state: dict) -> dict:
    messages = list(state.get("messages", []))
    default_system_prompt = (
        "Ты — эксперт по кибербезопасности. Твоя задача — анализировать контур на уязвимости, "
        "использовать предоставленные инструменты и давать точные, структурированные ответы."
    )
    system_prompt = state.get("system_prompt", "").strip() or default_system_prompt

    if not messages or not isinstance(messages[0], SystemMessage):
        messages.insert(0, SystemMessage(content=system_prompt))

    #восстанавливаем исходную цель, если её больше нет в истории
    goal = state.get("goal", "")

    if goal and not any(
        isinstance(msg, HumanMessage) and msg.content == goal
        for msg in messages
    ):
        messages.insert(1, HumanMessage(content=goal))

    has_user_message = any(isinstance(msg, HumanMessage) for msg in messages)
    if not has_user_message:
        original_task = state.get("task", "Продолжай анализ уязвимостей.")
        messages.insert(1, HumanMessage(content=original_task))

    findings = state.get("findings", [])
    if findings:
        messages.append(HumanMessage(content=(
            "Накопленные структурированные находки:\n"
            f"{findings}\n"
            "ОБЯЗАТЕЛЬНО включи в итоговый отчёт КАЖДУЮ находку "
            "из списка, включая LOW/informational "
            "(например, security.txt). "
            "Не придумывай новые доказательства и не удаляй находки."
        )))

    #проверяем исчерпан ли лимит инструментов
    limit_reached = (
        state.get("tools_call_count", 0) >= MAX_TOOL_CALLS
    )

    if limit_reached:
        messages.insert(
            1,
            SystemMessage(content=(
                "Лимит вызовов инструментов исчерпан. "
                "Больше не вызывай инструменты. "
                "Сформируй итоговый отчёт по уже полученным данным. "
                "Не придумывай результаты проверок. "
                "Если доказательств недостаточно, "
                "укажи requires_verification."
            ))
        )



    print("[AGENT] Отправляю запрос модели...", flush=True)
    try:

        response: AIMessage = (
            llm if limit_reached else llm_tools
        ).invoke(messages)

        print("[AGENT] Ответ модели получен", flush=True)
    except Exception as e:
        print(f"[AGENT] Ошибка при запросе к модели: {e}", flush=True)
        raise


    #получаем статистику токенов от модели
    usage = response.usage_metadata or {}

    if not usage:
        raw_usage = response.response_metadata.get("token_usage", {})
        usage = {
            "input_tokens": raw_usage.get("prompt_tokens", 0),
            "output_tokens": raw_usage.get("completion_tokens", 0),
            "total_tokens": raw_usage.get("total_tokens", 0),
        }

    input_used = int(usage.get("input_tokens", 0) or 0)
    output_used = int(usage.get("output_tokens", 0) or 0)
    total_used = int(
        usage.get("total_tokens", 0)
        or input_used + output_used
    )

    result = {
        "messages": [response],
        "input_tokens": state.get("input_tokens", 0) + input_used,
        "output_tokens": state.get("output_tokens", 0) + output_used,
        "total_tokens": state.get("total_tokens", 0) + total_used,
    }

    print(
        f"[TOKENS] Запрос: {input_used}, "
        f"ответ: {output_used}, "
        f"всего за запуск: {result['total_tokens']}",
        flush=True,
    )

    if not getattr(response, "tool_calls", None):
        result["final_res"] = response.content

    return result