import re
from langchain_core.messages import SystemMessage, HumanMessage
from cyber_agent.agent.config import llm, load_prompts
from cyber_agent.agent.state import AgentState

def critic_node(state: AgentState) -> dict:
    """
    Узел графа, который проверяет сформированный отчёт на полноту и качество.
    Если отчёт плохой, увеличивает счётчик ревизий и возвращает замечания агенту.
    """
    prompts = load_prompts()
    critic_prompt = prompts.get("critic", "Оцени полноту и качество отчета.")
    messages = state["messages"]

    task = state.get("goal") or next(
        (m.content for m in messages if isinstance(m, HumanMessage)),
        "Задача не указана",
    )


    report = state.get("final_res", "")
    request = [
        SystemMessage(content=critic_prompt),
        HumanMessage(
            content=f"Задача:\n{task}\n\nОтчёт:\n{report}"
        ),
    ]

    # Получаем ответ критика
    response = llm.invoke(request)
    feedback = str(response.content)

    # Считаем токены, потраченные критиком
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

    token_update = {
        "input_tokens": state.get("input_tokens", 0) + input_used,
        "output_tokens": state.get("output_tokens", 0) + output_used,
        "total_tokens": state.get("total_tokens", 0) + total_used,
    }

    print(
        f"[TOKENS][CRITIC] Запрос: {input_used}, "
        f"ответ: {output_used}, "
        f"всего за запуск: {token_update['total_tokens']}",
        flush=True,
    )

    verdict = re.search(
        r"^Verdict:\s*(SUCCESS|NEEDS_IMPROVE)\s*$",
        feedback,
        re.MULTILINE | re.IGNORECASE,
    )
    success = (
        verdict is not None
        and verdict.group(1).upper() == "SUCCESS"
    )
    if success:
        return token_update

    return {
        **token_update,
        "messages": [
            HumanMessage(content=(
                f"Критик нашёл проблемы:\n{feedback}\n"
                "Исправь итоговый отчёт без новых неподтверждённых фактов."
            ))
        ],
        "revision_count": state.get("revision_count", 0) + 1,
    }
