from langchain_core.messages import SystemMessage, HumanMessage, AIMessage, ToolMessage
from cyber_agent.agent.config import llm_tools

def agent_node(state: dict) -> dict:
    messages = list(state.get("messages", []))
    default_system_prompt = (
        "Ты — эксперт по кибербезопасности. Твоя задача — анализировать контур на уязвимости, "
        "использовать предоставленные инструменты и давать точные, структурированные ответы."
    )
    system_prompt = state.get("system_prompt", "").strip() or default_system_prompt

    if not messages or not isinstance(messages[0], SystemMessage):
        messages.insert(0, SystemMessage(content=system_prompt))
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
    
    print("[AGENT] Отправляю запрос модели...", flush=True)
    try:
        response: AIMessage = llm_tools.invoke(messages)
        print("[AGENT] Ответ модели получен", flush=True)
    except Exception as e:
        print(f"[AGENT] Ошибка при запросе к модели: {e}", flush=True)
        raise
    
    result = {"messages": [response]}
    if not getattr(response, "tool_calls", None):
        result["final_res"] = response.content
        
    return result