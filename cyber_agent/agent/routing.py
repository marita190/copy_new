from langchain_core.messages import HumanMessage, AIMessage, ToolMessage
from cyber_agent.agent.config import MAX_REVISIONS

def should_revise(state) -> str:
    if state.get("revision_count", 0) >= MAX_REVISIONS:
        return "end"
    
    last = state["messages"][-1]
    # Проверяем, есть ли указание на проблемы от критика
    if isinstance(last, HumanMessage) and "Критик нашёл проблемы" in last.content:
        return "revise"
    return "end"

def should_condition(state) -> str:
    last_message = state["messages"][-1]
    # Проверяем, является ли последнее сообщение AIMessage и есть ли в нем вызовы инструментов
    if isinstance(last_message, AIMessage) and getattr(last_message, "tool_calls", None):
        return "tools"
    return "end"


def route_after_tools(state) -> str:
    """
    После инструментов:
    - если отчёт успешно создан, передаём его критику;
    - иначе продолжаем анализ находок.
    """
    messages = state["messages"]
    tool_results = {}

    #ищем результаты последнего набора вызовов инструментов.
    for msg in reversed(messages):
        if isinstance(msg, ToolMessage):
            tool_results[msg.tool_call_id] = str(msg.content)

        elif isinstance(msg, AIMessage):
            for call in msg.tool_calls or []:
                if call["name"] != "generate_report":
                    continue

                result = tool_results.get(call["id"], "")

                #проверяем, что инструмент вернул настоящий отчёт, а не ошибку или сообщение об исчерпанном лимите
                if result.lstrip().startswith(
                    "# 🛡️ Отчет о проверке безопасности"
                ):
                    return "critic"

            break

    return "finding"
