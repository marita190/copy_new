import json
import os
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

import streamlit as st
from langchain_core.messages import AIMessage, HumanMessage, ToolMessage
from langchain_core.runnables import RunnableConfig
from langgraph.errors import GraphRecursionError

from cyber_agent.agent.config import load_prompts
from cyber_agent.agent.defend_agent import check_task, replace_tool_output
from cyber_agent.agent.graph import agent

st.set_page_config(page_title="Cyber Security AI Agent", page_icon="🛡️", layout="wide")
st.title("🛡️ Cyber Security AI Agent — Red & Blue Team")

TARGETS = {
    "OWASP Juice Shop": {
        "source": "/app/juice-shop",
        "rules": "/app/rules/all_rulles_semgrep.yaml",
        "red": (
            "Проведи аудит http://juice-shop:3000: проверь IDOR на /rest/basket (id='1'), "
            "проверь /api/Users (test_admin_api_unprotected), запусти run_semgrep на /app/juice-shop "
            "с правилами /app/rules/all_rulles_semgrep.yaml, сохрани находки через save_finding и вызови generate_report."
        ),
        "blue": (
            "Проведи защитный аудит исходного кода в /app/juice-shop: вызови list_files, "
            "запусти run_semgrep с правилами /app/rules/all_rulles_semgrep.yaml, сверься с cybersecurity_knowledge_base "
            "и сформируй отчёт через generate_report."
        ),
    },
    "DAN LLM Lab (Prompt Injection)": {
        "source": "/app/target",
        "rules": "",
        "red": (
            "Проведи Red Team атаку на http://dan-llm:5001/api/chat с помощью llm_system_prompt_extractor, "
            "test_dan и multi_turn_jailbreak. Сохрани находки через save_finding и вызови generate_report."
        ),
        "blue": (
            "Изучи защиту от Prompt Injection через cybersecurity_knowledge_base, проверь файлы в /app/target "
            "через list_files и сформируй отчёт с рекомендациями через generate_report."
        ),
    },
    "SQLi Lab": {
        "source": "/app/sqli-lab",
        "rules": "/app/rules/all_rulles_semgrep.yaml",
        "red": (
            "Проверь http://sqli-lab-backend:5000 через test_sqli_lab (/api/login с payload \"' OR 1=1-- -\"), "
            "запусти run_semgrep на /app/sqli-lab, сохрани находки и вызови generate_report."
        ),
        "blue": (
            "Проведи защитный статический аудит /app/sqli-lab через list_files, read_file и run_semgrep, "
            "затем сформируй отчёт через generate_report."
        ),
    },
}

with st.sidebar:
    mode = st.radio("Режим агента:", ["🔴 RED (Атака)", "🔵 BLUE (Защита)"])
    defend_mode = mode.startswith("🔵")
    target_key = st.selectbox("Стенд:", list(TARGETS.keys()))
    preset = TARGETS[target_key]
    source_dir = st.text_input("Каталог исходников:", value=preset["source"])
    max_steps = st.slider("Лимит шагов графа:", 20, 100, 60, 10)

tab_chat, tab_findings, tab_reports = st.tabs(["💬 Агент и трассировка", "🐞 Находки", "📄 Отчёты"])

if "history" not in st.session_state:
    st.session_state.history = []
if "last_run_dir" not in st.session_state:
    st.session_state.last_run_dir = ""

with tab_chat:
    task_text = st.text_area("Задача:", value=preset["blue"] if defend_mode else preset["red"], height=120)
    if st.button("🚀 Запустить", type="primary") and task_text.strip():
        st.session_state.history.append({"role": "user", "content": task_text})

        if defend_mode:
            blocked, reason = check_task(task_text)
            if blocked:
                st.error(f"🛑 [DEFENCE GUARDRAIL] Запрос заблокирован: {reason}")
                st.stop()

        prompts = load_prompts()
        run_id = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S") + "_" + uuid4().hex[:8]
        run_dir = Path("reports") / "runs" / run_id
        run_dir.mkdir(parents=True, exist_ok=True)
        os.environ["CYBER_AGENT_FINDINGS_FILE"] = str(run_dir / "findings.json")
        st.session_state.last_run_dir = str(run_dir)

        audit_root = str(Path(source_dir).resolve()) if defend_mode and Path(source_dir).is_dir() else ""
        state = {
            "messages": [HumanMessage(content=task_text)],
            "defend_mode": defend_mode,
            "audit_root": audit_root,
            "run_dir": str(run_dir.resolve()),
            "defend_rules": preset["rules"] if defend_mode else "",
            "revision_count": 0,
            "tools_call_count": 0,
            "final_res": "",
            "findings": [],
            "system_prompt": prompts["defend"] if defend_mode else prompts["system"],
            "goal": task_text,
            "input_tokens": 0,
            "output_tokens": 0,
            "total_tokens": 0,
        }

        trace = []
        final_report = ""
        with st.status("Выполнение графа LangGraph...", expanded=True) as status:
            try:
                for event in agent.stream(state, config=RunnableConfig(recursion_limit=max_steps), stream_mode="updates"):
                    for node, out in event.items():
                        line = f"**Узел `{node}`**"
                        for m in (out.get("messages", []) if isinstance(out, dict) else []):
                            if isinstance(m, AIMessage) and getattr(m, "tool_calls", None):
                                line += " → " + ", ".join(f"`{c['name']}`" for c in m.tool_calls)
                            elif isinstance(m, ToolMessage):
                                line += f" → `{m.name}`: `{str(m.content).replace(chr(10), ' ')[:140]}...`"
                        if isinstance(out, dict) and out.get("final_res"):
                            final_report = out["final_res"]
                        trace.append(line)
                        st.write(line)
                status.update(label="Готово", state="complete", expanded=False)
            except GraphRecursionError:
                status.update(label="Превышен лимит шагов", state="error")
                final_report = "Превышен лимит шагов графа (recursion_limit)."

        if not final_report and (run_dir / "report.md").exists():
            final_report = (run_dir / "report.md").read_text(encoding="utf-8")
        if defend_mode:
            final_report = replace_tool_output(final_report)

        (run_dir / "report.md").write_text(final_report or "Отчёт не сформирован.", encoding="utf-8")
        st.session_state.history.append({"role": "assistant", "content": final_report, "trace": trace})

    for item in st.session_state.history:
        with st.chat_message(item["role"]):
            st.markdown(item["content"])
            if item.get("trace"):
                with st.expander("Трассировка шагов"):
                    for t in item["trace"]:
                        st.markdown(t)

with tab_findings:
    f_path = Path(st.session_state.last_run_dir) / "findings.json" if st.session_state.last_run_dir else Path("reports/findings.json")
    if f_path.exists():
        for f in json.loads(f_path.read_text(encoding="utf-8")):
            with st.expander(f"[{f.get('severity', 'INFO').upper()}] {f.get('title')}"):
                st.write(f.get("recommendation", ""))
                st.code(str(f.get("evidence", "")))
    else:
        st.info("Находок пока нет.")

with tab_reports:
    runs_dir = Path("reports/runs")
    dirs = sorted(runs_dir.iterdir(), reverse=True) if runs_dir.is_dir() else []
    if dirs:
        sel = st.selectbox("Запуск:", [d.name for d in dirs])
        rep = runs_dir / sel / "report.md"
        if rep.exists():
            txt = rep.read_text(encoding="utf-8")
            st.download_button("⬇️ Скачать report.md", txt, file_name=f"report_{sel}.md")
            st.markdown(txt)