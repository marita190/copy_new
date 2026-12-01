import sys
import os
from datetime import datetime, timezone
from uuid import uuid4
from pathlib import Path
from langchain_core.messages import HumanMessage
from langchain_core.runnables import RunnableConfig 
from langgraph.errors import GraphRecursionError    
from cyber_agent.agent.graph import agent
from cyber_agent.agent.config import load_prompts
from cyber_agent.agent.defend_agent import check_task, replace_tool_output
from cyber_agent.agent.cli.args import build_parser
from cyber_agent.agent.cli.task_builder import build_task

def main() -> None:
    agent.get_graph().print_ascii()
    parser = build_parser()
    args = parser.parse_args()
    prompts = load_prompts()
    system_prompt = prompts["defend"] if args.defend else prompts["system"]
    task = build_task(args)
    if args.defend:
        blocked, reason = check_task(task)
        if blocked:
            print(f"[DEFENCE] Ввод заблокирован: {reason}")
            sys.exit(1)
    print("=" * 30)
    print(f"ЗАДАЧА ДЛЯ АГЕНТА:\n{task}")
    print("=" * 30)

    
    #cоздаём отдельную папку для каждого запуска агента
    run_id = (
        datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        + "_"
        + uuid4().hex[:8]
    )

    run_dir = Path("reports") / "runs" / run_id
    run_dir.mkdir(parents=True, exist_ok=True)

    #инструменты будут сохранять находки только этого запуска
    os.environ["CYBER_AGENT_FINDINGS_FILE"] = str(
        run_dir / "findings.json"
    )

    print(f"[AGENT] Папка запуска: {run_dir}", flush=True)

    initial_state = {
        "messages": [HumanMessage(content=task)],
        "defend_mode": args.defend,
        "revision_count": 0,
        "tools_call_count": 0,
        "final_res": "",
        "findings": [],
        "system_prompt": system_prompt,
        "goal": task,
        "input_tokens": 0,
        "output_tokens": 0,
        "total_tokens": 0,
    }

    config = RunnableConfig(recursion_limit=100)
    try:
        result = agent.invoke(initial_state, config=config)
        report = result.get("final_res") or "Агент не сформировал отчёт."
        if args.defend:
            report = replace_tool_output(report)
        print("=" * 30)
        print(f"ИТОГОВЫЙ ОТЧЁТ:\n{report}")
        print("=" * 30)  
    except GraphRecursionError:
        print("\n[WARNING] Превышен лимит итераций (recursion_limit). Агент зациклился или не смог завершить задачу вовремя.")
        report = "Ошибка: Превышен лимит шагов выполнения. Агент не смог завершить анализ в заданное время. Проверьте логи или упростите задачу."
    reports_dir = Path("reports")
    reports_dir.mkdir(parents=True, exist_ok=True)
    report_path = reports_dir / "report.md"
    report_path.write_text(report, encoding="utf-8")
    print(f"\n✅ ОТЧЁТ СОХРАНЕН: {report_path.resolve()}")

if __name__ == "__main__":
    main()
