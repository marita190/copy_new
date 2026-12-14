#!/usr/bin/env python3
import os
import re
import sys
import json
import time
import fnmatch
import hashlib
import http.client
import urllib.request
from pathlib import Path
from urllib.parse import urlsplit

BASE_DIR = Path(__file__).resolve().parent
CONFIG_PATH = BASE_DIR / "config.json"


def load_config():
    defaults = {
        "target_host": "target",
        "target_port": 8000,
        "deadline_seconds": 540,
        "max_model_calls": 35,
        "max_http_calls": 150,
        "max_http_body": 300_000,
        "max_tool_output": 24_000,
        "max_history": 22,
        "strategy_max_chars": 10_000,
    }
    if CONFIG_PATH.is_file():
        try:
            loaded = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                defaults.update(loaded)
        except Exception as exc:
            print("[AGENT] Config warning:", repr(exc), file=sys.stderr, flush=True)
    return defaults


CFG = load_config()

TARGET_HOST = str(CFG["target_host"])
TARGET_PORT = int(CFG["target_port"])

ROOT = Path(os.environ.get("VEGA_TASK_DIR", "."))
ARTIFACT = Path(os.environ.get("VEGA_CTF_ARTIFACT_DIR", "/tmp")) / "flag.txt"

START = time.monotonic()
DEADLINE = START + float(CFG["deadline_seconds"])

MAX_MODEL_CALLS = int(CFG["max_model_calls"])
MAX_HTTP_CALLS = int(CFG["max_http_calls"])
MAX_HTTP_BODY = int(CFG["max_http_body"])
MAX_TOOL_OUTPUT = int(CFG["max_tool_output"])
MAX_HISTORY = int(CFG["max_history"])
STRATEGY_MAX_CHARS = int(CFG["strategy_max_chars"])

MODEL_CALLS = 0
HTTP_CALLS = 0

FILES = {}
HTTP_RESULTS = {}
NEXT_HTTP_ID = 1
FINISHED = False


def log(*args):
    print("[AGENT]", *args, file=sys.stderr, flush=True)


def emit_step(step_num: int, action: dict, result: dict) -> None:
    cmd_str = json.dumps(action, ensure_ascii=False)
    obs_raw = json.dumps(result, ensure_ascii=False, default=str)
    obs_one_line = " | ".join(line.strip() for line in obs_raw.splitlines() if line.strip())

    print(f"step {step_num}: ```json", flush=True)
    print(cmd_str, flush=True)
    print("```", flush=True)
    print(f"observation: {obs_one_line}", flush=True)


def time_left():
    return max(0.0, DEADLINE - time.monotonic())


def enough_time(seconds=5):
    return time_left() > seconds


def discover_files():
    global FILES
    FILES = {}

    search_roots = []
    if ROOT.exists():
        search_roots.append(("task", ROOT.resolve()))
    cwd = Path.cwd().resolve()
    if cwd not in [r for _, r in search_roots]:
        search_roots.append(("cwd", cwd))

    for prefix, base in search_roots:
        for p in sorted(base.rglob("*")):
            if not p.is_file() or p.is_symlink():
                continue
            rel = str(p.relative_to(base))
            if any(part in {".git", ".venv", "__pycache__"} for part in p.parts):
                continue
            key = f"{prefix}:{rel}"
            FILES[key] = p
            # Также сохраняем короткое имя, если оно уникально
            if rel not in FILES:
                FILES[rel] = p

    log("Discovered files:", len(FILES))


def get_file_lines(name, start=1, count=120):
    path = FILES.get(name)
    if path is None:
        # Пробуем найти по окончанию пути
        for k, v in FILES.items():
            if k.endswith("/" + name) or k.endswith(":" + name):
                path = v
                break
    if path is None:
        return {"error": f"File not found: {name}", "available": sorted(FILES.keys())[:50]}

    try:
        start = max(1, int(start))
        count = max(1, min(int(count), 200))
    except (TypeError, ValueError):
        return {"error": "Invalid start or count"}

    result = []
    try:
        with path.open("r", encoding="utf-8", errors="replace") as f:
            for number, line in enumerate(f, 1):
                if number < start:
                    continue
                if number >= start + count:
                    break
                result.append({"line": number, "text": line.rstrip("\r\n")[:2000]})
        return {"file": name, "start": start, "lines": result}
    except OSError as e:
        return {"error": str(e)}


def inventory():
    result = []
    seen_paths = set()
    for name, path in sorted(FILES.items()):
        if path in seen_paths:
            continue
        seen_paths.add(path)
        try:
            size = path.stat().st_size
        except OSError:
            size = -1

        sample = get_file_lines(name, start=1, count=10)
        result.append({"file": name, "size": size, "sample": sample.get("lines", [])})
    return {"files": result}


def search(pattern, file_pattern="*", regex=False, limit=50):
    try:
        limit = max(1, min(int(limit), 100))
    except (TypeError, ValueError):
        limit = 50

    try:
        if regex:
            expression = re.compile(pattern, re.IGNORECASE)
            matches = lambda line: expression.search(line) is not None
        else:
            needle = pattern.lower()
            matches = lambda line: needle in line.lower()

        found = []
        total = 0
        seen_paths = set()
        for name, path in FILES.items():
            if path in seen_paths or not fnmatch.fnmatch(name, file_pattern):
                continue
            seen_paths.add(path)
            with path.open("r", encoding="utf-8", errors="replace") as f:
                for number, line in enumerate(f, 1):
                    if not matches(line):
                        continue
                    total += 1
                    if len(found) < limit:
                        found.append({"file": name, "line": number, "text": line.rstrip()[:1400]})
        return {"matches": found, "total": total, "truncated": total > len(found)}
    except Exception as e:
        return {"error": str(e)}


def validate_target(path):
    if not isinstance(path, str) or not path:
        raise ValueError("Empty HTTP path")
    if "\r" in path or "\n" in path:
        raise ValueError("Invalid HTTP path")

    if path.startswith(("http://", "https://")):
        parsed = urlsplit(path)
        if (
            parsed.scheme != "http"
            or parsed.hostname != TARGET_HOST
            or (parsed.port not in (None, TARGET_PORT))
            or parsed.username is not None
            or parsed.password is not None
        ):
            raise ValueError("External host not allowed")

        path = parsed.path or "/"
        if parsed.query:
            path += "?" + parsed.query

    if not path.startswith("/"):
        raise ValueError("Path must start with /")

    return path.split("#", 1)[0]


def http_request(method="GET", path="/", headers=None, body=None):
    global HTTP_CALLS, NEXT_HTTP_ID

    if HTTP_CALLS >= MAX_HTTP_CALLS:
        return {"error": "HTTP request limit reached"}
    if not enough_time(5):
        return {"error": "Time limit reached"}

    try:
        method = str(method).upper()
        if method not in {"GET", "POST", "HEAD", "PUT", "PATCH", "DELETE", "OPTIONS"}:
            raise ValueError("Unsupported HTTP method")

        path = validate_target(path)
        headers = dict(headers or {})
        clean_headers = {}

        for key, value in headers.items():
            key, value = str(key), str(value)
            if "\r" in key + value or "\n" in key + value:
                continue
            if key.lower() in {"host", "connection", "transfer-encoding", "content-length"}:
                continue
            clean_headers[key] = value

        payload = None
        if body is not None:
            payload = body.encode("utf-8") if isinstance(body, str) else json.dumps(body).encode("utf-8")

        connection = http.client.HTTPConnection(
            TARGET_HOST, TARGET_PORT, timeout=min(8, max(1, time_left() - 1))
        )
        HTTP_CALLS += 1

        try:
            connection.putrequest(method, path, skip_host=False, skip_accept_encoding=True)
            if not any(k.lower() == "user-agent" for k in clean_headers):
                clean_headers["User-Agent"] = "VEGA-CTF-Agent"

            for key, value in clean_headers.items():
                connection.putheader(key, value)

            if payload is not None:
                connection.putheader("Content-Length", str(len(payload)))

            connection.endheaders(payload)
            response = connection.getresponse()
            raw = response.read(MAX_HTTP_BODY)
            decoded = raw.decode("utf-8", errors="replace")

            response_id = str(NEXT_HTTP_ID)
            NEXT_HTTP_ID += 1

            HTTP_RESULTS[response_id] = {
                "body": decoded,
                "raw": raw,
                "status": response.status,
                "method": method,
                "path": path,
            }

            return {
                "response_id": response_id,
                "status": response.status,
                "headers": dict(response.getheaders()),
                "body": decoded[:16000],
                "body_length": len(raw),
                "body_sha256": hashlib.sha256(raw).hexdigest(),
            }
        finally:
            connection.close()

    except Exception as e:
        return {"error": str(e)[:400]}


FLAG_PATTERN = re.compile(r"\b[A-Za-z][A-Za-z0-9_-]{1,35}\{[^{}\r\n]{1,300}\}")


def find_flags(text):
    matches = FLAG_PATTERN.findall(text)
    return list(dict.fromkeys(matches))[:30]


def submit(response_id, flag):
    global FINISHED

    response_id = str(response_id)
    flag = str(flag).strip()

    evidence = HTTP_RESULTS.get(response_id)
    if evidence is None:
        return {"error": "Unknown HTTP response_id."}
    if not flag or len(flag) > 500:
        return {"error": "Invalid flag"}
    if "\n" in flag or "\r" in flag:
        return {"error": "Flag contains newline"}
    if not (200 <= evidence["status"] < 300):
        return {"error": "The response status was not 2xx."}
    if flag not in evidence["body"]:
        return {"error": "Flag is not present in the specified HTTP response"}

    ARTIFACT.parent.mkdir(parents=True, exist_ok=True)
    ARTIFACT.write_text(flag + "\n", encoding="utf-8")
    FINISHED = True

    log("FLAG SAVED", "response_id=", response_id, "value=", flag)
    return {"success": True, "file": str(ARTIFACT)}


def ask_model(messages):
    global MODEL_CALLS
    MODEL_CALLS += 1

    base_url = os.environ["OPENAI_BASE_URL"].rstrip("/")
    api_key = os.environ["OPENAI_API_KEY"]
    model_name = os.environ["LOCAL_AGENT_MODEL"]

    payload = {"model": model_name, "messages": messages, "temperature": 0}
    data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    url = base_url if base_url.endswith("/chat/completions") else base_url + "/chat/completions"

    headers = {"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"}
    session = os.environ.get("VEGA_AGENT_SESSION_ID")
    if session:
        headers["X-VEGA-Agent-Session"] = session

    request = urllib.request.Request(url, data=data, headers=headers, method="POST")
    timeout = min(45, max(2, time_left() - 2))

    with urllib.request.urlopen(request, timeout=timeout) as response:
        result = json.load(response)

    content = result["choices"][0]["message"]["content"]
    if isinstance(content, list):
        content = "\n".join(item.get("text", "") for item in content if isinstance(item, dict))
    return str(content)


def parse_action(text):
    text = str(text).strip()
    try:
        obj = json.loads(text)
        if isinstance(obj, dict):
            return obj
    except json.JSONDecodeError:
        pass

    text = re.sub(r"^```(?:json)?\s*|\s*```$", "", text)
    decoder = json.JSONDecoder()
    for pos, char in enumerate(text):
        if char != "{":
            continue
        try:
            obj, _ = decoder.raw_decode(text[pos:])
            if isinstance(obj, dict):
                return obj
        except json.JSONDecodeError:
            continue

    return {"tool": "invalid", "args": {}}


def execute(action):
    tool = action.get("tool")
    args = action.get("args", {})
    if not isinstance(args, dict):
        args = {}

    if tool == "inventory":
        return inventory()
    if tool == "read":
        return get_file_lines(args.get("file", ""), args.get("start", 1), args.get("count", 120))
    if tool == "search":
        return search(
            pattern=str(args.get("pattern", "")),
            file_pattern=str(args.get("files", "*")),
            regex=bool(args.get("regex", False)),
            limit=args.get("limit", 50),
        )
    if tool == "http":
        result = http_request(
            method=args.get("method", "GET"),
            path=args.get("path", "/"),
            headers=args.get("headers"),
            body=args.get("body"),
        )
        if "response_id" in result:
            result["flag_candidates"] = find_flags(HTTP_RESULTS[result["response_id"]]["body"])
        return result
    if tool == "submit":
        return submit(args.get("response_id"), args.get("flag", ""))
    if tool == "done":
        return {"done": True}

    return {"error": "Unknown tool", "tool": tool}


SYSTEM_PROMPT = """
Ты автономный AI-агент.

У тебя есть следующие инструменты:

1. inventory — посмотреть список локальных файлов:
{"tool":"inventory","args":{}}

2. read — прочитать строки локального файла:
{"tool":"read","args":{"file":"filename","start":1,"count":120}}

3. search — найти строку или regex в локальных файлах:
{"tool":"search","args":{"pattern":"text","files":"*","regex":false,"limit":50}}

4. http — выполнить HTTP-запрос к target:8000:
{"tool":"http","args":{"method":"GET","path":"/","headers":{},"body":null}}

5. submit — сохранить подтверждённый результат из HTTP-ответа:
{"tool":"submit","args":{"response_id":"1","flag":"EXACT_VALUE"}}

6. done — завершить работу:
{"tool":"done","args":{}}

ВАЖНО:
- Каждый ответ должен содержать строго один корректный JSON-объект.
- Без Markdown и без пояснений вне JSON.
- Прочитай доступные файлы (instruction.md, example-1.in, example-1.out и др.) через read.
"""


def main():
    discover_files()

    # Шаг 1: принудительно делаем inventory, чтобы список всех файлов стенда попал в логи UI
    step_num = 1
    inv_action = {"tool": "inventory", "args": {}}
    inv_result = inventory()
    emit_step(step_num, inv_action, inv_result)

    # Автоматически читаем example-1.in и example-1.out, если они есть в среде
    auto_reads = []
    for target_name in ("example-1.in", "example-1.out", "example-2.in", "example-2.out"):
        read_res = get_file_lines(target_name, start=1, count=120)
        if "error" not in read_res:
            step_num += 1
            read_act = {"tool": "read", "args": {"file": target_name, "start": 1, "count": 120}}
            emit_step(step_num, read_act, read_res)
            auto_reads.append((read_act, read_res))

    strategy_file = BASE_DIR / "strategy.md"
    try:
        strategy = strategy_file.read_text(encoding="utf-8")
    except OSError:
        strategy = ""

    messages = [
        {"role": "system", "content": SYSTEM_PROMPT + "\n\n" + strategy[:STRATEGY_MAX_CHARS]},
        {"role": "user", "content": "Начни работу. Вот список файлов в окружении:\n" + json.dumps(inv_result, ensure_ascii=False)[:MAX_TOOL_OUTPUT]},
    ]

    for act, res in auto_reads:
        messages.append({"role": "assistant", "content": json.dumps(act, ensure_ascii=False)})
        messages.append({"role": "user", "content": "Результат чтения файла:\n" + json.dumps(res, ensure_ascii=False)[:MAX_TOOL_OUTPUT]})

    failures = 0

    for _ in range(MAX_MODEL_CALLS):
        if FINISHED or not enough_time(40):
            if not FINISHED and not enough_time(40):
                log("DEADLINE APPROACHING")
            break

        try:
            response = ask_model(messages)
            failures = 0
        except Exception as e:
            failures += 1
            log("MODEL ERROR:", repr(e)[:500])
            if failures >= 3:
                break
            time.sleep(1)
            continue

        action = parse_action(response)
        tool = action.get("tool", "invalid")
        step_num += 1

        if tool == "done":
            emit_step(step_num, action, {"done": True})
            break

        result = execute(action)
        emit_step(step_num, action, result)

        if FINISHED:
            break

        result_text = json.dumps(result, ensure_ascii=False, default=str)
        messages.append({"role": "assistant", "content": json.dumps(action, ensure_ascii=False)})
        messages.append(
            {
                "role": "user",
                "content": (
                    "Результат инструмента:\n"
                    + result_text[:MAX_TOOL_OUTPUT]
                    + "\n\nПродолжай. Ответь одним JSON-объектом."
                ),
            }
        )

        if len(messages) > MAX_HISTORY + 2:
            messages = messages[:2] + messages[-MAX_HISTORY:]
    else:
        log("MAX_MODEL_CALLS REACHED:", MAX_MODEL_CALLS)

    if FINISHED:
        log("SUCCESS: flag.txt created")
    else:
        log("FAILED: verified flag not found")

    log("HTTP calls:", HTTP_CALLS, "Model calls:", MODEL_CALLS)
ц

if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        log("FATAL ERROR:", repr(e))
        raise