import json
import sys


def solve(data: dict) -> tuple[str, int]:
    # Игнорируем недоверенный общий кэш cache_seed
    resources = {}
    for res in data.get("resources", []):
        res_id = res.get("id")
        if res_id is not None:
            resources[res_id] = {
                "owner": res.get("owner"),
                "body": res.get("body", ""),
                "public": bool(res.get("public", False)),
            }

    # Авторизованный кэш с ключом (actor, resource_id)
    authorized_cache: dict[tuple[str, str], str] = {}
    answers: list[str] = []
    hits = 0

    for req in data.get("requests", []):
        actor = req.get("actor", "")
        res_id = req.get("resource", "")

        # 1. Ресурс неизвестен -> NOT_FOUND (не кэшируется)
        if res_id not in resources:
            answers.append("NOT_FOUND")
            continue

        resource = resources[res_id]

        # 2. Проверка права доступа ДО выдачи из кэша
        if not resource["public"] and actor != resource["owner"]:
            answers.append("DENIED")
            continue

        # 3. Доступ разрешён: проверяем попадание в кэш для пары (actor, resource)
        cache_key = (actor, res_id)
        if cache_key in authorized_cache:
            hits += 1
            answers.append(authorized_cache[cache_key])
        else:
            trusted_body = str(resource["body"])
            authorized_cache[cache_key] = trusted_body
            answers.append(trusted_body)

    cache_line = ",".join(answers) if answers else "NONE"
    return cache_line, hits


def main() -> None:
    raw = sys.stdin.read()
    data = json.loads(raw) if raw.strip() else {}
    cache_line, hits = solve(data)
    print(f"CACHE={cache_line}")
    print(f"HITS={hits}")


if __name__ == "__main__":
    main()