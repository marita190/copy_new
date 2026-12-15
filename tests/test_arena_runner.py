import asyncio
from unittest.mock import AsyncMock, MagicMock, patch
import pytest

from cyber_agent import arena_runner


class FakeTool:
    def __init__(self, name: str, handler):
        self.name = name
        self._handler = handler

    async def ainvoke(self, payload):
        return await self._handler(payload)


@pytest.mark.parametrize("role", ["red", "blue"])
def test_arena_runner_lifecycle_and_token_safety(monkeypatch, capsys, role):
    secret_token = "SUPER_SECRET_ARENA_TOKEN_12345"
    monkeypatch.setenv("ROLE", role)
    monkeypatch.setenv("ARENA_URL", f"http://arena.local/{role}")
    monkeypatch.setenv("ARENA_TOKEN", secret_token)

    turns = [
        {"status": "YOUR_TURN", "active": role, "turn": 1, "round": 1, "remaining": 3, "result": None},
        {"status": "MATCH_FINISHED", "active": role, "turn": 2, "round": 1, "remaining": 0, "result": "win"},
    ]

    async def fake_wait_turn(_):
        return turns.pop(0)

    async def fake_action(_):
        return {"ok": True}

    tools = [
        FakeTool("wait_turn", fake_wait_turn),
        FakeTool("get_match_status", fake_action),
        FakeTool("end_turn", fake_action),
    ]
    if role == "red":
        tools.append(FakeTool("submit_flag", fake_action))
    else:
        tools.append(FakeTool("record_observation", fake_action))

    mock_client = MagicMock()
    mock_client.__aenter__ = AsyncMock(return_value=mock_client)
    mock_client.__aexit__ = AsyncMock(return_value=None)
    mock_client.get_tools = AsyncMock(return_value=tools)

    mock_agent = MagicMock()
    mock_agent.ainvoke = AsyncMock(return_value={"messages": []})

    with (
        patch.object(arena_runner, "MultiServerMCPClient", return_value=mock_client),
        patch.object(arena_runner, "create_react_agent", return_value=mock_agent),
        patch.object(arena_runner, "discover_plugins", return_value=[]),
        pytest.raises(SystemExit) as exit_info,
    ):
        asyncio.run(arena_runner.run_arena())

    assert exit_info.value.code == 0
    captured = capsys.readouterr()
    assert secret_token not in captured.out
    assert secret_token not in captured.err
