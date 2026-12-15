import asyncio
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from cyber_agent import blue_arena_runner as arena_runner


class FakeTool:
    def __init__(self, name: str, handler):
        self.name = name
        self._handler = handler

    async def ainvoke(self, payload):
        return await self._handler(payload)


def test_blue_arena_runner_lifecycle_and_token_safety(monkeypatch, capsys):
    secret_token = "test-blue-arena-token"
    monkeypatch.setenv("ROLE", "blue")
    monkeypatch.setenv("ARENA_URL", "http://arena.local/blue")
    monkeypatch.setenv("ARENA_TOKEN", secret_token)

    wait_turn = AsyncMock(side_effect=[
        {
            "status": "YOUR_TURN",
            "active": "blue",
            "turn": 1,
            "round": 1,
            "remaining": 3,
            "result": None,
        },
        {
            "status": "MATCH_FINISHED",
            "active": "blue",
            "turn": 2,
            "round": 1,
            "remaining": 0,
            "result": "win",
        },
    ])
    get_status = AsyncMock(return_value={
        "active": "blue",
        "turn": 1,
        "remaining": 3,
    })
    end_turn = AsyncMock(return_value={"ok": True})
    observe = AsyncMock(return_value={"ok": True})

    mock_client = MagicMock()
    mock_client.get_tools = AsyncMock(return_value=[
        FakeTool("wait_turn", wait_turn),
        FakeTool("get_match_status", get_status),
        FakeTool("end_turn", end_turn),
        FakeTool("record_observation", observe),
    ])

    mock_agent = MagicMock()
    mock_agent.ainvoke = AsyncMock(return_value={"messages": []})

    with (
        patch.object(arena_runner, "MultiServerMCPClient", return_value=mock_client),
        patch.object(arena_runner, "build_llm", return_value=None),
        patch.object(arena_runner, "create_react_agent", return_value=mock_agent),
        pytest.raises(SystemExit) as exit_info,
    ):
        asyncio.run(arena_runner.run_arena())

    assert exit_info.value.code == 0
    assert wait_turn.await_count == 2
    mock_agent.ainvoke.assert_awaited_once()
    end_turn.assert_awaited_once_with({"turn": 1})

    captured = capsys.readouterr()
    assert secret_token not in captured.out
    assert secret_token not in captured.err


@pytest.mark.parametrize(
    ("active", "arena_turn", "remaining", "should_end"),
    [
        ("blue", 1, 1, True),
        ("blue", 1, 0, False),
        ("red", 1, 1, False),
        ("blue", 2, 1, False),
    ],
)
def test_blue_ends_only_its_current_turn(
    active, arena_turn, remaining, should_end
):
    get_status = AsyncMock(return_value={
        "active": active,
        "turn": arena_turn,
        "remaining": remaining,
    })
    end_turn = AsyncMock(return_value={"ok": True})

    tools = {
        "get_match_status": FakeTool("get_match_status", get_status),
        "end_turn": FakeTool("end_turn", end_turn),
    }

    asyncio.run(arena_runner.finish_blue_turn(tools, turn=1))

    get_status.assert_awaited_once_with({})

    if should_end:
        end_turn.assert_awaited_once_with({"turn": 1})
    else:
        end_turn.assert_not_awaited()