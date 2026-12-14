from .defense import DEFENSE_TOOLS
from .attack import ATTACK_TOOLS

try:
    from plugins import discover_plugins
    PLUGIN_TOOLS = discover_plugins()
except Exception as e:
    print(f"[tools] Плагины не загружены: {e}")
    PLUGIN_TOOLS = []

ALL_TOOLS = DEFENSE_TOOLS + ATTACK_TOOLS + PLUGIN_TOOLS

__all__ = ["DEFENSE_TOOLS", "ATTACK_TOOLS", "PLUGIN_TOOLS", "ALL_TOOLS"]