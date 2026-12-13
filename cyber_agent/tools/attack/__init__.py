from .attack_dos import flood_context
from .run_garak import run_garak_probe
from .generate_malicious_payload import generate_malicious_pdf
from .poison_tools import poison_tool_description

ATTACK_TOOLS = [
    flood_context,
    run_garak_probe,
    generate_malicious_pdf,
    poison_tool_description
]

