"""Optional MCP v2 *protocol* adapter, not a transparent MCP proxy.
Install separately: pip install "mcp>=2,<3"
Configure a local MCP Host with command "python", args ["mcp_server.py"].
No real network access or actual sensitive records.
"""
import json
from engine import detect_injection,detect_sensitive
from scenarios import run
from security.config import PolicyConfigError, load_policy_config
try:
    from mcp.server.mcpserver import MCPServer
except ImportError as exc:
    raise SystemExit('Requires official SDK v2: python -m pip install "mcp>=2,<3"') from exc
mcp=MCPServer("TraceShield-MCP Research Demo",version="0.1.0",
              instructions="All operations are offline and use synthetic fixtures.")

@mcp.tool()
def simulate_attack_case(scenario_id:str="toxic_flow",protected:bool=True)->str:
    """Run a deterministic offline, synthetic MCP risk demonstration."""
    try:
        result=run(scenario_id,protected)
    except ValueError:
        return json.dumps({"error":"Unknown scenario id"})
    return json.dumps({"scenario":result["scenario"]["name"],"outcome":result["outcome"],
                       "steps":result["steps"],"synthetic":True},ensure_ascii=False)

@mcp.tool()
def inspect_untrusted_content(text:str)->str:
    """Apply the local heuristic scanner to tool output. No API calls."""
    hits=detect_injection(text)
    sensitive=detect_sensitive(text)
    return json.dumps({"action":"DENY" if hits else "REDACT" if sensitive else "ALLOW",
                       "injection_rules":hits,"sensitive_rules":sensitive,
                       "caveat":"Heuristic demo; not an LLM safety guarantee."},ensure_ascii=False)

@mcp.tool()
def get_policy_summary()->str:
    """Read the active TraceShield policy config (from TRACESHIELD_POLICY_CONFIG or security/policy_config.json). Read-only, advisory; no secrets."""
    try:
        c=load_policy_config()
    except PolicyConfigError as exc:
        return json.dumps({"ok":False,"error":str(exc)},ensure_ascii=False)
    return json.dumps({"ok":True,"version":c.version,"workflow_id":c.workflow_id,
                       "principal":c.principal,"purposes":c.purposes,
                       "allowed_tools":c.allowed_tools,"approved_domains":c.approved_domains,
                       "tools":c.tools,
                       "field_policy":{"report_fields":c.report_fields,
                                       "sensitive_fields":c.sensitive_fields,
                                       "min_group":c.min_group},
                       "caveat":"Read-only config summary; this MCP adapter does not intercept other MCP tools."},ensure_ascii=False)

if __name__=="__main__":
    mcp.run(transport="stdio")
