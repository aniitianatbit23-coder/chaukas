"""Chaukas as an MCP server, so Claude Desktop and other assistants can call it: python -m chaukas.mcp_server"""
from mcp.server import MCPServer

from .agent import Agent, Case
from .links import check_link
from .models import link_risk

server = MCPServer("chaukas", instructions="Check suspicious messages and links for fraud. Never opens a link.")


@server.tool()
def investigate_message(text: str) -> dict:
    """Investigate a suspicious SMS, WhatsApp message, email text or call transcript."""
    r = Agent().investigate(Case(text=text))
    return {"verdict": r.verdict.label, "model_risk": round(r.verdict.risk, 3), "explanation": r.explanation,
            "evidence": [e.dict() for e in r.evidence], "next_steps": r.next_steps}


@server.tool()
def inspect_link(url: str) -> dict:
    """Judge one link from its address alone, without opening it."""
    risk = float(link_risk([url])[0])
    return {"risk": round(risk, 3), "evidence": [e.dict() for e in check_link(url, risk)]}


if __name__ == "__main__":
    server.run()
