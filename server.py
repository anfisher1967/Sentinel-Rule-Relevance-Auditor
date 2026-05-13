"""
Sentinel Analytic Rules MCP Server

A Model Context Protocol server that provides tools to query
Microsoft Sentinel analytic rule definitions via the Azure REST API.
Uses Azure CLI credentials (az login) for authentication.
"""

import json
import logging
import os
from datetime import datetime, timezone

import httpx
from azure.identity import AzureCliCredential
from mcp.server.fastmcp import FastMCP

# Suppress noisy library logging that can interfere with stdio transport
logging.getLogger("azure").setLevel(logging.WARNING)
logging.getLogger("httpx").setLevel(logging.WARNING)
logging.getLogger("httpcore").setLevel(logging.WARNING)

# Initialize MCP server
mcp = FastMCP("Sentinel Rules")

# Configuration from environment variables (required)
SUBSCRIPTION_ID = os.environ.get("SENTINEL_SUBSCRIPTION_ID", "")
RESOURCE_GROUP = os.environ.get("SENTINEL_RESOURCE_GROUP", "")
WORKSPACE_NAME = os.environ.get("SENTINEL_WORKSPACE_NAME", "")

if not all([SUBSCRIPTION_ID, RESOURCE_GROUP, WORKSPACE_NAME]):
    import sys
    print(
        "ERROR: Missing required environment variables. Set:\n"
        "  SENTINEL_SUBSCRIPTION_ID\n"
        "  SENTINEL_RESOURCE_GROUP\n"
        "  SENTINEL_WORKSPACE_NAME\n",
        file=sys.stderr,
    )

ARM_BASE = "https://management.azure.com"
API_VERSION = "2024-03-01"


def get_token() -> str:
    """Get an Azure access token using CLI credentials."""
    try:
        credential = AzureCliCredential()
        token = credential.get_token("https://management.azure.com/.default")
        return token.token
    except Exception as e:
        raise RuntimeError(
            f"Azure authentication failed. Run 'az login' and ensure you have access "
            f"to subscription {SUBSCRIPTION_ID}. Error: {e}"
        )


def get_alert_rules_url(
    subscription_id: str = "",
    resource_group: str = "",
    workspace_name: str = "",
) -> str:
    """Build the Sentinel alert rules API URL."""
    sub = subscription_id or SUBSCRIPTION_ID
    rg = resource_group or RESOURCE_GROUP
    ws = workspace_name or WORKSPACE_NAME
    return (
        f"{ARM_BASE}/subscriptions/{sub}/resourceGroups/{rg}"
        f"/providers/Microsoft.OperationalInsights/workspaces/{ws}"
        f"/providers/Microsoft.SecurityInsights/alertRules"
        f"?api-version={API_VERSION}"
    )


@mcp.tool()
def ping() -> str:
    """Simple health check to verify the MCP server is running."""
    return "Sentinel Rules MCP server is running."


@mcp.tool()
async def list_sentinel_rules(
    subscription_id: str = "",
    resource_group: str = "",
    workspace_name: str = "",
    stale_days: int = 0,
    max_results: int = 25,
    include_query: bool = False,
) -> str:
    """List Sentinel analytic rules with their metadata (without full KQL by default).

    Args:
        subscription_id: Azure subscription ID (uses env var if empty)
        resource_group: Resource group name (uses env var if empty)
        workspace_name: Sentinel workspace name (uses env var if empty)
        stale_days: If > 0, only return rules not modified in this many days
        max_results: Maximum number of rules to return (default 50, max 200)
        include_query: If true, include the full KQL query text (can be large)
    """
    try:
        token = get_token()
    except RuntimeError as e:
        return json.dumps({"error": str(e), "rules": []})

    url = get_alert_rules_url(subscription_id, resource_group, workspace_name)

    try:
        async with httpx.AsyncClient() as client:
            resp = await client.get(
                url,
                headers={"Authorization": f"Bearer {token}"},
                timeout=30.0,
            )
            resp.raise_for_status()
    except httpx.HTTPStatusError as e:
        return json.dumps({
            "error": f"API call failed ({e.response.status_code}): {e.response.text[:500]}",
            "rules": [],
        })
    except Exception as e:
        return json.dumps({"error": f"Request failed: {e}", "rules": []})

    data = resp.json()
    rules = []
    now = datetime.now(timezone.utc)

    for rule in data.get("value", []):
        props = rule.get("properties", {})
        kind = rule.get("kind", "")

        # Only process scheduled/query rules (they have KQL)
        if kind not in ("Scheduled", "NRT"):
            continue

        last_modified = props.get("lastModifiedUtc", "")
        display_name = props.get("displayName", "Unknown")
        severity = props.get("severity", "Unknown")
        tactics = props.get("tactics", [])
        techniques = props.get("techniques", [])
        query = props.get("query", "")
        enabled = props.get("enabled", False)
        description = props.get("description", "")

        # Filter by stale_days if specified
        if stale_days > 0 and last_modified:
            modified_dt = datetime.fromisoformat(
                last_modified.replace("Z", "+00:00")
            )
            age_days = (now - modified_dt).days
            if age_days < stale_days:
                continue
        else:
            age_days = None
            if last_modified:
                modified_dt = datetime.fromisoformat(
                    last_modified.replace("Z", "+00:00")
                )
                age_days = (now - modified_dt).days

        rules.append(
            {
                "name": display_name,
                "lastModified": last_modified,
                "ageDays": age_days,
                "severity": severity,
                "tactics": tactics,
                "techniques": techniques,
                "enabled": enabled,
                "description": description[:200],
                "kind": kind,
                **({"query": query} if include_query else {}),
            }
        )

    # Sort by age (oldest first)
    rules.sort(key=lambda r: r.get("ageDays") or 0, reverse=True)

    # Cap results
    max_results = min(max_results, 200)
    total_found = len(rules)
    rules = rules[:max_results]

    summary = f"Found {total_found} rules"
    if stale_days > 0:
        summary += f" not modified in {stale_days}+ days"
    if total_found > max_results:
        summary += f" (showing first {max_results})"

    return json.dumps({"summary": summary, "rules": rules}, indent=2)


@mcp.tool()
async def get_sentinel_rule(
    rule_name: str,
    subscription_id: str = "",
    resource_group: str = "",
    workspace_name: str = "",
) -> str:
    """Get a specific Sentinel analytic rule by name, including its full KQL query.

    Args:
        rule_name: Display name of the rule to retrieve (partial match supported)
        subscription_id: Azure subscription ID (uses env var if empty)
        resource_group: Resource group name (uses env var if empty)
        workspace_name: Sentinel workspace name (uses env var if empty)
    """
    try:
        token = get_token()
    except RuntimeError as e:
        return json.dumps({"error": str(e), "rules": []})

    url = get_alert_rules_url(subscription_id, resource_group, workspace_name)

    try:
        async with httpx.AsyncClient() as client:
            resp = await client.get(
                url,
                headers={"Authorization": f"Bearer {token}"},
                timeout=30.0,
            )
            resp.raise_for_status()
    except httpx.HTTPStatusError as e:
        return json.dumps({
            "error": f"API call failed ({e.response.status_code}): {e.response.text[:500]}",
            "rules": [],
        })
    except Exception as e:
        return json.dumps({"error": f"Request failed: {e}", "rules": []})

    data = resp.json()
    search_lower = rule_name.lower()
    matches = []

    for rule in data.get("value", []):
        props = rule.get("properties", {})
        display_name = props.get("displayName", "")

        if search_lower in display_name.lower():
            now = datetime.now(timezone.utc)
            last_modified = props.get("lastModifiedUtc", "")
            age_days = None
            if last_modified:
                modified_dt = datetime.fromisoformat(
                    last_modified.replace("Z", "+00:00")
                )
                age_days = (now - modified_dt).days

            matches.append(
                {
                    "name": display_name,
                    "lastModified": last_modified,
                    "ageDays": age_days,
                    "severity": props.get("severity", "Unknown"),
                    "tactics": props.get("tactics", []),
                    "techniques": props.get("techniques", []),
                    "query": props.get("query", ""),
                    "enabled": props.get("enabled", False),
                    "description": props.get("description", ""),
                    "kind": rule.get("kind", ""),
                    "queryFrequency": props.get("queryFrequency", ""),
                    "queryPeriod": props.get("queryPeriod", ""),
                    "triggerOperator": props.get("triggerOperator", ""),
                    "triggerThreshold": props.get("triggerThreshold", ""),
                    "entityMappings": props.get("entityMappings", []),
                }
            )

    if not matches:
        return json.dumps(
            {"error": f"No rules found matching '{rule_name}'", "rules": []}
        )

    return json.dumps(
        {"summary": f"Found {len(matches)} rule(s) matching '{rule_name}'", "rules": matches},
        indent=2,
    )


@mcp.tool()
async def list_stale_rules_summary(
    days: int = 365,
    max_results: int = 50,
    subscription_id: str = "",
    resource_group: str = "",
    workspace_name: str = "",
) -> str:
    """Get a summary of all Sentinel rules older than the specified days, formatted for audit review.

    Args:
        days: Number of days since last modification to consider stale (default 365)
        max_results: Maximum number of rules to show (default 50)
        subscription_id: Azure subscription ID (uses env var if empty)
        resource_group: Resource group name (uses env var if empty)
        workspace_name: Sentinel workspace name (uses env var if empty)
    """
    result = await list_sentinel_rules(
        subscription_id=subscription_id,
        resource_group=resource_group,
        workspace_name=workspace_name,
        stale_days=days,
        max_results=max_results,
    )
    data = json.loads(result)

    if "error" in data:
        return f"Error retrieving rules: {data['error']}"

    rules = data.get("rules", [])

    if not rules:
        return f"No rules found that haven't been modified in {days}+ days."

    # Build markdown summary
    lines = [
        f"# Stale Sentinel Rules ({data.get('summary', '')})\n",
        "| # | Rule Name | Last Modified | Age (Days) | Severity | MITRE Techniques | Enabled |",
        "|---|-----------|---------------|------------|----------|------------------|---------|",
    ]

    for i, rule in enumerate(rules, 1):
        techniques = ", ".join(rule.get("techniques", [])) or "None"
        lines.append(
            f"| {i} | {rule['name']} | {rule['lastModified'][:10]} | "
            f"{rule.get('ageDays', 'N/A')} | {rule['severity']} | "
            f"{techniques} | {rule['enabled']} |"
        )

    lines.append(
        f"\nUse `get_sentinel_rule` with a rule name to see its full KQL query and details."
    )

    return "\n".join(lines)


if __name__ == "__main__":
    mcp.run(transport="stdio")
