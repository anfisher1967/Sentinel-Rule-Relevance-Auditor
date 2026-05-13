# Sentinel Rules MCP Server

A Model Context Protocol (MCP) server that gives GitHub Copilot direct access to your Microsoft Sentinel analytic rule definitions via the Azure REST API.

## What it does

- **Lists all analytic rules** with metadata (severity, MITRE mappings, last modified date, enabled status)
- **Filters stale rules** — find rules not updated in N days
- **Retrieves full KQL queries** for any rule by name (partial match supported)
- **Generates audit reports** — formatted markdown table of rules needing review

## Prerequisites

- **Python 3.10+**
- **Azure CLI** (`az`) installed and available on PATH
- **VS Code** with GitHub Copilot Chat extension
- **Azure RBAC**: Your identity needs at least **Reader** on the Sentinel workspace

## Quick Start

### 1. Install dependencies

```bash
cd sentinel-rules-mcp
pip install -r requirements.txt
```

### 2. Authenticate to Azure

```bash
az login --tenant <your-tenant-id>
az account set --subscription <your-sentinel-subscription-id>
```

### 3. Open the workspace in VS Code

When you first use the MCP server, VS Code will prompt you for:
- **Subscription ID** — the Azure subscription containing your Sentinel workspace
- **Resource Group** — the resource group name
- **Workspace Name** — the Log Analytics workspace name

These are cached for the session. You can also set them as environment variables:

```bash
export SENTINEL_SUBSCRIPTION_ID="your-subscription-id"
export SENTINEL_RESOURCE_GROUP="your-resource-group"
export SENTINEL_WORKSPACE_NAME="your-workspace-name"
```

### 4. Start the MCP server

The server starts automatically when VS Code detects the `.vscode/mcp.json` config.  
Verify it's running: **Ctrl+Shift+P** → **"MCP: List Servers"** → look for `sentinelrules`.

### 5. Use the agent

In Copilot Chat, type:
```
@sentinel-rule-auditor list all stale rules
```

Or ask directly:
```
@sentinel-rule-auditor check the KQL for "Brute force attack against Azure Portal"
```

## Tools

| Tool | Purpose |
|------|---------|
| `list_sentinel_rules` | List rules with optional stale/severity filters |
| `get_sentinel_rule` | Get a specific rule's full KQL query by name |
| `list_stale_rules_summary` | Markdown audit table of outdated rules |
| `ping` | Health check |

## Finding your Sentinel workspace details

```bash
# List all Sentinel workspaces you have access to:
az resource list --resource-type "Microsoft.OperationalInsights/workspaces" -o table

# Or find it in the Azure Portal:
# Sentinel → Settings → Workspace Settings → Properties
```

## Troubleshooting

| Problem | Fix |
|---------|-----|
| "Azure authentication failed" | Run `az login` and ensure your account has access to the subscription |
| "API call failed (403)" | Your identity needs Reader role on the Sentinel workspace |
| "API call failed (404)" | Check subscription ID, resource group, and workspace name |
| Server not appearing in VS Code | Ctrl+Shift+P → "MCP: Restart Server" → select `sentinelrules` |
| "model unexpectedly did not return a response" | The MCP server may have crashed — check Output panel → "MCP" |

## Architecture

```
VS Code Copilot Chat
    ↓ (MCP stdio)
sentinel-rules-mcp/server.py
    ↓ (Azure REST API)
Microsoft Sentinel (alertRules endpoint)
    ↓ (AzureCliCredential)
az login session
```

## License

MIT
