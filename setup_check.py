"""Setup validation script for Sentinel Rules MCP Server."""
import subprocess
import sys


def check(label: str, ok: bool, fix: str = ""):
    status = "✓" if ok else "✗"
    print(f"  {status} {label}")
    if not ok and fix:
        print(f"    → Fix: {fix}")
    return ok


def main():
    print("Sentinel Rules MCP Server - Setup Check\n")
    all_ok = True

    # Python version
    v = sys.version_info
    all_ok &= check(
        f"Python {v.major}.{v.minor}.{v.micro}",
        v >= (3, 10),
        "Install Python 3.10 or newer",
    )

    # Required packages
    for pkg in ["azure.identity", "mcp.server.fastmcp", "httpx"]:
        try:
            __import__(pkg.split(".")[0])
            all_ok &= check(f"Package: {pkg}", True)
        except ImportError:
            all_ok &= check(
                f"Package: {pkg}",
                False,
                "pip install -r requirements.txt",
            )

    # Azure CLI
    try:
        result = subprocess.run(
            ["az", "account", "show", "--query", "name", "-o", "tsv"],
            capture_output=True, text=True, timeout=10,
        )
        if result.returncode == 0:
            all_ok &= check(f"Azure CLI logged in ({result.stdout.strip()})", True)
        else:
            all_ok &= check("Azure CLI logged in", False, "az login")
    except FileNotFoundError:
        all_ok &= check("Azure CLI installed", False, "Install Azure CLI: https://aka.ms/installazurecli")

    # Environment variables
    import os
    for var in ["SENTINEL_SUBSCRIPTION_ID", "SENTINEL_RESOURCE_GROUP", "SENTINEL_WORKSPACE_NAME"]:
        val = os.environ.get(var, "")
        if val:
            all_ok &= check(f"{var} = {val}", True)
        else:
            all_ok &= check(
                f"{var}",
                False,
                f"Set via environment variable or VS Code will prompt on first use",
            )

    print()
    if all_ok:
        print("All checks passed! The MCP server is ready to use.")
    else:
        print("Some checks failed. Fix the issues above, then run this script again.")

    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
