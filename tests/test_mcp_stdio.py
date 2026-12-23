import asyncio
import json
import sys

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from src.agents.mcp_client import (
    build_server_environment,
)


async def main():

    server_params = StdioServerParameters(
        command=sys.executable,
        args=["-m", "src.agents.mcp_server"],
        env=build_server_environment(
            "legacy",
            None,
        ),
    )

    async with stdio_client(server_params) as (read, write):

        async with ClientSession(read, write) as session:

            await session.initialize()

            tools = await session.list_tools()

            tool_names = [
                tool.name
                for tool in tools.tools
            ]

            assert tool_names == [
                "lookup_login_activity_mcp"
            ]

            print(
                "PASS: MCP server exposes exactly "
                "one approved tool"
            )

            result = await session.call_tool(
                "lookup_login_activity_mcp",
                {"source_ip": "198.51.100.50"},
            )

            assert not result.isError
            assert result.content

            data = json.loads(
                result.content[0].text
            )

            assert data["source_ip"] == "198.51.100.50"

            assert data["event_count"] == len(
                data["matching_events"]
            )

            assert data["event_count"] == 5

            assert "tenant_id" not in data
            assert "account_id" not in data

            print(
                "PASS: MCP stdio investigation completed"
            )

            print(
                "Matching events:",
                data["event_count"],
            )


def test_direct_mcp_stdio_integration():

    asyncio.run(main())


if __name__ == "__main__":

    asyncio.run(main())