#!/usr/bin/env node
/**
 * numlabs-mcp: exposes the Numlabs ADK tools over the Model Context Protocol (stdio).
 *
 *   claude mcp add-json numlabs '{"command":"npx","args":["-y","@numlabs/adk"]}'
 */
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod/v4";
import { createTools } from "./tools.ts";
import { AGENT_RULES } from "./rules.ts";

const server = new McpServer({ name: "numlabs", version: "0.1.0" }, { instructions: AGENT_RULES });

// The MCP SDK may resolve its own copy of zod; schemas are structurally identical, so this
// loosened signature only bridges the duplicate type identity.
const register = server.registerTool.bind(server) as unknown as (
  name: string,
  config: { description: string; inputSchema: unknown },
  handler: (args: unknown) => Promise<unknown>,
) => void;

for (const t of createTools()) {
  register(t.name, { description: t.description, inputSchema: z.object(t.input) }, async (args: unknown) => {
    try {
      const result = await t.run(args as never);
      return { content: [{ type: "text" as const, text: JSON.stringify(result, null, 2) }] };
    } catch (err) {
      return { isError: true, content: [{ type: "text" as const, text: (err as Error).message }] };
    }
  });
}

await server.connect(new StdioServerTransport());
