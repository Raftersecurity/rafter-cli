/**
 * Real stdio transport tests for the MCP server.
 *
 * These tests spawn `node dist/index.js mcp serve` as a child process and
 * communicate with it via stdin/stdout using the MCP SDK's StdioClientTransport.
 * No mocking — the full server stack runs end-to-end over real pipes.
 */

import { describe, it, expect, beforeAll, afterAll, beforeEach, afterEach } from "vitest";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import * as fs from "fs";
import * as path from "path";
import * as os from "os";

// ── Helpers ──────────────────────────────────────────────────────────────────

const NODE_ENTRY = path.resolve(import.meta.dirname, "../dist/index.js");

function createStdioTransport(): StdioClientTransport {
  return new StdioClientTransport({
    command: "node",
    args: [NODE_ENTRY, "mcp", "serve"],
    stderr: "pipe",
  });
}

async function createConnectedClient(): Promise<{ client: Client; transport: StdioClientTransport }> {
  const transport = createStdioTransport();
  const client = new Client({ name: "stdio-test-client", version: "1.0.0" });
  await client.connect(transport);
  return { client, transport };
}

// ── Tests ────────────────────────────────────────────────────────────────────

describe("MCP Server — real stdio transport: tool listing", () => {
  let client: Client;
  let transport: StdioClientTransport;

  beforeAll(async () => {
    ({ client, transport } = await createConnectedClient());
  });

  afterAll(async () => {
    await client.close();
  });

  it("should register exactly 13 tools over stdio", async () => {
    const { tools } = await client.listTools();
    expect(tools).toHaveLength(13);
  });

  it("tool names match expected set", async () => {
    const { tools } = await client.listTools();
    const names = tools.map(t => t.name).sort();
    expect(names).toEqual([
      "evaluate_command",
      "get_config",
      "get_doc",
      "list_docs",
      "read_audit_log",
      "remote_scan",
      "remote_scan_get",
      "scan_secrets",
      "sites_create",
      "sites_get",
      "sites_list",
      "sites_scan",
      "suppress_finding",
    ]);
  });
});

describe("MCP Server — real stdio transport: resource listing", () => {
  let client: Client;
  let transport: StdioClientTransport;

  beforeAll(async () => {
    ({ client, transport } = await createConnectedClient());
  });

  afterAll(async () => {
    await client.close();
  });

  it("should register exactly 3 resources", async () => {
    const { resources } = await client.listResources();
    expect(resources).toHaveLength(3);
  });

});

describe("MCP Server — real stdio transport: scan_secrets", () => {
  let client: Client;
  let transport: StdioClientTransport;
  let tmpDir: string;

  beforeAll(async () => {
    ({ client, transport } = await createConnectedClient());
  });

  afterAll(async () => {
    await client.close();
  });

  beforeEach(() => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "rafter-stdio-test-"));
  });

  afterEach(() => {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it("should detect a planted AWS key in a directory", async () => {
    fs.writeFileSync(path.join(tmpDir, "creds.env"), "AWS_KEY=AKIAIOSFODNN7ABCDEFG1\n");

    const result = await client.callTool({
      name: "scan_secrets",
      arguments: { path: tmpDir, engine: "patterns" },
    });

    expect(result.isError).toBeFalsy();
    const content = result.content as Array<{ type: string; text: string }>;
    expect(content).toHaveLength(1);
    const parsed = JSON.parse(content[0].text);
    expect(parsed.length).toBeGreaterThanOrEqual(1);
    const withMatches = parsed.filter((r: any) => r.matches.length > 0);
    expect(withMatches.length).toBeGreaterThanOrEqual(1);
    expect(withMatches[0].matches[0]).toHaveProperty("pattern");
    expect(withMatches[0].matches[0]).toHaveProperty("severity");
    expect(withMatches[0].matches[0]).toHaveProperty("redacted");
  });

  // scanDirectory() on a file path returns [] instead of throwing, so a
  // single-file scan used to report nothing.
  it("should detect a planted key when path is a single file", async () => {
    const file = path.join(tmpDir, "creds.env");
    fs.writeFileSync(file, "AWS_KEY=AKIAIOSFODNN7ABCDEFG1\n");

    const result = await client.callTool({
      name: "scan_secrets",
      arguments: { path: file, engine: "patterns" },
    });

    expect(result.isError).toBeFalsy();
    const parsed = JSON.parse((result.content as any)[0].text);
    expect(parsed).toHaveLength(1);
    expect(parsed[0].file).toBe(file);
    expect(parsed[0].matches.length).toBeGreaterThanOrEqual(1);
  });

  it("should scan a directory and find secrets", async () => {
    fs.writeFileSync(path.join(tmpDir, "clean.txt"), "nothing here\n");
    fs.writeFileSync(path.join(tmpDir, "secret.env"), "GITHUB_TOKEN=ghp_FAKEEFabcdef1234567890abcdef12345678\n");

    const result = await client.callTool({
      name: "scan_secrets",
      arguments: { path: tmpDir, engine: "patterns" },
    });

    expect(result.isError).toBeFalsy();
    const parsed = JSON.parse((result.content as any)[0].text);
    const withMatches = parsed.filter((r: any) => r.matches.length > 0);
    expect(withMatches.length).toBeGreaterThanOrEqual(1);
  });

  it("should return no findings for a clean directory", async () => {
    fs.writeFileSync(path.join(tmpDir, "clean.py"), "x = 1 + 2\nprint(x)\n");
    fs.writeFileSync(path.join(tmpDir, "readme.txt"), "This is a clean project\n");

    const result = await client.callTool({
      name: "scan_secrets",
      arguments: { path: tmpDir, engine: "patterns" },
    });

    expect(result.isError).toBeFalsy();
    const parsed = JSON.parse((result.content as any)[0].text);
    // scanFiles only returns entries with matches, so clean dir → empty array
    expect(parsed).toHaveLength(0);
  });

  // sable-ilbx — a permission-denied file must surface as unreadable, not be
  // reported as a clean, empty scan.
  it("reports an unreadable file in a separate block", async () => {
    const f = path.join(tmpDir, "secret.env");
    fs.writeFileSync(f, "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMIabcdef1234567890ABCDEFGHIJKL\n");
    fs.chmodSync(f, 0o000);
    try {
      const result = await client.callTool({
        name: "scan_secrets",
        arguments: { path: f, engine: "patterns" },
      });
      expect(result.isError).toBeFalsy();
      const content = result.content as Array<{ text: string }>;
      expect(JSON.parse(content[0].text)).toHaveLength(0);
      const meta = content.map((c) => JSON.parse(c.text)).find((o) => o.unreadable);
      expect(meta).toBeTruthy();
      expect(meta.unreadable_count).toBe(1);
      expect(meta.unreadable[0].file).toBe(f);
    } finally {
      fs.chmodSync(f, 0o644);
    }
  });
});

// The triage loop the suppress_finding description promises: once a finding
// is suppressed, the next scan_secrets call must not report it again.
describe("MCP Server — real stdio transport: scan_secrets after suppress_finding", () => {
  it("does not report a finding the project has suppressed", async () => {
    const project = fs.mkdtempSync(path.join(os.tmpdir(), "rafter-stdio-sup-"));
    fs.mkdirSync(path.join(project, "test", "fixtures"), { recursive: true });
    fs.writeFileSync(path.join(project, "test", "fixtures", "creds.env"), "AWS_KEY=AKIAIOSFODNN7ABCDEFG1\n");
    const transport = new StdioClientTransport({
      command: "node", args: [NODE_ENTRY, "mcp", "serve"], cwd: project, stderr: "pipe",
    });
    const client = new Client({ name: "stdio-test-client", version: "1.0.0" });
    await client.connect(transport);
    try {
      const scan = async () => JSON.parse(((await client.callTool({
        name: "scan_secrets", arguments: { path: project, engine: "patterns" },
      })).content as Array<{ text: string }>)[0].text);

      expect(await scan()).toHaveLength(1);
      await client.callTool({ name: "suppress_finding", arguments: { path: "test/fixtures/**", reason: "fixture" } });
      expect(await scan()).toEqual([]);

      // What was dropped stays visible, so a cloned repo's `paths: ["**"]`
      // cannot silently empty the results; the secret text never appears.
      const content = (await client.callTool({
        name: "scan_secrets", arguments: { path: project, engine: "patterns" },
      })).content as Array<{ text: string }>;
      expect(content).toHaveLength(2);
      expect(content[1].text).not.toContain("AKIAIOSFODNN7ABCDEFG1");
      const meta = JSON.parse(content[1].text);
      expect(meta.suppressed_count).toBe(1);
      expect(meta._suppressed[0]).toMatchObject({
        file: path.join(project, "test", "fixtures", "creds.env"),
        source: ".rafter.yml",
        reason: "fixture",
      });
      expect(meta._suppressed[0].rule).toEqual(expect.any(String));
    } finally {
      await client.close();
      fs.rmSync(project, { recursive: true, force: true });
    }
  });
});

describe("MCP Server — real stdio transport: evaluate_command", () => {
  let client: Client;
  let transport: StdioClientTransport;

  beforeAll(async () => {
    ({ client, transport } = await createConnectedClient());
  });

  afterAll(async () => {
    await client.close();
  });

  it("should allow a safe command", async () => {
    const result = await client.callTool({
      name: "evaluate_command",
      arguments: { command: "ls -la" },
    });

    expect(result.isError).toBeFalsy();
    const parsed = JSON.parse((result.content as any)[0].text);
    expect(parsed.allowed).toBe(true);
    expect(parsed.risk_level).toBe("low");
    expect(parsed.requires_approval).toBe(false);
  });

  it("should block a destructive command with reason", async () => {
    const result = await client.callTool({
      name: "evaluate_command",
      arguments: { command: "rm -rf /" },
    });

    expect(result.isError).toBeFalsy();
    const parsed = JSON.parse((result.content as any)[0].text);
    expect(parsed.allowed).toBe(false);
    expect(parsed.risk_level).toBe("critical");
    expect(parsed.reason).toBeTruthy();
  });
});

// sable-ykuh — a required inputSchema field left out used to reach the handler
// and crash it with a raw TypeError, surfacing as a protocol -32603 internal
// error. It must instead come back as a clean tool error naming the field,
// matching the Python server (FastMCP rejects the call before the handler).
describe("MCP Server — real stdio transport: missing required arguments", () => {
  let client: Client;
  let transport: StdioClientTransport;

  beforeAll(async () => {
    ({ client, transport } = await createConnectedClient());
  });

  afterAll(async () => {
    await client.close();
  });

  it("returns a clean tool error when evaluate_command omits command", async () => {
    const result = await client.callTool({
      name: "evaluate_command",
      arguments: {},
    });

    expect(result.isError).toBe(true);
    const text = (result.content as Array<{ text: string }>)[0].text;
    expect(text).toContain("command");
  });

  it("returns a clean tool error when scan_secrets omits path", async () => {
    const result = await client.callTool({
      name: "scan_secrets",
      arguments: {},
    });

    expect(result.isError).toBe(true);
    const text = (result.content as Array<{ text: string }>)[0].text;
    expect(text).toContain("path");
  });
});

describe("MCP Server — real stdio transport: read_audit_log", () => {
  let client: Client;
  let transport: StdioClientTransport;

  beforeAll(async () => {
    ({ client, transport } = await createConnectedClient());
  });

  afterAll(async () => {
    await client.close();
  });

  it("should return an array (possibly empty)", async () => {
    const result = await client.callTool({
      name: "read_audit_log",
      arguments: { limit: 5 },
    });

    expect(result.isError).toBeFalsy();
    const parsed = JSON.parse((result.content as any)[0].text);
    expect(Array.isArray(parsed)).toBe(true);
  });

  it("should accept filter parameters without error", async () => {
    const result = await client.callTool({
      name: "read_audit_log",
      arguments: {
        limit: 3,
        event_type: "command_intercepted",
        since: "2026-01-01T00:00:00Z",
      },
    });

    expect(result.isError).toBeFalsy();
    const parsed = JSON.parse((result.content as any)[0].text);
    expect(Array.isArray(parsed)).toBe(true);
  });
});

describe("MCP Server — real stdio transport: get_config", () => {
  let client: Client;
  let transport: StdioClientTransport;

  beforeAll(async () => {
    ({ client, transport } = await createConnectedClient());
  });

  afterAll(async () => {
    await client.close();
  });

  it("should return full config when no key provided", async () => {
    const result = await client.callTool({
      name: "get_config",
      arguments: {},
    });

    expect(result.isError).toBeFalsy();
    const parsed = JSON.parse((result.content as any)[0].text);
    expect(parsed).toHaveProperty("version");
    expect(parsed).toHaveProperty("agent");
  });

  it("should return specific key value", async () => {
    const result = await client.callTool({
      name: "get_config",
      arguments: { key: "agent.riskLevel" },
    });

    expect(result.isError).toBeFalsy();
    // Should not error — value can be the key value or undefined
    const parsed = JSON.parse((result.content as any)[0].text);
    expect(parsed).toBeDefined();
  });
});

describe("MCP Server — real stdio transport: resources", () => {
  let client: Client;
  let transport: StdioClientTransport;

  beforeAll(async () => {
    ({ client, transport } = await createConnectedClient());
  });

  afterAll(async () => {
    await client.close();
  });

  it("rafter://config returns valid JSON with version and agent", async () => {
    const result = await client.readResource({ uri: "rafter://config" });
    expect(result.contents).toHaveLength(1);
    expect(result.contents[0].mimeType).toBe("application/json");
    const parsed = JSON.parse(result.contents[0].text as string);
    expect(parsed).toHaveProperty("version");
    expect(parsed).toHaveProperty("agent");
  });

  it("rafter://policy returns valid JSON with version and agent", async () => {
    const result = await client.readResource({ uri: "rafter://policy" });
    expect(result.contents).toHaveLength(1);
    const parsed = JSON.parse(result.contents[0].text as string);
    expect(parsed).toHaveProperty("version");
    expect(parsed).toHaveProperty("agent");
  });

  it("unknown resource URI throws", async () => {
    await expect(
      client.readResource({ uri: "rafter://nonexistent" })
    ).rejects.toThrow();
  });
});

describe("MCP Server — real stdio transport: error handling", () => {
  let client: Client;
  let transport: StdioClientTransport;

  beforeAll(async () => {
    ({ client, transport } = await createConnectedClient());
  });

  afterAll(async () => {
    await client.close();
  });

  it("unknown tool returns error", async () => {
    const result = await client.callTool({
      name: "nonexistent_tool",
      arguments: {},
    });

    expect(result.isError).toBe(true);
    const parsed = JSON.parse((result.content as any)[0].text);
    expect(parsed.error).toContain("Unknown tool");
  });
});

describe("MCP Server — real stdio transport: lifecycle", () => {
  // Three back-to-back spawn/connect/listTools/close cycles. Each
  // iteration spawns `node dist/index.js mcp serve` as a fresh
  // subprocess; on cold-start CI the subprocess teardown can race the
  // next iteration's connect (race shows as "MCP error -32000:
  // Connection closed" from StdioClientTransport.onclose). Two
  // mitigations:
  //   1. 200ms inter-iteration sleep — gives the previous subprocess
  //      time to finish exiting before we spawn another.
  //   2. 60s per-test timeout (default is 5s) — accounts for the 3x
  //      cold-start cost on slow runners.
  it("should handle sequential connect/disconnect cycles", async () => {
    for (let i = 0; i < 3; i++) {
      const { client } = await createConnectedClient();
      const { tools } = await client.listTools();
      expect(tools).toHaveLength(13);
      await client.close();
      // Let the subprocess's exit propagate before the next spawn.
      if (i < 2) await new Promise((resolve) => setTimeout(resolve, 200));
    }
  }, 60_000);
});
