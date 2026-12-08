#!/usr/bin/env node

import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { createRequire } from "module";
import {
  CallToolRequestSchema,
  ListToolsRequestSchema,
  ListResourcesRequestSchema,
  ListResourceTemplatesRequestSchema,
  ReadResourceRequestSchema,
  ListPromptsRequestSchema,
  GetPromptRequestSchema,
} from "@modelcontextprotocol/sdk/types.js";
import { readFileSync } from "fs";
import { homedir } from "os";
import { LinuxClient } from "./linux-client.js";
import { systemTools } from "./tools/system.js";
import { fileTools } from "./tools/files.js";
import { packageTools } from "./tools/packages.js";
import { serviceTools } from "./tools/services.js";
import { networkTools } from "./tools/network.js";
import { wireguardTools } from "./tools/wireguard.js";
import { cronTools } from "./tools/cron.js";
import { userTools } from "./tools/users.js";
import { resources } from "./resources.js";
import { prompts } from "./prompts.js";
import { resolveSudoMode, maskSecrets } from "./utils.js";

// Read private key from file if path is provided
let privateKey = process.env.LINUX_SSH_PRIVATE_KEY;
if (!privateKey && process.env.LINUX_SSH_PRIVATE_KEY_FILE) {
  try {
    let keyPath = process.env.LINUX_SSH_PRIVATE_KEY_FILE;
    keyPath = keyPath.replace(/^~(?=\/|$)/, homedir());
    const raw = readFileSync(keyPath, "utf-8");
    // Strip trailing garbage after the PEM/OpenSSH end marker (supports RSA, EC, DSA, and OpenSSH formats)
    const endMatch = raw.match(/-----END [A-Z ]+ PRIVATE KEY-----/);
    privateKey = endMatch ? raw.slice(0, endMatch.index! + endMatch[0].length) + "\n" : raw;
  } catch (error) {
    const msg = error instanceof Error ? error.message : String(error);
    console.error(`Error: Failed to read private key file: ${msg}`);
    process.exit(1);
  }
}

// Parse the SSH port, falling back to 22 on a missing or invalid value
let port = 22;
const rawPort = process.env.LINUX_SSH_PORT;
if (rawPort) {
  const parsed = Number(rawPort);
  if (Number.isInteger(parsed) && parsed >= 1 && parsed <= 65535) {
    port = parsed;
  } else {
    console.error(`Warning: invalid LINUX_SSH_PORT ${JSON.stringify(rawPort)} — falling back to 22`);
  }
}

// Read configuration from environment variables
const username = process.env.LINUX_SSH_USERNAME || "root";
const sudoPassword = process.env.LINUX_SSH_SUDO_PASSWORD || process.env.LINUX_SSH_PASSWORD;
let sudoMode: ReturnType<typeof resolveSudoMode>;
try {
  sudoMode = resolveSudoMode(process.env.LINUX_SSH_SUDO, username, sudoPassword);
} catch (error) {
  console.error(`Error: ${error instanceof Error ? error.message : String(error)}`);
  process.exit(1);
}
const config = {
  host: process.env.LINUX_SSH_HOST || "127.0.0.1",
  port,
  username,
  password: process.env.LINUX_SSH_PASSWORD,
  privateKey,
  passphrase: process.env.LINUX_SSH_PASSPHRASE,
  hostKeyFingerprint: process.env.LINUX_SSH_HOST_KEY_FINGERPRINT,
  sudoMode,
  sudoPassword: sudoMode === "password" ? sudoPassword : undefined,
};

// Host-key verification is fail-closed: without a pinned fingerprint we refuse to
// connect (MITM risk) unless the operator explicitly opts out with LINUX_SSH_INSECURE.
const insecure = process.env.LINUX_SSH_INSECURE === "1" || process.env.LINUX_SSH_INSECURE === "true";
if (!config.hostKeyFingerprint) {
  if (!insecure) {
    console.error(
      "Error: LINUX_SSH_HOST_KEY_FINGERPRINT is not set — refusing to connect without host key verification (MITM risk).\n" +
      "  Pin the fingerprint (recommended): ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub | awk '{print $2}' | sed 's/^SHA256://'\n" +
      "  Or set LINUX_SSH_INSECURE=1 to connect without verification (not recommended)."
    );
    process.exit(1);
  }
  console.error(
    "Warning: LINUX_SSH_INSECURE is set — connecting without host key verification (vulnerable to MITM)."
  );
}

// Validate configuration
if (!config.password && !config.privateKey) {
  console.error("Error: Either LINUX_SSH_PASSWORD, LINUX_SSH_PRIVATE_KEY, or LINUX_SSH_PRIVATE_KEY_FILE must be set");
  process.exit(1);
}

// Initialize Linux SSH client
const linuxClient = new LinuxClient(config);

/** How much of a file the linux://file/ resource returns. */
const RESOURCE_READ_LIMIT = 256 * 1024;

// The version MCP clients see comes from package.json (build/index.js → ../package.json), so it cannot drift
const { version: SERVER_VERSION } = createRequire(import.meta.url)("../package.json") as { version: string };

// Create MCP server
const server = new Server(
  {
    name: "linux-ssh-mcp-server",
    version: SERVER_VERSION,
  },
  {
    capabilities: {
      tools: {},
      resources: {},
      prompts: {},
    },
  }
);

// Combine all tools
const allTools = [
  ...systemTools,
  ...fileTools,
  ...packageTools,
  ...serviceTools,
  ...networkTools,
  ...wireguardTools,
  ...cronTools,
  ...userTools,
];

// Handle tool listing
server.setRequestHandler(ListToolsRequestSchema, async () => {
  return {
    tools: allTools.map((tool) => ({
      name: tool.name,
      description: tool.description,
      inputSchema: tool.inputSchema,
    })),
  };
});

// Handle tool execution
server.setRequestHandler(CallToolRequestSchema, async (request) => {
  const toolName = request.params.name;
  const tool = allTools.find((t) => t.name === toolName);

  if (!tool) {
    throw new Error(`Unknown tool: ${toolName}`);
  }

  try {
    const result = await tool.handler(linuxClient, request.params.arguments || {});
    return {
      content: [
        {
          type: "text",
          text: JSON.stringify(result, null, 2),
        },
      ],
    };
  } catch (error) {
    const errorMessage = error instanceof Error ? error.message : String(error);
    return {
      content: [
        {
          type: "text",
          text: `Error: ${errorMessage}`,
        },
      ],
      isError: true,
    };
  }
});

// Handle resource listing
server.setRequestHandler(ListResourcesRequestSchema, async () => {
  return {
    resources: resources.map((resource) => ({
      uri: resource.uri,
      name: resource.name,
      description: resource.description,
      mimeType: resource.mimeType,
    })),
  };
});

// Advertise resource templates
server.setRequestHandler(ListResourceTemplatesRequestSchema, async () => {
  return {
    resourceTemplates: [
      {
        uriTemplate: "linux://file/{+path}",
        name: "Linux File",
        description: "Read any file from the remote Linux filesystem by path",
        mimeType: "text/plain",
      },
    ],
  };
});

// Handle resource reading
server.setRequestHandler(ReadResourceRequestSchema, async (request) => {
  const resourceUri = request.params.uri;

  // Check if it's a dynamic file resource (linux://file/path/to/file)
  if (resourceUri.startsWith("linux://file/")) {
    const filePath = decodeURIComponent(resourceUri.replace("linux://file", ""));

    try {
      // Capped like linux_file_read, with secrets masked (the tool has reveal_secrets for that)
      const { content, size, truncated } = await linuxClient.readFileLimited(filePath, { maxBytes: RESOURCE_READ_LIMIT });
      const masked = maskSecrets(content, filePath);
      const text = truncated
        ? `${masked}${masked.endsWith("\n") ? "" : "\n"}[truncated: the first ${RESOURCE_READ_LIMIT} of ${size} bytes; linux_file_read with tail_lines or max_bytes reads more]\n`
        : masked;
      return {
        contents: [
          {
            uri: resourceUri,
            mimeType: "text/plain",
            text,
          },
        ],
      };
    } catch (error) {
      const errorMessage = error instanceof Error ? error.message : String(error);
      throw new Error(`Failed to read file ${filePath}: ${errorMessage}`);
    }
  }

  // Otherwise, find static resource
  const resource = resources.find((r) => r.uri === resourceUri);

  if (!resource) {
    throw new Error(`Unknown resource: ${resourceUri}`);
  }

  try {
    const content = await resource.handler(linuxClient);
    return {
      contents: [
        {
          uri: resourceUri,
          mimeType: resource.mimeType || "text/plain",
          text: content,
        },
      ],
    };
  } catch (error) {
    const errorMessage = error instanceof Error ? error.message : String(error);
    throw new Error(`Failed to read resource: ${errorMessage}`);
  }
});

// Handle prompt listing
server.setRequestHandler(ListPromptsRequestSchema, async () => {
  return {
    prompts: prompts.map((prompt) => ({
      name: prompt.name,
      description: prompt.description,
      arguments: prompt.arguments,
    })),
  };
});

// Handle prompt retrieval
server.setRequestHandler(GetPromptRequestSchema, async (request) => {
  const promptName = request.params.name;
  const prompt = prompts.find((p) => p.name === promptName);

  if (!prompt) {
    throw new Error(`Unknown prompt: ${promptName}`);
  }

  const messages = await prompt.handler(request.params.arguments || {});
  return {
    messages,
  };
});

// Graceful shutdown
async function shutdown() {
  console.error("Shutting down...");
  try {
    await linuxClient.disconnect();
  } catch (error) {
    // Ignore disconnect errors during shutdown
  }
  process.exit(0);
}

process.on("SIGINT", shutdown);
process.on("SIGTERM", shutdown);

// Start server
async function main() {
  // Serve MCP first and connect over SSH in the background: a server that is
  // down or rebooting right now must not take the tools away for the whole
  // session. Every tool call connects (or reconnects) on its own.
  const transport = new StdioServerTransport();
  await server.connect(transport);
  console.error(`Linux SSH MCP server running on stdio (sudo mode: ${config.sudoMode})`);

  linuxClient
    .connect()
    .then(() => console.error(`Connected to Linux server ${config.host}:${config.port}`))
    .catch((error) => {
      const msg = error instanceof Error ? error.message : String(error);
      console.error(`Initial SSH connection to ${config.host}:${config.port} failed (the next tool call retries): ${msg}`);
    });
}

main().catch((error) => {
  console.error("Fatal error:", error);
  process.exit(1);
});
