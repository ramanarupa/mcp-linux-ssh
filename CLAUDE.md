# CLAUDE.md

## Project Overview

MCP (Model Context Protocol) server for managing Linux servers via SSH. Provides tools, resources, and prompts that allow Claude to remotely administer a Linux server over an SSH connection using the `ssh2` library.

**Target platform:** Ubuntu Linux 24 only. The code assumes apt/dpkg, systemd, and journalctl — no multi-distro fallbacks.

## Tech Stack

- **Language:** TypeScript (ES2022, Node16 modules)
- **Runtime:** Node.js (ESM — `"type": "module"`)
- **MCP SDK:** `@modelcontextprotocol/sdk`
- **SSH:** `ssh2`
- **Testing:** Vitest
- **Build output:** `./build/` (compiled JS + declarations)

## Commands

```bash
npm run build        # Compile TypeScript → build/
npm run watch        # Compile in watch mode
npm start            # Run the server (requires env vars)
npm test             # Run tests once (vitest run)
npm run test:watch   # Run tests in watch mode
```

## Project Structure

```
src/
├── index.ts          # Entry point — reads SSH config from env, creates MCP server
├── linux-client.ts   # LinuxClient class — SSH connection, command execution, file I/O
├── types.ts          # Tool interface definition
├── utils.ts          # Shell quoting, validation helpers, heredoc delimiter
├── resources.ts      # MCP resources (config files, system/network status, logs)
├── prompts.ts        # MCP prompts (WireGuard setup, security audit, hardening, troubleshooting)
├── tools/            # MCP tools organized by domain:
│   ├── system.ts     #   System info, command execution, process management
│   ├── files.ts      #   File read/write/list/chmod/delete
│   ├── packages.ts   #   Package install/remove/list/update (apt-get/dpkg)
│   ├── services.ts   #   Systemd service management
│   ├── network.ts    #   Network interfaces, routes, firewall, DNS, connections
│   ├── wireguard.ts  #   WireGuard VPN management
│   ├── cron.ts       #   Cron job management
│   └── users.ts      #   User/group management
└── __tests__/        # Test files (excluded from build)
    ├── utils.test.ts
    ├── linux-client.test.ts
    └── tools.test.ts
```

## Architecture

- Each tool module exports an array of `Tool` objects (`{ name, description, inputSchema, handler }`)
- All tools are collected in `index.ts` and registered with the MCP server
- `LinuxClient` is the single SSH connection wrapper passed to every tool handler
- The server communicates over stdio (`StdioServerTransport`)
- SSH config comes from environment variables (see `.env.example`)

## Key Conventions

- **Import paths** must use `.js` extensions (Node16 module resolution)
- **Shell safety:** use `shellQuote()` for paths/arguments, `validateName()` for identifiers, `validateAbsolutePath()` for paths, `uniqueHeredocDelimiter()` for heredocs
- **Tool naming:** `linux_<domain>_<action>` (e.g., `linux_file_read`, `linux_network_list_interfaces`)
- **Error handling:** tool handlers throw on failure; `index.ts` catches and returns `isError: true`
- Tests live in `src/__tests__/` and are excluded from the TypeScript build

## Configuration (env vars)

| Variable | Description |
|---|---|
| `LINUX_SSH_HOST` | Target server IP/hostname |
| `LINUX_SSH_PORT` | SSH port (default: 22) |
| `LINUX_SSH_USERNAME` | SSH user (default: root) |
| `LINUX_SSH_PASSWORD` | Password auth |
| `LINUX_SSH_PRIVATE_KEY` | Inline private key |
| `LINUX_SSH_PRIVATE_KEY_FILE` | Path to private key file (supports `~`) |

Either `LINUX_SSH_PASSWORD`, `LINUX_SSH_PRIVATE_KEY`, or `LINUX_SSH_PRIVATE_KEY_FILE` must be set.
