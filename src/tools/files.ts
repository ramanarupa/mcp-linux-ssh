import { LinuxClient } from "../linux-client.js";
import { Tool } from "../types.js";
import { shellQuote, validateMode, validateInt, maskSecrets, backupStamp } from "../utils.js";

const DEFAULT_READ_LIMIT = 256 * 1024;
const MAX_READ_LIMIT = 16 * 1024 * 1024;

const SUDO_PROPERTY = {
  type: "boolean",
  description: "Run as root through sudo — needed for root-only paths such as /etc/wireguard, /root, or writing under /etc (default: false)",
};

function pathArg(value: unknown): string {
  if (typeof value !== "string" || value === "") {
    throw new Error("path must be a non-empty string");
  }
  return value;
}

export const fileTools: Tool[] = [
  {
    name: "linux_file_read",
    description:
      "Read a file from the remote Linux filesystem. Output is capped at max_bytes (default 256 KiB); the response reports the real " +
      "size and whether it was truncated. Use tail_lines to read only the end of a log. Secrets are masked unless reveal_secrets is " +
      "true: WireGuard PrivateKey/PresharedKey values, the key of an *obfuscator*.conf, and the whole of key files (*.key, *.psk, id_*, *_key).",
    inputSchema: {
      type: "object",
      properties: {
        path: {
          type: "string",
          description: "Full path to the file (e.g., '/etc/hosts', '/var/log/syslog')",
        },
        max_bytes: {
          type: "number",
          description: `Return at most this many bytes (default ${DEFAULT_READ_LIMIT}, max ${MAX_READ_LIMIT})`,
        },
        tail_lines: {
          type: "number",
          description: "Return only the last N lines (still capped by max_bytes)",
        },
        sudo: SUDO_PROPERTY,
        reveal_secrets: {
          type: "boolean",
          description: "Return keys unmasked (default: false)",
        },
      },
      required: ["path"],
    },
    handler: async (client: LinuxClient, args: Record<string, any>) => {
      const path = pathArg(args.path);
      const maxBytes = validateInt(args.max_bytes ?? DEFAULT_READ_LIMIT, "max_bytes", 1, MAX_READ_LIMIT);
      const tailLines = args.tail_lines === undefined ? undefined : validateInt(args.tail_lines, "tail_lines", 1, 1_000_000);

      const { content, size, truncated } = await client.readFileLimited(path, {
        maxBytes,
        tailLines,
        sudo: args.sudo === true,
      });
      return {
        success: true,
        path,
        content: args.reveal_secrets === true ? content : maskSecrets(content, path),
        size,
        truncated,
        ...(truncated
          ? { message: `Showing ${tailLines !== undefined ? `the last ${tailLines} lines` : `the first ${maxBytes} bytes`} of ${size} bytes; adjust max_bytes / tail_lines to see more` }
          : {}),
      };
    },
  },
  {
    name: "linux_file_write",
    description:
      "Write content to a file, atomically: a temporary file next to it gets the old file's mode and owner (or `mode`) and replaces it " +
      "with mv, so a dropped connection never leaves a half-written file, and a running binary can be replaced. Symlinks are followed.",
    inputSchema: {
      type: "object",
      properties: {
        path: {
          type: "string",
          description: "Full path to the file",
        },
        content: {
          type: "string",
          description: "Content to write to the file",
        },
        mode: {
          type: "string",
          description: "File permissions (optional, e.g., '755', '644')",
        },
        sudo: SUDO_PROPERTY,
      },
      required: ["path", "content"],
    },
    handler: async (client: LinuxClient, args: Record<string, any>) => {
      const path = pathArg(args.path);
      const { content, mode } = args;
      if (typeof content !== "string") throw new Error("content must be a string");

      // Validate mode before writing so an invalid mode doesn't leave a partially applied state
      if (mode !== undefined) validateMode(mode);

      const { bytes } = await client.writeFile(path, content, { sudo: args.sudo === true, mode });

      return {
        success: true,
        message: `File written successfully: ${path}`,
        path,
        bytes,
      };
    },
  },
  {
    name: "linux_file_append",
    description: "Append content to an existing file",
    inputSchema: {
      type: "object",
      properties: {
        path: {
          type: "string",
          description: "Full path to the file",
        },
        content: {
          type: "string",
          description: "Content to append to the file",
        },
        sudo: SUDO_PROPERTY,
      },
      required: ["path", "content"],
    },
    handler: async (client: LinuxClient, args: Record<string, any>) => {
      const path = pathArg(args.path);
      if (typeof args.content !== "string") throw new Error("content must be a string");

      await client.appendFile(path, args.content, { sudo: args.sudo === true });

      return {
        success: true,
        message: `Content appended to ${path}`,
      };
    },
  },
  {
    name: "linux_file_delete",
    description: "Delete a file from the remote Linux filesystem",
    inputSchema: {
      type: "object",
      properties: {
        path: {
          type: "string",
          description: "Full path to the file to delete",
        },
        confirm: {
          type: "boolean",
          description: "Must be set to true to confirm deletion",
        },
        sudo: SUDO_PROPERTY,
      },
      required: ["path", "confirm"],
    },
    handler: async (client: LinuxClient, args: Record<string, any>) => {
      const { confirm } = args;

      if (!confirm) {
        return {
          success: false,
          message: "Deletion not confirmed. Set confirm to true to proceed.",
        };
      }
      const path = pathArg(args.path);

      await client.executeCommand(`rm -f -- ${shellQuote(path)}`, { sudo: args.sudo === true });
      return {
        success: true,
        message: `File deleted: ${path}`,
      };
    },
  },
  {
    name: "linux_file_list_directory",
    description: "List contents of a directory",
    inputSchema: {
      type: "object",
      properties: {
        path: {
          type: "string",
          description: "Directory path (e.g., '/etc', '/root')",
        },
        detailed: {
          type: "boolean",
          description: "Show detailed listing with permissions and sizes",
        },
        sudo: SUDO_PROPERTY,
      },
      required: ["path"],
    },
    handler: async (client: LinuxClient, args: Record<string, any>) => {
      const path = pathArg(args.path);

      const command = args.detailed ? `ls -lah -- ${shellQuote(path)}` : `ls -A -- ${shellQuote(path)}`;
      const output = await client.executeCommand(command, { sudo: args.sudo === true });

      return {
        success: true,
        path,
        listing: output,
      };
    },
  },
  {
    name: "linux_file_create_directory",
    description: "Create a new directory",
    inputSchema: {
      type: "object",
      properties: {
        path: {
          type: "string",
          description: "Full path to the directory to create",
        },
        parents: {
          type: "boolean",
          description: "Create parent directories if they don't exist",
        },
        sudo: SUDO_PROPERTY,
      },
      required: ["path"],
    },
    handler: async (client: LinuxClient, args: Record<string, any>) => {
      const path = pathArg(args.path);

      const command = args.parents ? `mkdir -p -- ${shellQuote(path)}` : `mkdir -- ${shellQuote(path)}`;
      await client.executeCommand(command, { sudo: args.sudo === true });

      return {
        success: true,
        message: `Directory created: ${path}`,
      };
    },
  },
  {
    name: "linux_file_search_content",
    description: "Search for text content in files (fixed string, recursive). WireGuard keys in matches are masked unless reveal_secrets is true.",
    inputSchema: {
      type: "object",
      properties: {
        directory: {
          type: "string",
          description: "Directory to search in (e.g., '/etc')",
        },
        pattern: {
          type: "string",
          description: "Text pattern to search for",
        },
        file_pattern: {
          type: "string",
          description: "File name pattern (optional, e.g., '*.conf')",
        },
        sudo: SUDO_PROPERTY,
        reveal_secrets: {
          type: "boolean",
          description: "Return keys unmasked (default: false)",
        },
      },
      required: ["directory", "pattern"],
    },
    handler: async (client: LinuxClient, args: Record<string, any>) => {
      const { directory, pattern, file_pattern } = args;
      if (typeof directory !== "string" || !directory) throw new Error("directory must be a non-empty string");
      if (typeof pattern !== "string" || !pattern) throw new Error("pattern must be a non-empty string");

      const command = file_pattern
        ? `find ${shellQuote(directory)} -name ${shellQuote(String(file_pattern))} -type f -exec grep -H -F -- ${shellQuote(pattern)} {} +`
        : `grep -r -F -- ${shellQuote(pattern)} ${shellQuote(directory)}`;

      const result = await client.executeCommandRaw(command, { sudo: args.sudo === true });
      const matches = args.reveal_secrets === true ? result.stdout : maskSecrets(result.stdout);

      // grep: 0 = matches, 1 = no match, 2 = error. find passes grep's failures on as a non-zero exit;
      // with output present (or nothing on stderr) a non-zero exit only means "some files had no match".
      if (result.code !== 0 && result.stdout.trim() === "" && result.stderr.trim() !== "") {
        const hint =
          args.sudo !== true && /Permission denied/i.test(result.stderr) ? "\n(some files are not readable by the SSH user — retry with sudo: true)" : "";
        throw new Error(`Search failed (code ${result.code}): ${result.stderr.trim()}${hint}`);
      }
      return {
        success: true,
        matches,
        ...(result.stdout.trim() === "" ? { message: "No matches found" } : {}),
        ...(result.stderr.trim() ? { warnings: result.stderr.trim() } : {}),
      };
    },
  },
  {
    name: "linux_file_backup",
    description:
      "Copy a file or directory to a backup with cp -a (mode, owner and times preserved). Default destination: <path>.bak-YYYYMMDD-HHMMSS (UTC). Refuses to overwrite an existing destination.",
    inputSchema: {
      type: "object",
      properties: {
        path: {
          type: "string",
          description: "Path to file or directory to backup",
        },
        backup_path: {
          type: "string",
          description: "Backup destination (optional, defaults to <path>.bak-<UTC timestamp>)",
        },
        sudo: SUDO_PROPERTY,
      },
      required: ["path"],
    },
    handler: async (client: LinuxClient, args: Record<string, any>) => {
      const path = pathArg(args.path);
      const destination = args.backup_path ? pathArg(args.backup_path) : `${path.replace(/\/+$/, "")}.bak-${backupStamp()}`;

      const d = shellQuote(destination);
      await client.executeCommand(
        `if [ -e ${d} ]; then echo "backup destination already exists: "${d} >&2; exit 1; fi; cp -a -- ${shellQuote(path)} ${d}`,
        { sudo: args.sudo === true }
      );

      return {
        success: true,
        message: `Backup created: ${destination}`,
        backup_path: destination,
      };
    },
  },
];
