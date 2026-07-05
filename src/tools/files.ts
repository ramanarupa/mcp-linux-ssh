import { LinuxClient } from "../linux-client.js";
import { Tool } from "../types.js";
import { shellQuote, validateMode, uniqueHeredocDelimiter } from "../utils.js";

export const fileTools: Tool[] = [
  {
    name: "linux_file_read",
    description: "Read any file from the remote Linux filesystem",
    inputSchema: {
      type: "object",
      properties: {
        path: {
          type: "string",
          description: "Full path to the file (e.g., '/etc/hosts', '/root/script.sh')",
        },
      },
      required: ["path"],
    },
    handler: async (client: LinuxClient, args: Record<string, any>) => {
      const { path } = args;
      const content = await client.readFile(path);
      return {
        success: true,
        path,
        content,
      };
    },
  },
  {
    name: "linux_file_write",
    description: "Write content to a file on the remote Linux filesystem",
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
      },
      required: ["path", "content"],
    },
    handler: async (client: LinuxClient, args: Record<string, any>) => {
      const { path, content, mode } = args;

      // Validate mode before writing so an invalid mode doesn't leave a partially applied state
      if (mode) {
        validateMode(mode);
      }

      await client.writeFile(path, content);

      if (mode) {
        await client.executeCommand(`chmod ${mode} ${shellQuote(path)}`);
      }

      return {
        success: true,
        message: `File written successfully: ${path}`,
        path,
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
      },
      required: ["path", "content"],
    },
    handler: async (client: LinuxClient, args: Record<string, any>) => {
      const { path, content } = args;

      const encoded = Buffer.from(content).toString("base64");
      const delimiter = uniqueHeredocDelimiter(encoded);
      await client.executeCommand(`base64 -d >> ${shellQuote(path)} << '${delimiter}'\n${encoded}\n${delimiter}`);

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
      },
      required: ["path", "confirm"],
    },
    handler: async (client: LinuxClient, args: Record<string, any>) => {
      const { path, confirm } = args;

      if (!confirm) {
        return {
          success: false,
          message: "Deletion not confirmed. Set confirm to true to proceed.",
        };
      }

      await client.executeCommand(`rm -f ${shellQuote(path)}`);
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
      },
      required: ["path"],
    },
    handler: async (client: LinuxClient, args: Record<string, any>) => {
      const { path, detailed } = args;

      const command = detailed
        ? `ls -lah ${shellQuote(path)}`
        : `ls -A ${shellQuote(path)}`;
      const output = await client.executeCommand(command);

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
      },
      required: ["path"],
    },
    handler: async (client: LinuxClient, args: Record<string, any>) => {
      const { path, parents } = args;

      const command = parents
        ? `mkdir -p ${shellQuote(path)}`
        : `mkdir ${shellQuote(path)}`;
      await client.executeCommand(command);

      return {
        success: true,
        message: `Directory created: ${path}`,
      };
    },
  },
  {
    name: "linux_file_search_content",
    description: "Search for text content in files",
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
      },
      required: ["directory", "pattern"],
    },
    handler: async (client: LinuxClient, args: Record<string, any>) => {
      const { directory, pattern, file_pattern } = args;

      try {
        let command: string;
        if (file_pattern) {
          command = `find ${shellQuote(directory)} -name ${shellQuote(file_pattern)} -exec grep -H -F -- ${shellQuote(pattern)} {} \\;`;
        } else {
          command = `grep -r -F -- ${shellQuote(pattern)} ${shellQuote(directory)}`;
        }

        const output = await client.executeCommand(command);

        // The find/-exec branch always exits 0, so normalize the empty result here
        // to match the grep -r branch (which signals "no match" via exit code 1).
        return {
          success: true,
          matches: output,
          ...(output.trim() === "" ? { message: "No matches found" } : {}),
        };
      } catch (error) {
        // grep returns exit code 1 when no matches found (exit code 2 = real error)
        const errorMsg = error instanceof Error ? error.message : String(error);
        if (/\bcode 1\b/.test(errorMsg)) {
          return {
            success: true,
            matches: "",
            message: "No matches found",
          };
        }
        throw error;
      }
    },
  },
  {
    name: "linux_file_backup",
    description: "Create a backup of a file or directory",
    inputSchema: {
      type: "object",
      properties: {
        path: {
          type: "string",
          description: "Path to file or directory to backup",
        },
        backup_path: {
          type: "string",
          description: "Backup destination (optional, defaults to path.backup with timestamp)",
        },
      },
      required: ["path"],
    },
    handler: async (client: LinuxClient, args: Record<string, any>) => {
      const { path, backup_path } = args;

      const timestamp = new Date().toISOString().replace(/[:.]/g, "-");
      const destination = backup_path || `${path}.backup-${timestamp}`;

      await client.executeCommand(`cp -r ${shellQuote(path)} ${shellQuote(destination)}`);

      return {
        success: true,
        message: `Backup created: ${destination}`,
        backup_path: destination,
      };
    },
  },
];
