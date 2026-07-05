import { LinuxClient } from "../linux-client.js";
import { Tool } from "../types.js";
import { shellQuote, validatePackageName } from "../utils.js";

export const packageTools: Tool[] = [
  {
    name: "linux_package_list_installed",
    description: "List installed packages (apt/dpkg)",
    inputSchema: {
      type: "object",
      properties: {
        filter: {
          type: "string",
          description: "Filter packages by name (optional)",
        },
      },
    },
    handler: async (client: LinuxClient, args: Record<string, any>) => {
      const { filter } = args;

      // Run dpkg separately to avoid pipe masking dpkg errors via grep exit code
      const output = await client.executeCommand("dpkg -l");

      if (filter) {
        const lowerFilter = filter.toLowerCase();
        const filtered = output.split("\n").filter((line: string) => line.toLowerCase().includes(lowerFilter));
        return {
          success: true,
          packages: filtered.join("\n"),
          ...(filtered.length === 0 ? { message: "No matches found" } : {}),
        };
      }

      return {
        success: true,
        packages: output,
      };
    },
  },
  {
    name: "linux_package_install",
    description: "Install a package via apt-get",
    inputSchema: {
      type: "object",
      properties: {
        package: {
          type: "string",
          description: "Package name to install",
        },
      },
      required: ["package"],
    },
    handler: async (client: LinuxClient, args: Record<string, any>) => {
      const { package: pkg } = args;
      validatePackageName(pkg);

      await client.executeCommand("apt-get update", 60_000);
      // "--" stops apt option parsing so a package name can never be read as an option
      const output = await client.executeCommand(
        `DEBIAN_FRONTEND=noninteractive apt-get install -y -- ${shellQuote(pkg)}`,
        120_000
      );

      return {
        success: true,
        message: `Package ${pkg} installed successfully`,
        output,
      };
    },
  },
  {
    name: "linux_package_remove",
    description: "Remove a package via apt-get",
    inputSchema: {
      type: "object",
      properties: {
        package: {
          type: "string",
          description: "Package name to remove",
        },
      },
      required: ["package"],
    },
    handler: async (client: LinuxClient, args: Record<string, any>) => {
      const { package: pkg } = args;
      validatePackageName(pkg);

      // "--" stops apt option parsing so a package name can never be read as an option
      const output = await client.executeCommand(
        `DEBIAN_FRONTEND=noninteractive apt-get remove -y -- ${shellQuote(pkg)}`,
        60_000
      );

      return {
        success: true,
        message: `Package ${pkg} removed successfully`,
        output,
      };
    },
  },
  {
    name: "linux_package_update",
    description: "Update apt package index",
    inputSchema: {
      type: "object",
      properties: {},
    },
    handler: async (client: LinuxClient) => {
      const output = await client.executeCommand("apt-get update", 120_000);

      return {
        success: true,
        message: "Package index updated",
        output,
      };
    },
  },
];
