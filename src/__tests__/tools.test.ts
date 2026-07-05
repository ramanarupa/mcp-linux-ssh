import { describe, it, expect, vi, beforeEach } from "vitest";
import { LinuxClient } from "../linux-client.js";
import { fileTools } from "../tools/files.js";
import { systemTools } from "../tools/system.js";
import { serviceTools } from "../tools/services.js";
import { cronTools } from "../tools/cron.js";
import { wireguardTools } from "../tools/wireguard.js";
import { userTools } from "../tools/users.js";
import { networkTools } from "../tools/network.js";
import { packageTools } from "../tools/packages.js";

// Create a mock client that records all calls
function createMockClient() {
  const calls: { method: string; args: any[] }[] = [];

  return {
    calls,
    executeCommand: vi.fn(async (cmd: string) => {
      calls.push({ method: "executeCommand", args: [cmd] });
      return "";
    }),
    readFile: vi.fn(async (path: string) => {
      calls.push({ method: "readFile", args: [path] });
      return "file content";
    }),
    writeFile: vi.fn(async (path: string, content: string) => {
      calls.push({ method: "writeFile", args: [path, content] });
    }),
  } as unknown as LinuxClient & { calls: typeof calls };
}

function findTool(tools: any[], name: string) {
  const tool = tools.find((t: any) => t.name === name);
  if (!tool) throw new Error(`Tool not found: ${name}`);
  return tool;
}

describe("File tools", () => {
  let client: ReturnType<typeof createMockClient>;

  beforeEach(() => {
    client = createMockClient();
  });

  it("file_write with mode uses shellQuote and validateMode", async () => {
    const tool = findTool(fileTools, "linux_file_write");
    await tool.handler(client, { path: "/tmp/test file.txt", content: "hello", mode: "755" });

    const chmodCall = client.calls.find(
      (c) => c.method === "executeCommand" && c.args[0].startsWith("chmod")
    );
    expect(chmodCall).toBeDefined();
    expect(chmodCall!.args[0]).toBe("chmod 755 '/tmp/test file.txt'");
  });

  it("file_write with invalid mode throws without writing file", async () => {
    const tool = findTool(fileTools, "linux_file_write");
    await expect(
      tool.handler(client, { path: "/tmp/test", content: "hello", mode: "999" })
    ).rejects.toThrow("Invalid file mode");

    // Ensure writeFile was never called — validation happens before write
    const writeCall = client.calls.find((c) => c.method === "writeFile");
    expect(writeCall).toBeUndefined();
  });

  it("file_delete without confirm returns not-confirmed", async () => {
    const tool = findTool(fileTools, "linux_file_delete");
    const result = await tool.handler(client, { path: "/tmp/test", confirm: false });
    expect(result.success).toBe(false);
    expect(result.message).toContain("not confirmed");
    expect(client.calls.filter((c) => c.method === "executeCommand")).toHaveLength(0);
  });

  it("file_delete with confirm uses shellQuote", async () => {
    const tool = findTool(fileTools, "linux_file_delete");
    await tool.handler(client, { path: "/tmp/test'file", confirm: true });

    const rmCall = client.calls.find(
      (c) => c.method === "executeCommand" && c.args[0].startsWith("rm")
    );
    expect(rmCall).toBeDefined();
    expect(rmCall!.args[0]).toBe("rm -f '/tmp/test'\\''file'");
  });

  it("file_search_content uses -F and shellQuote", async () => {
    const tool = findTool(fileTools, "linux_file_search_content");
    await tool.handler(client, { directory: "/etc", pattern: "test$pattern" });

    const grepCall = client.calls.find(
      (c) => c.method === "executeCommand" && c.args[0].includes("grep")
    );
    expect(grepCall).toBeDefined();
    expect(grepCall!.args[0]).toContain("-F --");
    expect(grepCall!.args[0]).toContain("'test$pattern'");
  });

  it("file_search_content reports 'No matches found' for the find branch on empty output", async () => {
    const tool = findTool(fileTools, "linux_file_search_content");
    const result = await tool.handler(client, { directory: "/etc", pattern: "nope", file_pattern: "*.conf" });

    // find/-exec exits 0 with no output; result must still carry the no-match message
    const findCall = client.calls.find((c) => c.method === "executeCommand" && c.args[0].startsWith("find "));
    expect(findCall).toBeDefined();
    expect(result.matches).toBe("");
    expect(result.message).toBe("No matches found");
  });

  it("file_backup uses shellQuote on both args", async () => {
    const tool = findTool(fileTools, "linux_file_backup");
    await tool.handler(client, { path: "/etc/config", backup_path: "/tmp/backup" });

    const cpCall = client.calls.find(
      (c) => c.method === "executeCommand" && c.args[0].startsWith("cp")
    );
    expect(cpCall).toBeDefined();
    expect(cpCall!.args[0]).toBe("cp -r '/etc/config' '/tmp/backup'");
  });
});

describe("System tools", () => {
  let client: ReturnType<typeof createMockClient>;

  beforeEach(() => {
    client = createMockClient();
  });

  it("execute_command without confirm returns not-confirmed", async () => {
    const tool = findTool(systemTools, "linux_system_execute_command");
    const result = await tool.handler(client, { command: "ls", confirm: false });
    expect(result.success).toBe(false);
    expect(client.calls.filter((c) => c.method === "executeCommand")).toHaveLength(0);
  });

  it("execute_command with confirm executes", async () => {
    const tool = findTool(systemTools, "linux_system_execute_command");
    const result = await tool.handler(client, { command: "uptime", confirm: true });
    expect(result.success).toBe(true);
    const execCall = client.calls.find(
      (c) => c.method === "executeCommand" && c.args[0] === "uptime"
    );
    expect(execCall).toBeDefined();
  });

  it("system_reboot without confirm returns not-confirmed", async () => {
    const tool = findTool(systemTools, "linux_system_reboot");
    const result = await tool.handler(client, { confirm: false });
    expect(result.success).toBe(false);
  });

  it("system_reboot reports success when SSH session drops", async () => {
    (client as any).executeCommand = vi.fn(async (cmd: string) => {
      client.calls.push({ method: "executeCommand", args: [cmd] });
      if (cmd === "reboot") throw new Error("Not connected");
      return "";
    });

    const tool = findTool(systemTools, "linux_system_reboot");
    const result = await tool.handler(client, { confirm: true });
    expect(result.success).toBe(true);
    expect(result.message).toContain("Reboot command sent");
  });

  it("list_processes rejects injection via count", async () => {
    const tool = findTool(systemTools, "linux_system_list_processes");
    await expect(
      tool.handler(client, { count: "1; reboot" })
    ).rejects.toThrow("Invalid count");
  });

  it("list_processes validates count range", async () => {
    const tool = findTool(systemTools, "linux_system_list_processes");
    await expect(
      tool.handler(client, { count: -1 })
    ).rejects.toThrow("Invalid count");
  });

  it("system_info runs multiple commands in parallel", async () => {
    const tool = findTool(systemTools, "linux_system_info");
    await tool.handler(client, {});

    const cmds = client.calls
      .filter((c) => c.method === "executeCommand")
      .map((c) => c.args[0]);
    expect(cmds).toContain("hostname");
    expect(cmds).toContain("uname -a");
    expect(cmds).toContain("uptime");
    expect(cmds).toContain("free -h");
  });
});

describe("Service tools", () => {
  let client: ReturnType<typeof createMockClient>;

  beforeEach(() => {
    client = createMockClient();
  });

  it("service_control with invalid service name throws", async () => {
    const tool = findTool(serviceTools, "linux_service_control");
    await expect(
      tool.handler(client, { service: "../etc/passwd", action: "start" })
    ).rejects.toThrow("Invalid service name");
  });

  it("service_control with invalid action throws", async () => {
    const tool = findTool(serviceTools, "linux_service_control");
    await expect(
      tool.handler(client, { service: "nginx", action: "exploit" })
    ).rejects.toThrow("Invalid action");
  });

  it("service_control with valid inputs uses systemctl", async () => {
    const tool = findTool(serviceTools, "linux_service_control");
    const result = await tool.handler(client, { service: "nginx", action: "restart" });
    expect(result.success).toBe(true);

    const execCall = client.calls.find(
      (c) => c.method === "executeCommand" && c.args[0].includes("systemctl restart") && c.args[0].includes("nginx")
    );
    expect(execCall).toBeDefined();
  });

  it("service_show validates name", async () => {
    const tool = findTool(serviceTools, "linux_service_show");
    await expect(
      tool.handler(client, { service: "$(cmd)" })
    ).rejects.toThrow("Invalid service name");
  });

  it("service_logs validates name", async () => {
    const tool = findTool(serviceTools, "linux_service_logs");
    await expect(
      tool.handler(client, { service: "bad;name" })
    ).rejects.toThrow("Invalid service name");
  });

  it("service_logs rejects injection via lines", async () => {
    const tool = findTool(serviceTools, "linux_service_logs");
    await expect(
      tool.handler(client, { service: "sshd", lines: "50; reboot" })
    ).rejects.toThrow("Invalid lines");
  });

  it("service_control accepts wg-quick@wg0 template unit", async () => {
    const tool = findTool(serviceTools, "linux_service_control");
    const result = await tool.handler(client, { service: "wg-quick@wg0", action: "status" });
    expect(result.success).toBe(true);
  });

  it("service_control propagates errors for non-status actions", async () => {
    (client as any).executeCommand = vi.fn(async (cmd: string) => {
      client.calls.push({ method: "executeCommand", args: [cmd] });
      if (cmd.includes("systemctl restart")) {
        throw new Error("Command failed with code 1: Failed to restart nonexistent.service");
      }
      return "";
    });

    const tool = findTool(serviceTools, "linux_service_control");
    await expect(
      tool.handler(client, { service: "nonexistent", action: "restart" })
    ).rejects.toThrow("Failed to restart");
  });

  it("service_list rejects invalid state", async () => {
    const tool = findTool(serviceTools, "linux_service_list");
    await expect(
      tool.handler(client, { state: "running; cat /etc/shadow" })
    ).rejects.toThrow("Invalid state");
  });

  it("service_control status returns output for stopped services (exit 3)", async () => {
    (client as any).executeCommand = vi.fn(async (cmd: string) => {
      client.calls.push({ method: "executeCommand", args: [cmd] });
      if (cmd.includes("systemctl status")) {
        throw new Error("Command failed with code 3: ● nginx.service - A high performance web server\n   Active: inactive (dead)");
      }
      return "";
    });

    const tool = findTool(serviceTools, "linux_service_control");
    const result = await tool.handler(client, { service: "nginx", action: "status" });
    expect(result.success).toBe(true);
    expect(result.output).toContain("inactive");
  });

  it("service_control status throws for unit not found (exit 4)", async () => {
    (client as any).executeCommand = vi.fn(async (cmd: string) => {
      client.calls.push({ method: "executeCommand", args: [cmd] });
      if (cmd.includes("systemctl status")) {
        throw new Error("Command failed with code 4: Unit nonexistent.service could not be found.");
      }
      return "";
    });

    const tool = findTool(serviceTools, "linux_service_control");
    await expect(
      tool.handler(client, { service: "nonexistent", action: "status" })
    ).rejects.toThrow("could not be found");
  });

  it("service commands do not use 2>&1 redirect", async () => {
    const tool = findTool(serviceTools, "linux_service_control");
    await tool.handler(client, { service: "nginx", action: "restart" });

    const execCall = client.calls.find(
      (c) => c.method === "executeCommand" && c.args[0].includes("systemctl restart")
    );
    expect(execCall).toBeDefined();
    expect(execCall!.args[0]).not.toContain("2>&1");
  });
});

describe("Cron tools", () => {
  let client: ReturnType<typeof createMockClient>;

  beforeEach(() => {
    client = createMockClient();
  });

  it("cron_add uses heredoc delimiter", async () => {
    const tool = findTool(cronTools, "linux_cron_add");
    await tool.handler(client, { schedule: "0 2 * * *", command: "/root/backup.sh" });

    const cronCall = client.calls.find(
      (c) => c.method === "executeCommand" && c.args[0].includes("| crontab -")
    );
    expect(cronCall).toBeDefined();
    expect(cronCall!.args[0]).toContain("EOFMCP");
  });

  it("cron_add rejects a command containing a newline (crontab line injection)", async () => {
    const tool = findTool(cronTools, "linux_cron_add");
    await expect(
      tool.handler(client, { schedule: "0 2 * * *", command: "/bin/x\n0 0 * * * evil" })
    ).rejects.toThrow("must not contain newlines");
  });

  it("cron_add propagates non-'no crontab' errors", async () => {
    (client as any).executeCommand = vi.fn(async (cmd: string) => {
      client.calls.push({ method: "executeCommand", args: [cmd] });
      if (cmd === "crontab -l") throw new Error("Command failed with code 1: permission denied");
      return "";
    });

    const tool = findTool(cronTools, "linux_cron_add");
    await expect(
      tool.handler(client, { schedule: "0 2 * * *", command: "/root/backup.sh" })
    ).rejects.toThrow("permission denied");

    // Should NOT have written a new crontab
    const writeCall = client.calls.find(
      (c) => c.method === "executeCommand" && c.args[0].includes("| crontab -")
    );
    expect(writeCall).toBeUndefined();
  });

  it("cron_add avoids delimiter collision", async () => {
    (client as any).executeCommand = vi.fn(async (cmd: string) => {
      client.calls.push({ method: "executeCommand", args: [cmd] });
      if (cmd === "crontab -l") return "# existing\nEOFMCP\n0 1 * * * /old/job";
      return "";
    });

    const tool = findTool(cronTools, "linux_cron_add");
    await tool.handler(client, { schedule: "0 2 * * *", command: "/root/backup.sh" });

    const cronCall = client.calls.find(
      (c) => c.method === "executeCommand" && c.args[0].includes("crontab -") && !c.args[0].startsWith("crontab")
    );
    expect(cronCall).toBeDefined();
    expect(cronCall!.args[0]).toContain("EOFMCP1");
  });

  it("cron_remove filters matching lines", async () => {
    (client as any).executeCommand = vi.fn(async (cmd: string) => {
      client.calls.push({ method: "executeCommand", args: [cmd] });
      if (cmd === "crontab -l") return "0 1 * * * /old/job\n0 2 * * * /remove/this";
      return "";
    });

    const tool = findTool(cronTools, "linux_cron_remove");
    const result = await tool.handler(client, { pattern: "/remove/this", confirm: true });
    expect(result.success).toBe(true);

    const cronCall = client.calls.find(
      (c) => c.method === "executeCommand" && c.args[0].includes("crontab -") && c.args[0].includes("EOFMCP")
    );
    expect(cronCall).toBeDefined();
    expect(cronCall!.args[0]).not.toContain("/remove/this");
    expect(cronCall!.args[0]).toContain("/old/job");
  });

  it("cron_remove without confirm returns not-confirmed", async () => {
    const tool = findTool(cronTools, "linux_cron_remove");
    const result = await tool.handler(client, { pattern: "test", confirm: false });
    expect(result.success).toBe(false);
  });

  it("cron_remove rejects empty pattern", async () => {
    const tool = findTool(cronTools, "linux_cron_remove");
    await expect(
      tool.handler(client, { pattern: "", confirm: true })
    ).rejects.toThrow("must not be empty");
  });

  it("cron_remove by comment also removes the following job line", async () => {
    (client as any).executeCommand = vi.fn(async (cmd: string) => {
      client.calls.push({ method: "executeCommand", args: [cmd] });
      if (cmd === "crontab -l") return "# backup job\n0 2 * * * /root/backup.sh\n# other\n0 3 * * * /other.sh";
      return "";
    });

    const tool = findTool(cronTools, "linux_cron_remove");
    const result = await tool.handler(client, { pattern: "backup job", confirm: true });
    expect(result.success).toBe(true);

    const cronCall = client.calls.find(
      (c) => c.method === "executeCommand" && c.args[0].includes("crontab -") && c.args[0].includes("EOFMCP")
    );
    expect(cronCall).toBeDefined();
    // Both comment and job should be gone
    expect(cronCall!.args[0]).not.toContain("backup job");
    expect(cronCall!.args[0]).not.toContain("/root/backup.sh");
    // Other job should remain
    expect(cronCall!.args[0]).toContain("/other.sh");
  });

  it("cron_remove by job command also removes preceding comment", async () => {
    (client as any).executeCommand = vi.fn(async (cmd: string) => {
      client.calls.push({ method: "executeCommand", args: [cmd] });
      if (cmd === "crontab -l") return "# backup job\n0 2 * * * /root/backup.sh\n0 3 * * * /other.sh";
      return "";
    });

    const tool = findTool(cronTools, "linux_cron_remove");
    const result = await tool.handler(client, { pattern: "/root/backup.sh", confirm: true });
    expect(result.success).toBe(true);

    const cronCall = client.calls.find(
      (c) => c.method === "executeCommand" && c.args[0].includes("crontab -") && c.args[0].includes("EOFMCP")
    );
    expect(cronCall).toBeDefined();
    // Both comment and job should be gone
    expect(cronCall!.args[0]).not.toContain("backup job");
    expect(cronCall!.args[0]).not.toContain("/root/backup.sh");
    // Other job should remain
    expect(cronCall!.args[0]).toContain("/other.sh");
  });

  it("cron_remove with multi-line comments removes entire block and counts 1 job", async () => {
    (client as any).executeCommand = vi.fn(async (cmd: string) => {
      client.calls.push({ method: "executeCommand", args: [cmd] });
      if (cmd === "crontab -l") return "# Daily backup\n# Runs at 2am\n0 2 * * * /root/backup.sh\n0 3 * * * /other.sh";
      return "";
    });

    const tool = findTool(cronTools, "linux_cron_remove");
    const result = await tool.handler(client, { pattern: "/root/backup.sh", confirm: true });
    expect(result.success).toBe(true);
    expect(result.message).toBe("1 cron job(s) removed");

    const cronCall = client.calls.find(
      (c) => c.method === "executeCommand" && c.args[0].includes("crontab -") && c.args[0].includes("EOFMCP")
    );
    expect(cronCall).toBeDefined();
    // All comments + job should be gone
    expect(cronCall!.args[0]).not.toContain("Daily backup");
    expect(cronCall!.args[0]).not.toContain("Runs at 2am");
    expect(cronCall!.args[0]).not.toContain("/root/backup.sh");
    // Other job should remain
    expect(cronCall!.args[0]).toContain("/other.sh");
  });

  it("cron_remove preserves env vars and blank lines between blocks", async () => {
    (client as any).executeCommand = vi.fn(async (cmd: string) => {
      client.calls.push({ method: "executeCommand", args: [cmd] });
      if (cmd === "crontab -l") return "MAILTO=admin@example.com\n\n# backup job\n0 2 * * * /root/backup.sh\n\n# other job\n0 3 * * * /other.sh";
      return "";
    });

    const tool = findTool(cronTools, "linux_cron_remove");
    const result = await tool.handler(client, { pattern: "backup", confirm: true });
    expect(result.success).toBe(true);
    expect(result.message).toBe("1 cron job(s) removed");

    const cronCall = client.calls.find(
      (c) => c.method === "executeCommand" && c.args[0].includes("crontab -") && c.args[0].includes("EOFMCP")
    );
    expect(cronCall).toBeDefined();
    // MAILTO and blank line should be preserved
    expect(cronCall!.args[0]).toContain("MAILTO=admin@example.com");
    // Backup block gone
    expect(cronCall!.args[0]).not.toContain("backup job");
    expect(cronCall!.args[0]).not.toContain("/root/backup.sh");
    // Other job preserved
    expect(cronCall!.args[0]).toContain("/other.sh");
  });

  it("cron_remove recognises @midnight as a cron job", async () => {
    (client as any).executeCommand = vi.fn(async (cmd: string) => {
      client.calls.push({ method: "executeCommand", args: [cmd] });
      if (cmd === "crontab -l") return "# backup\n@midnight /root/backup.sh\n0 3 * * * /other.sh";
      return "";
    });

    const tool = findTool(cronTools, "linux_cron_remove");
    const result = await tool.handler(client, { pattern: "backup", confirm: true });
    expect(result.success).toBe(true);
    expect(result.message).toBe("1 cron job(s) removed");

    const cronCall = client.calls.find(
      (c) => c.method === "executeCommand" && c.args[0].includes("crontab -") && c.args[0].includes("EOFMCP")
    );
    expect(cronCall).toBeDefined();
    expect(cronCall!.args[0]).not.toContain("backup");
    expect(cronCall!.args[0]).not.toContain("@midnight");
    expect(cronCall!.args[0]).toContain("/other.sh");
  });

  it("cron_remove preserves header comments separated by blank line from first job", async () => {
    (client as any).executeCommand = vi.fn(async (cmd: string) => {
      client.calls.push({ method: "executeCommand", args: [cmd] });
      // Blank line between header and job-specific comment separates them
      if (cmd === "crontab -l") return "# managed by tool\n# do not edit manually\n\n# backup\n0 2 * * * /root/backup.sh\n0 3 * * * /other.sh";
      return "";
    });

    const tool = findTool(cronTools, "linux_cron_remove");
    const result = await tool.handler(client, { pattern: "/root/backup.sh", confirm: true });
    expect(result.success).toBe(true);
    expect(result.message).toBe("1 cron job(s) removed");

    const cronCall = client.calls.find(
      (c) => c.method === "executeCommand" && c.args[0].includes("crontab -") && c.args[0].includes("EOFMCP")
    );
    expect(cronCall).toBeDefined();
    // Header comments must be preserved (separated by blank line)
    expect(cronCall!.args[0]).toContain("managed by tool");
    expect(cronCall!.args[0]).toContain("do not edit manually");
    // Job and its comment should be gone
    expect(cronCall!.args[0]).not.toContain("# backup");
    expect(cronCall!.args[0]).not.toContain("/root/backup.sh");
    // Other job should remain
    expect(cronCall!.args[0]).toContain("/other.sh");
  });

  it("cron_remove with no crontab returns 0 removed instead of throwing", async () => {
    (client as any).executeCommand = vi.fn(async (cmd: string) => {
      client.calls.push({ method: "executeCommand", args: [cmd] });
      if (cmd === "crontab -l") throw new Error("Command failed with code 1: no crontab for root");
      return "";
    });

    const tool = findTool(cronTools, "linux_cron_remove");
    const result = await tool.handler(client, { pattern: "anything", confirm: true });
    expect(result.success).toBe(true);
    expect(result.message).toContain("0");
  });
});

describe("WireGuard tools", () => {
  let client: ReturnType<typeof createMockClient>;

  beforeEach(() => {
    client = createMockClient();
    (client as any).executeCommand = vi.fn(async (cmd: string) => {
      client.calls.push({ method: "executeCommand", args: [cmd] });
      if (cmd === "wg genkey") return "privatekey123\n";
      if (cmd.includes("wg pubkey")) return "publickey456\n";
      return "";
    });
  });

  it("create_interface validates name", async () => {
    const tool = findTool(wireguardTools, "linux_wireguard_create_interface");
    await expect(
      tool.handler(client, { interface: "bad;name", addresses: ["10.0.0.1/24"] })
    ).rejects.toThrow("Invalid interface name");
  });

  it("create_interface writes config and brings up interface", async () => {
    const tool = findTool(wireguardTools, "linux_wireguard_create_interface");
    const result = await tool.handler(client, {
      interface: "wg0",
      addresses: ["10.0.0.1/24"],
      listen_port: 51820,
    });

    expect(result.success).toBe(true);
    expect(result.public_key).toBe("publickey456");

    // Check config was written
    const writeCall = client.calls.find((c) => c.method === "writeFile");
    expect(writeCall).toBeDefined();
    expect(writeCall!.args[0]).toBe("/etc/wireguard/wg0.conf");
    expect(writeCall!.args[1]).toContain("PrivateKey = privatekey123");
    expect(writeCall!.args[1]).toContain("Address = 10.0.0.1/24");
    expect(writeCall!.args[1]).toContain("ListenPort = 51820");

    // Check wg-quick up was called
    const upCall = client.calls.find(
      (c) => c.method === "executeCommand" && c.args[0] === "wg-quick up wg0"
    );
    expect(upCall).toBeDefined();

    // Check systemctl enable
    const enableCall = client.calls.find(
      (c) => c.method === "executeCommand" && c.args[0].includes("systemctl enable")
    );
    expect(enableCall).toBeDefined();
  });

  it("create_interface rolls back config on wg-quick up failure", async () => {
    (client as any).executeCommand = vi.fn(async (cmd: string) => {
      client.calls.push({ method: "executeCommand", args: [cmd] });
      if (cmd === "wg genkey") return "privatekey123\n";
      if (cmd.includes("wg pubkey")) return "publickey456\n";
      if (cmd.includes("wg-quick up")) throw new Error("wg-quick: invalid config");
      return "";
    });

    const tool = findTool(wireguardTools, "linux_wireguard_create_interface");
    await expect(
      tool.handler(client, { interface: "wg0", addresses: ["10.0.0.1/24"] })
    ).rejects.toThrow("invalid config");

    // Config file should be cleaned up
    const rmCall = client.calls.find(
      (c) => c.method === "executeCommand" && c.args[0].includes("rm -f") && c.args[0].includes("wg0.conf")
    );
    expect(rmCall).toBeDefined();
  });

  it("create_interface refuses to clobber an existing config without overwrite", async () => {
    (client as any).executeCommand = vi.fn(async (cmd: string) => {
      client.calls.push({ method: "executeCommand", args: [cmd] });
      if (cmd === "wg genkey") return "privatekey123\n";
      if (cmd.includes("wg pubkey")) return "publickey456\n";
      if (cmd.includes("[ -e")) return "EXISTS\n";
      return "";
    });

    const tool = findTool(wireguardTools, "linux_wireguard_create_interface");
    const result = await tool.handler(client, { interface: "wg0", addresses: ["10.0.0.1/24"] });

    expect(result.success).toBe(false);
    expect(result.message).toContain("already exists");
    // Must not have written the config or brought the interface up
    expect(client.calls.find((c) => c.method === "writeFile")).toBeUndefined();
    expect(
      client.calls.find((c) => c.method === "executeCommand" && c.args[0].includes("wg-quick up"))
    ).toBeUndefined();
  });

  it("create_interface with overwrite backs up the old config and restores it on failure", async () => {
    (client as any).executeCommand = vi.fn(async (cmd: string) => {
      client.calls.push({ method: "executeCommand", args: [cmd] });
      if (cmd === "wg genkey") return "privatekey123\n";
      if (cmd.includes("wg pubkey")) return "publickey456\n";
      if (cmd.includes("[ -e")) return "EXISTS\n";
      if (cmd.includes("wg-quick up")) throw new Error("wg-quick: invalid config");
      return "";
    });

    const tool = findTool(wireguardTools, "linux_wireguard_create_interface");
    await expect(
      tool.handler(client, { interface: "wg0", addresses: ["10.0.0.1/24"], overwrite: true })
    ).rejects.toThrow("invalid config");

    // Backed up before writing
    const cpCall = client.calls.find(
      (c) => c.method === "executeCommand" && c.args[0].startsWith("cp ") && c.args[0].includes(".bak")
    );
    expect(cpCall).toBeDefined();
    // Restored via mv (not deleted) so the pre-existing config survives
    const mvCall = client.calls.find(
      (c) => c.method === "executeCommand" && c.args[0].startsWith("mv ") && c.args[0].includes(".bak")
    );
    expect(mvCall).toBeDefined();
    const rmConfig = client.calls.find(
      (c) =>
        c.method === "executeCommand" &&
        c.args[0].includes("rm -f") &&
        c.args[0].includes("wg0.conf") &&
        !c.args[0].includes(".bak")
    );
    expect(rmConfig).toBeUndefined();
  });

  it("remove_peer keeps a comment that heads the next peer (no blank separator)", async () => {
    const config = [
      "[Interface]",
      "PrivateKey = serverkey",
      "",
      "[Peer]",
      "PublicKey = target_key",
      "AllowedIPs = 10.0.0.2/32",
      "# Peer B",
      "[Peer]",
      "PublicKey = peerB_key",
      "AllowedIPs = 10.0.0.3/32",
    ].join("\n");

    (client as any).readFile = vi.fn(async () => {
      client.calls.push({ method: "readFile", args: ["/etc/wireguard/wg0.conf"] });
      return config;
    });

    const tool = findTool(wireguardTools, "linux_wireguard_remove_peer");
    await tool.handler(client, { interface: "wg0", public_key: "target_key", confirm: true });

    const writeCall = client.calls.find((c) => c.method === "writeFile");
    const written = writeCall!.args[1];
    // Target peer removed
    expect(written).not.toContain("target_key");
    // The comment heading the surviving peer must be preserved, along with the peer
    expect(written).toContain("# Peer B");
    expect(written).toContain("peerB_key");
  });

  it("remove_peer does not match by key substring", async () => {
    const config = [
      "[Interface]",
      "PrivateKey = serverkey",
      "Address = 10.0.0.1/24",
      "",
      "[Peer]",
      "PublicKey = AAABBBCCC",
      "AllowedIPs = 10.0.0.2/32",
      "",
      "[Peer]",
      "PublicKey = AAABBBCCCDDD",
      "AllowedIPs = 10.0.0.3/32",
      "",
    ].join("\n");

    (client as any).readFile = vi.fn(async () => {
      client.calls.push({ method: "readFile", args: ["/etc/wireguard/wg0.conf"] });
      return config;
    });

    const tool = findTool(wireguardTools, "linux_wireguard_remove_peer");
    // Try to remove with a substring — should NOT match AAABBBCCCDDD
    await tool.handler(client, {
      interface: "wg0",
      public_key: "AAABBBCCC",
      confirm: true,
    });

    const writeCall = client.calls.find((c) => c.method === "writeFile");
    expect(writeCall).toBeDefined();
    const written = writeCall!.args[1];
    // First peer (exact match) should be removed
    expect(written).not.toMatch(/PublicKey = AAABBBCCC\n/);
    // Second peer (longer key) should remain
    expect(written).toContain("AAABBBCCCDDD");
  });

  it("generate_keypair passes private key via heredoc (not command arg)", async () => {
    const tool = findTool(wireguardTools, "linux_wireguard_generate_keypair");
    await tool.handler(client, {});

    const pubkeyCall = client.calls.find(
      (c) => c.method === "executeCommand" && c.args[0].includes("wg pubkey")
    );
    expect(pubkeyCall).toBeDefined();
    // Must NOT expose key in command arguments (echo '...')
    expect(pubkeyCall!.args[0]).not.toContain("echo ");
    // Must use heredoc
    expect(pubkeyCall!.args[0]).toContain("<<");
  });

  it("add_peer rolls back and reports rollback success in error", async () => {
    (client as any).readFile = vi.fn(async () => {
      client.calls.push({ method: "readFile", args: ["/etc/wireguard/wg0.conf"] });
      return "[Interface]\nPrivateKey = key\nAddress = 10.0.0.1/24\n";
    });
    let syncconfCallCount = 0;
    (client as any).executeCommand = vi.fn(async (cmd: string) => {
      client.calls.push({ method: "executeCommand", args: [cmd] });
      if (cmd === "wg genkey") return "privatekey123\n";
      if (cmd.includes("wg pubkey")) return "publickey456\n";
      if (cmd.includes("wg syncconf")) {
        syncconfCallCount++;
        // First syncconf = apply → fail. Second syncconf = rollback restore → succeed.
        if (syncconfCallCount === 1) throw new Error("syncconf failed");
        return "";
      }
      // Fallback restart also fails (so rollback restore via syncconf is needed)
      if (cmd.includes("wg-quick down") && cmd.includes("&&")) throw new Error("apply failed");
      return "";
    });

    const tool = findTool(wireguardTools, "linux_wireguard_add_peer");
    await expect(
      tool.handler(client, { interface: "wg0", public_key: "peerkey", allowed_ips: ["10.0.0.2/32"] })
    ).rejects.toThrow("config rolled back successfully");

    const mvCall = client.calls.find(
      (c) => c.method === "executeCommand" && c.args[0].includes("mv") && c.args[0].includes(".bak")
    );
    expect(mvCall).toBeDefined();
  });

  it("add_peer warns when rollback itself fails", async () => {
    (client as any).readFile = vi.fn(async () => {
      client.calls.push({ method: "readFile", args: ["/etc/wireguard/wg0.conf"] });
      return "[Interface]\nPrivateKey = key\nAddress = 10.0.0.1/24\n";
    });
    let syncCallCount = 0;
    (client as any).executeCommand = vi.fn(async (cmd: string) => {
      client.calls.push({ method: "executeCommand", args: [cmd] });
      if (cmd === "wg genkey") return "privatekey123\n";
      if (cmd.includes("wg pubkey")) return "publickey456\n";
      // All syncconf calls fail (apply + rollback restore)
      if (cmd.includes("wg syncconf")) { syncCallCount++; throw new Error("syncconf failed"); }
      // All wg-quick down && up fail
      if (cmd.includes("wg-quick down") && cmd.includes("&&")) throw new Error("restart failed");
      return "";
    });

    const tool = findTool(wireguardTools, "linux_wireguard_add_peer");
    await expect(
      tool.handler(client, { interface: "wg0", public_key: "peerkey", allowed_ips: ["10.0.0.2/32"] })
    ).rejects.toThrow("rollback also failed");
  });

  it("add_peer uses POSIX-compatible syncconf (no process substitution)", async () => {
    (client as any).readFile = vi.fn(async () => {
      client.calls.push({ method: "readFile", args: ["/etc/wireguard/wg0.conf"] });
      return "[Interface]\nPrivateKey = key\nAddress = 10.0.0.1/24\n";
    });

    const tool = findTool(wireguardTools, "linux_wireguard_add_peer");
    await tool.handler(client, {
      interface: "wg0",
      public_key: "peerkey",
      allowed_ips: ["10.0.0.2/32"],
    });

    const syncCall = client.calls.find(
      (c) => c.method === "executeCommand" && c.args[0].includes("wg syncconf")
    );
    expect(syncCall).toBeDefined();
    // Must NOT use bash-only <(...) process substitution
    expect(syncCall!.args[0]).not.toContain("<(");
    // Must use POSIX pipe with /dev/stdin
    expect(syncCall!.args[0]).toContain("| wg syncconf");
    expect(syncCall!.args[0]).toContain("/dev/stdin");
  });

  it("add_peer writes config with peer block", async () => {
    (client as any).readFile = vi.fn(async () => {
      client.calls.push({ method: "readFile", args: ["/etc/wireguard/wg0.conf"] });
      return "[Interface]\nPrivateKey = key\nAddress = 10.0.0.1/24\n";
    });

    const tool = findTool(wireguardTools, "linux_wireguard_add_peer");
    await tool.handler(client, {
      interface: "wg0",
      public_key: "peerkey123",
      allowed_ips: ["10.0.0.2/32"],
      endpoint: "1.2.3.4:51820",
      persistent_keepalive: 25,
    });

    const writeCall = client.calls.find((c) => c.method === "writeFile");
    expect(writeCall).toBeDefined();
    expect(writeCall!.args[1]).toContain("[Peer]");
    expect(writeCall!.args[1]).toContain("PublicKey = peerkey123");
    expect(writeCall!.args[1]).toContain("AllowedIPs = 10.0.0.2/32");
    expect(writeCall!.args[1]).toContain("Endpoint = 1.2.3.4:51820");
    expect(writeCall!.args[1]).toContain("PersistentKeepalive = 25");
  });

  it("remove_peer without confirm returns not-confirmed", async () => {
    const tool = findTool(wireguardTools, "linux_wireguard_remove_peer");
    const result = await tool.handler(client, {
      interface: "wg0",
      public_key: "key",
      confirm: false,
    });
    expect(result.success).toBe(false);
  });

  it("remove_peer correctly removes only the target peer in multi-peer config", async () => {
    const multiPeerConfig = [
      "[Interface]",
      "PrivateKey = serverkey",
      "Address = 10.0.0.1/24",
      "",
      "# Peer A",
      "[Peer]",
      "PublicKey = peerA_pubkey",
      "AllowedIPs = 10.0.0.2/32",
      "",
      "# Peer B",
      "[Peer]",
      "PublicKey = peerB_pubkey",
      "AllowedIPs = 10.0.0.3/32",
      "",
    ].join("\n");

    (client as any).readFile = vi.fn(async () => {
      client.calls.push({ method: "readFile", args: ["/etc/wireguard/wg0.conf"] });
      return multiPeerConfig;
    });

    const tool = findTool(wireguardTools, "linux_wireguard_remove_peer");
    await tool.handler(client, {
      interface: "wg0",
      public_key: "peerA_pubkey",
      confirm: true,
    });

    const writeCall = client.calls.find((c) => c.method === "writeFile");
    expect(writeCall).toBeDefined();
    const written = writeCall!.args[1];
    // Peer B should remain
    expect(written).toContain("peerB_pubkey");
    expect(written).toContain("AllowedIPs = 10.0.0.3/32");
    // Peer A should be gone
    expect(written).not.toContain("peerA_pubkey");
    // Interface section should remain
    expect(written).toContain("[Interface]");
    expect(written).toContain("serverkey");
  });

  it("show_config masks both PrivateKey and PresharedKey", async () => {
    (client as any).executeCommand = vi.fn(async (cmd: string) => {
      client.calls.push({ method: "executeCommand", args: [cmd] });
      return [
        "[Interface]",
        "PrivateKey = supersecret",
        "",
        "[Peer]",
        "PublicKey = peerpub",
        "PresharedKey = presharedsecret",
        "AllowedIPs = 10.0.0.2/32",
      ].join("\n");
    });

    const tool = findTool(wireguardTools, "linux_wireguard_show_config");
    const result = await tool.handler(client, { interface: "wg0" });
    expect(result.configs).toContain("PrivateKey = [MASKED]");
    expect(result.configs).toContain("PresharedKey = [MASKED]");
    expect(result.configs).not.toContain("supersecret");
    expect(result.configs).not.toContain("presharedsecret");
  });
});

describe("User tools", () => {
  let client: ReturnType<typeof createMockClient>;

  beforeEach(() => {
    client = createMockClient();
    (client as any).executeCommand = vi.fn(async (cmd: string) => {
      client.calls.push({ method: "executeCommand", args: [cmd] });
      if (cmd.includes("echo $HOME")) return "/root\n";
      return "";
    });
  });

  it("user_add validates username", async () => {
    const tool = findTool(userTools, "linux_user_add");
    await expect(
      tool.handler(client, { username: "bad;user", confirm: true })
    ).rejects.toThrow("Invalid username");
  });

  it("user_add without confirm returns not-confirmed", async () => {
    const tool = findTool(userTools, "linux_user_add");
    const result = await tool.handler(client, { username: "testuser", confirm: false });
    expect(result.success).toBe(false);
  });

  it("user_add with groups validates group names", async () => {
    const tool = findTool(userTools, "linux_user_add");
    await expect(
      tool.handler(client, { username: "testuser", groups: ["bad;group"], confirm: true })
    ).rejects.toThrow("Invalid group name");
  });

  it("user_add_ssh_key uses getent passwd for home dir lookup", async () => {
    (client as any).executeCommand = vi.fn(async (cmd: string) => {
      client.calls.push({ method: "executeCommand", args: [cmd] });
      if (cmd.includes("getent passwd")) return "/home/testuser\n";
      return "";
    });

    const tool = findTool(userTools, "linux_user_add_ssh_key");
    await tool.handler(client, { username: "testuser", public_key: "ssh-ed25519 AAAA..." });

    // Should use getent passwd, not eval echo ~
    const getentCall = client.calls.find(
      (c) => c.method === "executeCommand" && c.args[0].includes("getent passwd")
    );
    expect(getentCall).toBeDefined();

    // Should NOT use eval echo ~
    const evalCall = client.calls.find(
      (c) => c.method === "executeCommand" && c.args[0].includes("eval echo")
    );
    expect(evalCall).toBeUndefined();

    // Should write to /home/testuser/.ssh/authorized_keys
    const echoCall = client.calls.find(
      (c) => c.method === "executeCommand" && c.args[0].includes("authorized_keys")
    );
    expect(echoCall).toBeDefined();
    expect(echoCall!.args[0]).toContain("/home/testuser/.ssh/authorized_keys");
  });

  it("user_add_ssh_key throws for non-existent user", async () => {
    (client as any).executeCommand = vi.fn(async (cmd: string) => {
      client.calls.push({ method: "executeCommand", args: [cmd] });
      // getent passwd returns empty for non-existent user
      if (cmd.includes("getent passwd")) return "\n";
      return "";
    });

    const tool = findTool(userTools, "linux_user_add_ssh_key");
    await expect(
      tool.handler(client, { username: "nonexistent", public_key: "ssh-ed25519 AAAA..." })
    ).rejects.toThrow("does not exist");
  });

  it("user_add_ssh_key creates .ssh dir with correct permissions", async () => {
    const tool = findTool(userTools, "linux_user_add_ssh_key");
    await tool.handler(client, { public_key: "ssh-ed25519 AAAA... user@host" });

    const mkdirCall = client.calls.find(
      (c) => c.method === "executeCommand" && c.args[0].includes("mkdir -p")
    );
    expect(mkdirCall).toBeDefined();
    expect(mkdirCall!.args[0]).toContain("chmod 700");

    const echoCall = client.calls.find(
      (c) => c.method === "executeCommand" && c.args[0].includes("authorized_keys")
    );
    expect(echoCall).toBeDefined();

    const chmodCall = client.calls.find(
      (c) => c.method === "executeCommand" && c.args[0].includes("chmod 600")
    );
    expect(chmodCall).toBeDefined();
  });

  it("user_add_ssh_key dedupes with grep -qxF and appends via printf (not echo)", async () => {
    const tool = findTool(userTools, "linux_user_add_ssh_key");
    await tool.handler(client, { public_key: "ssh-ed25519 AAAA... user@host" });

    const appendCall = client.calls.find(
      (c) => c.method === "executeCommand" && c.args[0].includes("authorized_keys") && c.args[0].includes("printf")
    );
    expect(appendCall).toBeDefined();
    expect(appendCall!.args[0]).toContain("grep -qxF");
    // Must not use echo (mangles backslashes under dash)
    expect(appendCall!.args[0]).not.toMatch(/\becho /);
  });

  it("user_add_ssh_key rejects a public key containing a newline", async () => {
    const tool = findTool(userTools, "linux_user_add_ssh_key");
    await expect(
      tool.handler(client, { public_key: "ssh-ed25519 AAAA\nssh-ed25519 BBBB attacker" })
    ).rejects.toThrow("must not contain newlines");
  });

  it("user_remove_ssh_key without confirm returns not-confirmed", async () => {
    const tool = findTool(userTools, "linux_user_remove_ssh_key");
    const result = await tool.handler(client, { pattern: "user@host", confirm: false });
    expect(result.success).toBe(false);
  });

  it("user_remove_ssh_key rejects empty pattern", async () => {
    const tool = findTool(userTools, "linux_user_remove_ssh_key");
    await expect(
      tool.handler(client, { pattern: "", confirm: true })
    ).rejects.toThrow("must not be empty");
  });
});

describe("Network tools", () => {
  let client: ReturnType<typeof createMockClient>;

  beforeEach(() => {
    client = createMockClient();
  });

  it("list_interfaces with json uses ip -j", async () => {
    (client as any).executeCommand = vi.fn(async (cmd: string) => {
      client.calls.push({ method: "executeCommand", args: [cmd] });
      return "[]";
    });

    const tool = findTool(networkTools, "linux_network_list_interfaces");
    await tool.handler(client, { json: true });

    const ipCall = client.calls.find(
      (c) => c.method === "executeCommand" && c.args[0].includes("ip -j addr")
    );
    expect(ipCall).toBeDefined();
  });

  it("show_connections defaults to listening only", async () => {
    const tool = findTool(networkTools, "linux_network_show_connections");
    await tool.handler(client, {});

    const ssCall = client.calls.find(
      (c) => c.method === "executeCommand" && c.args[0].includes("ss")
    );
    expect(ssCall).toBeDefined();
    expect(ssCall!.args[0]).toContain("-tunlp");
  });

  it("dns_config reads resolv.conf and resolvectl", async () => {
    const tool = findTool(networkTools, "linux_network_dns_config");
    await tool.handler(client, {});

    const cmds = client.calls.map((c) => c.args[0]);
    expect(cmds.some((c: string) => c.includes("resolv.conf"))).toBe(true);
    expect(cmds.some((c: string) => c.includes("resolvectl"))).toBe(true);
  });
});

describe("Package tools", () => {
  let client: ReturnType<typeof createMockClient>;

  beforeEach(() => {
    client = createMockClient();
  });

  it("package_install uses apt-get with shellQuote", async () => {
    const tool = findTool(packageTools, "linux_package_install");
    await tool.handler(client, { package: "nginx" });

    const installCall = client.calls.find(
      (c) => c.method === "executeCommand" && c.args[0].includes("apt-get install")
    );
    expect(installCall).toBeDefined();
    expect(installCall!.args[0]).toContain("'nginx'");
    // "--" must precede the package so a name can never be parsed as an apt option
    expect(installCall!.args[0]).toContain("-- 'nginx'");
  });

  it("package_install rejects an option-injection package name", async () => {
    const tool = findTool(packageTools, "linux_package_install");
    await expect(
      tool.handler(client, { package: "-oDPkg::Pre-Invoke::=touch /tmp/x" })
    ).rejects.toThrow("Invalid package name");

    // Nothing should have run — validation happens before any apt-get call
    expect(client.calls.filter((c) => c.method === "executeCommand")).toHaveLength(0);
  });

  it("package_remove rejects an option-injection package name", async () => {
    const tool = findTool(packageTools, "linux_package_remove");
    await expect(
      tool.handler(client, { package: "--reinstall" })
    ).rejects.toThrow("Invalid package name");
    expect(client.calls.filter((c) => c.method === "executeCommand")).toHaveLength(0);
  });

  it("package_install runs apt-get update first", async () => {
    const tool = findTool(packageTools, "linux_package_install");
    await tool.handler(client, { package: "nginx" });

    const updateCall = client.calls.find(
      (c) => c.method === "executeCommand" && c.args[0] === "apt-get update"
    );
    expect(updateCall).toBeDefined();

    // Update should come before install
    const updateIdx = client.calls.indexOf(updateCall!);
    const installCall = client.calls.find(
      (c) => c.method === "executeCommand" && c.args[0].includes("apt-get install")
    );
    const installIdx = client.calls.indexOf(installCall!);
    expect(updateIdx).toBeLessThan(installIdx);
  });

  it("package_update runs apt-get update", async () => {
    const tool = findTool(packageTools, "linux_package_update");
    await tool.handler(client, {});

    const updateCall = client.calls.find(
      (c) => c.method === "executeCommand" && c.args[0] === "apt-get update"
    );
    expect(updateCall).toBeDefined();
  });

  it("package_remove uses apt-get remove with shellQuote", async () => {
    const tool = findTool(packageTools, "linux_package_remove");
    await tool.handler(client, { package: "test-pkg" });

    const removeCall = client.calls.find(
      (c) => c.method === "executeCommand" && c.args[0].includes("apt-get remove")
    );
    expect(removeCall).toBeDefined();
    expect(removeCall!.args[0]).toContain("'test-pkg'");
  });

  it("package_list uses dpkg -l", async () => {
    const tool = findTool(packageTools, "linux_package_list_installed");
    await tool.handler(client, {});

    const listCall = client.calls.find(
      (c) => c.method === "executeCommand" && c.args[0].includes("dpkg -l")
    );
    expect(listCall).toBeDefined();
  });

  it("package_list with filter does not use shell pipe", async () => {
    (client as any).executeCommand = vi.fn(async (cmd: string) => {
      client.calls.push({ method: "executeCommand", args: [cmd] });
      return "ii  nginx  1.24  amd64  web server\nii  curl  8.5  amd64  URL tool\n";
    });

    const tool = findTool(packageTools, "linux_package_list_installed");
    const result = await tool.handler(client, { filter: "nginx" });

    // Should NOT use grep pipe
    const listCall = client.calls.find(
      (c) => c.method === "executeCommand" && c.args[0] === "dpkg -l"
    );
    expect(listCall).toBeDefined();

    // Filter applied in JS
    expect(result.packages).toContain("nginx");
    expect(result.packages).not.toContain("curl");
  });

  it("package_list propagates dpkg errors instead of masking as no matches", async () => {
    (client as any).executeCommand = vi.fn(async () => {
      throw new Error("Command failed with code 2: dpkg: error");
    });

    const tool = findTool(packageTools, "linux_package_list_installed");
    await expect(
      tool.handler(client, { filter: "anything" })
    ).rejects.toThrow("dpkg: error");
  });
});
