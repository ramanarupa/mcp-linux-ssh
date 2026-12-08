import { describe, it, expect, beforeEach } from "vitest";
import { CommandIncompleteError, ExecOptions } from "../linux-client.js";
import { fileTools } from "../tools/files.js";
import { systemTools } from "../tools/system.js";
import { serviceTools } from "../tools/services.js";
import { cronTools } from "../tools/cron.js";
import { wireguardTools } from "../tools/wireguard.js";
import { userTools } from "../tools/users.js";
import { networkTools } from "../tools/network.js";
import { packageTools } from "../tools/packages.js";
import { prompts } from "../prompts.js";

// ---------------------------------------------------------------------------
// Mock client
// ---------------------------------------------------------------------------

/** A responder's answer: stdout (exit 0), a full result, or undefined for "" / exit 0. */
type Resp = string | { code: number; stdout?: string; stderr?: string } | undefined;
type Responder = (cmd: string, opts: ExecOptions) => Resp | Promise<Resp>;

interface Call {
  method: string;
  cmd?: string;
  path?: string;
  content?: string;
  opts: any;
}

function createMockClient(respond: Responder = () => "", files: Record<string, string> = {}) {
  const calls: Call[] = [];
  const client: any = {
    calls,
    files,
    respond,
    sudoAvailable: true,
    async executeCommandRaw(cmd: string, opts: ExecOptions = {}) {
      calls.push({ method: "exec", cmd, opts });
      const r = await client.respond(cmd, opts);
      if (r === undefined) return { code: 0, stdout: "", stderr: "" };
      if (typeof r === "string") return { code: 0, stdout: r, stderr: "" };
      return { code: r.code, stdout: r.stdout ?? "", stderr: r.stderr ?? "" };
    },
    async executeCommand(cmd: string, opts: ExecOptions = {}) {
      const r = await client.executeCommandRaw(cmd, opts);
      if (r.code !== 0) throw new Error(`Command failed with code ${r.code}: ${r.stderr}`);
      return r.stdout;
    },
    async readFile(path: string, opts: any = {}) {
      calls.push({ method: "readFile", path, opts });
      if (!(path in files)) throw new Error(`Command failed with code 1: cat: ${path}: No such file or directory`);
      return files[path];
    },
    async readFileLimited(path: string, opts: any) {
      calls.push({ method: "readFileLimited", path, opts });
      const content = files[path] ?? "";
      return { content, size: Buffer.byteLength(content), truncated: false };
    },
    async writeFile(path: string, content: string, opts: any = {}) {
      calls.push({ method: "writeFile", path, content, opts });
      files[path] = content;
      return { bytes: Buffer.byteLength(content) };
    },
    async appendFile(path: string, content: string, opts: any = {}) {
      calls.push({ method: "appendFile", path, content, opts });
    },
  };
  return client;
}

type MockClient = ReturnType<typeof createMockClient>;

const execs = (c: MockClient): Call[] => c.calls.filter((x: Call) => x.method === "exec");
const cmds = (c: MockClient): string[] => execs(c).map((x) => x.cmd!);
const findExec = (c: MockClient, pred: (cmd: string) => boolean): Call | undefined => execs(c).find((x) => pred(x.cmd!));

function findTool(tools: any[], name: string) {
  const tool = tools.find((t: any) => t.name === name);
  if (!tool) throw new Error(`Tool not found: ${name}`);
  return tool;
}

/** A syntactically valid WireGuard key built from one character. */
const key = (ch: string) => ch.repeat(42) + "A=";

// ---------------------------------------------------------------------------
// Files
// ---------------------------------------------------------------------------

describe("File tools", () => {
  let client: MockClient;

  beforeEach(() => {
    client = createMockClient();
  });

  it("file_write writes through the atomic writeFile, with mode and sudo", async () => {
    const tool = findTool(fileTools, "linux_file_write");
    const result = await tool.handler(client, { path: "/etc/test file.conf", content: "hello", mode: "644", sudo: true });

    const write = client.calls.find((c: Call) => c.method === "writeFile");
    expect(write.path).toBe("/etc/test file.conf");
    expect(write.content).toBe("hello");
    expect(write.opts).toEqual({ sudo: true, mode: "644" });
    expect(result.bytes).toBe(5);
  });

  it("file_write with invalid mode throws without writing file", async () => {
    const tool = findTool(fileTools, "linux_file_write");
    await expect(tool.handler(client, { path: "/tmp/test", content: "hello", mode: "999" })).rejects.toThrow("Invalid file mode");
    expect(client.calls.find((c: Call) => c.method === "writeFile")).toBeUndefined();
  });

  it("file_read is capped and masks WireGuard keys", async () => {
    client.files["/etc/wireguard/wg0.conf"] = `[Interface]\nPrivateKey = ${key("p")}\n[Peer]\nPresharedKey = ${key("s")}\n`;
    const tool = findTool(fileTools, "linux_file_read");
    const result = await tool.handler(client, { path: "/etc/wireguard/wg0.conf", sudo: true });

    const read = client.calls.find((c: Call) => c.method === "readFileLimited");
    expect(read.opts).toEqual({ maxBytes: 256 * 1024, tailLines: undefined, sudo: true });
    expect(result.content).toContain("PrivateKey = [MASKED]");
    expect(result.content).toContain("PresharedKey = [MASKED]");
    expect(result.content).not.toContain(key("p"));
  });

  it("file_read masks a whole key file and the obfuscator key, unless reveal_secrets", async () => {
    client.files["/etc/wireguard/wg0.key"] = `${key("k")}\n`;
    client.files["/etc/wg0-obfuscator.conf"] = "[main]\nsource-lport = 33333\nkey = c2VjcmV0\n";
    const tool = findTool(fileTools, "linux_file_read");

    const keyFile = await tool.handler(client, { path: "/etc/wireguard/wg0.key" });
    expect(keyFile.content).toMatch(/^\[MASKED: secret file/);
    const obf = await tool.handler(client, { path: "/etc/wg0-obfuscator.conf" });
    expect(obf.content).toContain("key = [MASKED]");
    expect(obf.content).toContain("source-lport = 33333");
    const revealed = await tool.handler(client, { path: "/etc/wireguard/wg0.key", reveal_secrets: true });
    expect(revealed.content).toBe(`${key("k")}\n`);
  });

  it("file_read passes tail_lines and validates limits", async () => {
    const tool = findTool(fileTools, "linux_file_read");
    await tool.handler(client, { path: "/var/log/remote/router.log", tail_lines: 200, max_bytes: 4096 });
    const read = client.calls.find((c: Call) => c.method === "readFileLimited");
    expect(read.opts).toEqual({ maxBytes: 4096, tailLines: 200, sudo: false });
    await expect(tool.handler(client, { path: "/x", max_bytes: "1; reboot" })).rejects.toThrow("Invalid max_bytes");
  });

  it("file_delete without confirm returns not-confirmed", async () => {
    const tool = findTool(fileTools, "linux_file_delete");
    const result = await tool.handler(client, { path: "/tmp/test", confirm: false });
    expect(result.success).toBe(false);
    expect(execs(client)).toHaveLength(0);
  });

  it("file_delete quotes the path and ends option parsing", async () => {
    const tool = findTool(fileTools, "linux_file_delete");
    await tool.handler(client, { path: "/tmp/test'file", confirm: true, sudo: true });
    const rm = execs(client)[0];
    expect(rm.cmd).toBe("rm -f -- '/tmp/test'\\''file'");
    expect(rm.opts).toEqual({ sudo: true });
  });

  it("file_append streams the content through appendFile", async () => {
    const tool = findTool(fileTools, "linux_file_append");
    await tool.handler(client, { path: "/etc/hosts", content: "10.0.0.1 a\n", sudo: true });
    const append = client.calls.find((c: Call) => c.method === "appendFile");
    expect(append.content).toBe("10.0.0.1 a\n");
    expect(append.opts).toEqual({ sudo: true });
  });

  it("file_search_content uses -F and shellQuote", async () => {
    const tool = findTool(fileTools, "linux_file_search_content");
    await tool.handler(client, { directory: "/etc", pattern: "test$pattern" });
    const grep = cmds(client).find((c) => c.includes("grep"))!;
    expect(grep).toContain("-F --");
    expect(grep).toContain("'test$pattern'");
  });

  it("file_search_content reports no matches for grep exit 1 and for an empty find", async () => {
    client.respond = (cmd: string) => (cmd.startsWith("grep") ? { code: 1 } : "");
    const tool = findTool(fileTools, "linux_file_search_content");
    const grepResult = await tool.handler(client, { directory: "/etc", pattern: "nope" });
    expect(grepResult.message).toBe("No matches found");
    const findResult = await tool.handler(client, { directory: "/etc", pattern: "nope", file_pattern: "*.conf" });
    expect(findResult.message).toBe("No matches found");
    expect(cmds(client).some((c) => c.startsWith("find ") && c.endsWith("{} +"))).toBe(true);
  });

  it("file_search_content throws on errors with nothing found, and suggests sudo", async () => {
    client.respond = () => ({ code: 2, stderr: "grep: /etc/wireguard: Permission denied" });
    const tool = findTool(fileTools, "linux_file_search_content");
    await expect(tool.handler(client, { directory: "/etc/wireguard", pattern: "x" })).rejects.toThrow("retry with sudo: true");
  });

  it("file_search_content masks keys in matches", async () => {
    client.respond = () => `/etc/wireguard/wg0.conf:PrivateKey = ${key("p")}\n`;
    const tool = findTool(fileTools, "linux_file_search_content");
    const result = await tool.handler(client, { directory: "/etc/wireguard", pattern: "PrivateKey", sudo: true });
    expect(result.matches).toContain("PrivateKey = [MASKED]");
  });

  it("file_backup uses cp -a, refuses an existing destination and quotes both paths", async () => {
    const tool = findTool(fileTools, "linux_file_backup");
    await tool.handler(client, { path: "/etc/config", backup_path: "/tmp/backup" });
    const cp = cmds(client)[0];
    expect(cp).toContain("if [ -e '/tmp/backup' ]");
    expect(cp).toContain("cp -a -- '/etc/config' '/tmp/backup'");
  });

  it("file_backup defaults to a dated .bak name", async () => {
    const tool = findTool(fileTools, "linux_file_backup");
    const result = await tool.handler(client, { path: "/etc/ssh/sshd_config" });
    expect(result.backup_path).toMatch(/^\/etc\/ssh\/sshd_config\.bak-\d{8}-\d{6}$/);
  });
});

// ---------------------------------------------------------------------------
// System
// ---------------------------------------------------------------------------

describe("System tools", () => {
  let client: MockClient;

  beforeEach(() => {
    client = createMockClient();
  });

  it("execute_command without confirm returns not-confirmed", async () => {
    const tool = findTool(systemTools, "linux_system_execute_command");
    const result = await tool.handler(client, { command: "ls", confirm: false });
    expect(result.success).toBe(false);
    expect(execs(client)).toHaveLength(0);
  });

  it("execute_command reports a non-zero exit with stdout and stderr instead of throwing", async () => {
    client.respond = () => ({ code: 3, stdout: "partial output", stderr: "boom" });
    const tool = findTool(systemTools, "linux_system_execute_command");
    const result = await tool.handler(client, { command: "false", confirm: true });
    expect(result).toEqual({ success: false, exit_code: 3, output: "partial output", stderr: "boom" });
  });

  it("execute_command passes sudo and timeout_ms", async () => {
    const tool = findTool(systemTools, "linux_system_execute_command");
    const result = await tool.handler(client, { command: "uptime", confirm: true, sudo: true, timeout_ms: 120000 });
    expect(result.success).toBe(true);
    expect(execs(client)[0]).toMatchObject({ cmd: "uptime", opts: { sudo: true, timeout: 120000 } });
  });

  it("execute_command validates timeout_ms", async () => {
    const tool = findTool(systemTools, "linux_system_execute_command");
    await expect(tool.handler(client, { command: "x", confirm: true, timeout_ms: 10 })).rejects.toThrow("Invalid timeout_ms");
  });

  it("execute_command returns the output so far on a timeout", async () => {
    client.respond = () => {
      throw new CommandIncompleteError("Command timed out after 1000ms", "timeout", "half", "");
    };
    const tool = findTool(systemTools, "linux_system_execute_command");
    const result = await tool.handler(client, { command: "sleep 100", confirm: true });
    expect(result).toMatchObject({ success: false, timed_out: true, output: "half" });
  });

  it("execute_command masks WireGuard keys unless reveal_secrets", async () => {
    client.respond = () => `PrivateKey = ${key("p")}\n`;
    const tool = findTool(systemTools, "linux_system_execute_command");
    const masked = await tool.handler(client, { command: "cat x", confirm: true });
    expect(masked.output).toBe("PrivateKey = [MASKED]\n");
    const shown = await tool.handler(client, { command: "cat x", confirm: true, reveal_secrets: true });
    expect(shown.output).toContain(key("p"));
  });

  it("system_reboot without confirm returns not-confirmed", async () => {
    const tool = findTool(systemTools, "linux_system_reboot");
    const result = await tool.handler(client, { confirm: false });
    expect(result.success).toBe(false);
    expect(execs(client)).toHaveLength(0);
  });

  it("system_reboot schedules the reboot with systemd-run as root", async () => {
    const tool = findTool(systemTools, "linux_system_reboot");
    const result = await tool.handler(client, { confirm: true });
    expect(result.success).toBe(true);
    expect(execs(client)[0]).toMatchObject({ cmd: "systemd-run --on-active=5 /bin/systemctl reboot", opts: { sudo: true } });
  });

  it("list_processes rejects injection via count", async () => {
    const tool = findTool(systemTools, "linux_system_list_processes");
    await expect(tool.handler(client, { count: "1; reboot" })).rejects.toThrow("Invalid count");
    await expect(tool.handler(client, { count: -1 })).rejects.toThrow("Invalid count");
  });

  it("system_info runs multiple commands", async () => {
    const tool = findTool(systemTools, "linux_system_info");
    await tool.handler(client, {});
    expect(cmds(client)).toEqual(expect.arrayContaining(["hostname", "uname -a", "uptime", "free -h"]));
  });
});

// ---------------------------------------------------------------------------
// Services
// ---------------------------------------------------------------------------

describe("Service tools", () => {
  let client: MockClient;

  beforeEach(() => {
    client = createMockClient();
  });

  it("service_control with invalid service name or action throws", async () => {
    const tool = findTool(serviceTools, "linux_service_control");
    await expect(tool.handler(client, { service: "../etc/passwd", action: "start" })).rejects.toThrow("Invalid service name");
    await expect(tool.handler(client, { service: "nginx", action: "exploit" })).rejects.toThrow("Invalid action");
    await expect(tool.handler(client, { service: "nginx", action: "toString" })).rejects.toThrow("Invalid action");
  });

  it("service_control runs mutating actions as root", async () => {
    const tool = findTool(serviceTools, "linux_service_control");
    const result = await tool.handler(client, { service: "nginx", action: "restart" });
    expect(result.success).toBe(true);
    expect(execs(client)[0]).toMatchObject({ cmd: "systemctl restart 'nginx'", opts: { sudo: true } });
  });

  it("service_control supports enable-now and daemon-reload (no unit)", async () => {
    const tool = findTool(serviceTools, "linux_service_control");
    await tool.handler(client, { service: "wg-quick@wg0", action: "enable-now" });
    await tool.handler(client, { action: "daemon-reload" });
    expect(cmds(client)).toEqual(["systemctl enable --now 'wg-quick@wg0'", "systemctl daemon-reload"]);
  });

  it("service_control accepts socket units", async () => {
    const tool = findTool(serviceTools, "linux_service_control");
    await tool.handler(client, { service: "ssh.socket", action: "restart" });
    expect(cmds(client)[0]).toBe("systemctl restart 'ssh.socket'");
  });

  it("service_control propagates errors for mutating actions", async () => {
    client.respond = () => ({ code: 1, stderr: "Failed to restart nonexistent.service" });
    const tool = findTool(serviceTools, "linux_service_control");
    await expect(tool.handler(client, { service: "nonexistent", action: "restart" })).rejects.toThrow("Failed to restart");
  });

  it("service_control status returns output for stopped services (exit 3)", async () => {
    client.respond = () => ({ code: 3, stdout: "● nginx.service\n   Active: inactive (dead)" });
    const tool = findTool(serviceTools, "linux_service_control");
    const result = await tool.handler(client, { service: "nginx", action: "status" });
    expect(result.success).toBe(true);
    expect(result.output).toContain("inactive");
    expect(result.exit_code).toBe(3);
  });

  it("service_control status throws for unit not found (exit 4)", async () => {
    client.respond = () => ({ code: 4, stderr: "Unit nonexistent.service could not be found." });
    const tool = findTool(serviceTools, "linux_service_control");
    await expect(tool.handler(client, { service: "nonexistent", action: "status" })).rejects.toThrow("could not be found");
  });

  it("service_control is-active reports the state without throwing", async () => {
    client.respond = () => ({ code: 3, stdout: "inactive\n" });
    const tool = findTool(serviceTools, "linux_service_control");
    const result = await tool.handler(client, { service: "dnsmasq", action: "is-active" });
    expect(result).toMatchObject({ success: true, state: "inactive", exit_code: 3 });
  });

  it("service_show validates name; service_list validates state", async () => {
    await expect(findTool(serviceTools, "linux_service_show").handler(client, { service: "$(cmd)" })).rejects.toThrow(
      "Invalid service name"
    );
    await expect(
      findTool(serviceTools, "linux_service_list").handler(client, { state: "running; cat /etc/shadow" })
    ).rejects.toThrow("Invalid state");
  });

  it("service_logs reads as root with ISO timestamps and since/until", async () => {
    const tool = findTool(serviceTools, "linux_service_logs");
    await tool.handler(client, { service: "wg-quick@wg0", lines: 20, since: "-1h", until: "2026-12-08 10:00" });
    expect(execs(client)[0]).toMatchObject({
      cmd: "journalctl -u 'wg-quick@wg0' -n 20 --no-pager -o short-iso --since='-1h' --until='2026-12-08 10:00'",
      opts: { sudo: true },
    });
  });

  it("service_logs rejects bad names, lines and times", async () => {
    const tool = findTool(serviceTools, "linux_service_logs");
    await expect(tool.handler(client, { service: "bad;name" })).rejects.toThrow("Invalid service name");
    await expect(tool.handler(client, { service: "sshd", lines: "50; reboot" })).rejects.toThrow("Invalid lines");
    await expect(tool.handler(client, { service: "sshd", since: "x'; reboot" })).rejects.toThrow("Invalid since");
  });
});

// ---------------------------------------------------------------------------
// Cron
// ---------------------------------------------------------------------------

describe("Cron tools", () => {
  let client: MockClient;
  const crontab = (content: string): Responder => (cmd) => (cmd === "crontab -l" ? content : "");
  const written = (c: MockClient) => cmds(c).find((x) => x.includes("| crontab -"))!;

  beforeEach(() => {
    client = createMockClient();
  });

  it("cron_add uses heredoc delimiter", async () => {
    const tool = findTool(cronTools, "linux_cron_add");
    await tool.handler(client, { schedule: "0 2 * * *", command: "/root/backup.sh" });
    expect(written(client)).toContain("EOFMCP");
  });

  it("cron_add rejects a command containing a newline (crontab line injection)", async () => {
    const tool = findTool(cronTools, "linux_cron_add");
    await expect(tool.handler(client, { schedule: "0 2 * * *", command: "/bin/x\n0 0 * * * evil" })).rejects.toThrow(
      "must not contain newlines"
    );
  });

  it("cron_add propagates non-'no crontab' errors", async () => {
    client.respond = (cmd: string) => (cmd === "crontab -l" ? { code: 1, stderr: "permission denied" } : "");
    const tool = findTool(cronTools, "linux_cron_add");
    await expect(tool.handler(client, { schedule: "0 2 * * *", command: "/root/backup.sh" })).rejects.toThrow("permission denied");
    expect(written(client)).toBeUndefined();
  });

  it("cron_add avoids delimiter collision", async () => {
    client.respond = crontab("# existing\nEOFMCP\n0 1 * * * /old/job");
    const tool = findTool(cronTools, "linux_cron_add");
    await tool.handler(client, { schedule: "0 2 * * *", command: "/root/backup.sh" });
    expect(written(client)).toContain("EOFMCP1");
  });

  it("cron_remove filters matching lines", async () => {
    client.respond = crontab("0 1 * * * /old/job\n0 2 * * * /remove/this");
    const tool = findTool(cronTools, "linux_cron_remove");
    const result = await tool.handler(client, { pattern: "/remove/this", confirm: true });
    expect(result.success).toBe(true);
    expect(written(client)).not.toContain("/remove/this");
    expect(written(client)).toContain("/old/job");
  });

  it("cron_remove without confirm returns not-confirmed; empty pattern throws", async () => {
    const tool = findTool(cronTools, "linux_cron_remove");
    expect((await tool.handler(client, { pattern: "test", confirm: false })).success).toBe(false);
    await expect(tool.handler(client, { pattern: "", confirm: true })).rejects.toThrow("must not be empty");
  });

  it("cron_remove removes a job together with its comments", async () => {
    client.respond = crontab("# Daily backup\n# Runs at 2am\n0 2 * * * /root/backup.sh\n0 3 * * * /other.sh");
    const tool = findTool(cronTools, "linux_cron_remove");
    const result = await tool.handler(client, { pattern: "/root/backup.sh", confirm: true });
    expect(result.message).toBe("1 cron job(s) removed");
    expect(written(client)).not.toContain("Daily backup");
    expect(written(client)).not.toContain("/root/backup.sh");
    expect(written(client)).toContain("/other.sh");
  });

  it("cron_remove preserves env vars and header comments separated by a blank line", async () => {
    client.respond = crontab("MAILTO=admin@example.com\n# managed by tool\n\n# backup\n0 2 * * * /root/backup.sh\n0 3 * * * /other.sh");
    const tool = findTool(cronTools, "linux_cron_remove");
    await tool.handler(client, { pattern: "/root/backup.sh", confirm: true });
    expect(written(client)).toContain("MAILTO=admin@example.com");
    expect(written(client)).toContain("managed by tool");
    expect(written(client)).not.toContain("# backup");
  });

  it("cron_remove recognises @midnight as a cron job", async () => {
    client.respond = crontab("# backup\n@midnight /root/backup.sh\n0 3 * * * /other.sh");
    const tool = findTool(cronTools, "linux_cron_remove");
    const result = await tool.handler(client, { pattern: "backup", confirm: true });
    expect(result.message).toBe("1 cron job(s) removed");
    expect(written(client)).not.toContain("@midnight");
  });

  it("cron_remove with no crontab returns 0 removed instead of throwing", async () => {
    client.respond = (cmd: string) => (cmd === "crontab -l" ? { code: 1, stderr: "no crontab for root" } : "");
    const tool = findTool(cronTools, "linux_cron_remove");
    const result = await tool.handler(client, { pattern: "anything", confirm: true });
    expect(result.success).toBe(true);
    expect(result.message).toContain("0");
  });
});

// ---------------------------------------------------------------------------
// WireGuard
// ---------------------------------------------------------------------------

interface WgState {
  /** Config on disk, or null when it does not exist. */
  config: string | null;
  /** Network interface exists. */
  up: boolean;
  /** wg-quick@ unit active. */
  active: boolean;
  /** wg-quick@ unit enabled at boot (default: same as active). */
  enabled?: boolean;
}

/** Simulates the server side of the WireGuard tools; `extra` handles a command first when it returns non-undefined. */
function wgClient(state: WgState, extra?: (cmd: string, opts: ExecOptions) => Resp | "pass") {
  return createMockClient((cmd, opts) => {
    const r = extra?.(cmd, opts);
    if (r !== "pass" && r !== undefined) return r;
    if (cmd.includes('mkdir -p -- "$d"')) return `${cmd.match(/^b='([^']+)'/m)![1]}\n`;
    if (cmd.startsWith("cat -- '/etc/wireguard/") && cmd.endsWith(".conf'")) {
      return state.config === null ? { code: 1, stderr: "cat: wg0.conf: No such file or directory" } : state.config;
    }
    if (cmd.startsWith("if [ -e '/etc/wireguard/")) return state.config === null ? "no\n" : "yes\n";
    if (cmd.startsWith("ip link show dev")) return state.up ? "5: wg0: <POINTOPOINT,NOARP,UP>" : { code: 1, stderr: 'Device "wg0" does not exist.' };
    if (cmd.startsWith("systemctl is-active")) return state.active ? "" : { code: 3 };
    if (cmd.startsWith("systemctl is-enabled")) return (state.enabled ?? state.active) ? "" : { code: 1 };
    if (cmd === "wg genkey") return `${key("g")}\n`;
    if (cmd === "wg pubkey") return `${key("P")}\n`;
    return "";
  });
}

const writes = (c: MockClient) => c.calls.filter((x: Call) => x.method === "writeFile");
const lastWrite = (c: MockClient): string => writes(c)[writes(c).length - 1].content!;

describe("WireGuard tools — remove_peer parsing", () => {
  it("removes a peer whose block starts with a comment right after [Peer] (single peer)", async () => {
    // Real-world shape: a comment line directly under [Peer]
    const config = [
      "[Interface]",
      `PrivateKey = ${key("p")}`,
      "Address = 10.0.5.2/32",
      "Table = off",
      "",
      "[Peer]",
      "# home router (10.0.5.1). Endpoint is the LOCAL obfuscator",
      `PublicKey = ${key("B")}`,
      "Endpoint = 127.0.0.1:33333",
      "AllowedIPs = 10.0.5.0/24, 0.0.0.0/0",
      "",
    ].join("\n");
    const client = wgClient({ config, up: true, active: true });
    const tool = findTool(wireguardTools, "linux_wireguard_remove_peer");
    const result = await tool.handler(client, { interface: "wg0", public_key: key("B"), confirm: true });

    expect(result.success).toBe(true);
    const out = lastWrite(client);
    expect(out).not.toContain(key("B"));
    expect(out).not.toContain("127.0.0.1:33333");
    expect(out).not.toContain("0.0.0.0/0");
    expect(out).not.toContain("home router");
    expect(out).toBe(`[Interface]\nPrivateKey = ${key("p")}\nAddress = 10.0.5.2/32\nTable = off\n`);
  });

  it("does not hand a removed peer's settings to the previous peer (comments inside blocks)", async () => {
    const config = [
      "[Interface]",
      `PrivateKey = ${key("p")}`,
      "",
      "[Peer]",
      "# Peer A — keep",
      `PublicKey = ${key("A")}`,
      "AllowedIPs = 10.0.5.0/24",
      "",
      "[Peer]",
      "# Peer B — remove",
      `PublicKey = ${key("B")}`,
      "Endpoint = 127.0.0.1:33333",
      "AllowedIPs = 10.0.6.0/24, 0.0.0.0/0",
      "PersistentKeepalive = 25",
      "",
    ].join("\n");
    const client = wgClient({ config, up: true, active: true });
    const tool = findTool(wireguardTools, "linux_wireguard_remove_peer");
    await tool.handler(client, { interface: "wg0", public_key: key("B"), confirm: true });

    const out = lastWrite(client);
    expect(out).toContain(`# Peer A — keep\nPublicKey = ${key("A")}\nAllowedIPs = 10.0.5.0/24`);
    expect(out).not.toContain(key("B"));
    expect(out).not.toContain("10.0.6.0/24");
    expect(out).not.toContain("PersistentKeepalive");
    expect(out.match(/\[Peer\]/g)).toHaveLength(1);
  });

  it("keeps a comment that heads the next peer (no blank separator)", async () => {
    const config = [
      "[Interface]",
      `PrivateKey = ${key("p")}`,
      "",
      "[Peer]",
      `PublicKey = ${key("T")}`,
      "AllowedIPs = 10.0.0.2/32",
      "# Peer B",
      "[Peer]",
      `PublicKey = ${key("B")}`,
      "AllowedIPs = 10.0.0.3/32",
    ].join("\n");
    const client = wgClient({ config, up: true, active: true });
    await findTool(wireguardTools, "linux_wireguard_remove_peer").handler(client, {
      interface: "wg0",
      public_key: key("T"),
      confirm: true,
    });
    const out = lastWrite(client);
    expect(out).not.toContain(key("T"));
    expect(out).toContain(`# Peer B\n[Peer]\nPublicKey = ${key("B")}`);
  });

  it("removes the leading comment of the target and keeps the others (multi-peer)", async () => {
    const config = [
      "[Interface]",
      `PrivateKey = ${key("p")}`,
      "Address = 10.0.0.1/24",
      "",
      "# Peer A",
      "[Peer]",
      `PublicKey = ${key("A")}`,
      "AllowedIPs = 10.0.0.2/32",
      "",
      "# Peer B",
      "[Peer]",
      `PublicKey = ${key("B")}`,
      "AllowedIPs = 10.0.0.3/32",
      "",
    ].join("\n");
    const client = wgClient({ config, up: true, active: true });
    await findTool(wireguardTools, "linux_wireguard_remove_peer").handler(client, {
      interface: "wg0",
      public_key: key("A"),
      confirm: true,
    });
    const out = lastWrite(client);
    expect(out).not.toContain("# Peer A");
    expect(out).not.toContain(key("A"));
    expect(out).toContain(`# Peer B\n[Peer]\nPublicKey = ${key("B")}\nAllowedIPs = 10.0.0.3/32`);
    expect(out).toContain("Address = 10.0.0.1/24");
  });

  it("matches the whole key, not a prefix, and ignores inline comments", async () => {
    const config = [
      "[Interface]",
      `PrivateKey = ${key("p")}`,
      "",
      "[Peer]",
      `PublicKey = AAABBBCCC # short`,
      "AllowedIPs = 10.0.0.2/32",
      "",
      "[Peer]",
      "PublicKey = AAABBBCCCDDD",
      "AllowedIPs = 10.0.0.3/32",
    ].join("\n");
    const client = wgClient({ config, up: true, active: true });
    await findTool(wireguardTools, "linux_wireguard_remove_peer").handler(client, {
      interface: "wg0",
      public_key: "AAABBBCCC",
      confirm: true,
    });
    const out = lastWrite(client);
    expect(out).not.toContain("# short");
    expect(out).toContain("AAABBBCCCDDD");
  });

  it("reports a missing peer without writing", async () => {
    const client = wgClient({ config: `[Interface]\nPrivateKey = ${key("p")}\n`, up: true, active: true });
    const result = await findTool(wireguardTools, "linux_wireguard_remove_peer").handler(client, {
      interface: "wg0",
      public_key: key("Z"),
      confirm: true,
    });
    expect(result.success).toBe(false);
    expect(writes(client)).toHaveLength(0);
  });

  it("without confirm returns not-confirmed", async () => {
    const client = wgClient({ config: "", up: true, active: true });
    const result = await findTool(wireguardTools, "linux_wireguard_remove_peer").handler(client, {
      interface: "wg0",
      public_key: "key",
      confirm: false,
    });
    expect(result.success).toBe(false);
    expect(execs(client)).toHaveLength(0);
  });
});

describe("WireGuard tools — applying changes", () => {
  const base = `[Interface]\nPrivateKey = ${key("p")}\nAddress = 10.0.0.1/24\nTable = off\n`;

  it("add_peer keeps a dated backup, writes 600 as root and syncs through a temp file", async () => {
    const client = wgClient({ config: base, up: true, active: true });
    const result = await findTool(wireguardTools, "linux_wireguard_add_peer").handler(client, {
      interface: "wg0",
      public_key: key("B"),
      allowed_ips: ["10.0.0.2/32"],
      endpoint: "1.2.3.4:51820",
      persistent_keepalive: 25,
      comment: "phone",
    });

    expect(result).toMatchObject({ success: true, applied: true });
    expect(result.backup_path).toMatch(/^\/etc\/wireguard\/backup\/wg0\.conf\.\d{8}-\d{6}$/);
    const backup = findExec(client, (c) => c.includes(`cp -a -- '/etc/wireguard/wg0.conf' "$b"`))!;
    expect(backup.opts).toEqual({ sudo: true });
    // root-only directory, unique name within one second, only the newest 10 copies kept
    expect(backup.cmd).toContain('chmod 700 -- "$d"');
    expect(backup.cmd).toContain('while [ -e "$b" ]');
    expect(backup.cmd).toContain('grep -vxF -- "$b" | sort -V | head -n -9');
    const write = writes(client)[0];
    expect(write.opts).toEqual({ sudo: true, mode: "600" });
    expect(write.content).toContain(`# phone\n[Peer]\nPublicKey = ${key("B")}\nAllowedIPs = 10.0.0.2/32\nEndpoint = 1.2.3.4:51820\nPersistentKeepalive = 25`);

    const sync = findExec(client, (c) => c.includes("wg syncconf"))!;
    expect(sync.cmd).toContain("mktemp");
    expect(sync.cmd).toContain(`wg-quick strip 'wg0' > "$t"`);
    expect(sync.cmd).not.toContain("| wg syncconf");
    expect(sync.opts).toEqual({ sudo: true });
  });

  it("syncconf keeps the running ListenPort, FwMark and key when the config leaves them out", async () => {
    const client = wgClient({ config: `[Interface]\nPrivateKey = ${key("p")}\nTable = off\n`, up: true, active: true });
    await findTool(wireguardTools, "linux_wireguard_add_peer").handler(client, {
      interface: "wg0",
      public_key: key("B"),
      allowed_ips: ["10.0.0.2/32"],
    });
    const sync = findExec(client, (c) => c.includes("wg syncconf"))!.cmd!;
    for (const field of ["private-key", "listen-port", "fwmark"]) expect(sync).toContain(`wg show 'wg0' ${field}`);
    expect(sync).toContain(`grep -qiE '^[[:space:]]*ListenPort[[:space:]]*=' "$t"`);
    expect(sync).toContain(`trap 'rm -f -- "$t" "$t2"' EXIT`);
    expect(sync.trim().endsWith(`wg syncconf 'wg0' "$t"`)).toBe(true);
  });

  it("add_peer on a down interface only changes the config", async () => {
    const client = wgClient({ config: base, up: false, active: false });
    const result = await findTool(wireguardTools, "linux_wireguard_add_peer").handler(client, {
      interface: "wg_spare",
      public_key: key("B"),
      allowed_ips: ["10.9.9.1/32"],
    });
    expect(result).toMatchObject({ success: true, applied: false });
    expect(cmds(client).some((c) => c.includes("syncconf") || c.includes("wg-quick"))).toBe(false);
  });

  it("add_peer never takes the interface down when syncconf fails: restores and re-syncs", async () => {
    let syncs = 0;
    const client = wgClient({ config: base, up: true, active: true }, (cmd) => {
      if (cmd.includes("wg syncconf")) {
        syncs++;
        return syncs === 1 ? { code: 1, stderr: "Line unrecognized" } : "";
      }
      return "pass";
    });
    await expect(
      findTool(wireguardTools, "linux_wireguard_add_peer").handler(client, {
        interface: "wg0",
        public_key: key("B"),
        allowed_ips: ["10.0.0.2/32"],
      })
    ).rejects.toThrow(/previous config was restored and the running interface re-synced[\s\S]*not taken down/);

    expect(syncs).toBe(2);
    expect(cmds(client).some((c) => c.includes("wg-quick down") || c.includes("wg-quick up"))).toBe(false);
    const restore = findExec(client, (c) => /^cp -a -- '\/etc\/wireguard\/backup\/wg0\.conf\.\d{8}-\d{6}' '\/etc\/wireguard\/wg0\.conf'$/.test(c));
    expect(restore).toBeDefined();
  });

  it("add_peer says so when even the re-sync of the restored config fails", async () => {
    const client = wgClient({ config: base, up: true, active: true }, (cmd) =>
      cmd.includes("wg syncconf") ? { code: 1, stderr: "nope" } : "pass"
    );
    await expect(
      findTool(wireguardTools, "linux_wireguard_add_peer").handler(client, {
        interface: "wg0",
        public_key: key("B"),
        allowed_ips: ["10.0.0.2/32"],
      })
    ).rejects.toThrow("re-syncing the running interface failed");
  });

  it("add_peer refuses a key that is already there", async () => {
    const client = wgClient({ config: `${base}\n[Peer]\nPublicKey = ${key("B")}\nAllowedIPs = 10.0.0.2/32\n`, up: true, active: true });
    const result = await findTool(wireguardTools, "linux_wireguard_add_peer").handler(client, {
      interface: "wg0",
      public_key: key("B"),
      allowed_ips: ["10.0.0.9/32"],
    });
    expect(result.success).toBe(false);
    expect(result.message).toContain("already in");
    expect(writes(client)).toHaveLength(0);
  });

  it("add_peer refuses an AllowedIPs prefix another peer already has (host bits and /32 normalised)", async () => {
    const client = wgClient({ config: `${base}\n[Peer]\nPublicKey = ${key("A")}\nAllowedIPs = 10.0.0.2/32, 10.10.0.0/16\n`, up: true, active: true });
    const tool = findTool(wireguardTools, "linux_wireguard_add_peer");
    const r1 = await tool.handler(client, { interface: "wg0", public_key: key("B"), allowed_ips: ["10.0.0.2"] });
    expect(r1.success).toBe(false);
    expect(r1.message).toContain(key("A"));
    const r2 = await tool.handler(client, { interface: "wg0", public_key: key("B"), allowed_ips: ["10.10.5.5/16"] });
    expect(r2.success).toBe(false);
    // A longer prefix inside another peer's range is legal (longest-prefix match)
    const r3 = await tool.handler(client, { interface: "wg0", public_key: key("B"), allowed_ips: ["10.10.5.0/24"] });
    expect(r3.success).toBe(true);
  });

  it("add_peer refuses a default route unless Table = off (or allow_default_route)", async () => {
    const noTable = `[Interface]\nPrivateKey = ${key("p")}\nAddress = 10.0.0.1/24\n`;
    const tool = findTool(wireguardTools, "linux_wireguard_add_peer");

    const refused = wgClient({ config: noTable, up: true, active: true });
    const r1 = await tool.handler(refused, { interface: "wg0", public_key: key("B"), allowed_ips: ["10.0.0.2/32", "0.0.0.0/0"] });
    expect(r1.success).toBe(false);
    expect(r1.message).toContain("Table = off");
    expect(writes(refused)).toHaveLength(0);

    const v6 = wgClient({ config: noTable, up: true, active: true });
    expect((await tool.handler(v6, { interface: "wg0", public_key: key("B"), allowed_ips: ["::/0"] })).success).toBe(false);

    const tableOff = wgClient({ config: base, up: true, active: true });
    expect((await tool.handler(tableOff, { interface: "wg0", public_key: key("B"), allowed_ips: ["0.0.0.0/0"] })).success).toBe(true);

    const tableNum = wgClient({ config: noTable.replace("Address", "Table = 214\nAddress"), up: true, active: true });
    expect((await tool.handler(tableNum, { interface: "wg0", public_key: key("B"), allowed_ips: ["0.0.0.0/0"] })).success).toBe(true);

    const forced = wgClient({ config: noTable, up: true, active: true });
    expect(
      (await tool.handler(forced, { interface: "wg0", public_key: key("B"), allowed_ips: ["0.0.0.0/0"], allow_default_route: true })).success
    ).toBe(true);
  });

  it("add_peer validates every field written into the config", async () => {
    const client = wgClient({ config: base, up: true, active: true });
    const tool = findTool(wireguardTools, "linux_wireguard_add_peer");
    const ok = { interface: "wg0", public_key: key("B"), allowed_ips: ["10.0.0.2/32"] };
    await expect(tool.handler(client, { ...ok, public_key: "peerkey" })).rejects.toThrow("Invalid public key");
    await expect(tool.handler(client, { ...ok, allowed_ips: ["10.0.0.2/32\nPostUp = x"] })).rejects.toThrow("Invalid IP");
    await expect(tool.handler(client, { ...ok, endpoint: "1.2.3.4:51820\nPostUp = x" })).rejects.toThrow("Invalid endpoint");
    await expect(tool.handler(client, { ...ok, persistent_keepalive: "25\nPostUp = x" })).rejects.toThrow("Invalid persistent_keepalive");
    await expect(tool.handler(client, { ...ok, preshared_key: "short" })).rejects.toThrow("Invalid preshared key");
    expect(writes(client)).toHaveLength(0);
  });

  it("add_peer reads the PSK from a file on the server and does not return it", async () => {
    const client = wgClient({ config: base, up: true, active: true }, (cmd) =>
      cmd === "cat -- '/etc/wireguard/clients/peer.psk'" ? `${key("s")}\n` : "pass"
    );
    const result = await findTool(wireguardTools, "linux_wireguard_add_peer").handler(client, {
      interface: "wg0",
      public_key: key("B"),
      allowed_ips: ["10.0.0.2/32"],
      preshared_key_file: "/etc/wireguard/clients/peer.psk",
    });
    expect(lastWrite(client)).toContain(`PresharedKey = ${key("s")}`);
    expect(JSON.stringify(result)).not.toContain(key("s"));
    expect(findExec(client, (c) => c.includes("peer.psk"))?.opts).toEqual({ sudo: true });
  });

  it("add_peer reports a missing config", async () => {
    const client = wgClient({ config: null, up: false, active: false });
    await expect(
      findTool(wireguardTools, "linux_wireguard_add_peer").handler(client, {
        interface: "wg9",
        public_key: key("B"),
        allowed_ips: ["10.0.0.2/32"],
      })
    ).rejects.toThrow("Config /etc/wireguard/wg9.conf not found");
  });
});

describe("WireGuard tools — create_interface", () => {
  it("validates name and numeric fields", async () => {
    const client = wgClient({ config: null, up: false, active: false });
    const tool = findTool(wireguardTools, "linux_wireguard_create_interface");
    await expect(tool.handler(client, { interface: "bad;name", addresses: ["10.0.0.1/24"] })).rejects.toThrow("Invalid interface name");
    await expect(tool.handler(client, { interface: "wg_far_too_long_name", addresses: ["10.0.0.1/24"] })).rejects.toThrow("longer than 15");
    await expect(
      tool.handler(client, { interface: "wg0", addresses: ["10.0.0.1/24"], listen_port: "51820\nPostUp = rm -rf /" })
    ).rejects.toThrow("Invalid listen_port");
    await expect(tool.handler(client, { interface: "wg0", addresses: ["10.0.0.1/24"], table: "off\nPostUp=x" })).rejects.toThrow(
      "Invalid table"
    );
    expect(writes(client)).toHaveLength(0);
  });

  it("writes the config (600, root) and starts it through systemd", async () => {
    const client = wgClient({ config: null, up: false, active: false });
    const result = await findTool(wireguardTools, "linux_wireguard_create_interface").handler(client, {
      interface: "wg0",
      addresses: ["10.0.0.1/24"],
      listen_port: 51820,
      mtu: 1420,
      table: "off",
    });

    expect(result).toMatchObject({ success: true, public_key: key("P"), enabled: true });
    const write = writes(client)[0];
    expect(write.path).toBe("/etc/wireguard/wg0.conf");
    expect(write.opts).toEqual({ sudo: true, mode: "600" });
    expect(write.content).toBe(
      `[Interface]\nPrivateKey = ${key("g")}\nAddress = 10.0.0.1/24\nListenPort = 51820\nMTU = 1420\nTable = off\n`
    );
    // Started by systemd (so a later restart works), never by a bare wg-quick up
    expect(cmds(client)).toContain("systemctl reset-failed 'wg-quick@wg0' 2>/dev/null; systemctl start 'wg-quick@wg0'");
    expect(cmds(client)).toContain("systemctl enable 'wg-quick@wg0'");
    expect(cmds(client).some((c) => c.startsWith("wg-quick up"))).toBe(false);
    // The private key goes over stdin, never on a command line
    const pubkey = findExec(client, (c) => c === "wg pubkey")!;
    expect(pubkey.opts.stdin).toBe(`${key("g")}\n`);
    expect(cmds(client).some((c) => c.includes(key("g")))).toBe(false);
  });

  it("removes a new config when the unit fails to start, quoting the unit log", async () => {
    const client = wgClient({ config: null, up: false, active: false }, (cmd) => {
      if (cmd.includes("systemctl start")) return { code: 1, stderr: "Job for wg-quick@wg0.service failed" };
      if (cmd.startsWith("journalctl -u 'wg-quick@wg0'")) return "RTNETLINK answers: File exists\n";
      return "pass";
    });
    await expect(
      findTool(wireguardTools, "linux_wireguard_create_interface").handler(client, { interface: "wg0", addresses: ["10.0.0.1/24"] })
    ).rejects.toThrow(/File exists[\s\S]*the new config was removed/);
    expect(cmds(client)).toContain("rm -f -- '/etc/wireguard/wg0.conf'");
  });

  it("refuses to clobber an existing config without overwrite", async () => {
    const client = wgClient({ config: "[Interface]\n", up: true, active: true });
    const result = await findTool(wireguardTools, "linux_wireguard_create_interface").handler(client, {
      interface: "wg0",
      addresses: ["10.0.0.1/24"],
    });
    expect(result.success).toBe(false);
    expect(result.message).toContain("already exists");
    expect(writes(client)).toHaveLength(0);
  });

  it("refuses an existing interface that wg-quick does not manage", async () => {
    const client = wgClient({ config: null, up: true, active: false });
    await expect(
      findTool(wireguardTools, "linux_wireguard_create_interface").handler(client, { interface: "wg0", addresses: ["10.0.0.1/24"] })
    ).rejects.toThrow("not managed by wg-quick");
  });

  it("overwrite stops the running interface with its OLD config, and restarts the old one if the new fails", async () => {
    const client = wgClient({ config: `[Interface]\nPrivateKey = ${key("o")}\nAddress = 10.0.0.1/24\n`, up: true, active: true }, (cmd) => {
      if (cmd.includes("systemctl start") && writes(client).length === 1) {
        // the first start (new config) fails; the second (restored config) works
        const starts = cmds(client).filter((c) => c.includes("systemctl start")).length;
        return starts === 1 ? { code: 1, stderr: "failed" } : "";
      }
      return "pass";
    });
    await expect(
      findTool(wireguardTools, "linux_wireguard_create_interface").handler(client, {
        interface: "wg0",
        addresses: ["10.0.0.1/24"],
        overwrite: true,
      })
    ).rejects.toThrow("the previous config was restored and the interface started with it again");

    const order = client.calls.map((c: Call) => (c.method === "writeFile" ? "WRITE" : c.cmd ?? ""));
    const stopIdx = order.indexOf("systemctl stop 'wg-quick@wg0'");
    const writeIdx = order.indexOf("WRITE");
    const backupIdx = order.findIndex((c: string) => c.includes(`cp -a -- '/etc/wireguard/wg0.conf' "$b"`));
    expect(backupIdx).toBeGreaterThanOrEqual(0);
    expect(stopIdx).toBeGreaterThan(backupIdx);
    expect(writeIdx).toBeGreaterThan(stopIdx);
    expect(order.some((c: string) => /^cp -a -- '\/etc\/wireguard\/backup\/wg0\.conf\.[\d-]+' '\/etc\/wireguard\/wg0\.conf'$/.test(c))).toBe(true);
    expect(order.filter((c: string) => c.includes("systemctl start"))).toHaveLength(2);
  });

  it("takes the private key from a key file on the server", async () => {
    const client = wgClient({ config: null, up: false, active: false }, (cmd) =>
      cmd === "cat -- '/etc/wireguard/wg0.key'" ? `${key("f")}\n` : "pass"
    );
    const result = await findTool(wireguardTools, "linux_wireguard_create_interface").handler(client, {
      interface: "wg0",
      addresses: ["10.0.0.1/24"],
      private_key_file: "/etc/wireguard/wg0.key",
    });
    expect(lastWrite(client)).toContain(`PrivateKey = ${key("f")}`);
    expect(JSON.stringify(result)).not.toContain(key("f"));
    expect(cmds(client)).not.toContain("wg genkey");
  });
});

describe("WireGuard tools — create_interface overwrite keeps what the tunnel depends on", () => {
  // Shape of an exit-tunnel config: Table = off, policy routing in PostUp, a peer with 0.0.0.0/0
  const current = [
    "[Interface]",
    `PrivateKey = ${key("o")}`,
    "Address = 10.0.6.2/32",
    "MTU = 1420",
    "Table = off",
    "PostUp = ip rule add from 10.0.14.0/24 table 214 priority 1000",
    "PostDown = ip rule del from 10.0.14.0/24 table 214 priority 1000",
    "",
    "# backup channel",
    "[Peer]",
    `PublicKey = ${key("B")}`,
    "AllowedIPs = 10.0.6.0/24, 0.0.0.0/0",
    "PersistentKeepalive = 25",
    "",
  ].join("\n");
  const tool = findTool(wireguardTools, "linux_wireguard_create_interface");
  const same = {
    interface: "wg0",
    addresses: ["10.0.6.2/32"],
    mtu: 1420,
    table: "off",
    post_up: "ip rule add from 10.0.14.0/24 table 214 priority 1000",
    post_down: "ip rule del from 10.0.14.0/24 table 214 priority 1000",
    overwrite: true,
  };

  it("keeps the current private key and every [Peer] block when no key is given", async () => {
    const client = wgClient({ config: current, up: true, active: true });
    const result = await tool.handler(client, { ...same, mtu: 1380 });

    expect(result).toMatchObject({ success: true, private_key: "kept", peers_kept: 1 });
    expect(result.warning).toBeUndefined();
    const out = lastWrite(client);
    expect(out).toContain(`PrivateKey = ${key("o")}`);
    expect(out).toContain("MTU = 1380");
    expect(out).toContain("Table = off");
    expect(out).toContain(`# backup channel\n[Peer]\nPublicKey = ${key("B")}\nAllowedIPs = 10.0.6.0/24, 0.0.0.0/0\nPersistentKeepalive = 25\n`);
    expect(cmds(client)).not.toContain("wg genkey");
  });

  it("refuses while current settings are not given again, and lists them", async () => {
    const client = wgClient({ config: current, up: true, active: true });
    const result = await tool.handler(client, { interface: "wg0", addresses: ["10.0.6.2/32"], mtu: 1380, overwrite: true });
    expect(result.success).toBe(false);
    expect(result.message).toContain("Table = off");
    expect(result.message).toContain("PostUp = ip rule add from 10.0.14.0/24");
    expect(result.message).toContain("linux_wireguard_update_interface");
    expect(writes(client)).toHaveLength(0);
    expect(cmds(client).some((c) => c.includes("systemctl stop"))).toBe(false);
  });

  it("with discard_settings still refuses to keep a 0.0.0.0/0 peer on a table routing into main", async () => {
    const client = wgClient({ config: current, up: true, active: true });
    const result = await tool.handler(client, { interface: "wg0", addresses: ["10.0.6.2/32"], overwrite: true, discard_settings: true });
    expect(result.success).toBe(false);
    expect(result.message).toContain("cut off SSH");
    expect(writes(client)).toHaveLength(0);

    const fresh = wgClient({ config: current, up: true, active: true });
    const ok = await tool.handler(fresh, { interface: "wg0", addresses: ["10.0.6.2/32"], overwrite: true, discard_settings: true, keep_peers: false });
    expect(ok).toMatchObject({ success: true, peers_kept: 0 });
    expect(lastWrite(fresh)).not.toContain("[Peer]");
  });

  it("refuses when fewer PostUp lines are given than the config has, and takes them as an array", async () => {
    const two = current.replace(
      "PostUp = ip rule add from 10.0.14.0/24 table 214 priority 1000",
      "PostUp = ip rule add from 10.0.14.0/24 table 214 priority 1000\nPostUp = ip rule add from 10.0.15.0/24 table 215 priority 1001"
    );
    const client = wgClient({ config: two, up: true, active: true });
    const refused = await tool.handler(client, { ...same });
    expect(refused.success).toBe(false);
    expect(refused.message).toContain("PostUp = ip rule add from 10.0.15.0/24 table 215 priority 1001");
    expect(refused.message).not.toContain("priority 1000;");
    expect(writes(client)).toHaveLength(0);

    const ok = await tool.handler(client, {
      ...same,
      post_up: ["ip rule add from 10.0.14.0/24 table 214 priority 1000", "ip rule add from 10.0.15.0/24 table 215 priority 1001"],
    });
    expect(ok.success).toBe(true);
    expect(lastWrite(client)).toContain(
      "PostUp = ip rule add from 10.0.14.0/24 table 214 priority 1000\nPostUp = ip rule add from 10.0.15.0/24 table 215 priority 1001\n"
    );
  });

  it("counts addresses, not lines: one 'Address = a, b' line equals two Address lines", async () => {
    const client = wgClient({ config: current.replace("Address = 10.0.6.2/32", "Address = 10.0.6.2/32, fd00::2/128"), up: true, active: true });
    const result = await tool.handler(client, { ...same, addresses: ["10.0.6.2/32", "fd00::2/128"] });
    expect(result.success).toBe(true);
    const fewer = await tool.handler(client, { ...same, addresses: ["10.0.6.2/32"] });
    expect(fewer.success).toBe(false);
    expect(fewer.message).toContain("Address = fd00::2/128");
  });

  it("keeps a stopped, disabled interface stopped and disabled", async () => {
    const client = wgClient({ config: current, up: false, active: false, enabled: false });
    const result = await tool.handler(client, { ...same });
    expect(result).toMatchObject({ success: true, started: false, enabled: false });
    expect(result.message).toContain("not started");
    expect(cmds(client).some((c) => /systemctl (start|enable|disable|stop) /.test(c))).toBe(false);
  });

  it("keeps a running, enabled interface running without re-enabling it; start/enable override", async () => {
    const running = wgClient({ config: current, up: true, active: true, enabled: true });
    const r1 = await tool.handler(running, { ...same });
    expect(r1).toMatchObject({ success: true, started: true, enabled: true });
    expect(cmds(running)).toContain("systemctl reset-failed 'wg-quick@wg0' 2>/dev/null; systemctl start 'wg-quick@wg0'");
    expect(cmds(running).some((c) => /systemctl (enable|disable) /.test(c))).toBe(false);

    const forced = wgClient({ config: current, up: false, active: false, enabled: true });
    const r2 = await tool.handler(forced, { ...same, start: true, enable: false });
    expect(r2).toMatchObject({ success: true, started: true, enabled: false });
    expect(cmds(forced)).toContain("systemctl disable 'wg-quick@wg0'");
  });

  it("warns that a given new key changes the public key", async () => {
    const client = wgClient({ config: current, up: true, active: true });
    const result = await tool.handler(client, { ...same, private_key: key("n") });
    expect(result).toMatchObject({ success: true, private_key: "given" });
    expect(result.warning).toContain("public key changed");
  });

  it("refuses when the current config has no PrivateKey and none is given", async () => {
    const client = wgClient({ config: "[Interface]\nAddress = 10.0.6.2/32\nPostUp = wg set %i private-key /etc/wireguard/wg0.key\n", up: false, active: false });
    const result = await tool.handler(client, {
      interface: "wg0",
      addresses: ["10.0.6.2/32"],
      post_up: "wg set %i private-key /etc/wireguard/wg0.key",
      overwrite: true,
    });
    expect(result.success).toBe(false);
    expect(result.message).toContain("private_key_file");
    expect(writes(client)).toHaveLength(0);
  });

  it("points to update_interface when the config exists and overwrite is not set", async () => {
    const client = wgClient({ config: current, up: true, active: true });
    const result = await tool.handler(client, { interface: "wg0", addresses: ["10.0.6.2/32"] });
    expect(result.success).toBe(false);
    expect(result.message).toContain("linux_wireguard_update_interface");
  });
});

describe("WireGuard tools — update_interface", () => {
  const config = [
    "# managed by hand",
    "[Interface]",
    `PrivateKey = ${key("p")}`,
    "Address = 10.0.6.2/32",
    "MTU = 1420 # below the obfuscator",
    "Table = off",
    "PostUp = ip rule add from 10.0.14.0/24 table 214",
    "",
    "[Peer]",
    `PublicKey = ${key("B")}`,
    "AllowedIPs = 10.0.6.0/24, 0.0.0.0/0",
    "",
  ].join("\n");
  const tool = findTool(wireguardTools, "linux_wireguard_update_interface");

  it("changes MTU in place, keeps every other line, and applies it live without a restart", async () => {
    const client = wgClient({ config, up: true, active: true });
    const result = await tool.handler(client, { interface: "wg0", mtu: 1380 });

    expect(result).toMatchObject({ success: true, changed: ["MTU"], applied: true, restarted: false });
    expect(lastWrite(client)).toBe(config.replace("MTU = 1420 # below the obfuscator", "MTU = 1380"));
    expect(writes(client)[0].opts).toEqual({ sudo: true, mode: "600" });
    expect(findExec(client, (c) => c === "ip link set dev 'wg0' mtu 1380")?.opts).toEqual({ sudo: true });
    expect(cmds(client).some((c) => c.includes("systemctl restart") || c.includes("syncconf"))).toBe(false);
  });

  it("adds a missing setting after the last [Interface] setting", async () => {
    const client = wgClient({ config: config.replace("MTU = 1420 # below the obfuscator\n", ""), up: false, active: false });
    const result = await tool.handler(client, { interface: "wg0", mtu: 1380 });
    expect(result).toMatchObject({ success: true, applied: false });
    expect(lastWrite(client)).toContain("PostUp = ip rule add from 10.0.14.0/24 table 214\nMTU = 1380\n\n[Peer]");
  });

  it("changes ListenPort live through wg syncconf", async () => {
    const client = wgClient({ config, up: true, active: true });
    await tool.handler(client, { interface: "wg0", listen_port: 51821 });
    expect(lastWrite(client)).toContain("PostUp = ip rule add from 10.0.14.0/24 table 214\nListenPort = 51821\n");
    expect(cmds(client).some((c) => c.includes("wg syncconf"))).toBe(true);
    expect(cmds(client).some((c) => c.includes("systemctl restart"))).toBe(false);
  });

  it("restarts the unit for other changes and replaces all lines of a key", async () => {
    const client = wgClient({ config, up: true, active: true });
    const result = await tool.handler(client, {
      interface: "wg0",
      post_up: ["ip rule add from 10.0.14.0/24 table 215", "ip rule add from 10.0.15.0/24 table 215"],
    });
    expect(result).toMatchObject({ success: true, restarted: true, changed: ["PostUp"] });
    expect(lastWrite(client)).toContain(
      "Table = off\nPostUp = ip rule add from 10.0.14.0/24 table 215\nPostUp = ip rule add from 10.0.15.0/24 table 215\n\n[Peer]"
    );
    expect(cmds(client)).toContain("systemctl reset-failed 'wg-quick@wg0' 2>/dev/null; systemctl restart 'wg-quick@wg0'");
  });

  it("refuses to drop Table = off while a peer has 0.0.0.0/0", async () => {
    const client = wgClient({ config, up: true, active: true });
    const unset = await tool.handler(client, { interface: "wg0", unset: ["Table"] });
    expect(unset.success).toBe(false);
    expect(unset.message).toContain("cut off SSH");
    const auto = await tool.handler(client, { interface: "wg0", table: "auto" });
    expect(auto.success).toBe(false);
    expect(writes(client)).toHaveLength(0);
    const forced = await tool.handler(client, { interface: "wg0", table: "214", allow_default_route: true });
    expect(forced.success).toBe(true);
  });

  it("does nothing when the settings are already there", async () => {
    const client = wgClient({ config, up: true, active: true });
    const result = await tool.handler(client, { interface: "wg0", mtu: 1420, table: "off" });
    expect(result).toMatchObject({ success: true, changed: [] });
    expect(writes(client)).toHaveLength(0);
  });

  it("restores the previous config and starts it again when the restart fails", async () => {
    let restarts = 0;
    const client = wgClient({ config, up: true, active: true }, (cmd) => {
      if (cmd.includes("systemctl restart")) {
        restarts++;
        return { code: 1, stderr: "Job for wg-quick@wg0.service failed" };
      }
      if (cmd.startsWith("journalctl")) return "RTNETLINK answers: File exists\n";
      return "pass";
    });
    await expect(tool.handler(client, { interface: "wg0", table: "215", allow_default_route: true })).rejects.toThrow(
      /File exists[\s\S]*previous config was restored and the interface started with it again/
    );
    expect(restarts).toBe(1);
    const order = cmds(client);
    const restoreIdx = order.findIndex((c) => /^cp -a -- '\/etc\/wireguard\/backup\/wg0\.conf\.[\d-]+' '\/etc\/wireguard\/wg0\.conf'$/.test(c));
    const startIdx = order.lastIndexOf("systemctl reset-failed 'wg-quick@wg0' 2>/dev/null; systemctl start 'wg-quick@wg0'");
    expect(restoreIdx).toBeGreaterThan(0);
    expect(startIdx).toBeGreaterThan(restoreIdx);
  });

  it("does not restart an interface brought up outside systemd, or with restart: false", async () => {
    const manual = wgClient({ config, up: true, active: false });
    const r1 = await tool.handler(manual, { interface: "wg0", post_down: ["true"] });
    expect(r1).toMatchObject({ success: true, applied: false, restart_required: true });
    const noRestart = wgClient({ config, up: true, active: true });
    const r2 = await tool.handler(noRestart, { interface: "wg0", post_down: ["true"], restart: false });
    expect(r2).toMatchObject({ success: true, applied: false, restart_required: true });
    for (const c of [manual, noRestart]) {
      expect(cmds(c).some((x) => x.includes("systemctl restart") || x.includes("wg-quick down"))).toBe(false);
    }
  });

  it("validates its input", async () => {
    const client = wgClient({ config, up: true, active: true });
    await expect(tool.handler(client, { interface: "wg0" })).rejects.toThrow("Nothing to change");
    await expect(tool.handler(client, { interface: "wg0", post_up: ["a\nPrivateKey = x"] })).rejects.toThrow("must not contain newlines");
    await expect(tool.handler(client, { interface: "wg0", unset: ["PrivateKey"] })).rejects.toThrow("Invalid unset entry");
    await expect(tool.handler(client, { interface: "wg0", mtu: 1400, unset: ["MTU"] })).rejects.toThrow("both set and unset");
    await expect(tool.handler(client, { interface: "wg0", mtu: "1400\nPostUp=x" })).rejects.toThrow("Invalid mtu");
    expect(writes(client)).toHaveLength(0);
  });
});

describe("WireGuard tools — routes for live peer changes", () => {
  const auto = `[Interface]\nPrivateKey = ${key("p")}\nAddress = 10.0.14.1/24\nListenPort = 51820\n`;
  const routeCmds = (c: MockClient) => cmds(c).filter((x) => /\bip -[46] route (add|del|show)/.test(x));

  it("Table auto: adds a route for a network behind the peer unless the interface's subnet route covers it", async () => {
    const client = wgClient({ config: auto, up: true, active: true }, (cmd) =>
      cmd.includes("route show dev") ? (cmd.includes("'192.168.50.0/24'") ? "added\n" : "covered\n") : "pass"
    );
    const result = await findTool(wireguardTools, "linux_wireguard_add_peer").handler(client, {
      interface: "wg_host",
      public_key: key("B"),
      allowed_ips: ["10.0.14.9/32", "192.168.50.0/24"],
    });
    expect(result.routes_added).toEqual(["192.168.50.0/24"]);
    const scripts = routeCmds(client);
    expect(scripts).toHaveLength(2);
    // longest prefix first, as wg-quick does
    expect(scripts[0]).toContain("match '10.0.14.9/32'");
    expect(scripts[1]).toBe(
      `if [ -n "$(ip -4 route show dev 'wg_host' match '192.168.50.0/24' proto kernel 2>/dev/null)" ]; then echo covered; ` +
        `elif [ -n "$(ip -4 route show table main exact '192.168.50.0/24' dev 'wg_host' 2>/dev/null)" ]; then echo exists; ` +
        `else ip -4 route add '192.168.50.0/24' dev 'wg_host' table main && echo added; fi`
    );
    expect(execs(client).filter((x) => routeCmds(client).includes(x.cmd!)).every((x) => x.opts.sudo === true)).toBe(true);
  });

  it("Table auto: another peer's shorter prefix does not count as coverage (its removal would bypass the tunnel)", async () => {
    // Peer A has 198.51.100.0/24 with its own route; B gets 198.51.100.128/25. wg-quick, adding longest prefixes
    // first, gives /25 its own route at start — so must a live add, or traffic to .130 leaves via eth0 once A goes.
    const config = `${auto}\n[Peer]\nPublicKey = ${key("A")}\nAllowedIPs = 198.51.100.0/24\n`;
    // The server side of the script: no proto-kernel route covers the /25 (A's /24 is not one), so it is added
    const client = wgClient({ config, up: true, active: true }, (cmd) =>
      cmd.includes("route add '198.51.100.128/25'") ? "added\n" : "pass"
    );
    const result = await findTool(wireguardTools, "linux_wireguard_add_peer").handler(client, {
      interface: "wg0",
      public_key: key("B"),
      allowed_ips: ["198.51.100.128/25"],
    });
    expect(result.routes_added).toEqual(["198.51.100.128/25"]);
    const [script] = routeCmds(client);
    expect(script).toContain("match '198.51.100.128/25' proto kernel");
    expect(script).not.toMatch(/match '198\.51\.100\.128\/25' 2>/);
  });

  it("Table = N: adds into that table; Table = off and a down interface: no routes", async () => {
    const numbered = wgClient({ config: auto + "Table = 214\n", up: true, active: true });
    await findTool(wireguardTools, "linux_wireguard_add_peer").handler(numbered, {
      interface: "wg0",
      public_key: key("B"),
      allowed_ips: ["10.0.14.9/32"],
    });
    expect(routeCmds(numbered)).toEqual([
      `if [ -n "$(ip -4 route show table '214' exact '10.0.14.9/32' dev 'wg0' 2>/dev/null)" ]; then echo exists; ` +
        `else ip -4 route add '10.0.14.9/32' dev 'wg0' table '214' && echo added; fi`,
    ]);

    const off = wgClient({ config: auto + "Table = off\n", up: true, active: true });
    await findTool(wireguardTools, "linux_wireguard_add_peer").handler(off, { interface: "wg0", public_key: key("B"), allowed_ips: ["192.168.50.0/24"] });
    expect(routeCmds(off)).toEqual([]);

    const down = wgClient({ config: auto, up: false, active: false });
    await findTool(wireguardTools, "linux_wireguard_add_peer").handler(down, { interface: "wg0", public_key: key("B"), allowed_ips: ["192.168.50.0/24"] });
    expect(routeCmds(down)).toEqual([]);
  });

  it("reports a failed route as a warning; the peer stays added", async () => {
    const client = wgClient({ config: auto, up: true, active: true }, (cmd) =>
      cmd.includes("route show dev") ? { code: 2, stderr: "RTNETLINK answers: File exists" } : "pass"
    );
    const result = await findTool(wireguardTools, "linux_wireguard_add_peer").handler(client, {
      interface: "wg0",
      public_key: key("B"),
      allowed_ips: ["192.168.50.0/24"],
    });
    expect(result.success).toBe(true);
    expect(result.route_warnings[0]).toContain("File exists");
  });

  it("Table auto with an allowed default route: no route by hand, a warning instead", async () => {
    const client = wgClient({ config: auto, up: true, active: true });
    const result = await findTool(wireguardTools, "linux_wireguard_add_peer").handler(client, {
      interface: "wg0",
      public_key: key("B"),
      allowed_ips: ["0.0.0.0/0"],
      allow_default_route: true,
    });
    expect(routeCmds(client)).toEqual([]);
    expect(result.route_warnings[0]).toContain("fwmark");
  });

  it("remove_peer drops exact non-kernel routes of the removed prefixes only", async () => {
    const config = [
      auto,
      "[Peer]",
      `PublicKey = ${key("A")}`,
      "AllowedIPs = 10.0.14.2/32, 172.16.0.0/16",
      "",
      "[Peer]",
      `PublicKey = ${key("B")}`,
      "AllowedIPs = 10.0.14.3/32, 192.168.50.0/24, 172.16.0.0/16",
      "",
    ].join("\n");
    const client = wgClient({ config, up: true, active: true }, (cmd) =>
      cmd.includes("exact '192.168.50.0/24'") ? "removed\n" : cmd.includes("exact") ? "none\n" : "pass"
    );
    const result = await findTool(wireguardTools, "linux_wireguard_remove_peer").handler(client, {
      interface: "wg_host",
      public_key: key("B"),
      confirm: true,
    });
    expect(result.routes_removed).toEqual(["192.168.50.0/24"]);
    const scripts = routeCmds(client);
    // 172.16.0.0/16 still belongs to peer A (a legacy overlap): its route stays
    expect(scripts.some((c) => c.includes("172.16.0.0/16"))).toBe(false);
    expect(scripts).toHaveLength(2);
    const del = scripts.find((c) => c.includes("192.168.50.0/24"))!;
    expect(del).toContain("ip -4 route show table main exact '192.168.50.0/24' dev 'wg_host'");
    expect(del).toContain("grep -q 'proto kernel'");
    expect(del).toContain("ip -4 route del '192.168.50.0/24' dev 'wg_host' table main && echo removed");
  });

  it("remove_peer touches no routes with Table = off or when the interface is down", async () => {
    const peer = `\n[Peer]\nPublicKey = ${key("B")}\nAllowedIPs = 192.168.50.0/24\n`;
    const off = wgClient({ config: auto + "Table = off\n" + peer, up: true, active: true });
    await findTool(wireguardTools, "linux_wireguard_remove_peer").handler(off, { interface: "wg0", public_key: key("B"), confirm: true });
    expect(routeCmds(off)).toEqual([]);
    const down = wgClient({ config: auto + peer, up: false, active: false });
    await findTool(wireguardTools, "linux_wireguard_remove_peer").handler(down, { interface: "wg0", public_key: key("B"), confirm: true });
    expect(routeCmds(down)).toEqual([]);
  });
});

describe("WireGuard tools — keys and views", () => {
  it("generate_keypair with key_file keeps the private key on the server", async () => {
    const client = wgClient({ config: null, up: false, active: false }, (cmd) => (cmd.includes("wg genkey >") ? `${key("P")}\n` : "pass"));
    const result = await findTool(wireguardTools, "linux_wireguard_generate_keypair").handler(client, {
      key_file: "/etc/wireguard/peer1.key",
    });
    expect(result).toEqual({
      success: true,
      public_key: key("P"),
      private_key_file: "/etc/wireguard/peer1.key",
      public_key_file: "/etc/wireguard/peer1.pub",
    });
    const gen = execs(client)[0];
    expect(gen.opts).toEqual({ sudo: true });
    expect(gen.cmd).toContain("umask 077");
    expect(gen.cmd).toContain("refusing to overwrite");
  });

  it("generate_keypair refuses to return a private key unless asked", async () => {
    const client = wgClient({ config: null, up: false, active: false });
    const tool = findTool(wireguardTools, "linux_wireguard_generate_keypair");
    const refused = await tool.handler(client, {});
    expect(refused.success).toBe(false);
    expect(execs(client)).toHaveLength(0);

    const revealed = await tool.handler(client, { reveal_private_key: true });
    expect(revealed).toEqual({ success: true, private_key: key("g"), public_key: key("P") });
    expect(findExec(client, (c) => c === "wg pubkey")!.opts.stdin).toBe(`${key("g")}\n`);
  });

  it("show_config reads as root and masks PrivateKey and PresharedKey", async () => {
    const config = `[Interface]\nPrivateKey = ${key("p")}\n\n[Peer]\nPublicKey = ${key("B")}\nPresharedKey = ${key("s")}\n`;
    const client = wgClient({ config, up: true, active: true });
    const result = await findTool(wireguardTools, "linux_wireguard_show_config").handler(client, { interface: "wg0" });
    expect(result.configs).toContain("PrivateKey = [MASKED]");
    expect(result.configs).toContain("PresharedKey = [MASKED]");
    expect(result.configs).toContain(key("B"));
    expect(result.configs).not.toContain(key("p"));
    expect(execs(client)[0].opts).toEqual({ sudo: true });
  });

  it("show_config without an interface lists all configs as root", async () => {
    const client = wgClient({ config: null, up: false, active: false }, () => `=== /etc/wireguard/wg0.conf ===\nPrivateKey = ${key("p")}\n`);
    const result = await findTool(wireguardTools, "linux_wireguard_show_config").handler(client, {});
    expect(result.configs).toContain("PrivateKey = [MASKED]");
    expect(execs(client)[0].opts).toEqual({ sudo: true });
  });

  it("show_interfaces runs wg show all as root", async () => {
    const client = wgClient({ config: null, up: false, active: false });
    const result = await findTool(wireguardTools, "linux_wireguard_show_interfaces").handler(client, {});
    expect(execs(client)[0]).toMatchObject({ cmd: "wg show all", opts: { sudo: true } });
    expect(result.message).toBe("No WireGuard interfaces active");
  });
});

// ---------------------------------------------------------------------------
// Users
// ---------------------------------------------------------------------------

describe("User tools", () => {
  let client: MockClient;

  beforeEach(() => {
    client = createMockClient((cmd) => {
      if (cmd.includes("echo $HOME")) return "/home/admin\n";
      if (cmd.includes("getent passwd")) return "/home/testuser\n";
      return "";
    });
  });

  it("user_add validates input and runs useradd as root", async () => {
    const tool = findTool(userTools, "linux_user_add");
    await expect(tool.handler(client, { username: "bad;user", confirm: true })).rejects.toThrow("Invalid username");
    await expect(tool.handler(client, { username: "testuser", groups: ["bad;group"], confirm: true })).rejects.toThrow(
      "Invalid group name"
    );
    expect((await tool.handler(client, { username: "testuser", confirm: false })).success).toBe(false);
    await tool.handler(client, { username: "testuser", confirm: true });
    expect(findExec(client, (c) => c.startsWith("useradd"))?.opts).toEqual({ sudo: true });
  });

  it("user_add_ssh_key for another user works as root in that user's home", async () => {
    const tool = findTool(userTools, "linux_user_add_ssh_key");
    await tool.handler(client, { username: "testuser", public_key: "ssh-ed25519 AAAA... user@host" });
    const append = findExec(client, (c) => c.includes("authorized_keys") && c.includes("printf"))!;
    expect(append.cmd).toContain("/home/testuser/.ssh/authorized_keys");
    expect(append.cmd).toContain("grep -qxF");
    expect(append.cmd).not.toMatch(/\becho /);
    expect(append.opts).toEqual({ sudo: true });
    expect(findExec(client, (c) => c.startsWith("chown"))?.opts).toEqual({ sudo: true });
  });

  it("user_add_ssh_key for the SSH user itself needs no sudo", async () => {
    const tool = findTool(userTools, "linux_user_add_ssh_key");
    await tool.handler(client, { public_key: "ssh-ed25519 AAAA... user@host" });
    const mkdir = findExec(client, (c) => c.includes("mkdir -p"))!;
    expect(mkdir.cmd).toContain("chmod 700");
    expect(mkdir.opts).toEqual({ sudo: false });
    expect(findExec(client, (c) => c.includes("chmod 600"))).toBeDefined();
  });

  it("user_add_ssh_key rejects a missing user and a multi-line key", async () => {
    client.respond = (cmd: string) => (cmd.includes("getent passwd") ? "\n" : "");
    const tool = findTool(userTools, "linux_user_add_ssh_key");
    await expect(tool.handler(client, { username: "nonexistent", public_key: "ssh-ed25519 AAAA" })).rejects.toThrow("does not exist");
    await expect(tool.handler(client, { public_key: "ssh-ed25519 AAAA\nssh-ed25519 BBBB attacker" })).rejects.toThrow(
      "must not contain newlines"
    );
  });

  it("user_remove_ssh_key rewrites the file (as root for another user)", async () => {
    client.files["/home/testuser/.ssh/authorized_keys"] = "ssh-ed25519 AAAA a@b\nssh-ed25519 BBBB c@d\n";
    const tool = findTool(userTools, "linux_user_remove_ssh_key");
    expect((await tool.handler(client, { pattern: "a@b", confirm: false })).success).toBe(false);
    await expect(tool.handler(client, { pattern: "", confirm: true })).rejects.toThrow("must not be empty");
    const result = await tool.handler(client, { username: "testuser", pattern: "a@b", confirm: true });
    expect(result.success).toBe(true);
    const write = writes(client)[0];
    expect(write.content).toBe("ssh-ed25519 BBBB c@d\n");
    expect(write.opts).toEqual({ sudo: true });
  });
});

// ---------------------------------------------------------------------------
// Network
// ---------------------------------------------------------------------------

describe("Network tools", () => {
  let client: MockClient;

  beforeEach(() => {
    client = createMockClient();
  });

  it("list_interfaces with json uses ip -j", async () => {
    client.respond = () => "[]";
    const tool = findTool(networkTools, "linux_network_list_interfaces");
    const result = await tool.handler(client, { json: true });
    expect(cmds(client)[0]).toBe("ip -j addr show");
    expect(result.interfaces).toEqual([]);
  });

  it("show_routes includes the policy rules and the requested table", async () => {
    const tool = findTool(networkTools, "linux_network_show_routes");
    await tool.handler(client, { family: "4", table: "214" });
    expect(cmds(client)).toEqual(["ip -4 route show table '214'", "ip -4 rule show"]);
    await expect(tool.handler(client, { table: "main; reboot" })).rejects.toThrow("Invalid table");
  });

  it("route_get builds ip route get with from/iif/mark", async () => {
    const tool = findTool(networkTools, "linux_network_route_get");
    client.respond = () => "1.1.1.1 from 10.0.14.3 dev wg_exit table 214\n";
    const result = await tool.handler(client, { destination: "1.1.1.1", from: "10.0.14.3", iif: "wg_host", mark: "0x4" });
    expect(cmds(client)[0]).toBe("ip route get '1.1.1.1' from '10.0.14.3' iif 'wg_host' mark '0x4'");
    expect(result.route).toContain("table 214");
    await expect(tool.handler(client, { destination: "1.1.1.1; reboot" })).rejects.toThrow("Invalid destination");
    await expect(tool.handler(client, { destination: "1.1.1.1", iif: "x y" })).rejects.toThrow("Invalid iif");
    await expect(tool.handler(client, { destination: "1.1.1.1", mark: "4;x" })).rejects.toThrow("Invalid mark");
  });

  it("firewall_rules shows every iptables table and native nft tables, as root", async () => {
    const tool = findTool(networkTools, "linux_network_firewall_rules");
    client.respond = (cmd: string) => (cmd === "iptables-save -c" ? "*mangle\n-A POSTROUTING -o eth0 -j TTL --ttl-set 64\nCOMMIT\n" : "");
    const result = await tool.handler(client, {});
    expect(result.iptables).toContain("TTL --ttl-set 64");
    expect(cmds(client)).toEqual(expect.arrayContaining(["iptables-save -c", "ip6tables-save -c"]));
    const nft = cmds(client).find((c) => c.includes("nft list tables"))!;
    expect(nft).toContain('"ip filter"');
    expect(execs(client).every((c) => c.opts.sudo === true)).toBe(true);
  });

  it("firewall_rules reports a failing part instead of failing the call", async () => {
    client.respond = (cmd: string) => (cmd === "ip6tables-save -c" ? { code: 127, stderr: "not found" } : "");
    const result = await findTool(networkTools, "linux_network_firewall_rules").handler(client, { nft: "none" });
    expect(result.ip6tables).toContain("failed with code 127");
    expect(result.nftables).toBeUndefined();
  });

  it("show_connections runs ss as root and defaults to listening only", async () => {
    await findTool(networkTools, "linux_network_show_connections").handler(client, {});
    expect(execs(client)[0]).toMatchObject({ cmd: "ss -tunlp", opts: { sudo: true } });
  });

  it("dns_config reads resolv.conf and resolvectl", async () => {
    await findTool(networkTools, "linux_network_dns_config").handler(client, {});
    expect(cmds(client).some((c) => c.includes("resolv.conf"))).toBe(true);
    expect(cmds(client).some((c) => c.includes("resolvectl"))).toBe(true);
  });
});

// ---------------------------------------------------------------------------
// Packages
// ---------------------------------------------------------------------------

describe("Package tools", () => {
  let client: MockClient;

  beforeEach(() => {
    client = createMockClient();
  });

  it("package_install installs several packages in one non-interactive run, as root", async () => {
    const tool = findTool(packageTools, "linux_package_install");
    await tool.handler(client, { packages: ["iperf3", "tcpdump"] });

    expect(execs(client)[0]).toMatchObject({ cmd: "apt-get update", opts: { sudo: true } });
    const install = execs(client)[1];
    expect(install.cmd).toContain("NEEDRESTART_MODE=l");
    expect(install.cmd).toContain("DEBIAN_FRONTEND=noninteractive");
    expect(install.cmd).toContain("--force-confold");
    expect(install.cmd).toContain("apt-get install -y");
    expect(install.cmd).toContain("-- 'iperf3' 'tcpdump'");
    expect(install.opts).toMatchObject({ sudo: true, timeout: 300000 });
    expect(execs(client)).toHaveLength(2);
  });

  it("package_install accepts a single package and can skip the update", async () => {
    const tool = findTool(packageTools, "linux_package_install");
    await tool.handler(client, { package: "nginx", update: false });
    expect(cmds(client)).toHaveLength(1);
    expect(cmds(client)[0]).toContain("-- 'nginx'");
  });

  it("package_install presets debconf answers over stdin", async () => {
    const tool = findTool(packageTools, "linux_package_install");
    const sel = "iptables-persistent iptables-persistent/autosave_v4 boolean false";
    await tool.handler(client, { package: "iptables-persistent", debconf_selections: [sel] });
    expect(execs(client)[0]).toMatchObject({ cmd: "debconf-set-selections", opts: { sudo: true, stdin: `${sel}\n` } });
    await expect(tool.handler(client, { package: "x", debconf_selections: ["a\nb"] })).rejects.toThrow("must not contain newlines");
  });

  it("package_install rejects option injection before running anything", async () => {
    const tool = findTool(packageTools, "linux_package_install");
    await expect(tool.handler(client, { package: "-oDPkg::Pre-Invoke::=touch /tmp/x" })).rejects.toThrow("Invalid package name");
    await expect(tool.handler(client, { packages: ["ok", "--reinstall"] })).rejects.toThrow("Invalid package name");
    await expect(tool.handler(client, {})).rejects.toThrow("Give the package name");
    expect(execs(client)).toHaveLength(0);
  });

  it("package_install returns the output so far and a hint on a timeout", async () => {
    client.respond = (cmd: string) => {
      if (cmd.includes("apt-get install")) throw new CommandIncompleteError("timed out", "timeout", "Get:1 …", "");
      return "";
    };
    const result = await findTool(packageTools, "linux_package_install").handler(client, { package: "iperf3" });
    expect(result).toMatchObject({ success: false, timed_out: true, output: "Get:1 …", step: "apt-get install" });
    expect(result.hint).toContain("dpkg lock");
  });

  it("package_remove and package_update run as root", async () => {
    await findTool(packageTools, "linux_package_remove").handler(client, { package: "test-pkg" });
    await findTool(packageTools, "linux_package_update").handler(client, {});
    expect(execs(client)[0].cmd).toContain("apt-get remove -y");
    expect(execs(client)[0].cmd).toContain("-- 'test-pkg'");
    expect(execs(client)[1]).toMatchObject({ cmd: "apt-get update", opts: { sudo: true } });
    await expect(findTool(packageTools, "linux_package_remove").handler(client, { package: "--reinstall" })).rejects.toThrow(
      "Invalid package name"
    );
  });

  it("package_list filters in JS and propagates dpkg errors", async () => {
    client.respond = () => "ii  nginx  1.24  amd64  web server\nii  curl  8.5  amd64  URL tool\n";
    const tool = findTool(packageTools, "linux_package_list_installed");
    const result = await tool.handler(client, { filter: "nginx" });
    expect(cmds(client)[0]).toBe("dpkg -l");
    expect(result.packages).toContain("nginx");
    expect(result.packages).not.toContain("curl");

    client.respond = () => ({ code: 2, stderr: "dpkg: error" });
    await expect(tool.handler(client, { filter: "anything" })).rejects.toThrow("dpkg: error");
  });
});

// ---------------------------------------------------------------------------
// Prompts
// ---------------------------------------------------------------------------

describe("Prompts", () => {
  const text = async (name: string, args: Record<string, string> = {}) => {
    const prompt = prompts.find((p) => p.name === name)!;
    const messages = await prompt.handler(args);
    return messages.map((m) => m.content.text).join("\n");
  };

  it("setup-wireguard keeps keys on the server and warns about Table = off", async () => {
    const t = await text("setup-wireguard", { mode: "server" });
    expect(t).toContain("key_file=/etc/wireguard/wg0.key");
    expect(t).toContain('table="off"');
    expect(t).toContain("/etc/sysctl.d/");
    expect(t).toContain("rmem_max");
    expect(t).not.toContain(">> /etc/sysctl.conf &&");
  });

  it("harden-server does not lock out a password-authenticated MCP session", async () => {
    const t = await text("harden-server");
    expect(t).toContain("Do NOT disable PasswordAuthentication while this MCP server");
    expect(t).toContain("ssh.socket");
    expect(t).toContain("ignoreip");
  });

  it("security-audit reads the effective sshd config", async () => {
    const t = await text("security-audit");
    expect(t).toContain("linux://config/sshd");
    expect(t).toContain("sshd -T");
  });
});
