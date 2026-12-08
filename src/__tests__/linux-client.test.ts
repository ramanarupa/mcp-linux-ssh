import { describe, it, expect, vi, beforeEach } from "vitest";
import { EventEmitter } from "events";

// --- Shared mock state ---
interface MockBehavior {
  connectAction: "ready" | "error";
  connectError?: Error;
  /** Called with the presented host key (hex SHA256) when a hostVerifier is configured. */
  presentedHostKey?: string;
  execHandler?: (command: string, stream: MockStream) => void;
}

let nextBehavior: MockBehavior = { connectAction: "ready" };
let lastMockClient: any = null;
let lastConnectOpts: any = null;

class MockStream extends EventEmitter {
  stderr = new EventEmitter();
  /** What the client sent to stdin before EOF; null until end() is called. */
  stdin: string | null = null;
  signals: string[] = [];
  closed = false;
  end(data?: string) {
    this.stdin = data ?? "";
  }
  signal(name: string) {
    this.signals.push(name);
  }
  close() {
    this.closed = true;
  }
}

let lastStream: MockStream | null = null;
let lastCommand = "";

// Mock the ssh2 module before importing LinuxClient
vi.mock("ssh2", () => {
  return {
    Client: vi.fn().mockImplementation(function (this: any) {
      const emitter = new EventEmitter();
      this._emitter = emitter;
      this.endCalled = false;

      this.on = function (event: string, handler: (...args: any[]) => void) {
        emitter.on(event, handler);
        return this;
      };

      this.connect = function (opts: any) {
        const behavior = nextBehavior;
        lastConnectOpts = opts;
        process.nextTick(() => {
          if (opts.hostVerifier && behavior.presentedHostKey !== undefined) {
            if (!opts.hostVerifier(behavior.presentedHostKey)) {
              emitter.emit("error", new Error("Host denied (verification failed)"));
              return;
            }
          }
          if (behavior.connectAction === "ready") {
            emitter.emit("ready");
          } else {
            emitter.emit("error", behavior.connectError || new Error("Connection failed"));
          }
        });
        return this;
      };

      this.exec = function (command: string, cb: (err: Error | null, stream: any) => void) {
        const stream = new MockStream();
        lastStream = stream;
        lastCommand = command;
        cb(null, stream);
        if (nextBehavior.execHandler) {
          nextBehavior.execHandler(command, stream);
        } else {
          process.nextTick(() => stream.emit("close", 0));
        }
      };

      this.end = function () {
        this.endCalled = true;
      };

      lastMockClient = this;
      return this;
    }),
  };
});

import { LinuxClient, CommandIncompleteError, formatCommandFailure } from "../linux-client.js";

/** Exec handler that answers every command with the given output and exit code. */
function respond(stdout: string, code: number | null = 0, stderr = "", signal?: string) {
  return (_cmd: string, stream: MockStream) => {
    process.nextTick(() => {
      if (stdout) stream.emit("data", Buffer.from(stdout));
      if (stderr) stream.stderr.emit("data", Buffer.from(stderr));
      stream.emit("close", code, signal);
    });
  };
}

describe("LinuxClient", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    nextBehavior = { connectAction: "ready" };
    lastMockClient = null;
    lastConnectOpts = null;
    lastStream = null;
    lastCommand = "";
  });

  function makeClient(extra: Record<string, unknown> = {}) {
    return new LinuxClient({
      host: "10.0.0.1",
      port: 22,
      username: "root",
      password: "password",
      ...extra,
    });
  }

  describe("connect()", () => {
    it("sets connected state on success", async () => {
      const client = makeClient();
      await client.connect();
      expect((client as any).connected).toBe(true);
    });

    it("concurrent calls share the same promise", async () => {
      const client = makeClient();
      await Promise.all([client.connect(), client.connect()]);
      expect((client as any).connected).toBe(true);
    });

    it("rejects when connection fails", async () => {
      nextBehavior = { connectAction: "error", connectError: new Error("Connection refused") };
      await expect(makeClient().connect()).rejects.toThrow("Connection refused");
    });

    it("clears connectPromise after failure so retry works", async () => {
      nextBehavior = { connectAction: "error", connectError: new Error("fail") };
      const client = makeClient();
      await expect(client.connect()).rejects.toThrow("fail");
      expect((client as any).connectPromise).toBeNull();

      nextBehavior = { connectAction: "ready" };
      await client.connect();
      expect((client as any).connected).toBe(true);
    });

    it("explains a host key mismatch with the presented fingerprint", async () => {
      const presented = Buffer.from("a".repeat(32)).toString("hex");
      nextBehavior = { connectAction: "ready", presentedHostKey: presented };
      const client = makeClient({ hostKeyFingerprint: "SHA256:pinnedpinnedpinned" });
      const error = await client.connect().catch((e) => e);
      expect(error.message).toContain("SSH host key mismatch for 10.0.0.1:22");
      expect(error.message).toContain(`SHA256:${Buffer.from("a".repeat(32)).toString("base64").replace(/=+$/, "")}`);
      expect(error.message).toContain("No credentials were sent");
      expect(lastConnectOpts.hostHash).toBe("sha256");
    });
  });

  describe("executeCommandRaw()", () => {
    it("returns code, stdout and stderr without throwing on a non-zero exit", async () => {
      nextBehavior = { connectAction: "ready", execHandler: respond("out", 2, "err") };
      const result = await makeClient().executeCommandRaw("false");
      expect(result).toEqual({ code: 2, stdout: "out", stderr: "err" });
    });

    it("sends EOF on stdin even without input", async () => {
      await makeClient().executeCommandRaw("cat");
      expect(lastStream!.stdin).toBe("");
    });

    it("streams stdin to the command", async () => {
      await makeClient().executeCommandRaw("cat > /tmp/x", { stdin: "a\nb" });
      expect(lastStream!.stdin).toBe("a\nb");
    });

    it("decodes multi-byte UTF-8 split across chunks", async () => {
      const bytes = Buffer.from("Привет");
      nextBehavior = {
        connectAction: "ready",
        execHandler: (_c, stream) =>
          process.nextTick(() => {
            stream.emit("data", bytes.subarray(0, 3));
            stream.emit("data", bytes.subarray(3));
            stream.emit("close", 0);
          }),
      };
      expect((await makeClient().executeCommandRaw("x")).stdout).toBe("Привет");
    });

    it("reports a command killed by a signal as 128+N", async () => {
      // ssh2 reports the signal as "SIG" + name, with a null exit code
      nextBehavior = { connectAction: "ready", execHandler: respond("", null, "", "SIGTERM") };
      const result = await makeClient().executeCommandRaw("x");
      expect(result.code).toBe(143);
      expect(result.signal).toBe("SIGTERM");
    });

    it("rejects and marks the connection down when the channel closes without an exit code", async () => {
      nextBehavior = { connectAction: "ready", execHandler: respond("", null) };
      const client = makeClient();
      await expect(client.executeCommandRaw("x")).rejects.toThrow("closed without exit code");
      expect((client as any).connected).toBe(false);
    });

    it("on timeout rejects with the partial output and only the first line of the command", async () => {
      nextBehavior = {
        connectAction: "ready",
        execHandler: (_c, stream) => process.nextTick(() => stream.emit("data", Buffer.from("partial"))),
      };
      const error = await makeClient()
        .executeCommandRaw("sleep 100\nsecret-second-line", { timeout: 50 })
        .catch((e) => e);
      expect(error).toBeInstanceOf(CommandIncompleteError);
      expect(error.reason).toBe("timeout");
      expect(error.stdout).toBe("partial");
      expect(error.message).toContain("timed out after 50ms");
      expect(error.message).toContain("sleep 100");
      expect(error.message).not.toContain("secret-second-line");
      expect(lastStream!.closed).toBe(true);
      // A timed-out command is left running (no signal)
      expect(lastStream!.signals).toEqual([]);
      expect(error.toResult()).toMatchObject({ success: false, timed_out: true, output: "partial" });
    });

    it("stops a command whose output goes over the limit", async () => {
      nextBehavior = {
        connectAction: "ready",
        execHandler: (_c, stream) =>
          process.nextTick(() => {
            stream.emit("data", Buffer.from("x".repeat(60)));
            stream.stderr.emit("data", Buffer.from("y".repeat(60)));
          }),
      };
      const error = await makeClient()
        .executeCommandRaw("yes", { maxOutputBytes: 100 })
        .catch((e) => e);
      expect(error).toBeInstanceOf(CommandIncompleteError);
      expect(error.reason).toBe("output_limit");
      expect(error.stdout.length + error.stderr.length).toBe(100);
      expect(lastStream!.signals).toEqual(["TERM"]);
      expect(error.toResult()).toMatchObject({ truncated: true });
    });
  });

  describe("executeCommand()", () => {
    it("returns stdout on success", async () => {
      nextBehavior = { connectAction: "ready", execHandler: respond("output data") };
      expect(await makeClient().executeCommand("echo hello")).toBe("output data");
    });

    it("rejects on a non-zero exit with stderr AND stdout", async () => {
      nextBehavior = { connectAction: "ready", execHandler: respond("what it printed", 1, "error output") };
      const error = await makeClient().executeCommand("bad cmd").catch((e) => e);
      expect(error.message).toContain("Command failed with code 1: error output");
      expect(error.message).toContain("stdout: what it printed");
    });

    it("suggests sudo on Permission denied when sudo is available", async () => {
      nextBehavior = { connectAction: "ready", execHandler: respond("", 1, "cat: /etc/shadow: Permission denied") };
      const client = makeClient({ username: "admin" });
      await expect(client.executeCommand("cat /etc/shadow")).rejects.toThrow("retry with sudo: true");
    });
  });

  describe("sudo", () => {
    it("is a no-op for root", async () => {
      const client = makeClient();
      expect(client.sudoMode).toBe("none");
      await client.executeCommandRaw("id", { sudo: true });
      expect(lastCommand).toBe("id");
    });

    it("defaults to nopasswd for a non-root user without a sudo password", async () => {
      const client = makeClient({ username: "admin" });
      expect(client.sudoMode).toBe("nopasswd");
      await client.executeCommandRaw("cat /etc/x > /etc/y", { sudo: true });
      expect(lastCommand).toBe("sudo -n -- bash -c 'cat /etc/x > /etc/y'");
      expect(lastStream!.stdin).toBe("");
    });

    it("does not wrap commands that do not ask for sudo", async () => {
      await makeClient({ username: "admin" }).executeCommandRaw("uptime");
      expect(lastCommand).toBe("uptime");
    });

    it("password mode sends the password as the first stdin line, never on the command line", async () => {
      const client = makeClient({ username: "admin", sudoMode: "password", sudoPassword: "pa'ss word" });
      await client.executeCommandRaw("cat > /etc/hosts", { sudo: true, stdin: "127.0.0.1 localhost\n" });
      expect(lastCommand).toContain("IFS= read -r __mcp_pw;");
      expect(lastCommand).toContain("sudo -S -p '' -v");
      expect(lastCommand).toContain("sudo -n -- bash -c 'cat > /etc/hosts'");
      expect(lastCommand).not.toContain("pa'ss");
      expect(lastStream!.stdin).toBe("pa'ss word\n127.0.0.1 localhost\n");
    });

    it("password mode keeps sudo -n a child of the shell (not exec'd as the last command)", async () => {
      const client = makeClient({ username: "admin", sudoMode: "password", sudoPassword: "x" });
      await client.executeCommandRaw("id", { sudo: true });
      expect(lastCommand.endsWith("sudo -n -- bash -c 'id'; exit $?")).toBe(true);
    });

    it("explains a rejected sudo", async () => {
      nextBehavior = { connectAction: "ready", execHandler: respond("", 1, "sudo: a password is required\n") };
      await expect(makeClient({ username: "admin" }).executeCommand("id", { sudo: true })).rejects.toThrow(
        "LINUX_SSH_SUDO=password"
      );
    });
  });

  describe("files", () => {
    it("readFile ends option parsing and quotes the path", async () => {
      nextBehavior = { connectAction: "ready", execHandler: respond("file content") };
      expect(await makeClient().readFile("/etc/hosts")).toBe("file content");
      expect(lastCommand).toBe("cat -- '/etc/hosts'");
    });

    it("readFileLimited reports size and truncation", async () => {
      nextBehavior = { connectAction: "ready", execHandler: respond("1000\nfirst bytes") };
      const result = await makeClient().readFileLimited("/var/log/syslog", { maxBytes: 11 });
      expect(lastCommand).toBe("wc -c < '/var/log/syslog' && head -c 11 -- '/var/log/syslog'");
      expect(result).toEqual({ content: "first bytes", size: 1000, truncated: true });
    });

    it("readFileLimited with tailLines reads the end of the file", async () => {
      nextBehavior = { connectAction: "ready", execHandler: respond("5\nabcd\n") };
      const result = await makeClient().readFileLimited("/x", { maxBytes: 100, tailLines: 20 });
      expect(lastCommand).toBe("wc -c < '/x' && tail -n 20 -- '/x' | head -c 100");
      expect(result.truncated).toBe(false);
    });

    it("writeFile streams the content into a temp file and moves it into place", async () => {
      nextBehavior = { connectAction: "ready", execHandler: respond("11\n") };
      const result = await makeClient().writeFile("/etc/test file", "hello world", { mode: "600" });
      expect(result).toEqual({ bytes: 11 });
      expect(lastStream!.stdin).toBe("hello world");
      expect(lastCommand).toContain("p='/etc/test file'");
      expect(lastCommand).toContain("mktemp");
      expect(lastCommand).toContain('cat > "$tmp"');
      expect(lastCommand).toContain('chmod 600 -- "$tmp"');
      expect(lastCommand).toContain('mv -f -- "$tmp" "$t"');
      // The content is never part of the command line
      expect(lastCommand).not.toContain("hello world");
    });

    it("writeFile fails when the size on disk does not match", async () => {
      nextBehavior = { connectAction: "ready", execHandler: respond("3\n") };
      await expect(makeClient().writeFile("/tmp/x", "hello")).rejects.toThrow("Write verification failed");
    });

    it("writeFile rejects an invalid mode before running anything", async () => {
      await expect(makeClient().writeFile("/tmp/x", "a", { mode: "7; reboot" })).rejects.toThrow("Invalid file mode");
      expect(lastCommand).toBe("");
    });

    it("appendFile streams the content", async () => {
      await makeClient().appendFile("/etc/hosts", "1.2.3.4 x\n");
      expect(lastCommand).toBe("cat >> '/etc/hosts'");
      expect(lastStream!.stdin).toBe("1.2.3.4 x\n");
    });
  });

  describe("formatCommandFailure()", () => {
    it("truncates a long stdout", () => {
      const message = formatCommandFailure({ code: 1, stdout: "x".repeat(5000), stderr: "boom" });
      expect(message).toContain("Command failed with code 1: boom");
      expect(message).toContain("(1000 more chars)");
    });
  });

  describe("disconnect()", () => {
    it("calls client.end() and clears state", async () => {
      const client = makeClient();
      await client.connect();
      await client.disconnect();
      expect((client as any).connected).toBe(false);
      expect(lastMockClient.endCalled).toBe(true);
    });
  });

  describe("ensureConnected()", () => {
    it("reconnects when disconnected", async () => {
      nextBehavior = { connectAction: "ready", execHandler: respond("ok") };
      const client = makeClient();
      await client.connect();
      (client as any).connected = false;
      expect(await client.executeCommand("test")).toBe("ok");
    });
  });
});
