import { describe, it, expect, vi, beforeEach } from "vitest";
import { EventEmitter } from "events";

// --- Shared mock state ---
interface MockBehavior {
  connectAction: "ready" | "error";
  connectError?: Error;
  execHandler?: (command: string, cb: (err: Error | null, stream: any) => void) => void;
}

let nextBehavior: MockBehavior = { connectAction: "ready" };
let lastMockClient: any = null;

class MockStream extends EventEmitter {
  stderr = new EventEmitter();
  close() {}
}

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

      this.connect = function (_opts: any) {
        const behavior = nextBehavior;
        process.nextTick(() => {
          if (behavior.connectAction === "ready") {
            emitter.emit("ready");
          } else {
            emitter.emit("error", behavior.connectError || new Error("Connection failed"));
          }
        });
        return this;
      };

      this.exec = function (command: string, cb: (err: Error | null, stream: any) => void) {
        if (nextBehavior.execHandler) {
          nextBehavior.execHandler(command, cb);
        } else {
          const stream = new MockStream();
          cb(null, stream);
          process.nextTick(() => {
            stream.emit("close", 0);
          });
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

import { LinuxClient } from "../linux-client.js";

describe("LinuxClient", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    nextBehavior = { connectAction: "ready" };
    lastMockClient = null;
  });

  function makeClient() {
    return new LinuxClient({
      host: "10.0.0.1",
      port: 22,
      username: "root",
      password: "password",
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
      const p1 = client.connect();
      const p2 = client.connect();
      await Promise.all([p1, p2]);
      expect((client as any).connected).toBe(true);
    });

    it("rejects when connection fails", async () => {
      nextBehavior = { connectAction: "error", connectError: new Error("Connection refused") };
      const client = makeClient();
      await expect(client.connect()).rejects.toThrow("Connection refused");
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
  });

  describe("executeCommand()", () => {
    it("returns stdout on success", async () => {
      nextBehavior = {
        connectAction: "ready",
        execHandler: (_cmd, cb) => {
          const stream = new MockStream();
          cb(null, stream);
          process.nextTick(() => {
            stream.emit("data", Buffer.from("output data"));
            stream.emit("close", 0);
          });
        },
      };

      const client = makeClient();
      await client.connect();
      const result = await client.executeCommand("echo hello");
      expect(result).toBe("output data");
    });

    it("rejects on non-zero exit code with stderr", async () => {
      nextBehavior = {
        connectAction: "ready",
        execHandler: (_cmd, cb) => {
          const stream = new MockStream();
          cb(null, stream);
          process.nextTick(() => {
            stream.stderr.emit("data", Buffer.from("error output"));
            stream.emit("close", 1);
          });
        },
      };

      const client = makeClient();
      await client.connect();
      await expect(client.executeCommand("bad cmd")).rejects.toThrow(
        "Command failed with code 1: error output"
      );
    });

    it("rejects on timeout", async () => {
      let streamRef: MockStream | null = null;
      nextBehavior = {
        connectAction: "ready",
        execHandler: (_cmd, cb) => {
          const stream = new MockStream();
          streamRef = stream;
          vi.spyOn(stream, "close");
          cb(null, stream);
          // Never emit close — let timeout fire
        },
      };

      const client = makeClient();
      await client.connect();
      await expect(client.executeCommand("sleep 100", 50)).rejects.toThrow("timed out");
      expect(streamRef!.close).toHaveBeenCalled();
    });
  });

  describe("writeFile()", () => {
    it("uses base64 encoding with heredoc for path", async () => {
      let capturedCommand = "";
      nextBehavior = {
        connectAction: "ready",
        execHandler: (cmd, cb) => {
          capturedCommand = cmd;
          const stream = new MockStream();
          cb(null, stream);
          process.nextTick(() => {
            stream.emit("close", 0);
          });
        },
      };

      const client = makeClient();
      await client.connect();
      await client.writeFile("/tmp/test", "hello world");

      expect(capturedCommand).toContain("base64 -d >");
      expect(capturedCommand).toContain("'/tmp/test'");
      expect(capturedCommand).toContain("EOFMCP");
      // Content should be base64-encoded
      const expected = Buffer.from("hello world").toString("base64");
      expect(capturedCommand).toContain(expected);
    });

    it("uses truncate for empty content", async () => {
      let capturedCommand = "";
      nextBehavior = {
        connectAction: "ready",
        execHandler: (cmd, cb) => {
          capturedCommand = cmd;
          const stream = new MockStream();
          cb(null, stream);
          process.nextTick(() => {
            stream.emit("close", 0);
          });
        },
      };

      const client = makeClient();
      await client.connect();
      await client.writeFile("/tmp/test", "");

      expect(capturedCommand).toContain("truncate -s 0");
      expect(capturedCommand).toContain("'/tmp/test'");
      expect(capturedCommand).not.toContain("base64");
    });

    it("content without trailing newline is preserved exactly", async () => {
      let capturedCommand = "";
      nextBehavior = {
        connectAction: "ready",
        execHandler: (cmd, cb) => {
          capturedCommand = cmd;
          const stream = new MockStream();
          cb(null, stream);
          process.nextTick(() => {
            stream.emit("close", 0);
          });
        },
      };

      const client = makeClient();
      await client.connect();
      await client.writeFile("/tmp/test", "no-newline");

      // base64 decode of the encoded content should yield exact original
      const encoded = Buffer.from("no-newline").toString("base64");
      expect(capturedCommand).toContain(encoded);
      // The heredoc newline is ignored by base64 -d, so exact content is preserved
      expect(capturedCommand).toContain("base64 -d >");
    });
  });

  describe("readFile()", () => {
    it("uses shellQuote for path", async () => {
      let capturedCommand = "";
      nextBehavior = {
        connectAction: "ready",
        execHandler: (cmd, cb) => {
          capturedCommand = cmd;
          const stream = new MockStream();
          cb(null, stream);
          process.nextTick(() => {
            stream.emit("data", Buffer.from("file content"));
            stream.emit("close", 0);
          });
        },
      };

      const client = makeClient();
      await client.connect();
      await client.readFile("/etc/hosts");

      expect(capturedCommand).toBe("cat '/etc/hosts'");
    });
  });

  describe("disconnect()", () => {
    it("calls client.end() and clears state", async () => {
      const client = makeClient();
      await client.connect();
      expect((client as any).connected).toBe(true);

      await client.disconnect();
      expect((client as any).connected).toBe(false);
      expect(lastMockClient.endCalled).toBe(true);
    });
  });

  describe("ensureConnected()", () => {
    it("reconnects when disconnected", async () => {
      nextBehavior = {
        connectAction: "ready",
        execHandler: (_cmd, cb) => {
          const stream = new MockStream();
          cb(null, stream);
          process.nextTick(() => {
            stream.emit("data", Buffer.from("ok"));
            stream.emit("close", 0);
          });
        },
      };

      const client = makeClient();
      await client.connect();
      (client as any).connected = false;

      const result = await client.executeCommand("test");
      expect(result).toBe("ok");
    });
  });
});
