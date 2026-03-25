import { Client, ClientChannel } from "ssh2";
import { shellQuote, uniqueHeredocDelimiter } from "./utils.js";

const DEFAULT_COMMAND_TIMEOUT = 30_000; // 30 seconds

export interface LinuxSSHConfig {
  host: string;
  port: number;
  username: string;
  password?: string;
  privateKey?: string;
  hostKeyFingerprint?: string;
}

export class LinuxClient {
  private client: Client;
  private config: LinuxSSHConfig;
  private connected: boolean = false;
  private connectPromise: Promise<void> | null = null;

  constructor(config: LinuxSSHConfig) {
    this.config = config;
    this.client = new Client();
  }

  async connect(): Promise<void> {
    if (this.connected) {
      return;
    }
    if (this.connectPromise) {
      return this.connectPromise;
    }

    this.connectPromise = this._doConnect();
    try {
      await this.connectPromise;
    } finally {
      this.connectPromise = null;
    }
  }

  private async _doConnect(): Promise<void> {
    return new Promise<void>((resolve, reject) => {
      // Create a fresh client for each connection attempt
      this.client = new Client();

      this.client
        .on("ready", () => {
          this.connected = true;
          resolve();
        })
        .on("error", (err) => {
          this.connected = false;
          reject(err);
        })
        .on("close", () => {
          this.connected = false;
        })
        .on("end", () => {
          this.connected = false;
        })
        .connect({
          host: this.config.host,
          port: this.config.port,
          username: this.config.username,
          password: this.config.password,
          privateKey: this.config.privateKey,
          keepaliveInterval: 15_000,
          keepaliveCountMax: 3,
          readyTimeout: 10_000,
          ...(this.config.hostKeyFingerprint
            ? {
                hostHash: "sha256",
                hostVerifier: (fingerprint: string) => {
                  // ssh2 passes hex-encoded hash; normalize both sides to unpadded base64
                  const computed = Buffer.from(fingerprint, "hex")
                    .toString("base64")
                    .replace(/=+$/, "");
                  const expected = (this.config.hostKeyFingerprint || "")
                    .replace(/^SHA256:/, "")
                    .replace(/=+$/, "");
                  return computed === expected;
                },
              }
            : {}),
        });
    });
  }

  private async ensureConnected(): Promise<void> {
    if (!this.connected) {
      console.error("SSH connection lost, reconnecting...");
      await this.connect();
    }
  }

  async disconnect(): Promise<void> {
    if (this.connected) {
      this.client.end();
      this.connected = false;
    }
  }

  async executeCommand(command: string, timeout: number = DEFAULT_COMMAND_TIMEOUT): Promise<string> {
    await this.ensureConnected();

    return new Promise((resolve, reject) => {
      let settled = false;
      let activeStream: ClientChannel | null = null;

      const timer = setTimeout(() => {
        if (!settled) {
          settled = true;
          if (activeStream) {
            activeStream.close();
          }
          reject(new Error(`Command timed out after ${timeout}ms: ${command.slice(0, 100)}`));
        }
      }, timeout);

      this.client.exec(command, (err, stream) => {
        if (err) {
          if (!settled) {
            settled = true;
            clearTimeout(timer);
            // Connection may have dropped — mark as disconnected
            if (err.message?.includes("Not connected") || err.message?.includes("Channel open")) {
              this.connected = false;
            }
            reject(err);
          }
          return;
        }

        activeStream = stream;
        let stdout = "";
        let stderr = "";

        stream
          .on("close", (code: number) => {
            if (!settled) {
              settled = true;
              clearTimeout(timer);
              if (code !== 0) {
                // Use stderr if available; fall back to stdout (covers 2>&1 redirects)
                const detail = stderr || stdout;
                reject(new Error(`Command failed with code ${code}: ${detail}`));
              } else {
                resolve(stdout);
              }
            }
          })
          .on("data", (data: Buffer) => {
            stdout += data.toString();
          })
          .stderr.on("data", (data: Buffer) => {
            stderr += data.toString();
          });
      });
    });
  }

  /**
   * Read a file from the remote Linux server
   */
  async readFile(path: string): Promise<string> {
    const command = `cat ${shellQuote(path)}`;
    return await this.executeCommand(command);
  }

  /**
   * Write content to a file on the remote Linux server.
   * Uses base64 encoding so heredoc's trailing newline is ignored by the decoder,
   * preserving exact byte content.
   */
  async writeFile(path: string, content: string): Promise<void> {
    if (content === "") {
      await this.executeCommand(`truncate -s 0 ${shellQuote(path)}`);
      return;
    }
    const encoded = Buffer.from(content).toString("base64");
    const delimiter = uniqueHeredocDelimiter(encoded);
    const command = `base64 -d > ${shellQuote(path)} << '${delimiter}'\n${encoded}\n${delimiter}`;
    await this.executeCommand(command);
  }
}
