import { Client, ClientChannel } from "ssh2";
import { constants as osConstants } from "os";
import { StringDecoder } from "string_decoder";
import { shellQuote, matchHostFingerprint, firstLine, SudoMode } from "./utils.js";

export const DEFAULT_COMMAND_TIMEOUT = 60_000; // 60 seconds
/** Output a command may produce before it is stopped. */
export const DEFAULT_MAX_OUTPUT_BYTES = 32 * 1024 * 1024;
/** How much of stdout an error message for a failed command carries. */
const ERROR_STDOUT_LIMIT = 4000;

export interface LinuxSSHConfig {
  host: string;
  port: number;
  username: string;
  password?: string;
  privateKey?: string;
  passphrase?: string;
  hostKeyFingerprint?: string;
  /** How root-only commands run (see SudoMode). Default: none for root, otherwise password if one is known, else nopasswd. */
  sudoMode?: SudoMode;
  /** Password for sudo in "password" mode (usually the SSH password). */
  sudoPassword?: string;
}

export interface ExecOptions {
  /** Command timeout in ms (default 60 s). */
  timeout?: number;
  /** Run as root through sudo (a no-op when the SSH user is root or sudo mode is none). */
  sudo?: boolean;
  /** Streamed to the command's stdin, then EOF. Without it the command gets EOF at once. */
  stdin?: string;
  /** Stop the command once stdout and stderr together go over this many bytes. */
  maxOutputBytes?: number;
}

/** Result of a command that ran to completion (any exit code). */
export interface CommandResult {
  /** Exit code; 128+N when the command was killed by signal N, as in a shell. */
  code: number;
  /** Set when the command was killed by a signal, e.g. "SIGTERM". */
  signal?: string;
  stdout: string;
  stderr: string;
}

/** Result of a size-capped file read. */
export interface LimitedFileContent {
  content: string;
  /** Size of the file on disk, in bytes. */
  size: number;
  /** True when `content` holds fewer bytes than the file. */
  truncated: boolean;
}

export interface WriteOptions {
  sudo?: boolean;
  /** Octal mode for the file (e.g. "600"), set before it replaces the old one. Default: the old file's mode, or 0666 & ~umask for a new file. */
  mode?: string;
}

/**
 * A command that did not finish: it timed out, or its output went over the
 * limit and it was stopped. Carries the output received until then; the
 * message leaves it out, since it may hold secrets.
 */
export class CommandIncompleteError extends Error {
  constructor(
    message: string,
    readonly reason: "timeout" | "output_limit",
    readonly stdout: string,
    readonly stderr: string
  ) {
    super(message);
    this.name = "CommandIncompleteError";
  }

  /** How a tool reports it: the output so far, flagged as timed out or truncated. */
  toResult(mask: (text: string) => string = (t) => t) {
    return {
      success: false,
      ...(this.reason === "timeout" ? { timed_out: true } : { truncated: true }),
      output: mask(this.stdout),
      stderr: mask(this.stderr),
      message: this.message,
    };
  }
}

/** Error message for a command that exited non-zero: exit code, stderr and (truncated) stdout. */
export function formatCommandFailure(result: CommandResult, hint?: string): string {
  const killed = result.signal ? ` (killed by ${result.signal})` : "";
  let message = `Command failed with code ${result.code}${killed}: ${result.stderr.trim()}`;
  const stdout = result.stdout.trim();
  if (stdout.length > 0) {
    const shown =
      stdout.length > ERROR_STDOUT_LIMIT
        ? stdout.slice(0, ERROR_STDOUT_LIMIT) + `\n… (${stdout.length - ERROR_STDOUT_LIMIT} more chars)`
        : stdout;
    message += `\nstdout: ${shown}`;
  }
  if (hint) message += `\n(${hint})`;
  return message;
}

/**
 * Close a channel and send nothing more on it. ssh2 leaves a channel it closed
 * in state 'closing' and keeps answering data still arriving with WINDOW_ADJUST
 * until the server's CLOSE comes, which keeps a chatty command's output flowing.
 */
function closeChannel(stream: ClientChannel): void {
  stream.close();
  const outgoing = (stream as unknown as { outgoing?: { state?: string } }).outgoing;
  if (outgoing?.state === "closing") {
    outgoing.state = "closed";
  }
}

export class LinuxClient {
  private client: Client;
  private config: LinuxSSHConfig;
  private connected: boolean = false;
  private connectPromise: Promise<void> | null = null;
  readonly sudoMode: SudoMode;

  constructor(config: LinuxSSHConfig) {
    this.config = config;
    this.client = new Client();
    this.sudoMode =
      config.sudoMode ??
      (config.username === "root" ? "none" : config.sudoPassword ? "password" : "nopasswd");
  }

  /** True when `sudo: true` actually changes how a command runs. */
  get sudoAvailable(): boolean {
    return this.sudoMode !== "none";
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
      let presentedKey: string | null = null;

      this.client
        .on("ready", () => {
          this.connected = true;
          resolve();
        })
        .on("error", (err) => {
          this.connected = false;
          if (presentedKey !== null) {
            reject(
              new Error(
                `SSH host key mismatch for ${this.config.host}:${this.config.port}: the server presented SHA256:${presentedKey}, ` +
                  `but LINUX_SSH_HOST_KEY_FINGERPRINT pins ${this.config.hostKeyFingerprint}. No credentials were sent. ` +
                  `If the host key really changed (reinstall), re-pin it from the server's console: ` +
                  `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub; otherwise the connection may be intercepted.`
              )
            );
            return;
          }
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
          passphrase: this.config.passphrase,
          keepaliveInterval: 15_000,
          keepaliveCountMax: 3,
          readyTimeout: 10_000,
          ...(this.config.hostKeyFingerprint
            ? {
                hostHash: "sha256",
                // ssh2 passes a hex-encoded SHA256 digest here
                hostVerifier: (fingerprint: string) => {
                  const ok = matchHostFingerprint(fingerprint, this.config.hostKeyFingerprint || "");
                  if (!ok) {
                    presentedKey = Buffer.from(fingerprint, "hex").toString("base64").replace(/=+$/, "");
                  }
                  return ok;
                },
              }
            : {}),
        });
    });
  }

  private async ensureConnected(): Promise<void> {
    if (!this.connected) {
      await this.connect();
    }
  }

  async disconnect(): Promise<void> {
    if (this.connected) {
      this.client.end();
      this.connected = false;
    }
  }

  /**
   * The command line actually sent, and what goes to its stdin first.
   *
   * In password mode the remote shell reads the first stdin line (the password)
   * into a variable — `read` takes exactly one line — and hands it to
   * `sudo -S -v`; the command then runs through `sudo -n` on the cached
   * credentials, and whatever follows on stdin (file content) reaches it
   * untouched. The password is never part of a command line (`printf` is a
   * shell builtin), so it shows up neither in `ps` nor in error messages.
   *
   * Without a tty, sudo keys the cached credentials to the parent process, so
   * both sudo calls must be children of the same shell. The trailing
   * `exit $?` keeps it that way: bash 5.1+ (and dash, zsh) exec the LAST
   * command of a `-c` string in place of the shell, which would give
   * `sudo -n` a different parent and make it demand the password again.
   */
  private wrap(command: string, sudo: boolean): { command: string; stdinPrefix: string } {
    if (!sudo || this.sudoMode === "none") {
      return { command, stdinPrefix: "" };
    }
    const inner = `sudo -n -- bash -c ${shellQuote(command)}`;
    if (this.sudoMode === "nopasswd") {
      return { command: inner, stdinPrefix: "" };
    }
    return {
      command:
        `IFS= read -r __mcp_pw; printf '%s\\n' "$__mcp_pw" | sudo -S -p '' -v >/dev/null 2>&1; unset __mcp_pw; ` +
        `${inner}; exit $?`,
      stdinPrefix: `${this.config.sudoPassword ?? ""}\n`,
    };
  }

  /**
   * Run a command and return its exit code plus stdout/stderr, without treating
   * a non-zero exit as an error. Rejects only when the command could not run to
   * completion: CommandIncompleteError (timeout, output limit — with the output
   * so far), a dropped channel, or an exec failure.
   *
   * A timed-out command is left running on the server (it may be a slow service
   * restart or apt); a command over the output limit is stopped with SIGTERM.
   */
  async executeCommandRaw(command: string, options: ExecOptions = {}): Promise<CommandResult> {
    const { timeout = DEFAULT_COMMAND_TIMEOUT, sudo = false, stdin, maxOutputBytes = DEFAULT_MAX_OUTPUT_BYTES } = options;
    await this.ensureConnected();

    const wrapped = this.wrap(command, sudo);
    const stdinPayload = wrapped.stdinPrefix + (stdin ?? "");
    const shown = firstLine(command);

    return new Promise((resolve, reject) => {
      let settled = false;
      let activeStream: ClientChannel | null = null;
      const stdoutDecoder = new StringDecoder("utf8");
      const stderrDecoder = new StringDecoder("utf8");
      let stdout = "";
      let stderr = "";
      let received = 0;

      const cutShort = (reason: "timeout" | "output_limit", message: string) => {
        settled = true;
        clearTimeout(timer);
        if (activeStream) {
          if (reason === "output_limit") {
            activeStream.signal("TERM");
          }
          closeChannel(activeStream);
        }
        reject(new CommandIncompleteError(message, reason, stdout + stdoutDecoder.end(), stderr + stderrDecoder.end()));
      };

      /** Keep a chunk of output, up to the limit shared by stdout and stderr. */
      const take = (data: Buffer, isStderr: boolean) => {
        if (settled) return;
        const room = maxOutputBytes - received;
        const chunk = data.length > room ? data.subarray(0, room) : data;
        received += chunk.length;
        if (isStderr) {
          stderr += stderrDecoder.write(chunk);
        } else {
          stdout += stdoutDecoder.write(chunk);
        }
        if (data.length > room) {
          cutShort("output_limit", `Command output went over ${maxOutputBytes} bytes, so the command was stopped: ${shown}`);
        }
      };

      const timer = setTimeout(() => {
        if (!settled) {
          cutShort("timeout", `Command timed out after ${timeout}ms (the remote process may still be running): ${shown}`);
        }
      }, timeout);

      this.client.exec(wrapped.command, (err, stream) => {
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
        if (settled) {
          // Timed out before the channel opened
          closeChannel(stream);
          return;
        }

        // A channel-level 'error' would otherwise be an unhandled EventEmitter error
        // and crash the whole (long-running) server process.
        const onStreamError = (streamErr: Error) => {
          if (!settled) {
            settled = true;
            clearTimeout(timer);
            reject(streamErr);
          }
        };

        stream
          .on("error", onStreamError)
          .on("close", (code: number | null, signal?: string) => {
            if (settled) return;
            settled = true;
            clearTimeout(timer);
            stdout += stdoutDecoder.end();
            stderr += stderrDecoder.end();
            if (typeof signal === "string") {
              // Killed by a signal (ssh2: code null + signal name): report it the way a shell does
              const number = (osConstants.signals as Record<string, number>)[signal] ?? 0;
              resolve({ code: 128 + number, signal, stdout, stderr });
            } else if (code === null || code === undefined) {
              // Channel closed without an exit status — usually a dropped connection
              this.connected = false;
              reject(new Error(`Command channel closed without exit code (connection may have dropped): ${shown}`));
            } else {
              resolve({ code, stdout, stderr });
            }
          })
          .on("data", (data: Buffer) => take(data, false));
        stream.stderr.on("error", onStreamError).on("data", (data: Buffer) => take(data, true));

        // Feed stdin (sudo password, file content) and send EOF, so a command that
        // reads stdin never hangs waiting for input that will not come.
        if (stdinPayload.length > 0) {
          stream.end(stdinPayload);
        } else {
          stream.end();
        }
      });
    });
  }

  /**
   * Run a command and return stdout. A non-zero exit code is an error whose
   * message carries both stderr and (truncated) stdout.
   */
  async executeCommand(command: string, options: ExecOptions = {}): Promise<string> {
    const result = await this.executeCommandRaw(command, options);
    if (result.code !== 0) {
      throw new Error(formatCommandFailure(result, this.failureHint(result, options.sudo === true)));
    }
    return result.stdout;
  }

  /** A pointer for the two failures the sudo setup explains. */
  private failureHint(result: CommandResult, sudo: boolean): string | undefined {
    const text = `${result.stderr}\n${result.stdout}`;
    if (sudo && /a password is required|incorrect password|no password was provided/i.test(text)) {
      return "sudo did not accept the request: set LINUX_SSH_SUDO=password and check LINUX_SSH_SUDO_PASSWORD (defaults to LINUX_SSH_PASSWORD)";
    }
    if (!sudo && this.sudoAvailable && /Permission denied|Operation not permitted/i.test(text)) {
      return `the SSH user ${this.config.username} lacks permission here — retry with sudo: true`;
    }
    return undefined;
  }

  /** Read a whole file. */
  async readFile(path: string, options: { sudo?: boolean } = {}): Promise<string> {
    return await this.executeCommand(`cat -- ${shellQuote(path)}`, { sudo: options.sudo });
  }

  /**
   * Read at most `maxBytes` of a file (or of its last `tailLines` lines) and
   * report its real size, so a large log cannot flood the caller's context.
   */
  async readFileLimited(
    path: string,
    options: { maxBytes: number; tailLines?: number; sudo?: boolean }
  ): Promise<LimitedFileContent> {
    const q = shellQuote(path);
    const body =
      options.tailLines !== undefined
        ? `tail -n ${options.tailLines} -- ${q} | head -c ${options.maxBytes}`
        : `head -c ${options.maxBytes} -- ${q}`;
    // First line: size in bytes; the rest: the (possibly truncated) content.
    const output = await this.executeCommand(`wc -c < ${q} && ${body}`, { sudo: options.sudo });
    const nl = output.indexOf("\n");
    const size = Number((nl === -1 ? output : output.slice(0, nl)).trim());
    if (nl === -1 || !Number.isInteger(size)) {
      throw new Error(`Unexpected output while reading ${path}: ${output.slice(0, 100)}`);
    }
    const content = output.slice(nl + 1);
    return { content, size, truncated: Buffer.byteLength(content, "utf8") < size };
  }

  /**
   * Write a file atomically: the content goes over stdin (byte-exact, no size
   * limit from the command line) into a temporary file next to the target, which
   * gets the old file's mode and owner (or `mode`) and then replaces it with
   * `mv`. A dropped connection leaves the old file intact; a running binary can
   * be replaced (no "Text file busy"); a symlink is followed, not replaced.
   * @returns bytes on disk (verified against the payload)
   */
  async writeFile(path: string, content: string, options: WriteOptions = {}): Promise<{ bytes: number }> {
    if (options.mode !== undefined && !/^[0-7]{3,4}$/.test(options.mode)) {
      throw new Error(`Invalid file mode: ${JSON.stringify(options.mode)}`);
    }
    const expected = Buffer.byteLength(content, "utf8");
    const setMode =
      options.mode !== undefined
        ? `chmod ${options.mode} -- "$tmp"`
        : `if [ -e "$t" ]; then chmod --reference="$t" -- "$tmp"; else chmod "$(printf '%o' $(( 0666 & ~$(umask) )))" -- "$tmp"; fi`;
    const script = [
      "set -e",
      `p=${shellQuote(path)}`,
      `t=$(readlink -f -- "$p") || t=$p`,
      `tmp=$(mktemp -- "$(dirname -- "$t")/.mcp-write.XXXXXX")`,
      `trap 'rm -f -- "$tmp"' EXIT`,
      `cat > "$tmp"`,
      setMode,
      `if [ -e "$t" ]; then chown --reference="$t" -- "$tmp" 2>/dev/null || true; fi`,
      `mv -f -- "$tmp" "$t"`,
      `trap - EXIT`,
      `wc -c < "$t"`,
    ].join("\n");
    const output = await this.executeCommand(script, { sudo: options.sudo, stdin: content });
    const actual = Number(output.trim());
    if (!Number.isInteger(actual) || actual !== expected) {
      throw new Error(`Write verification failed for ${path}: expected ${expected} bytes on disk, found ${output.trim()}`);
    }
    return { bytes: actual };
  }

  /** Append to a file; the content goes over stdin, byte-exact. */
  async appendFile(path: string, content: string, options: { sudo?: boolean } = {}): Promise<void> {
    await this.executeCommand(`cat >> ${shellQuote(path)}`, { sudo: options.sudo, stdin: content });
  }
}
