import { isIP } from "net";

/**
 * Wrap a value in single quotes for safe shell interpolation.
 * Embedded single quotes are escaped with the '\'' idiom.
 */
export function shellQuote(arg: string): string {
  return "'" + arg.replace(/'/g, "'\\''") + "'";
}

/**
 * Validate that a value contains only safe identifier characters.
 * Allows: letters, digits, dots, hyphens, underscores, @.
 * Throws on anything else (spaces, slashes, semicolons, etc.) and on a leading
 * "-", which would otherwise be parsed as an option by the target command
 * (e.g. useradd, wg-quick) even though shellQuote makes it a single word.
 */
export function validateName(value: string, label: string): void {
  if (!value || !/^[a-zA-Z0-9._@-]+$/.test(value) || value.startsWith("-")) {
    throw new Error(
      `Invalid ${label}: ${JSON.stringify(value)}. Only letters, digits, dots, hyphens, underscores, and @ are allowed, and it may not start with "-".`
    );
  }
}

/**
 * Validate an apt/dpkg package name. Must start with an alphanumeric character
 * (blocks option injection via a leading "-", e.g. "-oDPkg::Pre-Invoke::=cmd")
 * and contain only the Debian package-name character set.
 */
export function validatePackageName(value: string): void {
  if (!value || !/^[a-zA-Z0-9][a-zA-Z0-9._+-]*$/.test(value)) {
    throw new Error(
      `Invalid package name: ${JSON.stringify(value)}. Must start with a letter or digit and contain only letters, digits, and ". _ + -".`
    );
  }
}

/**
 * Reject values containing newlines or carriage returns. Used for fields written
 * verbatim into config files (WireGuard, crontab) where a newline would inject
 * additional, attacker-controlled config directives.
 */
export function validateSingleLine(value: string, label: string): void {
  if (/[\r\n]/.test(value)) {
    throw new Error(`Invalid ${label}: must not contain newlines.`);
  }
}

/**
 * Compare an ssh2 host-key fingerprint (a hex-encoded SHA256 digest, as passed to
 * `hostVerifier` when `hostHash: "sha256"`) against an expected SHA256 fingerprint
 * in ssh-keygen's base64 form (with or without a leading "SHA256:" and trailing "=").
 * Returns false for an empty expected value so a misconfiguration never matches.
 */
export function matchHostFingerprint(hexDigest: string, expected: string): boolean {
  const want = (expected || "").replace(/^SHA256:/, "").replace(/=+$/, "");
  if (!want) return false;
  const computed = Buffer.from(hexDigest, "hex").toString("base64").replace(/=+$/, "");
  return computed === want;
}

/**
 * Validate a Unix file permission mode string (e.g. "755", "0644").
 */
export function validateMode(mode: string): void {
  if (!mode || !/^[0-7]{3,4}$/.test(mode)) {
    throw new Error(
      `Invalid file mode: ${JSON.stringify(mode)}. Expected 3 or 4 octal digits (e.g. "755", "0644").`
    );
  }
}

/**
 * Validate that a path is absolute and does not contain traversal sequences.
 * Throws on relative paths, ".." components, or empty strings.
 */
export function validateAbsolutePath(value: string, label: string): void {
  if (!value || !value.startsWith("/") || /(?:^|\/)\.\.(\/|$)/.test(value)) {
    throw new Error(
      `Invalid ${label}: ${JSON.stringify(value)}. Must be an absolute path without ".." components.`
    );
  }
}

/**
 * Validate that a value is a safe integer within the given range.
 */
export function validateInt(value: unknown, label: string, min: number, max: number): number {
  const n = Number(value);
  if (!Number.isInteger(n) || n < min || n > max) {
    throw new Error(
      `Invalid ${label}: ${JSON.stringify(value)}. Must be an integer between ${min} and ${max}.`
    );
  }
  return n;
}

/**
 * Escape a value for safe embedding inside single-quoted shell strings.
 * Unlike shellQuote, this returns just the escaped content without surrounding quotes —
 * useful when interpolating into a shell variable assignment like: VAR='<escaped>'
 */
export function shellEscape(arg: string): string {
  return arg.replace(/'/g, "'\\''");
}

/**
 * Return a heredoc delimiter that does not collide with the content.
 * Starts with "EOFMCP" and appends an incrementing suffix if needed.
 */
export function uniqueHeredocDelimiter(content: string): string {
  let delimiter = "EOFMCP";
  let suffix = 0;
  const lines = content.split("\n");
  while (lines.some((line) => line === delimiter)) {
    suffix++;
    delimiter = `EOFMCP${suffix}`;
  }
  return delimiter;
}

/**
 * The first line of a command, at most `max` characters. Used in error messages:
 * a heredoc body or a payload (which may hold a key) is never on the first line.
 */
export function firstLine(command: string, max: number = 100): string {
  const line = command.split("\n", 1)[0];
  return line.length > max ? line.slice(0, max) + "…" : line;
}

// ---------------------------------------------------------------------------
// sudo
// ---------------------------------------------------------------------------

/**
 * How root-only commands are run:
 * - none: as the SSH user, unchanged (the SSH user is root, or sudo is not wanted);
 * - nopasswd: through `sudo -n` (passwordless sudo);
 * - password: the sudo password is fed to `sudo -S -v` over the channel's stdin,
 *   then the command runs through `sudo -n`.
 */
export type SudoMode = "none" | "nopasswd" | "password";

/**
 * Resolve LINUX_SSH_SUDO. "auto" (the default): no sudo for root; the password
 * mode when a sudo password is known (it also works where sudo is passwordless);
 * otherwise passwordless sudo.
 */
export function resolveSudoMode(raw: string | undefined, username: string, sudoPassword: string | undefined): SudoMode {
  const value = (raw ?? "").trim().toLowerCase();
  if (sudoPassword !== undefined && /[\r\n]/.test(sudoPassword)) {
    throw new Error("The sudo password must not contain a newline.");
  }
  if (value === "" || value === "auto") {
    if (username === "root") return "none";
    return sudoPassword ? "password" : "nopasswd";
  }
  if (value === "none" || value === "nopasswd") return value;
  if (value === "password") {
    if (!sudoPassword) {
      throw new Error("LINUX_SSH_SUDO=password needs LINUX_SSH_SUDO_PASSWORD or LINUX_SSH_PASSWORD.");
    }
    return "password";
  }
  throw new Error(`Invalid LINUX_SSH_SUDO ${JSON.stringify(raw)}: expected auto, none, nopasswd or password.`);
}

// ---------------------------------------------------------------------------
// Secrets
// ---------------------------------------------------------------------------

/** WireGuard secrets in config syntax; wg(8) reads keys case-insensitively, so "privatekey =" counts too. */
const WG_SECRET_ASSIGNMENT = /((?:PrivateKey|PresharedKey)\s*=\s*)[^\s#]+/gi;
/**
 * `key = …` lines — the secret of wg-obfuscator configs and similar — also behind
 * a grep "file:" or "file:N:" prefix. Masked in any output, not only when the
 * file is known: `cat /etc/wg0-obfuscator.conf` through a shell command must not
 * show it either.
 */
const KEY_ASSIGNMENT = /^((?:[^\s:]+:(?:\d+:)?)?\s*key\s*=\s*)\S.*$/gim;

/**
 * Files whose whole content is a secret: WireGuard/obfuscator key files (*.key,
 * *.psk), SSH private keys (id_ed25519, ssh_host_ed25519_key) and the like.
 */
export function isSecretFile(path: string): boolean {
  const base = path.split("/").pop() ?? "";
  return (
    /\.(key|psk)$/i.test(base) ||
    /^id_(rsa|ecdsa|ed25519|dsa)(_sk)?$/.test(base) ||
    /_key$/.test(base) ||
    /^private([._-]|$)/i.test(base)
  );
}

/**
 * Field holding a secret in a line of `wg show … dump` / `wg show … preshared-keys`
 * output (tab-separated), by the number of fields, or -1. A line qualifies only
 * when the expected neighbours really are keys.
 *   2: public psk                      3: iface public psk
 *   4: private public port fwmark      5: iface private public port fwmark
 *   8: public psk endpoint …           9: iface public psk endpoint …
 */
function wgDumpSecretField(fields: string[]): number {
  const keys = (a: number, b: number) => isWireguardKey(fields[a]) && isWireguardKey(fields[b]);
  switch (fields.length) {
    case 2:
      return keys(0, 1) ? 1 : -1;
    case 3:
      return keys(1, 2) ? 2 : -1;
    case 4:
      return keys(0, 1) ? 0 : -1;
    case 5:
      return keys(1, 2) ? 1 : -1;
    case 8:
      return keys(0, 1) ? 1 : -1;
    case 9:
      return keys(1, 2) ? 2 : -1;
    default:
      return -1;
  }
}

function maskWgDump(text: string): string {
  if (!text.includes("\t")) return text;
  return text
    .split("\n")
    .map((line) => {
      const fields = line.split("\t");
      const secret = wgDumpSecretField(fields);
      if (secret < 0) return line;
      fields[secret] = "[MASKED]";
      return fields.join("\t");
    })
    .join("\n");
}

/**
 * Mask secrets in text a tool is about to return: WireGuard PrivateKey and
 * PresharedKey values, `key =` lines, private and preshared keys in `wg show`
 * dumps; given the path of the file the text came from, also the whole of a key
 * file.
 */
export function maskSecrets(text: string, path?: string): string {
  if (path && isSecretFile(path)) {
    return text.length === 0 ? text : `[MASKED: secret file, ${Buffer.byteLength(text, "utf8")} bytes — pass reveal_secrets: true to see it]`;
  }
  return maskWgDump(text.replace(WG_SECRET_ASSIGNMENT, "$1[MASKED]").replace(KEY_ASSIGNMENT, "$1[MASKED]"));
}

// ---------------------------------------------------------------------------
// WireGuard values
// ---------------------------------------------------------------------------

/** A WireGuard key: 32 bytes in base64 (44 characters, the last one "="). */
export function isWireguardKey(value: string): boolean {
  return /^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw480]=$/.test(value);
}

export function validateWireguardKey(value: unknown, label: string): string {
  const key = typeof value === "string" ? value.trim() : "";
  if (!isWireguardKey(key)) {
    throw new Error(`Invalid ${label}: expected a 44-character base64 WireGuard key.`);
  }
  return key;
}

/** host:port or [ipv6]:port, as WireGuard's Endpoint takes it. */
export function validateEndpoint(value: unknown): string {
  const endpoint = typeof value === "string" ? value.trim() : "";
  const m = endpoint.match(/^(\[[0-9a-fA-F:.]+\]|[A-Za-z0-9.-]+):(\d{1,5})$/);
  if (!m || Number(m[2]) < 1 || Number(m[2]) > 65535) {
    throw new Error(`Invalid endpoint: ${JSON.stringify(value)}. Expected host:port or [ipv6]:port.`);
  }
  return endpoint;
}

/** WireGuard's Table: off, auto, main, a number or a table name. */
export function validateWgTable(value: unknown): string {
  const table = typeof value === "string" ? value.trim() : String(value ?? "");
  if (!/^(off|auto|main|\d{1,10}|[A-Za-z][A-Za-z0-9_-]{0,63})$/.test(table)) {
    throw new Error(`Invalid table: ${JSON.stringify(value)}. Expected off, auto, main, a number or a table name.`);
  }
  return table;
}

/**
 * True when wg-quick would install routes for AllowedIPs into the main routing
 * table (or, for a default route, take over all traffic): Table unset, "auto" or "main".
 */
export function tableRoutesIntoMain(table: string | undefined): boolean {
  const t = (table ?? "").trim().toLowerCase();
  return t === "" || t === "auto" || t === "main";
}

function ipv4ToNumber(ip: string): number {
  return ip.split(".").reduce((acc, part) => acc * 256 + Number(part), 0);
}

function numberToIpv4(n: number): string {
  return [24, 16, 8, 0].map((shift) => Math.floor(n / 2 ** shift) % 256).join(".");
}

function ipv6ToBigInt(ip: string): bigint {
  let text = ip;
  // An embedded IPv4 tail (::ffff:1.2.3.4) becomes two hex groups
  const v4 = text.match(/(\d+\.\d+\.\d+\.\d+)$/);
  if (v4) {
    const n = ipv4ToNumber(v4[1]);
    text = text.slice(0, -v4[1].length) + `${Math.floor(n / 65536).toString(16)}:${(n % 65536).toString(16)}`;
  }
  const [head, tail] = text.includes("::") ? text.split("::") : [text, undefined];
  const headGroups = head ? head.split(":") : [];
  const tailGroups = tail ? tail.split(":") : [];
  const fill = tail === undefined ? [] : new Array(8 - headGroups.length - tailGroups.length).fill("0");
  const groups = [...headGroups, ...fill, ...tailGroups];
  return groups.reduce((acc, g) => (acc << 16n) + BigInt(parseInt(g || "0", 16)), 0n);
}

/**
 * Canonical form of an address or prefix as WireGuard stores it: host bits
 * cleared, missing prefix length = a single host. Two values that WireGuard
 * treats as the same AllowedIPs entry get the same string. Throws on anything
 * that is not an IPv4/IPv6 address or prefix.
 */
export function canonicalCidr(value: string): { canonical: string; prefix: number; family: 4 | 6 } {
  const text = String(value).trim();
  const m = text.match(/^([^/%\s]+)(?:\/(\d{1,3}))?$/);
  const family = m ? isIP(m[1]) : 0;
  if (!m || family === 0) {
    throw new Error(`Invalid IP address or prefix: ${JSON.stringify(value)}`);
  }
  if (family === 4) {
    const prefix = m[2] === undefined ? 32 : Number(m[2]);
    if (prefix > 32) throw new Error(`Invalid IPv4 prefix length in ${JSON.stringify(value)}`);
    const n = ipv4ToNumber(m[1]);
    const block = 2 ** (32 - prefix);
    return { canonical: `${numberToIpv4(Math.floor(n / block) * block)}/${prefix}`, prefix, family: 4 };
  }
  const prefix = m[2] === undefined ? 128 : Number(m[2]);
  if (prefix > 128) throw new Error(`Invalid IPv6 prefix length in ${JSON.stringify(value)}`);
  const n = ipv6ToBigInt(m[1]);
  const hostBits = BigInt(128 - prefix);
  const masked = (n >> hostBits) << hostBits;
  const groups: string[] = [];
  for (let i = 7; i >= 0; i--) groups.push(((masked >> BigInt(i * 16)) & 0xffffn).toString(16));
  return { canonical: `${groups.join(":")}/${prefix}`, prefix, family: 6 };
}

// ---------------------------------------------------------------------------
// Other values
// ---------------------------------------------------------------------------

/** An IPv4 or IPv6 address (no prefix). */
export function validateIp(value: unknown, label: string): string {
  const ip = typeof value === "string" ? value.trim() : "";
  if (isIP(ip) === 0) {
    throw new Error(`Invalid ${label}: ${JSON.stringify(value)}. Expected an IPv4 or IPv6 address.`);
  }
  return ip;
}

/** A firewall mark: decimal or 0x-prefixed hex, optionally with a /mask. */
export function validateFwmark(value: unknown): string {
  const mark = String(value ?? "").trim();
  if (!/^(0x[0-9a-fA-F]{1,8}|\d{1,10})(\/(0x[0-9a-fA-F]{1,8}|\d{1,10}))?$/.test(mark)) {
    throw new Error(`Invalid mark: ${JSON.stringify(value)}. Expected a number such as 0x4 or 512.`);
  }
  return mark;
}

/** A routing table for `ip route show table …`: main, local, default, all, a number or a name. */
export function validateRouteTable(value: unknown): string {
  const table = String(value ?? "").trim();
  if (!/^(\d{1,10}|[A-Za-z][A-Za-z0-9_-]{0,63})$/.test(table)) {
    throw new Error(`Invalid table: ${JSON.stringify(value)}. Expected main, all, a number or a table name.`);
  }
  return table;
}

/** A journalctl --since/--until value: "2026-12-08 10:00", "-1h", "yesterday", … */
export function validateJournalTime(value: unknown, label: string): string {
  const text = typeof value === "string" ? value.trim() : "";
  if (!text || text.length > 64 || !/^[0-9A-Za-z :.+-]+$/.test(text)) {
    throw new Error(
      `Invalid ${label}: ${JSON.stringify(value)}. Use a journalctl time such as "2026-12-08 10:00", "-1h", "today" or "yesterday".`
    );
  }
  return text;
}

/** UTC timestamp for backup names, e.g. 20261208-154210 (the servers keep their clocks in UTC). */
export function backupStamp(date: Date = new Date()): string {
  return date.toISOString().replace(/[-:]/g, "").replace("T", "-").slice(0, 15);
}
