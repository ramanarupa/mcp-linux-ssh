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
