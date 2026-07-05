import { describe, it, expect } from "vitest";
import { shellQuote, validateName, validateMode, uniqueHeredocDelimiter, validateAbsolutePath, validateInt, validatePackageName, validateSingleLine, matchHostFingerprint } from "../utils.js";
import { createHash } from "crypto";

describe("shellQuote", () => {
  it("wraps simple strings in single quotes", () => {
    expect(shellQuote("hello")).toBe("'hello'");
  });

  it("escapes embedded single quotes", () => {
    expect(shellQuote("it's")).toBe("'it'\\''s'");
  });

  it("handles strings with $() command substitution", () => {
    expect(shellQuote("$(rm -rf /)")).toBe("'$(rm -rf /)'");
  });

  it("handles strings with backtick command substitution", () => {
    expect(shellQuote("`cmd`")).toBe("'`cmd`'");
  });

  it("handles strings with semicolons", () => {
    expect(shellQuote("; drop")).toBe("'; drop'");
  });

  it("handles strings with double quotes", () => {
    expect(shellQuote('"double"')).toBe("'\"double\"'");
  });

  it("handles strings with shell variables", () => {
    expect(shellQuote("$VAR")).toBe("'$VAR'");
  });

  it("handles empty string", () => {
    expect(shellQuote("")).toBe("''");
  });

  it("handles strings with multiple single quotes", () => {
    expect(shellQuote("it's a 'test'")).toBe("'it'\\''s a '\\''test'\\'''");
  });
});

describe("validateName", () => {
  it("accepts simple names", () => {
    expect(() => validateName("wg0", "test")).not.toThrow();
  });

  it("accepts names with hyphens and dots", () => {
    expect(() => validateName("my-service.conf", "test")).not.toThrow();
  });

  it("rejects path traversal", () => {
    expect(() => validateName("../etc", "test")).toThrow("Invalid test");
  });

  it("rejects semicolons", () => {
    expect(() => validateName("name;cmd", "test")).toThrow("Invalid test");
  });

  it("rejects spaces", () => {
    expect(() => validateName("a b", "test")).toThrow("Invalid test");
  });

  it("rejects command substitution", () => {
    expect(() => validateName("$(cmd)", "test")).toThrow("Invalid test");
  });

  it("rejects empty string", () => {
    expect(() => validateName("", "test")).toThrow("Invalid test");
  });

  it("rejects a leading dash (option injection)", () => {
    expect(() => validateName("--help", "iface")).toThrow("Invalid iface");
    expect(() => validateName("-rf", "iface")).toThrow("Invalid iface");
  });

  it("accepts names with @ for systemd template units", () => {
    expect(() => validateName("wg-quick@wg0", "test")).not.toThrow();
  });
});

describe("validateMode", () => {
  it("accepts 3-digit modes", () => {
    expect(() => validateMode("755")).not.toThrow();
  });

  it("accepts 4-digit modes", () => {
    expect(() => validateMode("0644")).not.toThrow();
  });

  it("rejects non-octal digits", () => {
    expect(() => validateMode("999")).toThrow("Invalid file mode");
  });

  it("rejects empty string", () => {
    expect(() => validateMode("")).toThrow("Invalid file mode");
  });
});

describe("validateAbsolutePath", () => {
  it("accepts absolute paths", () => {
    expect(() => validateAbsolutePath("/etc/hosts", "path")).not.toThrow();
  });

  it("rejects relative paths", () => {
    expect(() => validateAbsolutePath("relative/path", "path")).toThrow("Invalid path");
  });

  it("rejects paths with ..", () => {
    expect(() => validateAbsolutePath("/etc/../passwd", "path")).toThrow("Invalid path");
  });

  it("rejects empty string", () => {
    expect(() => validateAbsolutePath("", "path")).toThrow("Invalid path");
  });
});

describe("validateInt", () => {
  it("accepts valid integers in range", () => {
    expect(validateInt(50, "port", 1, 65535)).toBe(50);
  });

  it("rejects out of range", () => {
    expect(() => validateInt(0, "port", 1, 65535)).toThrow("Invalid port");
  });

  it("rejects non-integers", () => {
    expect(() => validateInt("abc", "count", 0, 100)).toThrow("Invalid count");
  });
});

describe("uniqueHeredocDelimiter", () => {
  it("returns EOFMCP when no collision", () => {
    expect(uniqueHeredocDelimiter("some content")).toBe("EOFMCP");
  });

  it("returns EOFMCP1 when content contains EOFMCP", () => {
    expect(uniqueHeredocDelimiter("line1\nEOFMCP\nline3")).toBe("EOFMCP1");
  });

  it("returns EOFMCP2 when both EOFMCP and EOFMCP1 present", () => {
    expect(uniqueHeredocDelimiter("EOFMCP\nEOFMCP1\nline3")).toBe("EOFMCP2");
  });

  it("does not collide with substring", () => {
    expect(uniqueHeredocDelimiter("someEOFMCPtext")).toBe("EOFMCP");
  });
});

describe("validatePackageName", () => {
  it("accepts normal package names", () => {
    expect(() => validatePackageName("nginx")).not.toThrow();
    expect(() => validatePackageName("wireguard-tools")).not.toThrow();
    expect(() => validatePackageName("g++")).not.toThrow();
    expect(() => validatePackageName("libstdc++6")).not.toThrow();
  });

  it("rejects a leading dash (apt option injection)", () => {
    expect(() => validatePackageName("-oDPkg::Pre-Invoke::=touch /tmp/x")).toThrow("Invalid package name");
    expect(() => validatePackageName("--reinstall")).toThrow("Invalid package name");
  });

  it("rejects shell metacharacters and spaces", () => {
    expect(() => validatePackageName("foo; rm -rf /")).toThrow("Invalid package name");
    expect(() => validatePackageName("foo bar")).toThrow("Invalid package name");
    expect(() => validatePackageName("")).toThrow("Invalid package name");
  });
});

describe("validateSingleLine", () => {
  it("accepts single-line values", () => {
    expect(() => validateSingleLine("ssh-ed25519 AAAA... user@host", "key")).not.toThrow();
  });

  it("rejects newlines and carriage returns", () => {
    expect(() => validateSingleLine("a\nb", "command")).toThrow("must not contain newlines");
    expect(() => validateSingleLine("a\r\nb", "command")).toThrow("must not contain newlines");
  });
});

describe("matchHostFingerprint", () => {
  // ssh2 passes a hex-encoded SHA256 digest; expected is ssh-keygen's base64 form
  const keyBytes = Buffer.from("some fake host key bytes");
  const hexDigest = createHash("sha256").update(keyBytes).digest("hex");
  const base64Fp = createHash("sha256").update(keyBytes).digest("base64").replace(/=+$/, "");

  it("matches a correct fingerprint", () => {
    expect(matchHostFingerprint(hexDigest, base64Fp)).toBe(true);
  });

  it("matches with a SHA256: prefix", () => {
    expect(matchHostFingerprint(hexDigest, `SHA256:${base64Fp}`)).toBe(true);
  });

  it("matches regardless of base64 padding", () => {
    expect(matchHostFingerprint(hexDigest, base64Fp + "=")).toBe(true);
  });

  it("rejects a wrong fingerprint", () => {
    expect(matchHostFingerprint(hexDigest, "AAAAwrongfingerprint")).toBe(false);
  });

  it("rejects an empty expected value (misconfiguration never matches)", () => {
    expect(matchHostFingerprint(hexDigest, "")).toBe(false);
    expect(matchHostFingerprint(hexDigest, "SHA256:")).toBe(false);
  });
});
