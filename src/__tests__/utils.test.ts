import { describe, it, expect } from "vitest";
import { shellQuote, validateName, validateMode, uniqueHeredocDelimiter, validateAbsolutePath, validateInt } from "../utils.js";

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
