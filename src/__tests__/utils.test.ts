import { describe, it, expect } from "vitest";
import {
  shellQuote,
  validateName,
  validateMode,
  uniqueHeredocDelimiter,
  validateAbsolutePath,
  validateInt,
  validatePackageName,
  validateSingleLine,
  matchHostFingerprint,
  firstLine,
  resolveSudoMode,
  isSecretFile,
  maskSecrets,
  isWireguardKey,
  validateWireguardKey,
  validateEndpoint,
  validateWgTable,
  tableRoutesIntoMain,
  canonicalCidr,
  validateIp,
  validateFwmark,
  validateRouteTable,
  validateJournalTime,
  backupStamp,
} from "../utils.js";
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

describe("firstLine", () => {
  it("keeps only the first line and caps its length", () => {
    expect(firstLine("cat > /x <<'EOF'\nPrivateKey = secret\nEOF")).toBe("cat > /x <<'EOF'");
    expect(firstLine("a".repeat(150))).toBe("a".repeat(100) + "…");
  });
});

describe("resolveSudoMode", () => {
  it("auto: none for root, password when one is known, else nopasswd", () => {
    expect(resolveSudoMode(undefined, "root", "pw")).toBe("none");
    expect(resolveSudoMode("auto", "admin", "pw")).toBe("password");
    expect(resolveSudoMode("", "admin", undefined)).toBe("nopasswd");
  });

  it("accepts explicit modes case-insensitively", () => {
    expect(resolveSudoMode("NOPASSWD", "admin", "pw")).toBe("nopasswd");
    expect(resolveSudoMode("none", "admin", "pw")).toBe("none");
    expect(resolveSudoMode("password", "admin", "pw")).toBe("password");
  });

  it("rejects password mode without a password, unknown modes and multi-line passwords", () => {
    expect(() => resolveSudoMode("password", "admin", undefined)).toThrow("needs LINUX_SSH_SUDO_PASSWORD");
    expect(() => resolveSudoMode("always", "admin", "pw")).toThrow("Invalid LINUX_SSH_SUDO");
    expect(() => resolveSudoMode("auto", "admin", "pw\nid")).toThrow("must not contain a newline");
  });
});

describe("secrets", () => {
  const key = "a".repeat(42) + "A=";

  it("recognises key files", () => {
    for (const p of ["/etc/wireguard/wg0.key", "/etc/wireguard/clients/x.psk", "/root/.ssh/id_ed25519", "/etc/ssh/ssh_host_ed25519_key", "/x/private.pem"]) {
      expect(isSecretFile(p)).toBe(true);
    }
    for (const p of ["/etc/wireguard/wg0.pub", "/etc/wireguard/wg0.conf", "/root/.ssh/id_ed25519.pub", "/etc/keyboard"]) {
      expect(isSecretFile(p)).toBe(false);
    }
  });

  it("masks PrivateKey/PresharedKey values but keeps public keys and comments", () => {
    const text = `PrivateKey = ${key}\nPublicKey = ${key}\nPresharedKey=${key} # psk\n`;
    expect(maskSecrets(text)).toBe(`PrivateKey = [MASKED]\nPublicKey = ${key}\nPresharedKey=[MASKED] # psk\n`);
  });

  it("masks a whole key file, but leaves an empty one empty", () => {
    expect(maskSecrets(`${key}\n`, "/etc/wireguard/wg0.key")).toBe("[MASKED: secret file, 45 bytes — pass reveal_secrets: true to see it]");
    expect(maskSecrets("", "/etc/wireguard/wg0.key")).toBe("");
  });

  it("masks the key line of an obfuscator config in any output, also behind a grep prefix", () => {
    const conf = "[instance]\nsource-lport = 33333\nkey = c2VjcmV0 with spaces\nmasking = STUN\n";
    const masked = "[instance]\nsource-lport = 33333\nkey = [MASKED]\nmasking = STUN\n";
    expect(maskSecrets(conf, "/etc/wg0-obfuscator.conf")).toBe(masked);
    expect(maskSecrets(conf)).toBe(masked);
    expect(maskSecrets("/etc/wg0-obfuscator.conf:4:key = abc\n/etc/x.conf:KEY=def")).toBe(
      "/etc/wg0-obfuscator.conf:4:key = [MASKED]\n/etc/x.conf:KEY=[MASKED]"
    );
    // not other settings that merely end in "key"
    expect(maskSecrets("PublicKey = abc\nhostkey /etc/ssh/ssh_host_ed25519_key\nkeyring = x")).toBe(
      "PublicKey = abc\nhostkey /etc/ssh/ssh_host_ed25519_key\nkeyring = x"
    );
  });

  it("masks WireGuard keys case-insensitively", () => {
    expect(maskSecrets(`privatekey = ${key}\nPRESHAREDKEY=${key}`)).toBe("privatekey = [MASKED]\nPRESHAREDKEY=[MASKED]");
  });

  it("masks private and preshared keys in wg show dumps, not public keys", () => {
    const pub = "b".repeat(42) + "A=";
    const psk = "c".repeat(42) + "A=";
    const all = [
      ["wg0", key, pub, "51820", "off"].join("\t"),
      ["wg0", pub, psk, "1.2.3.4:51820", "10.0.0.2/32", "1700000000", "100", "200", "25"].join("\t"),
      ["wg0", pub, "(none)", "(none)", "10.0.0.3/32", "0", "0", "0", "off"].join("\t"),
    ].join("\n");
    expect(maskSecrets(all)).toBe(
      [
        ["wg0", "[MASKED]", pub, "51820", "off"].join("\t"),
        ["wg0", pub, "[MASKED]", "1.2.3.4:51820", "10.0.0.2/32", "1700000000", "100", "200", "25"].join("\t"),
        ["wg0", pub, "(none)", "(none)", "10.0.0.3/32", "0", "0", "0", "off"].join("\t"),
      ].join("\n")
    );
    const single = [[key, pub, "51820", "off"].join("\t"), [pub, psk, "(none)", "10.0.0.2/32", "0", "0", "0", "off"].join("\t")].join("\n");
    expect(maskSecrets(single)).toBe(
      [["[MASKED]", pub, "51820", "off"].join("\t"), [pub, "[MASKED]", "(none)", "10.0.0.2/32", "0", "0", "0", "off"].join("\t")].join("\n")
    );
    // wg show wg0 preshared-keys / wg show all preshared-keys
    expect(maskSecrets(`${pub}\t${psk}`)).toBe(`${pub}\t[MASKED]`);
    expect(maskSecrets(`wg0\t${pub}\t${psk}`)).toBe(`wg0\t${pub}\t[MASKED]`);
    // allowed-ips output stays
    expect(maskSecrets(`wg0\t${pub}\t10.0.0.2/32`)).toBe(`wg0\t${pub}\t10.0.0.2/32`);
  });
});

describe("WireGuard values", () => {
  const key = "a".repeat(42) + "A=";

  it("isWireguardKey checks length, alphabet and the last character", () => {
    expect(isWireguardKey(key)).toBe(true);
    expect(isWireguardKey("a".repeat(42) + "B=")).toBe(false); // not a valid 32-byte encoding
    expect(isWireguardKey(key.slice(1))).toBe(false);
    expect(isWireguardKey(key + "\nPostUp=x")).toBe(false);
  });

  it("validateWireguardKey trims and names the field", () => {
    expect(validateWireguardKey(` ${key}\n`, "public key")).toBe(key);
    expect(() => validateWireguardKey("abc", "public key")).toThrow("Invalid public key");
    expect(() => validateWireguardKey(undefined, "preshared key")).toThrow("Invalid preshared key");
  });

  it("validateEndpoint accepts host:port and [v6]:port only", () => {
    expect(validateEndpoint("1.2.3.4:51820")).toBe("1.2.3.4:51820");
    expect(validateEndpoint("vpn.example.com:443")).toBe("vpn.example.com:443");
    expect(validateEndpoint("[2001:db8::1]:51820")).toBe("[2001:db8::1]:51820");
    for (const bad of ["1.2.3.4", "1.2.3.4:0", "1.2.3.4:70000", "1.2.3.4:51820\nPostUp = x", "a b:1"]) {
      expect(() => validateEndpoint(bad)).toThrow("Invalid endpoint");
    }
  });

  it("validateWgTable and tableRoutesIntoMain", () => {
    expect(validateWgTable("off")).toBe("off");
    expect(validateWgTable(214)).toBe("214");
    expect(() => validateWgTable("off\nPostUp = x")).toThrow("Invalid table");
    expect(tableRoutesIntoMain(undefined)).toBe(true);
    expect(tableRoutesIntoMain("Auto")).toBe(true);
    expect(tableRoutesIntoMain("main")).toBe(true);
    expect(tableRoutesIntoMain("off")).toBe(false);
    expect(tableRoutesIntoMain("214")).toBe(false);
  });
});

describe("canonicalCidr", () => {
  it("normalises IPv4: host bits cleared, /32 default", () => {
    expect(canonicalCidr("10.0.0.2")).toEqual({ canonical: "10.0.0.2/32", prefix: 32, family: 4 });
    expect(canonicalCidr(" 10.10.5.5/16 ").canonical).toBe("10.10.0.0/16");
    expect(canonicalCidr("0.0.0.0/0").canonical).toBe("0.0.0.0/0");
    expect(canonicalCidr("255.255.255.255/31").canonical).toBe("255.255.255.254/31");
  });

  it("normalises IPv6, including :: forms and an embedded IPv4", () => {
    expect(canonicalCidr("::/0")).toEqual({ canonical: "0:0:0:0:0:0:0:0/0", prefix: 0, family: 6 });
    expect(canonicalCidr("2001:db8::1").canonical).toBe("2001:db8:0:0:0:0:0:1/128");
    expect(canonicalCidr("2001:DB8:0:0::5/64").canonical).toBe("2001:db8:0:0:0:0:0:0/64");
    expect(canonicalCidr("::ffff:10.0.0.1").canonical).toBe("0:0:0:0:0:ffff:a00:1/128");
    expect(canonicalCidr("fd00::1/48").canonical).toBe(canonicalCidr("fd00:0:0:ffff::/48").canonical);
  });

  it("rejects invalid input", () => {
    for (const bad of ["10.0.0.256", "10.0.0.1/33", "::1/129", "fe80::1%eth0", "10.0.0.1/24\nPostUp=x", "", "host.example"]) {
      expect(() => canonicalCidr(bad)).toThrow();
    }
  });
});

describe("network values", () => {
  it("validateIp", () => {
    expect(validateIp("1.1.1.1", "destination")).toBe("1.1.1.1");
    expect(validateIp("2001:db8::1", "destination")).toBe("2001:db8::1");
    expect(() => validateIp("1.1.1.1/32", "destination")).toThrow("Invalid destination");
    expect(() => validateIp("example.com", "from")).toThrow("Invalid from");
  });

  it("validateFwmark", () => {
    expect(validateFwmark("0x4")).toBe("0x4");
    expect(validateFwmark(512)).toBe("512");
    expect(validateFwmark("0x4/0xff")).toBe("0x4/0xff");
    expect(() => validateFwmark("4; reboot")).toThrow("Invalid mark");
  });

  it("validateRouteTable", () => {
    for (const t of ["main", "all", "local", "214", "wg_exit"]) expect(validateRouteTable(t)).toBe(t);
    expect(() => validateRouteTable("main; reboot")).toThrow("Invalid table");
    expect(() => validateRouteTable("-1")).toThrow("Invalid table");
  });
});

describe("validateJournalTime", () => {
  it("accepts journalctl time forms", () => {
    for (const t of ["2026-12-08 10:00", "2026-12-08 10:00:00", "-1h", "yesterday", "today", "-30min", "2026-12-08T10:00:00+03:00"]) {
      expect(validateJournalTime(t, "since")).toBe(t);
    }
  });

  it("rejects quotes, shell characters, empty and long values", () => {
    for (const bad of ["x'; reboot", "$(id)", "", "1".repeat(65), "a\nb"]) {
      expect(() => validateJournalTime(bad, "until")).toThrow("Invalid until");
    }
  });
});

describe("backupStamp", () => {
  it("formats UTC as YYYYMMDD-HHMMSS", () => {
    expect(backupStamp(new Date("2026-12-08T09:05:07.123Z"))).toBe("20261208-090507");
  });
});
