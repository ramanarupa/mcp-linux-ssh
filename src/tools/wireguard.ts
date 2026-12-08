import { LinuxClient } from "../linux-client.js";
import { Tool } from "../types.js";
import {
  shellQuote,
  validateName,
  validateSingleLine,
  validateInt,
  validateAbsolutePath,
  validateWireguardKey,
  validateEndpoint,
  validateWgTable,
  tableRoutesIntoMain,
  canonicalCidr,
  maskSecrets,
  backupStamp,
} from "../utils.js";

const WG_DIR = "/etc/wireguard";
/** Automatic config backups: a root-only directory holding the newest BACKUPS_KEPT copies per interface. */
const BACKUP_DIR = `${WG_DIR}/backup`;
const BACKUPS_KEPT = 10;
const SUDO = { sudo: true } as const;

/** [Interface] settings by lowercase key, spelled as configs usually spell them. */
const SETTING_NAMES: Record<string, string> = {
  privatekey: "PrivateKey",
  address: "Address",
  listenport: "ListenPort",
  mtu: "MTU",
  table: "Table",
  dns: "DNS",
  fwmark: "FwMark",
  preup: "PreUp",
  postup: "PostUp",
  predown: "PreDown",
  postdown: "PostDown",
  saveconfig: "SaveConfig",
};
/** Settings linux_wireguard_update_interface may remove. */
const UNSETTABLE = ["MTU", "ListenPort", "Table", "DNS", "FwMark", "PreUp", "PostUp", "PreDown", "PostDown", "SaveConfig"];

function configPath(iface: string): string {
  return `${WG_DIR}/${iface}.conf`;
}

function unitName(iface: string): string {
  return `wg-quick@${iface}`;
}

/** Interface names: what validateName allows, within the kernel's 15-character limit. */
function validateInterface(iface: unknown): string {
  validateName(iface as string, "interface name");
  const name = iface as string;
  if (name.length > 15) {
    throw new Error(`Invalid interface name: ${JSON.stringify(name)} is longer than 15 characters.`);
  }
  return name;
}

function errorText(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

// ---------------------------------------------------------------------------
// Config parsing
// ---------------------------------------------------------------------------

interface Section {
  /** Section name without brackets: "Interface", "Peer". */
  name: string;
  /** Index of the [Section] line. */
  header: number;
  /** First line of the block: the header, or the comment lines directly above it. */
  start: number;
  /** One past the last line of the block (the next block's start, or EOF). */
  end: number;
}

interface Setting {
  /** Lowercase key: "table", "postup". */
  key: string;
  /** The key as written. */
  name: string;
  value: string;
  line: number;
}

/**
 * Split a wg-quick config into blocks. A block runs from its [Section] header to
 * the next block; comment lines directly above a header (no blank line between)
 * belong to that header's block. Comments anywhere else — including right after
 * a [Peer] line — stay with the block they are in.
 */
function parseSections(lines: string[]): Section[] {
  const sections: Section[] = [];
  lines.forEach((line, i) => {
    const m = line.trim().match(/^\[([^\]]+)\]$/);
    if (m) {
      let start = i;
      while (start > 0 && lines[start - 1].trim().startsWith("#")) start--;
      sections.push({ name: m[1].trim(), header: i, start, end: lines.length });
    }
  });
  sections.forEach((s, k) => {
    if (k + 1 < sections.length) s.end = sections[k + 1].start;
  });
  return sections;
}

/** A `Key = Value` line; "#" starts a comment anywhere, as in wg-quick. */
function settingOf(line: string): Omit<Setting, "line"> | undefined {
  const m = line.replace(/#.*$/, "").trim().match(/^([A-Za-z]+)\s*=\s*(.*)$/);
  return m ? { key: m[1].toLowerCase(), name: m[1], value: m[2].trim() } : undefined;
}

function sectionSettings(lines: string[], s: Section): Setting[] {
  const settings: Setting[] = [];
  for (let i = s.header + 1; i < s.end; i++) {
    const setting = settingOf(lines[i]);
    if (setting) settings.push({ ...setting, line: i });
  }
  return settings;
}

interface Peer {
  section: Section;
  publicKey: string | undefined;
  allowedIps: string[];
}

interface ParsedConfig {
  lines: string[];
  sections: Section[];
  /** The [Interface] block, if any. */
  iface: Section | undefined;
  ifaceSettings: Setting[];
  /** Table value of [Interface] (the last one counts, as in wg-quick). */
  table: string | undefined;
  peers: Peer[];
}

function parseConfig(text: string): ParsedConfig {
  const lines = text.split("\n");
  const sections = parseSections(lines);
  const iface = sections.find((s) => s.name.toLowerCase() === "interface");
  const ifaceSettings = iface ? sectionSettings(lines, iface) : [];
  const peers: Peer[] = [];
  for (const s of sections) {
    if (s.name.toLowerCase() !== "peer") continue;
    const settings = sectionSettings(lines, s);
    peers.push({
      section: s,
      publicKey: settings.find((x) => x.key === "publickey")?.value,
      allowedIps: settings
        .filter((x) => x.key === "allowedips")
        .flatMap((x) => x.value.split(","))
        .map((x) => x.trim())
        .filter(Boolean),
    });
  }
  return {
    lines,
    sections,
    iface,
    ifaceSettings,
    table: ifaceSettings.filter((x) => x.key === "table").pop()?.value,
    peers,
  };
}

type Cidr = ReturnType<typeof canonicalCidr>;

/** The parseable AllowedIPs entries of a list, canonicalised. */
function cidrsOf(values: string[]): Cidr[] {
  const out: Cidr[] = [];
  for (const v of values) {
    try {
      out.push(canonicalCidr(v));
    } catch {
      // a value WireGuard would reject anyway — not ours to route
    }
  }
  return out;
}

/** Values of an [Interface] setting, one per entry: Address and DNS may list several on one line. */
function settingValues(settings: Array<{ key: string; value: string }>, key: string): string[] {
  const values = settings.filter((s) => s.key === key).map((s) => s.value);
  return key === "address" || key === "dns"
    ? values.flatMap((v) => v.split(",")).map((v) => v.trim()).filter(Boolean)
    : values;
}

/** Peers that carry a default route (0.0.0.0/0 or ::/0). */
function defaultRoutePeers(peers: Peer[]): Peer[] {
  return peers.filter((p) => cidrsOf(p.allowedIps).some((c) => c.prefix === 0));
}

/**
 * Replace (or, with null, remove) settings of the [Interface] block. New lines
 * go where the first old line of that key was, otherwise after the block's last
 * setting; every other line — comments, peers — stays as it is.
 */
function editInterface(parsed: ParsedConfig, changes: Map<string, string[] | null>): string[] {
  const sec = parsed.iface!;
  const out: string[] = [];
  const placed = new Set<string>();
  const render = (key: string, values: string[] | null) => (values ?? []).map((v) => `${SETTING_NAMES[key]} = ${v}`);
  let anchor = -1;
  parsed.lines.forEach((line, i) => {
    const setting = i > sec.header && i < sec.end ? settingOf(line) : undefined;
    if (setting && changes.has(setting.key)) {
      if (!placed.has(setting.key)) {
        placed.add(setting.key);
        out.push(...render(setting.key, changes.get(setting.key)!));
        anchor = out.length;
      }
      return;
    }
    out.push(line);
    if (i === sec.header || setting) anchor = out.length;
  });
  const rest = [...changes].filter(([key]) => !placed.has(key)).flatMap(([key, values]) => render(key, values));
  out.splice(anchor, 0, ...rest);
  return out;
}

// ---------------------------------------------------------------------------
// Remote operations
// ---------------------------------------------------------------------------

async function readConfig(client: LinuxClient, iface: string): Promise<string> {
  const path = configPath(iface);
  try {
    return await client.executeCommand(`cat -- ${shellQuote(path)}`, SUDO);
  } catch (error) {
    if (/No such file/i.test(errorText(error))) {
      throw new Error(`Config ${path} not found`);
    }
    throw error;
  }
}

/** Whether the config exists. A sudo failure throws instead of reading as "no". */
async function configExists(client: LinuxClient, iface: string): Promise<boolean> {
  const out = await client.executeCommand(`if [ -e ${shellQuote(configPath(iface))} ]; then echo yes; else echo no; fi`, SUDO);
  return out.trim() === "yes";
}

/** True when the network interface exists (wg-quick brought it up). */
async function interfaceExists(client: LinuxClient, iface: string): Promise<boolean> {
  const result = await client.executeCommandRaw(`ip link show dev ${shellQuote(iface)}`);
  return result.code === 0;
}

async function unitActive(client: LinuxClient, iface: string): Promise<boolean> {
  const result = await client.executeCommandRaw(`systemctl is-active --quiet ${shellQuote(unitName(iface))}`);
  return result.code === 0;
}

/**
 * Copy the config to BACKUP_DIR/<interface>.conf.<UTC stamp> (a suffix keeps two
 * changes within one second apart) and drop all but the newest BACKUPS_KEPT
 * copies of this interface. The directory is root-only: the copies hold keys.
 * @returns the backup's path
 */
async function backupConfig(client: LinuxClient, iface: string): Promise<string> {
  const base = `${BACKUP_DIR}/${iface}.conf.${backupStamp()}`;
  const output = await client.executeCommand(
    [
      "set -e",
      "umask 077",
      `d=${shellQuote(BACKUP_DIR)}`,
      'mkdir -p -- "$d"',
      'chmod 700 -- "$d"',
      `b=${shellQuote(base)}; n=1`,
      `while [ -e "$b" ]; do b=${shellQuote(base)}-$n; n=$((n+1)); done`,
      `cp -a -- ${shellQuote(configPath(iface))} "$b"`,
      // Oldest first by version order (…-2 before …-10); the copy just made is never a candidate
      `ls -1d -- "$d"/${shellQuote(`${iface}.conf.`)}[0-9]* | grep -vxF -- "$b" | sort -V | head -n -${BACKUPS_KEPT - 1} | while IFS= read -r f; do rm -f -- "$f"; done`,
      `printf '%s\\n' "$b"`,
    ].join("\n"),
    SUDO
  );
  const path = output.trim().split("\n").pop() ?? "";
  return path.startsWith(`${BACKUP_DIR}/`) ? path : base;
}

async function restoreBackup(client: LinuxClient, iface: string, backup: string): Promise<void> {
  await client.executeCommand(`cp -a -- ${shellQuote(backup)} ${shellQuote(configPath(iface))}`, SUDO);
}

/**
 * Load the config on disk into the running interface without taking it down.
 *
 * The stripped config goes through a temporary file: with a pipe, a failing
 * `wg-quick strip` would feed syncconf an empty config and drop every peer.
 *
 * `wg syncconf` treats a missing PrivateKey, ListenPort or FwMark as "set to
 * none": without ListenPort the interface would get a new random port on every
 * call (peers behind NAT, obfuscators and firewalls lose it), and a key or mark
 * set from PostUp would be cleared. So whichever of them the config leaves out
 * is copied from the running interface into the temporary file (root-only,
 * deleted afterwards; the key never leaves the server).
 */
async function syncLive(client: LinuxClient, iface: string): Promise<void> {
  const q = shellQuote(iface);
  const has = (key: string) => `grep -qiE '^[[:space:]]*${key}[[:space:]]*=' "$t"`;
  const header = "0,/^[[:space:]]*\\[Interface\\]/";
  await client.executeCommand(
    [
      "umask 077",
      "t=$(mktemp) || exit 1",
      't2=$(mktemp) || { rm -f -- "$t"; exit 1; }',
      `trap 'rm -f -- "$t" "$t2"' EXIT`,
      `wg-quick strip ${q} > "$t" || exit 1`,
      'add=""',
      `if ! ${has("PrivateKey")}; then v=$(wg show ${q} private-key) || exit 1; [ "$v" = "(none)" ] || add="\${add}PrivateKey = $v\\n"; fi`,
      `if ! ${has("ListenPort")}; then v=$(wg show ${q} listen-port) || exit 1; [ "$v" = 0 ] || add="\${add}ListenPort = $v\\n"; fi`,
      `if ! ${has("FwMark")}; then v=$(wg show ${q} fwmark) || exit 1; [ "$v" = off ] || add="\${add}FwMark = $v\\n"; fi`,
      `if [ -n "$add" ]; then { sed -n '${header}p' "$t"; printf '%b' "$add"; sed '${header}d' "$t"; } > "$t2" && mv -f -- "$t2" "$t" || exit 1; fi`,
      `wg syncconf ${q} "$t"`,
    ].join("\n"),
    SUDO
  );
}

/**
 * Write a changed config (keeping a backup) and, if the interface is up, apply it
 * with `wg syncconf`. The interface is never taken down: if syncconf rejects the
 * new config, the backup is put back and synced again.
 */
async function writeAndApply(
  client: LinuxClient,
  iface: string,
  newConfig: string
): Promise<{ applied: boolean; backup_path: string }> {
  const path = configPath(iface);
  const backup = await backupConfig(client, iface);
  await client.writeFile(path, newConfig, { sudo: true, mode: "600" });

  if (!(await interfaceExists(client, iface))) {
    return { applied: false, backup_path: backup };
  }

  try {
    await syncLive(client, iface);
  } catch (applyError) {
    let outcome: string;
    try {
      await restoreBackup(client, iface, backup);
      try {
        await syncLive(client, iface);
        outcome = "the previous config was restored and the running interface re-synced to it";
      } catch {
        outcome = `the previous config was restored on disk, but re-syncing the running interface failed — check \`wg show ${iface}\``;
      }
    } catch {
      outcome = `restoring the previous config failed — it is in ${backup}`;
    }
    throw new Error(`Applying the new config with wg syncconf failed: ${errorText(applyError)}\n(${outcome}; the interface was not taken down)`);
  }
  return { applied: true, backup_path: backup };
}

/** The last lines a wg-quick@ unit logged — the actual reason a start failed. */
async function unitLog(client: LinuxClient, iface: string): Promise<string> {
  try {
    const r = await client.executeCommandRaw(`journalctl -u ${shellQuote(unitName(iface))} -n 15 --no-pager -o cat`, SUDO);
    return r.stdout.trim();
  } catch {
    return "";
  }
}

async function startUnit(client: LinuxClient, iface: string, verb: "start" | "restart"): Promise<void> {
  const unit = shellQuote(unitName(iface));
  await client.executeCommand(`systemctl reset-failed ${unit} 2>/dev/null; systemctl ${verb} ${unit}`, SUDO);
}

async function readKeyFile(client: LinuxClient, path: unknown, label: string): Promise<string> {
  validateAbsolutePath(path as string, label);
  const content = await client.executeCommand(`cat -- ${shellQuote(path as string)}`, SUDO);
  return validateWireguardKey(content, `${label} content`);
}

// ---------------------------------------------------------------------------
// Routes for AllowedIPs
//
// wg-quick installs a route per AllowedIPs entry when the interface starts
// (Table = auto: into main, skipping prefixes a route on the interface already
// covers; 0.0.0.0/0 goes through fwmark rules; Table = N: into table N;
// Table = off: none) and drops them with the interface. `wg syncconf` touches
// no routes, so peers added or removed live need the same done by hand.
//
// wg-quick adds the routes longest prefix first, so at start the only route
// that can cover a prefix is the interface's own subnet route from Address
// (proto kernel) — another peer's shorter prefix is added later. A live add
// must count only that one: skipping a /25 because another peer's /24 covers
// it would send its traffic past the tunnel once that peer is removed.
// ---------------------------------------------------------------------------

type RouteMode = { kind: "off" } | { kind: "auto" } | { kind: "table"; table: string };

function routeMode(table: string | undefined): RouteMode {
  const t = (table ?? "").trim();
  const lower = t.toLowerCase();
  if (lower === "off") return { kind: "off" };
  if (lower === "" || lower === "auto") return { kind: "auto" };
  return { kind: "table", table: validateWgTable(t) };
}

interface RouteReport {
  routes_added?: string[];
  routes_removed?: string[];
  route_warnings?: string[];
}

function routeReport(changed: string[], key: "routes_added" | "routes_removed", warnings: string[]): RouteReport {
  return {
    ...(changed.length ? { [key]: changed } : {}),
    ...(warnings.length ? { route_warnings: warnings } : {}),
  };
}

async function addPeerRoutes(client: LinuxClient, iface: string, table: string | undefined, prefixes: Cidr[]): Promise<RouteReport> {
  let mode: RouteMode;
  try {
    mode = routeMode(table);
  } catch {
    return { route_warnings: [`Table = ${table} is not a value this tool can route into — add routes by hand`] };
  }
  if (mode.kind === "off") return {};
  const added: string[] = [];
  const warnings: string[] = [];
  const dev = shellQuote(iface);
  // Longest prefixes first, as wg-quick does
  for (const p of [...prefixes].sort((a, b) => b.prefix - a.prefix)) {
    const fam = `-${p.family}`;
    const cidr = shellQuote(p.canonical);
    if (mode.kind === "auto" && p.prefix === 0) {
      warnings.push(`${p.canonical}: wg-quick sets up a default route (fwmark rules) only when it starts ${unitName(iface)}`);
      continue;
    }
    const tbl = mode.kind === "table" ? shellQuote(mode.table) : "main";
    const checks: string[] = [];
    if (mode.kind === "auto") {
      // covered by the interface's own subnet route only (see above)
      checks.push(`[ -n "$(ip ${fam} route show dev ${dev} match ${cidr} proto kernel 2>/dev/null)" ]; then echo covered`);
    }
    checks.push(`[ -n "$(ip ${fam} route show table ${tbl} exact ${cidr} dev ${dev} 2>/dev/null)" ]; then echo exists`);
    const script = `if ${checks.join("; elif ")}; else ip ${fam} route add ${cidr} dev ${dev} table ${tbl} && echo added; fi`;
    const r = await client.executeCommandRaw(script, SUDO);
    if (r.code !== 0) {
      warnings.push(`route for ${p.canonical} not added: ${(r.stderr || r.stdout).trim()}`);
    } else if (r.stdout.includes("added")) {
      added.push(mode.kind === "table" ? `${p.canonical} table ${mode.table}` : p.canonical);
    }
  }
  return routeReport(added, "routes_added", warnings);
}

/** Drop the routes of removed AllowedIPs: exact routes on this interface only, never a kernel (subnet) route. */
async function removePeerRoutes(
  client: LinuxClient,
  iface: string,
  table: string | undefined,
  prefixes: Cidr[],
  stillUsed: Set<string>
): Promise<RouteReport> {
  let mode: RouteMode;
  try {
    mode = routeMode(table);
  } catch {
    return { route_warnings: [`Table = ${table} is not a value this tool can route into — remove routes by hand`] };
  }
  if (mode.kind === "off") return {};
  const removed: string[] = [];
  const warnings: string[] = [];
  const dev = shellQuote(iface);
  const tbl = mode.kind === "table" ? shellQuote(mode.table) : "main";
  for (const p of prefixes) {
    if (stillUsed.has(p.canonical)) continue;
    if (mode.kind === "auto" && p.prefix === 0) {
      warnings.push(`${p.canonical}: wg-quick's default-route rules for ${iface} stay until it is restarted`);
      continue;
    }
    const fam = `-${p.family}`;
    const cidr = shellQuote(p.canonical);
    const script =
      `r=$(ip ${fam} route show table ${tbl} exact ${cidr} dev ${dev} 2>/dev/null); ` +
      `if [ -z "$r" ]; then echo none; elif printf '%s\\n' "$r" | grep -q 'proto kernel'; then echo kernel; ` +
      `else ip ${fam} route del ${cidr} dev ${dev} table ${tbl} && echo removed; fi`;
    const r = await client.executeCommandRaw(script, SUDO);
    if (r.code !== 0) {
      warnings.push(`route for ${p.canonical} not removed: ${(r.stderr || r.stdout).trim()}`);
    } else if (r.stdout.includes("removed")) {
      removed.push(mode.kind === "table" ? `${p.canonical} table ${mode.table}` : p.canonical);
    }
  }
  return routeReport(removed, "routes_removed", warnings);
}

// ---------------------------------------------------------------------------
// Tools
// ---------------------------------------------------------------------------

function stringList(value: unknown, label: string): string[] {
  const list = Array.isArray(value) ? value : [value];
  return list.map((v) => {
    if (typeof v !== "string" || !v.trim()) throw new Error(`${label} entries must be non-empty strings`);
    validateSingleLine(v, label);
    return v.trim();
  });
}

const DEFAULT_ROUTE_WARNING =
  "wg-quick would route this server's own traffic into the tunnel and cut off SSH. Keep \"Table = off\" (and route by hand in PostUp) " +
  "or a dedicated table, or pass allow_default_route: true.";

export const wireguardTools: Tool[] = [
  {
    name: "linux_wireguard_show_interfaces",
    description: "Show all active WireGuard interfaces and their status (wg show all; private keys are not shown)",
    inputSchema: {
      type: "object",
      properties: {},
    },
    handler: async (client: LinuxClient) => {
      const output = await client.executeCommand("wg show all", SUDO);
      if (output.trim() === "") {
        return { success: true, interfaces: "", message: "No WireGuard interfaces active" };
      }
      return { success: true, interfaces: output };
    },
  },
  {
    name: "linux_wireguard_show_config",
    description: "Show WireGuard config files from /etc/wireguard/ (private and preshared keys are masked)",
    inputSchema: {
      type: "object",
      properties: {
        interface: {
          type: "string",
          description: "Interface name (optional, shows all if not specified)",
        },
      },
    },
    handler: async (client: LinuxClient, args: Record<string, any>) => {
      const iface = args.interface;

      let configs: string;
      if (iface) {
        validateInterface(iface);
        configs = await readConfig(client, iface);
      } else {
        configs = await client.executeCommand(
          `found=0; for f in ${WG_DIR}/*.conf; do [ -f "$f" ] || continue; found=1; echo "=== $f ==="; cat -- "$f"; echo; done; [ $found = 1 ] || echo 'No configs found'`,
          SUDO
        );
      }

      return {
        success: true,
        configs: maskSecrets(configs),
      };
    },
  },
  {
    name: "linux_wireguard_create_interface",
    description:
      "Create a WireGuard interface: write /etc/wireguard/<interface>.conf (mode 600), start it through systemd (wg-quick@<interface>, " +
      "so `systemctl restart` works later) and enable it at boot. Add peers with linux_wireguard_add_peer. To change MTU, ListenPort, " +
      "Table, Address or PostUp/PostDown of an EXISTING interface use linux_wireguard_update_interface — it keeps everything else. " +
      "overwrite rebuilds an existing config from these arguments: it keeps the current private key (so the public key the peers know " +
      "stays the same) unless a key is given, keeps every [Peer] block unless keep_peers is false, and refuses while a current [Interface] " +
      "setting line (e.g. Table = off, each of several PostUp lines) is not given again, unless discard_settings is true. It also keeps " +
      "the interface's state: started only if it was running, enabled at boot only if it was enabled (start / enable override). The old " +
      "config is backed up; a running interface is stopped with its OLD config (so its PostDown runs), and if the new one fails to start " +
      "the old one is restored and started again.",
    inputSchema: {
      type: "object",
      properties: {
        interface: {
          type: "string",
          description: "Interface name (e.g., 'wg0', 'wg_vps'), at most 15 characters",
        },
        private_key: {
          type: "string",
          description: "WireGuard private key (optional; prefer private_key_file. Omitted: a new config gets a key generated on the server, an overwritten one keeps its key)",
        },
        private_key_file: {
          type: "string",
          description: "Absolute path of a key file on the server to take the private key from (e.g. /etc/wireguard/wg0.key)",
        },
        addresses: {
          type: "array",
          items: { type: "string" },
          description: "Interface addresses (e.g., ['10.0.0.1/24', 'fd00::1/64'])",
        },
        listen_port: {
          type: "number",
          description: "Listen port (optional)",
        },
        mtu: {
          type: "number",
          description: "MTU (optional; wg-quick derives one otherwise — wrongly, e.g. 65456, when the endpoint is a local obfuscator on 127.0.0.1)",
        },
        table: {
          type: "string",
          description: "wg-quick Table: 'off' (no routes from AllowedIPs — required before a peer gets 0.0.0.0/0 on a server reached over SSH), 'auto', 'main', or a table number/name",
        },
        post_up: {
          type: "array",
          items: { type: "string" },
          description: "PostUp commands, one line each (a single string is accepted too). Keep them idempotent: 'ip rule del … 2>/dev/null || true; ip rule add …'",
        },
        post_down: {
          type: "array",
          items: { type: "string" },
          description: "PostDown commands, one line each (a single string is accepted too)",
        },
        start: {
          type: "boolean",
          description: "Start the interface (default: true for a new one; with overwrite, only if it was running)",
        },
        enable: {
          type: "boolean",
          description: "Enabled at boot (default: true for a new one; with overwrite, as it was). false disables an enabled unit.",
        },
        overwrite: {
          type: "boolean",
          description: "Rebuild an existing config of the same name (see the tool description). Default: false — refuses to touch it.",
        },
        keep_peers: {
          type: "boolean",
          description: "With overwrite: carry the existing [Peer] blocks over (default: true)",
        },
        discard_settings: {
          type: "boolean",
          description: "With overwrite: drop current [Interface] setting lines that are not given again (default: false — refuse and list them)",
        },
        allow_default_route: {
          type: "boolean",
          description: "With overwrite: accept kept peers with 0.0.0.0/0 or ::/0 on an interface routing into the main table",
        },
      },
      required: ["interface", "addresses"],
    },
    handler: async (client: LinuxClient, args: Record<string, any>) => {
      const { interface: iface, addresses } = args;
      const overwrite = args.overwrite === true;
      const keepPeers = args.keep_peers !== false;

      validateInterface(iface);
      if (!Array.isArray(addresses) || addresses.length === 0) {
        throw new Error("addresses must be a non-empty array, e.g. ['10.0.0.1/24']");
      }
      for (const addr of addresses) canonicalCidr(String(addr));
      const listenPort = args.listen_port === undefined ? undefined : validateInt(args.listen_port, "listen_port", 1, 65535);
      const mtu = args.mtu === undefined ? undefined : validateInt(args.mtu, "mtu", 576, 9000);
      const table = args.table === undefined ? undefined : validateWgTable(args.table);
      const postUp = args.post_up === undefined ? [] : stringList(args.post_up, "post_up");
      const postDown = args.post_down === undefined ? [] : stringList(args.post_down, "post_down");
      if (args.private_key && args.private_key_file) {
        throw new Error("Give either private_key or private_key_file, not both.");
      }

      const path = configPath(iface);
      const unit = unitName(iface);

      const exists = await configExists(client, iface);
      if (exists && !overwrite) {
        return {
          success: false,
          message:
            `Config ${path} already exists. To change single settings use linux_wireguard_update_interface; ` +
            `set overwrite to true to rebuild it (key and peers are kept, a backup is made first).`,
        };
      }
      const wasUp = await interfaceExists(client, iface);
      if (wasUp && !exists) {
        throw new Error(`Interface ${iface} already exists but has no ${path} — it is not managed by wg-quick; refusing to touch it.`);
      }
      const old = exists ? parseConfig(await readConfig(client, iface)) : undefined;

      // [Interface] of the new config
      const ifaceLines: string[] = [];
      for (const addr of addresses) ifaceLines.push(`Address = ${String(addr).trim()}`);
      if (listenPort !== undefined) ifaceLines.push(`ListenPort = ${listenPort}`);
      if (mtu !== undefined) ifaceLines.push(`MTU = ${mtu}`);
      if (table !== undefined) ifaceLines.push(`Table = ${table}`);
      for (const cmd of postUp) ifaceLines.push(`PostUp = ${cmd}`);
      for (const cmd of postDown) ifaceLines.push(`PostDown = ${cmd}`);

      let peerBlocks: string[] = [];
      if (old) {
        // Current setting lines the new config would silently drop: a key given with fewer lines
        // than it has now (two PostUp lines, one given) loses the lines not given again
        const newSettings = ifaceLines.map((l) => settingOf(l)!);
        const lost: string[] = [];
        for (const key of new Set(old.ifaceSettings.map((s) => s.key))) {
          if (key === "privatekey") continue;
          const before = settingValues(old.ifaceSettings, key);
          const after = settingValues(newSettings, key);
          if (after.length >= before.length) continue;
          const missing = before.filter((v) => !after.includes(v));
          const name = SETTING_NAMES[key] ?? old.ifaceSettings.find((s) => s.key === key)!.name;
          for (const v of missing.length > 0 ? missing : before.slice(after.length)) lost.push(`${name} = ${v}`);
        }
        if (lost.length > 0 && args.discard_settings !== true) {
          return {
            success: false,
            message:
              `Rebuilding ${path} would drop these current [Interface] settings: ` +
              `${lost.map((l) => maskSecrets(l)).join("; ")}. ` +
              `Give them again (post_up / post_down take every line), change single settings with linux_wireguard_update_interface, ` +
              `or pass discard_settings: true.`,
          };
        }
        if (keepPeers) {
          const defaults = defaultRoutePeers(old.peers);
          if (defaults.length > 0 && tableRoutesIntoMain(table) && args.allow_default_route !== true) {
            return {
              success: false,
              message:
                `The kept peer(s) ${defaults.map((p) => p.publicKey ?? "?").join(", ")} have a default route in AllowedIPs, and the new config ` +
                `has ${table ? `Table = ${table}` : "no Table setting"}: ${DEFAULT_ROUTE_WARNING}`,
            };
          }
          peerBlocks = old.peers.map((p) => old.lines.slice(p.section.start, p.section.end).join("\n").trim());
        }
      }

      // Private key: given, read from a file on the server, kept from the current config, or generated there
      let privateKey: string;
      let keySource: "given" | "kept" | "generated";
      if (args.private_key_file) {
        privateKey = await readKeyFile(client, args.private_key_file, "private_key_file");
        keySource = "given";
      } else if (args.private_key) {
        privateKey = validateWireguardKey(args.private_key, "private key");
        keySource = "given";
      } else if (old) {
        const current = old.ifaceSettings.filter((s) => s.key === "privatekey").pop()?.value;
        if (!current) {
          return {
            success: false,
            message: `${path} has no PrivateKey line (the key is probably set in PreUp/PostUp). Pass private_key_file to say which key the rebuilt config uses.`,
          };
        }
        privateKey = validateWireguardKey(current, "PrivateKey of the current config");
        keySource = "kept";
      } else {
        privateKey = validateWireguardKey(await client.executeCommand("wg genkey"), "generated private key");
        keySource = "generated";
      }
      const oldKey = old?.ifaceSettings.filter((s) => s.key === "privatekey").pop()?.value;
      const keyChanged = keySource === "given" && oldKey !== undefined && oldKey !== privateKey;
      // The key goes over stdin, never on a command line
      const publicKey = (await client.executeCommand("wg pubkey", { stdin: `${privateKey}\n` })).trim();

      const configContent = [["[Interface]", `PrivateKey = ${privateKey}`, ...ifaceLines].join("\n"), ...peerBlocks].join("\n\n") + "\n";

      // A rebuilt interface keeps its state unless told otherwise
      const wasEnabled = exists ? (await client.executeCommandRaw(`systemctl is-enabled --quiet ${shellQuote(unit)}`)).code === 0 : false;
      const start = args.start === undefined ? (exists ? wasUp : true) : args.start === true;
      const enable = args.enable === undefined ? (exists ? wasEnabled : true) : args.enable === true;

      const backupPath = exists ? await backupConfig(client, iface) : null;

      // Stop a running interface while its OLD config is still on disk, so wg-quick runs the old PostDown
      if (wasUp) {
        const wasActive = await unitActive(client, iface);
        await client.executeCommand(wasActive ? `systemctl stop ${shellQuote(unit)}` : `wg-quick down ${shellQuote(iface)}`, SUDO);
      }

      await client.writeFile(path, configContent, { sudo: true, mode: "600" });

      if (start) {
        try {
          await startUnit(client, iface, "start");
        } catch (startError) {
          const log = await unitLog(client, iface);
          let outcome: string;
          if (backupPath) {
            await restoreBackup(client, iface, backupPath);
            if (wasUp) {
              try {
                await startUnit(client, iface, "start");
                outcome = "the previous config was restored and the interface started with it again";
              } catch {
                outcome = `the previous config was restored on disk, but starting it failed too — the interface is DOWN (see journalctl -u ${unit})`;
              }
            } else {
              outcome = "the previous config was restored";
            }
          } else {
            await client.executeCommand(`rm -f -- ${shellQuote(path)}`, SUDO);
            outcome = "the new config was removed";
          }
          throw new Error(`Starting ${unit} failed: ${errorText(startError)}${log ? `\n${unit} log:\n${log}` : ""}\n(${outcome})`);
        }
      }

      // Boot-time state: the interface is already in place, so a failure here is reported, not rolled back
      let enableError: string | undefined;
      if (enable !== wasEnabled) {
        try {
          await client.executeCommand(`systemctl ${enable ? "enable" : "disable"} ${shellQuote(unit)}`, SUDO);
        } catch (error) {
          enableError = errorText(error);
        }
      }

      return {
        success: true,
        message:
          `WireGuard interface ${iface} ${exists ? "rebuilt" : "created"}` +
          (start ? ` and started via ${unit}` : `, not started (it was not running) — start it with linux_service_control start ${unit}`),
        config_path: path,
        public_key: publicKey,
        private_key: keySource,
        ...(old ? { peers_kept: peerBlocks.length } : {}),
        ...(keyChanged
          ? { warning: "The private key changed, so the public key changed too: every peer must be given the new public key." }
          : {}),
        started: start,
        enabled: enableError ? wasEnabled : enable,
        ...(enableError ? { enable_error: enableError } : {}),
        ...(backupPath ? { backup_path: backupPath } : {}),
      };
    },
  },
  {
    name: "linux_wireguard_update_interface",
    description:
      "Change [Interface] settings of an existing WireGuard config — MTU, ListenPort, Table, Address, PostUp/PostDown, or remove one with " +
      "unset — keeping the key, the peers, comments and every other line as they are (backup kept). A running interface gets an MTU or " +
      "ListenPort change live (ip link / wg syncconf, no restart); any other change restarts wg-quick@<interface>: a short outage of the " +
      "tunnel, its PostDown/PostUp run again. If the restart fails, the previous config is restored and started again. Refuses a Table " +
      "change that would leave a peer with 0.0.0.0/0 routing into the main table.",
    inputSchema: {
      type: "object",
      properties: {
        interface: {
          type: "string",
          description: "Interface name",
        },
        mtu: {
          type: "number",
          description: "New MTU",
        },
        listen_port: {
          type: "number",
          description: "New listen port",
        },
        table: {
          type: "string",
          description: "New Table: off, auto, main, or a table number/name",
        },
        addresses: {
          type: "array",
          items: { type: "string" },
          description: "New interface addresses (replace all Address lines)",
        },
        post_up: {
          type: "array",
          items: { type: "string" },
          description: "New PostUp commands, one line each (replace all PostUp lines)",
        },
        post_down: {
          type: "array",
          items: { type: "string" },
          description: "New PostDown commands, one line each (replace all PostDown lines)",
        },
        unset: {
          type: "array",
          items: { type: "string", enum: UNSETTABLE },
          description: "Settings to remove, e.g. ['MTU']",
        },
        restart: {
          type: "boolean",
          description: "Restart the interface when the change needs it (default: true; false only writes the config)",
        },
        allow_default_route: {
          type: "boolean",
          description: "Accept a Table change that leaves a peer with 0.0.0.0/0 or ::/0 routing into the main table",
        },
      },
      required: ["interface"],
    },
    handler: async (client: LinuxClient, args: Record<string, any>) => {
      const iface = validateInterface(args.interface);
      const changes = new Map<string, string[] | null>();
      if (args.addresses !== undefined) {
        const list = stringList(args.addresses, "addresses");
        for (const a of list) canonicalCidr(a);
        changes.set("address", list);
      }
      if (args.listen_port !== undefined) changes.set("listenport", [String(validateInt(args.listen_port, "listen_port", 1, 65535))]);
      if (args.mtu !== undefined) changes.set("mtu", [String(validateInt(args.mtu, "mtu", 576, 9000))]);
      if (args.table !== undefined) changes.set("table", [validateWgTable(args.table)]);
      if (args.post_up !== undefined) changes.set("postup", stringList(args.post_up, "post_up"));
      if (args.post_down !== undefined) changes.set("postdown", stringList(args.post_down, "post_down"));
      for (const name of Array.isArray(args.unset) ? args.unset : args.unset === undefined ? [] : [args.unset]) {
        const match = UNSETTABLE.find((u) => u.toLowerCase() === String(name).toLowerCase());
        if (!match) throw new Error(`Invalid unset entry ${JSON.stringify(name)}: expected one of ${UNSETTABLE.join(", ")}`);
        const key = match.toLowerCase();
        if (changes.has(key)) throw new Error(`${match} is both set and unset`);
        changes.set(key, null);
      }
      if (changes.size === 0) {
        throw new Error("Nothing to change: give mtu, listen_port, table, addresses, post_up, post_down or unset.");
      }

      const path = configPath(iface);
      const parsed = parseConfig(await readConfig(client, iface));
      if (!parsed.iface) throw new Error(`${path} has no [Interface] section`);

      const current = (key: string) => parsed.ifaceSettings.filter((s) => s.key === key).map((s) => s.value);
      const changed = [...changes].filter(([key, values]) => JSON.stringify(current(key)) !== JSON.stringify(values ?? [])).map(([key]) => key);
      if (changed.length === 0) {
        return { success: true, changed: [], message: `${path} already has these settings — nothing changed` };
      }
      const changedNames = changed.map((k) => SETTING_NAMES[k]);

      if (changed.includes("table")) {
        const newTable = changes.get("table")?.[0];
        const defaults = defaultRoutePeers(parsed.peers);
        if (defaults.length > 0 && tableRoutesIntoMain(newTable) && args.allow_default_route !== true) {
          return {
            success: false,
            message:
              `Peer(s) ${defaults.map((p) => p.publicKey ?? "?").join(", ")} of ${iface} have a default route in AllowedIPs, and the change ` +
              `leaves ${newTable ? `Table = ${newTable}` : "no Table setting"}: ${DEFAULT_ROUTE_WARNING}`,
          };
        }
      }

      const newConfig = editInterface(parsed, changes).join("\n");
      const backupPath = await backupConfig(client, iface);
      await client.writeFile(path, newConfig, { sudo: true, mode: "600" });
      const base = { changed: changedNames, backup_path: backupPath };

      if (!(await interfaceExists(client, iface))) {
        return { success: true, ...base, applied: false, message: `${path} updated; ${iface} is down, so it takes effect on the next start` };
      }

      const liveOnly = changed.every((k) => (k === "mtu" || k === "listenport") && changes.get(k) !== null);
      if (liveOnly) {
        let syncedListenPort = false;
        try {
          if (changed.includes("listenport")) {
            syncedListenPort = true;
            await syncLive(client, iface);
          }
          if (changed.includes("mtu")) {
            await client.executeCommand(`ip link set dev ${shellQuote(iface)} mtu ${changes.get("mtu")![0]}`, SUDO);
          }
        } catch (applyError) {
          let outcome = "the previous config was restored";
          try {
            await restoreBackup(client, iface, backupPath);
            if (syncedListenPort) await syncLive(client, iface);
          } catch {
            outcome = `restoring the previous config failed — it is in ${backupPath}`;
          }
          throw new Error(`Applying ${changedNames.join(", ")} to the running ${iface} failed: ${errorText(applyError)}\n(${outcome}; the interface was not taken down)`);
        }
        return { success: true, ...base, applied: true, restarted: false, message: `${changedNames.join(", ")} of ${iface} changed live, no restart` };
      }

      if (args.restart === false) {
        return {
          success: true,
          ...base,
          applied: false,
          restart_required: true,
          message: `${path} updated; ${changedNames.join(", ")} take effect when ${unitName(iface)} is restarted`,
        };
      }
      if (!(await unitActive(client, iface))) {
        return {
          success: true,
          ...base,
          applied: false,
          restart_required: true,
          message:
            `${path} updated, but ${iface} is up without ${unitName(iface)} (brought up by hand?), so it was not restarted. ` +
            `Bring it under systemd: wg-quick down ${iface}, then linux_service_control enable-now ${unitName(iface)}.`,
        };
      }

      try {
        await startUnit(client, iface, "restart");
      } catch (restartError) {
        const log = await unitLog(client, iface);
        let outcome: string;
        try {
          await restoreBackup(client, iface, backupPath);
          try {
            await startUnit(client, iface, "start");
            outcome = "the previous config was restored and the interface started with it again";
          } catch {
            outcome = `the previous config was restored on disk, but starting it failed too — the interface is DOWN (see journalctl -u ${unitName(iface)})`;
          }
        } catch {
          outcome = `restoring the previous config failed — it is in ${backupPath}; the interface is DOWN`;
        }
        throw new Error(`Restarting ${unitName(iface)} with the new config failed: ${errorText(restartError)}${log ? `\nlog:\n${log}` : ""}\n(${outcome})`);
      }
      return { success: true, ...base, applied: true, restarted: true, message: `${changedNames.join(", ")} of ${iface} changed; ${unitName(iface)} restarted` };
    },
  },
  {
    name: "linux_wireguard_add_peer",
    description:
      "Add a peer to a WireGuard interface: append a [Peer] block to its config (backup kept) and load it into the running interface " +
      "with wg syncconf — no restart, other peers keep their sessions, the listen port and fwmark stay — plus the routes wg-quick " +
      "would add for its AllowedIPs (none with Table = off; into the given table with Table = N; into main with Table = auto, unless " +
      "the interface's own subnet from Address covers the prefix). If the interface is down, only the config is changed. Refuses a public key already in the config, an " +
      "AllowedIPs prefix another peer already has (WireGuard would silently move it), and 0.0.0.0/0 or ::/0 unless the interface has " +
      "Table = off (or a dedicated table): otherwise wg-quick routes the server's own traffic into the tunnel and cuts off SSH.",
    inputSchema: {
      type: "object",
      properties: {
        interface: {
          type: "string",
          description: "Interface name (e.g., 'wg0')",
        },
        public_key: {
          type: "string",
          description: "Peer's public key",
        },
        allowed_ips: {
          type: "array",
          items: { type: "string" },
          description: "Allowed IPs (e.g., ['10.0.0.2/32'])",
        },
        endpoint: {
          type: "string",
          description: "Peer endpoint (optional, e.g., 'host:port')",
        },
        preshared_key: {
          type: "string",
          description: "Preshared key (optional; prefer preshared_key_file so the key does not pass through the conversation)",
        },
        preshared_key_file: {
          type: "string",
          description: "Absolute path of a file on the server holding the preshared key (e.g. /etc/wireguard/clients/peer.psk)",
        },
        persistent_keepalive: {
          type: "number",
          description: "Persistent keepalive interval in seconds (optional)",
        },
        comment: {
          type: "string",
          description: "Comment to identify the peer (optional; written above the [Peer] line)",
        },
        allow_default_route: {
          type: "boolean",
          description: "Accept 0.0.0.0/0 or ::/0 even though the interface routes into the main table (only if you know wg-quick's behaviour here)",
        },
      },
      required: ["interface", "public_key", "allowed_ips"],
    },
    handler: async (client: LinuxClient, args: Record<string, any>) => {
      const { interface: iface, allowed_ips, endpoint, comment } = args;

      validateInterface(iface);
      const publicKey = validateWireguardKey(args.public_key, "public key");
      if (!Array.isArray(allowed_ips) || allowed_ips.length === 0) {
        throw new Error("allowed_ips must be a non-empty array, e.g. ['10.0.0.2/32']");
      }
      const newPrefixes = allowed_ips.map((ip: unknown) => ({ text: String(ip).trim(), ...canonicalCidr(String(ip)) }));
      const endpointValue = endpoint ? validateEndpoint(endpoint) : undefined;
      const keepalive =
        args.persistent_keepalive === undefined ? undefined : validateInt(args.persistent_keepalive, "persistent_keepalive", 0, 65535);
      if (comment) validateSingleLine(String(comment), "comment");
      if (args.preshared_key && args.preshared_key_file) {
        throw new Error("Give either preshared_key or preshared_key_file, not both.");
      }

      const parsed = parseConfig(await readConfig(client, iface));

      // Checks against what is already there
      if (parsed.peers.some((p) => p.publicKey === publicKey)) {
        return { success: false, message: `A peer with public key ${publicKey} is already in ${configPath(iface)}. Remove it first to replace it.` };
      }
      const owner = new Map<string, string>();
      for (const peer of parsed.peers) {
        for (const c of cidrsOf(peer.allowedIps)) owner.set(c.canonical, peer.publicKey ?? "(peer without PublicKey)");
      }
      const taken = newPrefixes.filter((p) => owner.has(p.canonical));
      if (taken.length > 0) {
        const list = taken.map((p) => `${p.text} (peer ${owner.get(p.canonical)})`).join(", ");
        return {
          success: false,
          message: `AllowedIPs already assigned to another peer of ${iface}: ${list}. WireGuard would silently move them to the new peer — remove them from the other peer first.`,
        };
      }
      const defaultRoutes = newPrefixes.filter((p) => p.prefix === 0);
      if (defaultRoutes.length > 0 && tableRoutesIntoMain(parsed.table) && args.allow_default_route !== true) {
        return {
          success: false,
          message:
            `${defaultRoutes.map((p) => p.text).join(", ")} on ${iface}, whose [Interface] has ${parsed.table ? `Table = ${parsed.table}` : "no Table setting"}: ` +
            `on its next start wg-quick would send this server's own traffic into the tunnel and cut off SSH. ` +
            `Add "Table = off" (and route by hand in PostUp) or a dedicated table first, or pass allow_default_route: true.`,
        };
      }

      let presharedKey: string | undefined;
      if (args.preshared_key_file) {
        presharedKey = await readKeyFile(client, args.preshared_key_file, "preshared_key_file");
      } else if (args.preshared_key) {
        presharedKey = validateWireguardKey(args.preshared_key, "preshared key");
      }

      const peerLines: string[] = [];
      if (comment) peerLines.push(`# ${comment}`);
      peerLines.push("[Peer]");
      peerLines.push(`PublicKey = ${publicKey}`);
      if (presharedKey) peerLines.push(`PresharedKey = ${presharedKey}`);
      peerLines.push(`AllowedIPs = ${newPrefixes.map((p) => p.text).join(", ")}`);
      if (endpointValue) peerLines.push(`Endpoint = ${endpointValue}`);
      if (keepalive) peerLines.push(`PersistentKeepalive = ${keepalive}`);

      const newConfig = parsed.lines.join("\n").trimEnd() + "\n\n" + peerLines.join("\n") + "\n";
      const { applied, backup_path } = await writeAndApply(client, iface, newConfig);
      const routes = applied ? await addPeerRoutes(client, iface, parsed.table, newPrefixes) : {};

      return {
        success: true,
        message: applied
          ? `Peer added to ${iface} and loaded into the running interface`
          : `Peer added to ${configPath(iface)}; ${iface} is down, so it takes effect on the next start`,
        public_key: publicKey,
        applied,
        ...routes,
        backup_path,
      };
    },
  },
  {
    name: "linux_wireguard_remove_peer",
    description:
      "Remove a peer from a WireGuard interface by public key: drop its block from the config (backup kept), load the result with " +
      "wg syncconf — no restart — and drop the routes of its AllowedIPs from the running interface (exact routes on this interface " +
      "only, never the subnet route). If the interface is down, only the config is changed.",
    inputSchema: {
      type: "object",
      properties: {
        interface: {
          type: "string",
          description: "Interface name",
        },
        public_key: {
          type: "string",
          description: "Public key of the peer to remove",
        },
        confirm: {
          type: "boolean",
          description: "Must be set to true to confirm removal",
        },
      },
      required: ["interface", "public_key", "confirm"],
    },
    handler: async (client: LinuxClient, args: Record<string, any>) => {
      const { interface: iface, public_key, confirm } = args;

      if (!confirm) {
        return { success: false, message: "Removal not confirmed. Set confirm to true." };
      }

      validateInterface(iface);
      validateSingleLine(String(public_key ?? ""), "public key");
      const key = String(public_key ?? "").trim();
      if (!key) throw new Error("public_key must not be empty");

      const parsed = parseConfig(await readConfig(client, iface));
      const targets = parsed.peers.filter((p) => p.publicKey === key);
      if (targets.length === 0) {
        return { success: false, message: `Peer with public key ${key} not found in ${iface}` };
      }

      const drop = new Set<number>();
      for (const t of targets) {
        for (let i = t.section.start; i < t.section.end; i++) drop.add(i);
      }
      const kept = parsed.lines.filter((_, i) => !drop.has(i));
      // Collapse runs of blank lines left behind and trim trailing blanks
      const cleaned = kept.join("\n").replace(/\n{3,}/g, "\n\n").trimEnd() + "\n";

      const { applied, backup_path } = await writeAndApply(client, iface, cleaned);

      let routes: RouteReport = {};
      if (applied) {
        const stillUsed = new Set(
          parsed.peers.filter((p) => !targets.includes(p)).flatMap((p) => cidrsOf(p.allowedIps).map((c) => c.canonical))
        );
        const removed = cidrsOf(targets.flatMap((t) => t.allowedIps));
        routes = await removePeerRoutes(client, iface, parsed.table, removed, stillUsed);
      }

      return {
        success: true,
        message: applied
          ? `Peer removed from ${iface} and from the running interface`
          : `Peer removed from ${configPath(iface)}; ${iface} is down, so it takes effect on the next start`,
        public_key: key,
        applied,
        ...routes,
        backup_path,
      };
    },
  },
  {
    name: "linux_wireguard_generate_keypair",
    description:
      "Generate a WireGuard key pair on the server. With key_file, the private key is written there (mode 600, refuses to overwrite) " +
      "and the public key next to it (<name>.pub); only the public key is returned — use the file with private_key_file / " +
      "`PrivateKey = $(cat …)`. Without key_file, set reveal_private_key: true to get the private key in the answer.",
    inputSchema: {
      type: "object",
      properties: {
        key_file: {
          type: "string",
          description: "Absolute path for the private key, e.g. /etc/wireguard/peer1.key (public key goes to /etc/wireguard/peer1.pub)",
        },
        reveal_private_key: {
          type: "boolean",
          description: "Return the private key in the answer instead of saving it (it then ends up in the conversation)",
        },
      },
    },
    handler: async (client: LinuxClient, args: Record<string, any>) => {
      if (args.key_file) {
        const keyFile = String(args.key_file);
        validateAbsolutePath(keyFile, "key_file");
        const pubFile = keyFile.endsWith(".key") ? `${keyFile.slice(0, -4)}.pub` : `${keyFile}.pub`;
        const output = await client.executeCommand(
          [
            "set -e",
            "umask 077",
            `k=${shellQuote(keyFile)}; p=${shellQuote(pubFile)}`,
            `if [ -e "$k" ] || [ -e "$p" ]; then echo "refusing to overwrite $k or $p" >&2; exit 3; fi`,
            `wg genkey > "$k"`,
            `wg pubkey < "$k" > "$p"`,
            `cat -- "$p"`,
          ].join("\n"),
          SUDO
        );
        return {
          success: true,
          public_key: output.trim(),
          private_key_file: keyFile,
          public_key_file: pubFile,
        };
      }

      if (args.reveal_private_key !== true) {
        return {
          success: false,
          message:
            "Pass key_file (recommended: the private key stays on the server) or reveal_private_key: true (the private key is returned in the answer).",
        };
      }

      const privateKey = validateWireguardKey(await client.executeCommand("wg genkey"), "generated private key");
      const publicKey = (await client.executeCommand("wg pubkey", { stdin: `${privateKey}\n` })).trim();
      return {
        success: true,
        private_key: privateKey,
        public_key: publicKey,
      };
    },
  },
];
