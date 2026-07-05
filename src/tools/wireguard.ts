import { LinuxClient } from "../linux-client.js";
import { Tool } from "../types.js";
import { shellQuote, validateName, uniqueHeredocDelimiter, validateSingleLine } from "../utils.js";

async function rollbackConfig(
  client: LinuxClient,
  iface: string,
  backupPath: string,
  configPath: string,
  applyError: unknown,
): Promise<never> {
  await client.executeCommand(`mv ${shellQuote(backupPath)} ${shellQuote(configPath)}`);
  let rollbackFailed = false;
  try {
    await client.executeCommand(`wg-quick strip ${iface} | wg syncconf ${iface} /dev/stdin`);
  } catch {
    try {
      await client.executeCommand(`wg-quick down ${iface} && wg-quick up ${iface}`);
    } catch {
      rollbackFailed = true;
    }
  }
  const applyMsg = applyError instanceof Error ? applyError.message : String(applyError);
  throw new Error(
    rollbackFailed
      ? `${applyMsg} (WARNING: rollback also failed — interface may be inconsistent with config on disk)`
      : `${applyMsg} (config rolled back successfully)`,
  );
}

export const wireguardTools: Tool[] = [
  {
    name: "linux_wireguard_show_interfaces",
    description: "Show all active WireGuard interfaces and their status",
    inputSchema: {
      type: "object",
      properties: {},
    },
    handler: async (client: LinuxClient) => {
      try {
        const output = await client.executeCommand("wg show all");
        return { success: true, interfaces: output };
      } catch (error) {
        const msg = error instanceof Error ? error.message : String(error);
        if (msg.includes("No such device")) {
          return { success: true, interfaces: "", message: "No WireGuard interfaces active" };
        }
        throw error;
      }
    },
  },
  {
    name: "linux_wireguard_show_config",
    description: "Show WireGuard config files from /etc/wireguard/ (private keys are masked)",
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
        validateName(iface, "interface name");
        configs = await client.executeCommand(`cat /etc/wireguard/${iface}.conf 2>/dev/null || echo 'Config not found'`);
      } else {
        configs = await client.executeCommand(
          `for f in /etc/wireguard/*.conf; do [ -f "$f" ] && echo "=== $f ===" && cat "$f" && echo; done 2>/dev/null || echo 'No configs found'`
        );
      }

      // Mask private keys and preshared keys in output
      const masked = configs.replace(
        /((?:PrivateKey|PresharedKey)\s*=\s*)\S+/g,
        "$1[MASKED]"
      );

      return {
        success: true,
        configs: masked,
      };
    },
  },
  {
    name: "linux_wireguard_create_interface",
    description: "Create a new WireGuard interface with wg-quick config file",
    inputSchema: {
      type: "object",
      properties: {
        interface: {
          type: "string",
          description: "Interface name (e.g., 'wg0', 'wg_vps')",
        },
        private_key: {
          type: "string",
          description: "WireGuard private key (optional, generates new if not provided)",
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
        post_up: {
          type: "string",
          description: "PostUp command (optional)",
        },
        post_down: {
          type: "string",
          description: "PostDown command (optional)",
        },
        enable: {
          type: "boolean",
          description: "Enable on boot via systemctl (default: true)",
        },
        overwrite: {
          type: "boolean",
          description: "Replace an existing config of the same name (a backup is made first). Default: false — refuses to clobber.",
        },
      },
      required: ["interface", "addresses"],
    },
    handler: async (client: LinuxClient, args: Record<string, any>) => {
      const { interface: iface, addresses, listen_port, post_up, post_down } = args;
      const enable = args.enable !== false;
      const overwrite = args.overwrite === true;

      validateName(iface, "interface name");

      // Reject newlines in any field written verbatim into the config file
      for (const addr of addresses) {
        validateSingleLine(String(addr), "address");
      }
      if (post_up) validateSingleLine(String(post_up), "post_up");
      if (post_down) validateSingleLine(String(post_down), "post_down");
      if (args.private_key) validateSingleLine(String(args.private_key), "private key");

      const configPath = `/etc/wireguard/${iface}.conf`;

      // Refuse to clobber an existing config unless explicitly told to overwrite
      const exists =
        (await client.executeCommand(`[ -e ${shellQuote(configPath)} ] && echo EXISTS || echo NO`)).trim() === "EXISTS";
      if (exists && !overwrite) {
        return {
          success: false,
          message: `Config ${configPath} already exists. Set overwrite to true to replace it (a backup will be made first).`,
        };
      }

      // Generate or use provided private key
      let privateKey = args.private_key;
      let publicKey: string;
      if (!privateKey) {
        privateKey = (await client.executeCommand("wg genkey")).trim();
      }
      const keyDelim = uniqueHeredocDelimiter(privateKey);
      publicKey = (await client.executeCommand(`wg pubkey << '${keyDelim}'\n${privateKey}\n${keyDelim}`)).trim();

      // Build config
      const lines: string[] = ["[Interface]", `PrivateKey = ${privateKey}`];

      for (const addr of addresses) {
        lines.push(`Address = ${addr}`);
      }

      if (listen_port) {
        lines.push(`ListenPort = ${listen_port}`);
      }
      if (post_up) {
        lines.push(`PostUp = ${post_up}`);
      }
      if (post_down) {
        lines.push(`PostDown = ${post_down}`);
      }

      const configContent = lines.join("\n") + "\n";

      // Back up an existing config so a failed bring-up can restore it (not delete it)
      let backupPath: string | null = null;
      if (exists) {
        backupPath = `${configPath}.bak`;
        await client.executeCommand(`cp ${shellQuote(configPath)} ${shellQuote(backupPath)}`);
      }

      // Restore the backup if we had one; otherwise remove the config we just created
      const undoConfig = async () => {
        if (backupPath) {
          await client.executeCommand(`mv ${shellQuote(backupPath)} ${shellQuote(configPath)}`);
        } else {
          await client.executeCommand(`rm -f ${shellQuote(configPath)}`);
        }
      };

      // Write config with restricted permissions
      await client.writeFile(configPath, configContent);
      await client.executeCommand(`chmod 600 ${shellQuote(configPath)}`);

      // Bring up interface — restore/remove config on failure
      try {
        await client.executeCommand(`wg-quick up ${iface}`);
      } catch (upError) {
        await undoConfig();
        throw upError;
      }

      // Enable on boot — bring interface back down + restore/remove config on failure
      if (enable) {
        try {
          await client.executeCommand(`systemctl enable wg-quick@${iface}`);
        } catch (enableError) {
          try { await client.executeCommand(`wg-quick down ${iface}`); } catch { /* interface may not be down */ }
          await undoConfig();
          throw enableError;
        }
      }

      // Success — drop the backup of the previous config
      if (backupPath) {
        await client.executeCommand(`rm -f ${shellQuote(backupPath)}`);
      }

      return {
        success: true,
        message: `WireGuard interface ${iface} created and started`,
        config_path: configPath,
        public_key: publicKey,
        enabled: enable,
      };
    },
  },
  {
    name: "linux_wireguard_add_peer",
    description: "Add a peer to an existing WireGuard interface",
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
          description: "Allowed IPs (e.g., ['10.0.0.2/32', '0.0.0.0/0'])",
        },
        endpoint: {
          type: "string",
          description: "Peer endpoint (optional, e.g., 'host:port')",
        },
        preshared_key: {
          type: "string",
          description: "Preshared key (optional)",
        },
        persistent_keepalive: {
          type: "number",
          description: "Persistent keepalive interval in seconds (optional)",
        },
        comment: {
          type: "string",
          description: "Comment to identify the peer (optional)",
        },
      },
      required: ["interface", "public_key", "allowed_ips"],
    },
    handler: async (client: LinuxClient, args: Record<string, any>) => {
      const { interface: iface, public_key, allowed_ips, endpoint, preshared_key, persistent_keepalive, comment } = args;

      validateName(iface, "interface name");

      // Reject newlines in any field written verbatim into the config file
      validateSingleLine(public_key, "public key");
      for (const ip of allowed_ips) {
        validateSingleLine(String(ip), "allowed IP");
      }
      if (endpoint) validateSingleLine(String(endpoint), "endpoint");
      if (preshared_key) validateSingleLine(String(preshared_key), "preshared key");
      if (comment) validateSingleLine(String(comment), "comment");

      const configPath = `/etc/wireguard/${iface}.conf`;

      // Read existing config
      const existingConfig = await client.readFile(configPath);

      // Build peer block
      const peerLines: string[] = [];
      if (comment) {
        peerLines.push(`# ${comment}`);
      }
      peerLines.push("[Peer]");
      peerLines.push(`PublicKey = ${public_key}`);
      if (preshared_key) {
        peerLines.push(`PresharedKey = ${preshared_key}`);
      }
      peerLines.push(`AllowedIPs = ${allowed_ips.join(", ")}`);
      if (endpoint) {
        peerLines.push(`Endpoint = ${endpoint}`);
      }
      if (persistent_keepalive) {
        peerLines.push(`PersistentKeepalive = ${persistent_keepalive}`);
      }

      // Append peer to config — write atomically with rollback on apply failure
      const newConfig = existingConfig.trimEnd() + "\n\n" + peerLines.join("\n") + "\n";
      const backupPath = `${configPath}.bak`;
      await client.executeCommand(`cp ${shellQuote(configPath)} ${shellQuote(backupPath)}`);
      await client.writeFile(configPath, newConfig);

      // Apply without downtime using wg syncconf
      try {
        try {
          await client.executeCommand(`wg-quick strip ${iface} | wg syncconf ${iface} /dev/stdin`);
        } catch {
          // Fallback: restart interface
          await client.executeCommand(`wg-quick down ${iface} && wg-quick up ${iface}`);
        }
      } catch (applyError) {
        await rollbackConfig(client, iface, backupPath, configPath, applyError);
      }

      // Clean up backup on success
      await client.executeCommand(`rm -f ${shellQuote(backupPath)}`);

      return {
        success: true,
        message: `Peer added to ${iface}`,
        public_key,
      };
    },
  },
  {
    name: "linux_wireguard_remove_peer",
    description: "Remove a peer from a WireGuard interface by public key",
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

      validateName(iface, "interface name");
      const configPath = `/etc/wireguard/${iface}.conf`;

      // Read config
      const config = await client.readFile(configPath);
      const lines = config.split("\n");

      // Parse and remove the matching peer block
      const newLines: string[] = [];
      let inTargetPeer = false;
      let removedPeer = false;

      // Also track comment lines immediately before [Peer]
      let pendingComments: string[] = [];

      for (let idx = 0; idx < lines.length; idx++) {
        const line = lines[idx];
        const trimmed = line.trim();

        if (trimmed.startsWith("#")) {
          // A comment ends the target peer's block — it belongs to whatever follows,
          // not to the peer being removed. Close the target peer and hold the comment
          // as pending so it attaches to the next block.
          if (inTargetPeer) {
            inTargetPeer = false;
            removedPeer = true;
          }
          pendingComments.push(line);
          continue;
        }

        if (trimmed === "[Peer]") {
          if (inTargetPeer) {
            // Flush — we were in target peer, now entering a new peer
            inTargetPeer = false;
            removedPeer = true;
          }
          // Look ahead from the current position to check if this peer's PublicKey matches
          let isTarget = false;
          for (let i = idx + 1; i < lines.length; i++) {
            const peerLine = lines[i].trim();
            if (peerLine === "[Peer]" || peerLine === "[Interface]") break;
            const keyMatch = peerLine.match(/^PublicKey\s*=\s*(.+)$/);
            if (keyMatch && keyMatch[1].trim() === public_key) {
              isTarget = true;
              break;
            }
          }

          if (isTarget) {
            inTargetPeer = true;
            pendingComments = []; // Drop comments before target peer
            continue;
          } else {
            // Not our peer — flush pending comments and this line
            newLines.push(...pendingComments);
            pendingComments = [];
            newLines.push(line);
            continue;
          }
        }

        if (inTargetPeer) {
          // Skip lines belonging to the target peer
          if (trimmed === "" || trimmed === "[Interface]") {
            inTargetPeer = false;
            removedPeer = true;
            if (trimmed === "[Interface]") {
              newLines.push(line);
            }
          }
          continue;
        }

        // Regular line — flush comments and add
        newLines.push(...pendingComments);
        pendingComments = [];
        newLines.push(line);
      }

      if (inTargetPeer) {
        removedPeer = true;
      }

      // Flush any comments that trailed the last block (not followed by a peer) so
      // they aren't silently dropped.
      newLines.push(...pendingComments);
      pendingComments = [];

      if (!removedPeer) {
        return { success: false, message: `Peer with public key ${public_key} not found in ${iface}` };
      }

      // Collapse runs of 3+ blank lines down to 2 (one visual separator) and trim trailing blanks
      const cleaned = newLines.join("\n").replace(/\n{3,}/g, "\n\n").trimEnd() + "\n";

      // Write updated config — with rollback on apply failure
      const backupPath = `${configPath}.bak`;
      await client.executeCommand(`cp ${shellQuote(configPath)} ${shellQuote(backupPath)}`);
      await client.writeFile(configPath, cleaned);

      // Apply
      try {
        try {
          await client.executeCommand(`wg-quick strip ${iface} | wg syncconf ${iface} /dev/stdin`);
        } catch {
          await client.executeCommand(`wg-quick down ${iface} && wg-quick up ${iface}`);
        }
      } catch (applyError) {
        await rollbackConfig(client, iface, backupPath, configPath, applyError);
      }

      // Clean up backup on success
      await client.executeCommand(`rm -f ${shellQuote(backupPath)}`);

      return {
        success: true,
        message: `Peer removed from ${iface}`,
        public_key,
      };
    },
  },
  {
    name: "linux_wireguard_generate_keypair",
    description: "Generate a new WireGuard key pair",
    inputSchema: {
      type: "object",
      properties: {},
    },
    handler: async (client: LinuxClient) => {
      const privateKey = (await client.executeCommand("wg genkey")).trim();
      const keyDelim = uniqueHeredocDelimiter(privateKey);
      const publicKey = (await client.executeCommand(`wg pubkey << '${keyDelim}'\n${privateKey}\n${keyDelim}`)).trim();

      return {
        success: true,
        private_key: privateKey,
        public_key: publicKey,
      };
    },
  },
];
