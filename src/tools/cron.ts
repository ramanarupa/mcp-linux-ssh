import { LinuxClient } from "../linux-client.js";
import { Tool } from "../types.js";
import { uniqueHeredocDelimiter, validateSingleLine } from "../utils.js";

export const cronTools: Tool[] = [
  {
    name: "linux_cron_list",
    description: "List all cron jobs",
    inputSchema: {
      type: "object",
      properties: {},
    },
    handler: async (client: LinuxClient) => {
      try {
        const output = await client.executeCommand("crontab -l");
        return {
          success: true,
          crontab: output,
        };
      } catch (error) {
        const errorMsg = error instanceof Error ? error.message : String(error);
        if (errorMsg.includes("no crontab")) {
          return {
            success: true,
            crontab: "",
            message: "No crontab entries found",
          };
        }
        throw error;
      }
    },
  },
  {
    name: "linux_cron_add",
    description: "Add a new cron job",
    inputSchema: {
      type: "object",
      properties: {
        schedule: {
          type: "string",
          description: "Cron schedule (e.g., '0 2 * * *' for daily at 2am)",
        },
        command: {
          type: "string",
          description: "Command to execute",
        },
        comment: {
          type: "string",
          description: "Optional comment to identify the job",
        },
      },
      required: ["schedule", "command"],
    },
    handler: async (client: LinuxClient, args: Record<string, any>) => {
      const { schedule, command, comment } = args;

      // Reject newlines so a value can't inject extra crontab lines
      validateSingleLine(schedule, "schedule");
      validateSingleLine(command, "command");
      if (comment) {
        validateSingleLine(comment, "comment");
      }

      // Get current crontab — only treat "no crontab" as empty
      let currentCron = "";
      try {
        currentCron = await client.executeCommand("crontab -l");
      } catch (error) {
        const errorMsg = error instanceof Error ? error.message : String(error);
        if (!errorMsg.includes("no crontab")) {
          throw error;
        }
      }

      // Add new entry
      const commentLine = comment ? `# ${comment}\n` : "";
      const newEntry = `${commentLine}${schedule} ${command}`;
      const trimmedCron = currentCron.trimEnd();
      const newCron = trimmedCron ? `${trimmedCron}\n${newEntry}` : newEntry;

      // Write new crontab using heredoc to prevent shell expansion.
      // No service restart needed: cron re-reads the spool on its own after "crontab -".
      const delimiter = uniqueHeredocDelimiter(newCron);
      await client.executeCommand(`cat << '${delimiter}' | crontab -\n${newCron}\n${delimiter}`);

      return {
        success: true,
        message: "Cron job added successfully",
        entry: newEntry,
      };
    },
  },
  {
    name: "linux_cron_remove",
    description: "Remove cron jobs matching a pattern",
    inputSchema: {
      type: "object",
      properties: {
        pattern: {
          type: "string",
          description: "Pattern to match in cron entries (will remove all matching lines)",
        },
        confirm: {
          type: "boolean",
          description: "Must be set to true to confirm deletion",
        },
      },
      required: ["pattern", "confirm"],
    },
    handler: async (client: LinuxClient, args: Record<string, any>) => {
      const { pattern, confirm } = args;

      if (!confirm) {
        return {
          success: false,
          message: "Deletion not confirmed. Set confirm to true to proceed.",
        };
      }

      if (!pattern || !pattern.trim()) {
        throw new Error("Pattern must not be empty — refusing to remove all cron jobs");
      }

      // Get current crontab — treat "no crontab" as empty (idempotent)
      let currentCron = "";
      try {
        currentCron = await client.executeCommand("crontab -l");
      } catch (error) {
        const errorMsg = error instanceof Error ? error.message : String(error);
        if (errorMsg.includes("no crontab")) {
          return {
            success: true,
            message: "0 cron job(s) removed",
          };
        }
        throw error;
      }

      // Group lines into blocks: consecutive comment (#) lines immediately followed by a
      // cron job line form one block. Non-job, non-comment lines (env vars like MAILTO=,
      // PATH=, blank lines) break the grouping and stand alone.
      // If pattern matches any line in a block, the entire block is removed.
      //
      // Note: if file-level header comments (e.g. "# managed by tool") appear without a
      // blank line before the first job, they will be grouped with that job. Separate
      // headers from job comments with a blank line to preserve them.
      const lines = currentCron.split("\n");

      // A cron job line starts with a schedule: @keyword or 5 cron fields
      const isCronJob = (line: string): boolean => {
        const t = line.trim();
        if (!t || t.startsWith("#")) return false;
        if (/^@(reboot|yearly|annually|monthly|weekly|daily|hourly|midnight)\b/.test(t)) return true;
        return /^([0-9a-zA-Z*,\/-]+\s+){4}[0-9a-zA-Z*,\/-]+\s+\S/.test(t);
      };

      let pendingComments: string[] = [];
      const filteredLines: string[] = [];
      let removedJobs = 0;

      for (const line of lines) {
        if (line.trimStart().startsWith("#")) {
          // Accumulate comment lines — they may belong to the next job
          pendingComments.push(line);
          continue;
        }

        if (isCronJob(line)) {
          // Check if pattern matches the job or any of its preceding comments
          const blockLines = [...pendingComments, line];
          if (blockLines.some((l) => l.includes(pattern))) {
            removedJobs++;
          } else {
            filteredLines.push(...blockLines);
          }
          pendingComments = [];
        } else {
          // Non-job, non-comment (env var, blank line) — flush pending comments as standalone
          filteredLines.push(...pendingComments);
          pendingComments = [];
          // Keep or drop this standalone line based on pattern
          if (!line.includes(pattern)) {
            filteredLines.push(line);
          }
        }
      }
      // Trailing comments not followed by a job
      filteredLines.push(...pendingComments);

      const newCron = filteredLines.join("\n");

      // Write new crontab using heredoc to prevent shell expansion.
      // No service restart needed: cron re-reads the spool on its own after "crontab -".
      const delimiter = uniqueHeredocDelimiter(newCron);
      await client.executeCommand(`cat << '${delimiter}' | crontab -\n${newCron}\n${delimiter}`);

      return {
        success: true,
        message: `${removedJobs} cron job(s) removed`,
      };
    },
  },
];
