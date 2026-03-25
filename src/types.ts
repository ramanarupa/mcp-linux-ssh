import { LinuxClient } from "./linux-client.js";

export interface Tool {
  name: string;
  description: string;
  inputSchema: {
    type: string;
    properties: Record<string, any>;
    required?: string[];
  };
  handler: (client: LinuxClient, args: Record<string, any>) => Promise<any>;
}
