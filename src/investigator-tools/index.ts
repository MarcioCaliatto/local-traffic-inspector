import { tool } from "@lmstudio/sdk";
import { z } from "zod";
import { lookupDomain, reverseLookup, getAllRecords } from "./dns-tools";
import { getGeoIP, getDistanceFromReference } from "./geoip-tools";
import { getPortInfo, isSuspiciousPort } from "./port-tools";
import { lookupWhois, isNewlyRegistered, isExpiringSoon } from "./whois-tools";
import { checkSSLCertificate, getCertificateRiskLevel } from "./ssl-tools";
import type { WhoisResult } from "./whois-tools";
import type { SSLCertificateInfo } from "./ssl-tools";

/**
 * All investigator tools available to the LLM (using LM Studio SDK format)
 */
export const investigatorTools = {
  // DNS Tools
  lookupDomain: tool({
    name: "lookupDomain",
    description: "Perform DNS lookup to resolve a domain name to IP addresses",
    parameters: {
      domain: z.string().describe("The domain name to lookup (e.g., google.com)"),
    },
    implementation: async ({ domain }) => {
      return await lookupDomain(domain);
    },
  }),

  reverseLookup: tool({
    name: "reverseLookup",
    description:
      "Perform reverse DNS lookup to find hostnames associated with an IP address",
    parameters: {
      ip: z.string().describe("The IP address to lookup (e.g., 142.250.185.46)"),
    },
    implementation: async ({ ip }) => {
      return await reverseLookup(ip);
    },
  }),

  getAllRecords: tool({
    name: "getAllRecords",
    description: "Get all DNS records for a domain (A, AAAA, MX, TXT, NS)",
    parameters: {
      domain: z.string().describe("The domain name to query"),
    },
    implementation: async ({ domain }) => {
      return await getAllRecords(domain);
    },
  }),

  // GeoIP Tools
  getGeoIP: tool({
    name: "getGeoIP",
    description:
      "Get geolocation information for an IP address (country, city, coordinates)",
    parameters: {
      ip: z.string().describe("The IP address to geolocate"),
    },
    implementation: ({ ip }) => {
      return getGeoIP(ip);
    },
  }),

  getDistanceFromReference: tool({
    name: "getDistanceFromReference",
    description:
      "Calculate distance in kilometers from a reference point to an IP location",
    parameters: {
      ip: z.string().describe("The IP address to check"),
      refLat: z.number().describe("Reference latitude"),
      refLon: z.number().describe("Reference longitude"),
    },
    implementation: ({ ip, refLat, refLon }) => {
      return getDistanceFromReference(ip, refLat, refLon);
    },
  }),

  // Port Tools
  getPortInfo: tool({
    name: "getPortInfo",
    description:
      "Get detailed information about a port (service, protocol, risk level)",
    parameters: {
      port: z.number().describe("The port number to lookup"),
    },
    implementation: ({ port }) => {
      return getPortInfo(port);
    },
  }),

  isSuspiciousPort: tool({
    name: "isSuspiciousPort",
    description:
      "Check if a port is commonly associated with malicious activity",
    parameters: {
      port: z.number().describe("The port number to check"),
    },
    implementation: ({ port }) => {
      return isSuspiciousPort(port);
    },
  }),

  // WHOIS Tools
  lookupWhois: tool({
    name: "lookupWhois",
    description: "Perform WHOIS lookup to get domain registration information",
    parameters: {
      domain: z.string().describe("The domain name to lookup"),
    },
    implementation: async ({ domain }) => {
      return await lookupWhois(domain);
    },
  }),

  isNewlyRegistered: tool({
    name: "isNewlyRegistered",
    description:
      "Check if a domain was recently registered (potential phishing indicator)",
    parameters: {
      whoisResult: z.any().describe("The WHOIS result object from lookupWhois"),
      daysThreshold: z.number().optional().describe('Number of days to consider as "new" (default: 30)'),
    },
    implementation: ({ whoisResult, daysThreshold = 30 }) => {
      return isNewlyRegistered(whoisResult as WhoisResult, daysThreshold);
    },
  }),

  // SSL Tools
  checkSSLCertificate: tool({
    name: "checkSSLCertificate",
    description:
      "Check SSL/TLS certificate for a host (validity, issuer, expiration)",
    parameters: {
      host: z.string().describe("The hostname to check"),
      port: z.number().optional().describe("The port number (default: 443)"),
    },
    implementation: async ({ host, port = 443 }) => {
      return await checkSSLCertificate(host, port);
    },
  }),

  getCertificateRiskLevel: tool({
    name: "getCertificateRiskLevel",
    description: "Get risk level for an SSL certificate (Low, Medium, High)",
    parameters: {
      cert: z.any().describe("The certificate info from checkSSLCertificate"),
    },
    implementation: ({ cert }) => {
      return getCertificateRiskLevel(cert as SSLCertificateInfo);
    },
  }),
};

/**
 * Get array of tools for use with model.act()
 */
export function getTools() {
  return Object.values(investigatorTools);
}

/**
 * Get tool definitions for LLM function calling (legacy format, kept for compatibility)
 */
export function getToolDefinitions() {
  return Object.values(investigatorTools).map((tool) => {
    // Extract schema from tool for legacy format
    const toolAny = tool as any;
    return {
      type: "function",
      function: {
        name: tool.name,
        description: tool.description,
        parameters: toolAny.parametersSchema 
          ? toolAny.parametersSchema._def.schema 
          : {},
      },
    };
  });
}

/**
 * Execute a tool by name (legacy function, kept for compatibility)
 * Note: This is not used with model.act() as the SDK handles tool execution automatically
 */
export async function executeTool(
  toolName: string,
  args: Record<string, any>
): Promise<any> {
  const tool = Object.values(investigatorTools).find((t) => t.name === toolName);
  if (!tool) {
    throw new Error(`Tool ${toolName} not found`);
  }

  // This is a fallback - normally tools are executed by the SDK
  // We need to manually call the implementation
  // Note: This is a simplified version and may not work for all tools
  const toolEntry = Object.entries(investigatorTools).find(
    ([_, t]) => t.name === toolName
  );
  if (!toolEntry) {
    throw new Error(`Tool ${toolName} not found`);
  }

  // Access the implementation through the tool object
  // The tool object from tool() has an implementation property
  const implementation = (tool as any).implementation;
  if (!implementation) {
    throw new Error(`Tool ${toolName} has no implementation`);
  }

  return await implementation(args, { status: () => {}, warn: () => {} });
}

export * from "./whois-tools";
export * from "./ssl-tools";
