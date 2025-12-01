import whois from "whois";
import { promisify } from "util";

const whoisLookup = promisify(whois.lookup);

export interface WhoisResult {
  domain: string;
  registrar?: string;
  createdDate?: string;
  expiresDate?: string;
  updatedDate?: string;
  nameServers?: string[];
  status?: string[];
  domainAge?: number; // in days
  raw?: string;
  success: boolean;
  error?: string;
}

/**
 * Perform WHOIS lookup for a domain
 */
export async function lookupWhois(domain: string): Promise<WhoisResult> {
  try {
    const data = await whoisLookup(domain);

    // Parse common fields (basic parsing, can be improved)
    const result: WhoisResult = {
      domain,
      raw: data,
      success: true,
    };

    // Extract registrar
    const registrarMatch = data.match(/Registrar:\s*(.+)/i);
    if (registrarMatch) {
      result.registrar = registrarMatch[1].trim();
    }

    // Extract creation date
    const createdMatch =
      data.match(/Creation Date:\s*(.+)/i) ||
      data.match(/Created:\s*(.+)/i) ||
      data.match(/created:\s*(.+)/i);
    if (createdMatch) {
      result.createdDate = createdMatch[1].trim();

      // Calculate domain age
      if (result.createdDate) {
        const createdDate = new Date(result.createdDate);
        if (!isNaN(createdDate.getTime())) {
          const now = new Date();
          result.domainAge = Math.floor(
            (now.getTime() - createdDate.getTime()) / (1000 * 60 * 60 * 24)
          );
        }
      }
    }

    // Extract expiration date
    const expiresMatch =
      data.match(/Registry Expiry Date:\s*(.+)/i) ||
      data.match(/Expiration Date:\s*(.+)/i) ||
      data.match(/Expires:\s*(.+)/i);
    if (expiresMatch) {
      result.expiresDate = expiresMatch[1].trim();
    }

    // Extract updated date
    const updatedMatch =
      data.match(/Updated Date:\s*(.+)/i) || data.match(/Modified:\s*(.+)/i);
    if (updatedMatch) {
      result.updatedDate = updatedMatch[1].trim();
    }

    // Extract name servers
    const nsMatches = data.match(/Name Server:\s*(.+)/gi);
    if (nsMatches) {
      result.nameServers = nsMatches.map((ns: string) =>
        ns.replace(/Name Server:\s*/i, "").trim()
      );
    }

    // Extract status
    const statusMatches = data.match(/Status:\s*(.+)/gi);
    if (statusMatches) {
      result.status = statusMatches.map((s: string) =>
        s.replace(/Status:\s*/i, "").trim()
      );
    }

    return result;
  } catch (error) {
    return {
      domain,
      success: false,
      error: error instanceof Error ? error.message : "Unknown error",
    };
  }
}

/**
 * Check if a domain is newly registered (potential phishing indicator)
 */
export function isNewlyRegistered(
  whoisResult: WhoisResult,
  daysThreshold: number = 30
): boolean {
  if (!whoisResult.domainAge) {
    return false;
  }

  return whoisResult.domainAge < daysThreshold;
}

/**
 * Check if a domain is expiring soon
 */
export function isExpiringSoon(
  whoisResult: WhoisResult,
  daysThreshold: number = 30
): boolean {
  if (!whoisResult.expiresDate) {
    return false;
  }

  const expiresDate = new Date(whoisResult.expiresDate);
  if (isNaN(expiresDate.getTime())) {
    return false;
  }

  const now = new Date();
  const daysUntilExpiry = Math.floor(
    (expiresDate.getTime() - now.getTime()) / (1000 * 60 * 60 * 24)
  );

  return daysUntilExpiry < daysThreshold && daysUntilExpiry > 0;
}
