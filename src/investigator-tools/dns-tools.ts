import dns from "dns/promises";

export interface DNSLookupResult {
  domain: string;
  ipAddresses: string[];
  recordType: string;
  success: boolean;
  error?: string;
}

export interface ReverseDNSResult {
  ip: string;
  hostnames: string[];
  success: boolean;
  error?: string;
}

/**
 * Perform DNS lookup for a domain
 */
export async function lookupDomain(domain: string): Promise<DNSLookupResult> {
  try {
    const addresses = await dns.resolve4(domain);
    return {
      domain,
      ipAddresses: addresses,
      recordType: "A",
      success: true,
    };
  } catch (error) {
    return {
      domain,
      ipAddresses: [],
      recordType: "A",
      success: false,
      error: error instanceof Error ? error.message : "Unknown error",
    };
  }
}

/**
 * Perform reverse DNS lookup for an IP
 */
export async function reverseLookup(ip: string): Promise<ReverseDNSResult> {
  try {
    const hostnames = await dns.reverse(ip);
    return {
      ip,
      hostnames,
      success: true,
    };
  } catch (error) {
    return {
      ip,
      hostnames: [],
      success: false,
      error: error instanceof Error ? error.message : "Unknown error",
    };
  }
}

/**
 * Get all DNS records for a domain (A, AAAA, MX, TXT, etc.)
 */
export async function getAllRecords(domain: string) {
  const results: any = {
    domain,
    records: {},
  };

  try {
    // A records (IPv4)
    try {
      results.records.A = await dns.resolve4(domain);
    } catch (e) {
      results.records.A = [];
    }

    // AAAA records (IPv6)
    try {
      results.records.AAAA = await dns.resolve6(domain);
    } catch (e) {
      results.records.AAAA = [];
    }

    // MX records (Mail)
    try {
      results.records.MX = await dns.resolveMx(domain);
    } catch (e) {
      results.records.MX = [];
    }

    // TXT records
    try {
      results.records.TXT = await dns.resolveTxt(domain);
    } catch (e) {
      results.records.TXT = [];
    }

    // NS records (Nameservers)
    try {
      results.records.NS = await dns.resolveNs(domain);
    } catch (e) {
      results.records.NS = [];
    }

    return results;
  } catch (error) {
    return {
      domain,
      records: {},
      error: error instanceof Error ? error.message : "Unknown error",
    };
  }
}
