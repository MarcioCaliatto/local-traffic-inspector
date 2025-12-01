import dns from "dns";
import db from "./db";
import { fetchOrganization } from "./rdap";

const resolveCache = new Map<string, string>();

export const resolveHost = async (ip: string): Promise<string> => {
  // Check memory cache
  if (resolveCache.has(ip)) {
    return resolveCache.get(ip)!;
  }

  // Check DB cache
  const row = db.prepare("SELECT hostname FROM hosts WHERE ip = ?").get(ip) as
    | { hostname: string }
    | undefined;
  if (row) {
    resolveCache.set(ip, row.hostname);
    return row.hostname;
  }

  // Perform DNS lookup
  try {
    const hostnames = await dns.promises.reverse(ip);
    const hostname = hostnames[0] || ip;

    // Save to DB and Cache
    db.prepare(
      "INSERT OR REPLACE INTO hosts (ip, hostname, last_resolved) VALUES (?, ?, ?)"
    ).run(ip, hostname, new Date().toISOString());
    resolveCache.set(ip, hostname);

    // Fetch organization in background (fire and forget)
    fetchOrganization(ip).catch(() => {});

    return hostname;
  } catch (err) {
    // If resolution fails, store IP as hostname to avoid repeated lookups
    db.prepare(
      "INSERT OR REPLACE INTO hosts (ip, hostname, last_resolved) VALUES (?, ?, ?)"
    ).run(ip, ip, new Date().toISOString());
    resolveCache.set(ip, ip);

    // Still try to fetch organization
    fetchOrganization(ip).catch(() => {});

    return ip;
  }
};
