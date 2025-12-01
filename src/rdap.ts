import https from "https";
import db from "./db";

interface RdapEntity {
  vcardArray?: any[];
  roles?: string[];
}

interface RdapResponse {
  name?: string;
  entities?: RdapEntity[];
}

const rdapCache = new Map<string, string>();

export const fetchOrganization = async (ip: string): Promise<string | null> => {
  // Check cache
  if (rdapCache.has(ip)) {
    return rdapCache.get(ip) || null;
  }

  // Check DB
  const row = db
    .prepare("SELECT organization FROM hosts WHERE ip = ?")
    .get(ip) as { organization: string | null } | undefined;

  if (row && row.organization) {
    rdapCache.set(ip, row.organization);
    return row.organization;
  }

  // Fetch from RDAP
  return new Promise((resolve) => {
    const url = `https://rdap.arin.net/registry/ip/${ip}`;

    https
      .get(url, (res) => {
        // Handle redirects
        if (
          res.statusCode === 301 ||
          res.statusCode === 302 ||
          res.statusCode === 307
        ) {
          const redirectUrl = res.headers.location;
          if (redirectUrl) {
            https
              .get(redirectUrl, (res2) => {
                let data = "";
                res2.on("data", (chunk) => (data += chunk));
                res2.on("end", () => {
                  const org = parseRdapResponse(data);
                  updateOrgInDb(ip, org);
                  resolve(org);
                });
              })
              .on("error", () => resolve(null));
          } else {
            resolve(null);
          }
          return;
        }

        let data = "";
        res.on("data", (chunk) => (data += chunk));
        res.on("end", () => {
          const org = parseRdapResponse(data);
          updateOrgInDb(ip, org);
          resolve(org);
        });
      })
      .on("error", () => resolve(null));
  });
};

const parseRdapResponse = (data: string): string | null => {
  try {
    const json: RdapResponse = JSON.parse(data);

    // Try to get name from response
    if (json.name) {
      return json.name;
    }

    // Try to find organization from entities
    const entities = json.entities || [];
    for (const entity of entities) {
      if (entity.vcardArray && Array.isArray(entity.vcardArray[1])) {
        const vcard = entity.vcardArray[1];
        const fn = vcard.find((item: any) => item[0] === "fn");
        if (fn && fn[3]) {
          return fn[3];
        }
      }
    }

    return null;
  } catch (e) {
    return null;
  }
};

const updateOrgInDb = (ip: string, org: string | null) => {
  if (org) {
    rdapCache.set(ip, org);
    db.prepare("UPDATE hosts SET organization = ? WHERE ip = ?").run(org, ip);
  }
};
