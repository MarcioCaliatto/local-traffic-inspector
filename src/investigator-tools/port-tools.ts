export interface PortInfo {
  port: number;
  protocol: string;
  service: string;
  description: string;
  category:
    | "Web"
    | "Email"
    | "File Transfer"
    | "Remote Access"
    | "Database"
    | "Gaming"
    | "Messaging"
    | "Streaming"
    | "VPN"
    | "P2P"
    | "Development"
    | "System"
    | "Unknown";
  commonUse: string;
  riskLevel: "Low" | "Medium" | "High";
}

// Common ports database (IANA + common services)
const COMMON_PORTS: Record<number, Omit<PortInfo, "port">> = {
  // Web
  80: {
    protocol: "TCP",
    service: "HTTP",
    description: "Hypertext Transfer Protocol",
    category: "Web",
    commonUse: "Unencrypted web traffic",
    riskLevel: "Low",
  },
  443: {
    protocol: "TCP",
    service: "HTTPS",
    description: "HTTP over TLS/SSL",
    category: "Web",
    commonUse: "Encrypted web traffic",
    riskLevel: "Low",
  },
  8080: {
    protocol: "TCP",
    service: "HTTP-Alt",
    description: "Alternative HTTP port",
    category: "Web",
    commonUse: "Development servers, proxies",
    riskLevel: "Low",
  },
  3000: {
    protocol: "TCP",
    service: "Dev Server",
    description: "Common development server port",
    category: "Development",
    commonUse: "React, Node.js development",
    riskLevel: "Low",
  },
  5173: {
    protocol: "TCP",
    service: "Vite",
    description: "Vite development server",
    category: "Development",
    commonUse: "Vite dev server",
    riskLevel: "Low",
  },

  // Email
  25: {
    protocol: "TCP",
    service: "SMTP",
    description: "Simple Mail Transfer Protocol",
    category: "Email",
    commonUse: "Email sending",
    riskLevel: "Medium",
  },
  110: {
    protocol: "TCP",
    service: "POP3",
    description: "Post Office Protocol v3",
    category: "Email",
    commonUse: "Email retrieval",
    riskLevel: "Medium",
  },
  143: {
    protocol: "TCP",
    service: "IMAP",
    description: "Internet Message Access Protocol",
    category: "Email",
    commonUse: "Email access",
    riskLevel: "Low",
  },
  587: {
    protocol: "TCP",
    service: "SMTP-TLS",
    description: "SMTP with STARTTLS",
    category: "Email",
    commonUse: "Secure email sending",
    riskLevel: "Low",
  },
  993: {
    protocol: "TCP",
    service: "IMAPS",
    description: "IMAP over SSL",
    category: "Email",
    commonUse: "Secure email access",
    riskLevel: "Low",
  },

  // Remote Access
  22: {
    protocol: "TCP",
    service: "SSH",
    description: "Secure Shell",
    category: "Remote Access",
    commonUse: "Secure remote terminal access",
    riskLevel: "High",
  },
  23: {
    protocol: "TCP",
    service: "Telnet",
    description: "Telnet Protocol",
    category: "Remote Access",
    commonUse: "Unencrypted remote access (deprecated)",
    riskLevel: "High",
  },
  3389: {
    protocol: "TCP",
    service: "RDP",
    description: "Remote Desktop Protocol",
    category: "Remote Access",
    commonUse: "Windows remote desktop",
    riskLevel: "High",
  },
  5900: {
    protocol: "TCP",
    service: "VNC",
    description: "Virtual Network Computing",
    category: "Remote Access",
    commonUse: "Remote desktop access",
    riskLevel: "High",
  },

  // File Transfer
  20: {
    protocol: "TCP",
    service: "FTP-Data",
    description: "FTP Data Transfer",
    category: "File Transfer",
    commonUse: "FTP data channel",
    riskLevel: "Medium",
  },
  21: {
    protocol: "TCP",
    service: "FTP",
    description: "File Transfer Protocol",
    category: "File Transfer",
    commonUse: "File transfers",
    riskLevel: "Medium",
  },
  989: {
    protocol: "TCP",
    service: "FTPS-Data",
    description: "FTP over SSL (Data)",
    category: "File Transfer",
    commonUse: "Secure FTP data",
    riskLevel: "Low",
  },
  990: {
    protocol: "TCP",
    service: "FTPS",
    description: "FTP over SSL",
    category: "File Transfer",
    commonUse: "Secure file transfers",
    riskLevel: "Low",
  },

  // Database
  3306: {
    protocol: "TCP",
    service: "MySQL",
    description: "MySQL Database",
    category: "Database",
    commonUse: "MySQL/MariaDB connections",
    riskLevel: "High",
  },
  5432: {
    protocol: "TCP",
    service: "PostgreSQL",
    description: "PostgreSQL Database",
    category: "Database",
    commonUse: "PostgreSQL connections",
    riskLevel: "High",
  },
  27017: {
    protocol: "TCP",
    service: "MongoDB",
    description: "MongoDB Database",
    category: "Database",
    commonUse: "MongoDB connections",
    riskLevel: "High",
  },
  6379: {
    protocol: "TCP",
    service: "Redis",
    description: "Redis Database",
    category: "Database",
    commonUse: "Redis cache/database",
    riskLevel: "High",
  },

  // DNS
  53: {
    protocol: "UDP",
    service: "DNS",
    description: "Domain Name System",
    category: "System",
    commonUse: "Domain name resolution",
    riskLevel: "Low",
  },

  // Gaming
  27015: {
    protocol: "UDP",
    service: "Steam",
    description: "Steam Game Server",
    category: "Gaming",
    commonUse: "Steam gaming",
    riskLevel: "Low",
  },
  25565: {
    protocol: "TCP",
    service: "Minecraft",
    description: "Minecraft Server",
    category: "Gaming",
    commonUse: "Minecraft multiplayer",
    riskLevel: "Low",
  },

  // Messaging
  5222: {
    protocol: "TCP",
    service: "XMPP",
    description: "Jabber/XMPP Client",
    category: "Messaging",
    commonUse: "Instant messaging",
    riskLevel: "Low",
  },
  6667: {
    protocol: "TCP",
    service: "IRC",
    description: "Internet Relay Chat",
    category: "Messaging",
    commonUse: "IRC chat",
    riskLevel: "Medium",
  },

  // VPN
  1194: {
    protocol: "UDP",
    service: "OpenVPN",
    description: "OpenVPN",
    category: "VPN",
    commonUse: "VPN connections",
    riskLevel: "Low",
  },
  1723: {
    protocol: "TCP",
    service: "PPTP",
    description: "Point-to-Point Tunneling Protocol",
    category: "VPN",
    commonUse: "VPN (deprecated)",
    riskLevel: "Medium",
  },

  // P2P
  6881: {
    protocol: "TCP",
    service: "BitTorrent",
    description: "BitTorrent",
    category: "P2P",
    commonUse: "Torrent file sharing",
    riskLevel: "Medium",
  },
};

/**
 * Get information about a port
 */
export function getPortInfo(port: number): PortInfo {
  const info = COMMON_PORTS[port];

  if (info) {
    return {
      port,
      ...info,
    };
  }

  // Unknown port - try to categorize by range
  let category: PortInfo["category"] = "Unknown";
  let riskLevel: PortInfo["riskLevel"] = "Low";

  if (port < 1024) {
    category = "System";
    riskLevel = "Medium";
  } else if (port >= 49152) {
    category = "System";
    riskLevel = "Low";
  }

  return {
    port,
    protocol: "TCP/UDP",
    service: "Unknown",
    description: `Port ${port}`,
    category,
    commonUse: "Unknown service",
    riskLevel,
  };
}

/**
 * Check if a port is commonly used for malicious activity
 */
export function isSuspiciousPort(port: number): boolean {
  const suspiciousPorts = [
    23, // Telnet (unencrypted)
    135, // Windows RPC
    139, // NetBIOS
    445, // SMB (often exploited)
    1433, // MS SQL
    3389, // RDP (if exposed to internet)
    4444, // Metasploit default
    5900, // VNC
    6667, // IRC (often used by botnets)
  ];

  return suspiciousPorts.includes(port);
}
