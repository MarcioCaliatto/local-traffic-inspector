import tls from "tls";
import { promisify } from "util";

export interface SSLCertificateInfo {
  host: string;
  port: number;
  valid: boolean;
  issuer?: {
    organization?: string;
    commonName?: string;
    country?: string;
  };
  subject?: {
    commonName?: string;
    organization?: string;
    country?: string;
  };
  validFrom?: string;
  validTo?: string;
  daysRemaining?: number;
  fingerprint?: string;
  serialNumber?: string;
  protocol?: string;
  cipher?: string;
  error?: string;
}

/**
 * Check SSL certificate for a host
 */
export async function checkSSLCertificate(
  host: string,
  port: number = 443,
  timeout: number = 5000
): Promise<SSLCertificateInfo> {
  return new Promise((resolve) => {
    const options = {
      host,
      port,
      servername: host, // SNI
      rejectUnauthorized: false, // We want to inspect even invalid certs
    };

    const socket = tls.connect(options, () => {
      const cert = socket.getPeerCertificate();
      const cipher = socket.getCipher();
      const protocol = socket.getProtocol();

      if (!cert || Object.keys(cert).length === 0) {
        socket.destroy();
        resolve({
          host,
          port,
          valid: false,
          error: "No certificate found",
        });
        return;
      }

      const validTo = new Date(cert.valid_to);
      const now = new Date();
      const daysRemaining = Math.floor(
        (validTo.getTime() - now.getTime()) / (1000 * 60 * 60 * 24)
      );

      const result: SSLCertificateInfo = {
        host,
        port,
        valid: socket.authorized,
        issuer: {
          organization: cert.issuer?.O,
          commonName: cert.issuer?.CN,
          country: cert.issuer?.C,
        },
        subject: {
          commonName: cert.subject?.CN,
          organization: cert.subject?.O,
          country: cert.subject?.C,
        },
        validFrom: cert.valid_from,
        validTo: cert.valid_to,
        daysRemaining,
        fingerprint: cert.fingerprint || undefined,
        serialNumber: cert.serialNumber || undefined,
        protocol: protocol || undefined,
        cipher: cipher?.name || undefined,
      };

      if (!socket.authorized) {
        result.error =
          socket.authorizationError?.message || "Certificate validation failed";
      }

      socket.destroy();
      resolve(result);
    });

    socket.on("error", (error) => {
      resolve({
        host,
        port,
        valid: false,
        error: error.message,
      });
    });

    // Timeout
    setTimeout(() => {
      socket.destroy();
      resolve({
        host,
        port,
        valid: false,
        error: "Connection timeout",
      });
    }, timeout);
  });
}

/**
 * Check if certificate is expiring soon
 */
export function isCertificateExpiringSoon(
  cert: SSLCertificateInfo,
  daysThreshold: number = 30
): boolean {
  if (!cert.daysRemaining) {
    return false;
  }

  return cert.daysRemaining < daysThreshold && cert.daysRemaining > 0;
}

/**
 * Check if certificate is self-signed (potential phishing indicator)
 */
export function isSelfSigned(cert: SSLCertificateInfo): boolean {
  if (!cert.issuer || !cert.subject) {
    return false;
  }

  return cert.issuer.commonName === cert.subject.commonName;
}

/**
 * Get certificate risk level
 */
export function getCertificateRiskLevel(
  cert: SSLCertificateInfo
): "Low" | "Medium" | "High" {
  if (!cert.valid) {
    return "High";
  }

  if (isSelfSigned(cert)) {
    return "High";
  }

  if (isCertificateExpiringSoon(cert, 7)) {
    return "High";
  }

  if (isCertificateExpiringSoon(cert, 30)) {
    return "Medium";
  }

  return "Low";
}
