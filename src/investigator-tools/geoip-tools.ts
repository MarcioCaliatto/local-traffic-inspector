import geoip from "geoip-lite";

export interface GeoIPResult {
  ip: string;
  country?: string;
  region?: string;
  city?: string;
  latitude?: number;
  longitude?: number;
  timezone?: string;
  asn?: string;
  organization?: string;
  success: boolean;
}

/**
 * Get geolocation information for an IP address
 */
export function getGeoIP(ip: string): GeoIPResult {
  try {
    const geo = geoip.lookup(ip);

    if (!geo) {
      return {
        ip,
        success: false,
      };
    }

    return {
      ip,
      country: geo.country,
      region: geo.region,
      city: geo.city,
      latitude: geo.ll?.[0],
      longitude: geo.ll?.[1],
      timezone: geo.timezone,
      success: true,
    };
  } catch (error) {
    return {
      ip,
      success: false,
    };
  }
}

/**
 * Calculate distance between two coordinates (Haversine formula)
 */
export function calculateDistance(
  lat1: number,
  lon1: number,
  lat2: number,
  lon2: number
): number {
  const R = 6371; // Earth's radius in km
  const dLat = toRad(lat2 - lat1);
  const dLon = toRad(lon2 - lon1);

  const a =
    Math.sin(dLat / 2) * Math.sin(dLat / 2) +
    Math.cos(toRad(lat1)) *
      Math.cos(toRad(lat2)) *
      Math.sin(dLon / 2) *
      Math.sin(dLon / 2);

  const c = 2 * Math.atan2(Math.sqrt(a), Math.sqrt(1 - a));
  return R * c;
}

function toRad(degrees: number): number {
  return degrees * (Math.PI / 180);
}

/**
 * Get distance from a reference point (e.g., user's location)
 */
export function getDistanceFromReference(
  ip: string,
  refLat: number,
  refLon: number
): number | null {
  const geo = getGeoIP(ip);

  if (!geo.success || !geo.latitude || !geo.longitude) {
    return null;
  }

  return calculateDistance(refLat, refLon, geo.latitude, geo.longitude);
}
