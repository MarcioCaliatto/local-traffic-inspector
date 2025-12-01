export interface InvestigationReport {
  packetId: number;
  timestamp: string;
  sourceIp: string;
  sourceHost: string | null;
  destIp: string;
  destHost: string | null;
  protocol: string;
  payloadHex: string;
  payloadAscii: string;
  investigationSummary: string;
  threatAssessment: string;
  isEncrypted: boolean;
}

export interface AnalysisResult {
  threat_level: number;
  summary: string;
  suspicious_packet_ids: number[];
  traffic_category: string;
  needs_investigation: boolean;
}

export interface PacketData {
  id: number;
  timestamp: string;
  source_ip: string;
  dest_ip: string;
  protocol: string;
  length: number;
  info: string;
  json_data: string;
  src_host?: string;
  dst_host?: string;
}
