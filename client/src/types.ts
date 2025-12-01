export interface Packet {
  id: number;
  timestamp: string;
  source_ip: string;
  dest_ip: string;
  src_host: string;
  dst_host: string;
  src_org?: string;
  dst_org?: string;
  protocol: string;
  length: number;
  info: string;
  json_data: string;
}

export interface Analysis {
  id: number;
  timestamp: string;
  batch_id: string;
  threat_level: number;
  summary: string;
  suspicious_packet_ids: string; // JSON string
  traffic_category?: string;
}

export interface Stats {
  total_packets: number;
  avg_threat_level: number;
  protocols: { protocol: string; count: number }[];
}

export interface Investigation {
  id: number;
  packet_id: number;
  timestamp: string;
  source_ip: string;
  source_host: string | null;
  source_port: number | null;
  source_org?: string | null;
  dest_ip: string;
  dest_host: string | null;
  dest_port: number | null;
  dest_org?: string | null;
  protocol: string;
  payload_hex: string;
  payload_ascii: string;
  investigation_summary: string;
  threat_assessment: string;
  is_encrypted: number;
  tools_used?: string | null; // JSON string
  suspicious_patterns?: string | null; // JSON string
  recommended_actions?: string | null; // JSON string
}

export interface Batch {
  batch_id: string;
  timestamp: string;
  threat_level: number;
  traffic_category?: string;
  packet_count: number;
  suspicious_count: number;
}

export interface BatchDetail {
  batch_id: string;
  timestamp: string;
  threat_level: number;
  summary: string;
  traffic_category?: string;
  suspicious_packet_ids: number[];
  packets: Packet[];
  packet_count: number;
}

export interface BatchStats {
  total_batches: number;
  avg_threat_level: number;
  by_category: { traffic_category: string; count: number }[];
  recent_1h: number;
}
