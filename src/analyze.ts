import { LMStudioClient } from "@lmstudio/sdk";
import db from "./db";
import { investigatePacket } from "./investigator";
import type { AnalysisResult } from "./types";

const client = new LMStudioClient();

let lastAnalyzedId = 0;
const BATCH_SIZE = 20;
const BATCH_INTERVAL_MS = 10000; // 10 seconds

// Track batches in processing
export const processingBatches = new Map<string, {
  batchId: string;
  startTime: number;
  packetCount: number;
  packetIds: number[];
}>();

export const getProcessingBatches = () => {
  return Array.from(processingBatches.values()).map(batch => ({
    batch_id: batch.batchId,
    start_time: batch.startTime,
    packet_count: batch.packetCount,
    packet_ids: batch.packetIds,
  }));
};

/**
 * Check if an IP address is local/private (RFC 1918)
 * Identifies private IP ranges and localhost addresses
 */
const isLocalIP = (ip: string): boolean => {
  if (!ip) return false;
  
  // IPv4 localhost
  if (ip === "127.0.0.1" || ip === "localhost") return true;
  
  // IPv6 localhost
  if (ip === "::1" || ip === "localhost") return true;
  
  // IPv4 private ranges (RFC 1918)
  // 10.0.0.0/8
  if (ip.startsWith("10.")) return true;
  
  // 172.16.0.0/12 (172.16.0.0 to 172.31.255.255)
  if (ip.startsWith("172.")) {
    const parts = ip.split(".");
    if (parts.length >= 2) {
      const secondOctet = parseInt(parts[1], 10);
      if (secondOctet >= 16 && secondOctet <= 31) return true;
    }
  }
  
  // 192.168.0.0/16
  if (ip.startsWith("192.168.")) return true;
  
  // IPv6 link-local (fe80::/10)
  if (ip.toLowerCase().startsWith("fe80:")) return true;
  
  // IPv6 unique local (fc00::/7)
  if (ip.toLowerCase().startsWith("fc") || ip.toLowerCase().startsWith("fd")) {
    if (ip.includes(":")) return true;
  }
  
  return false;
};

export const startAnalysisLoop = async () => {
  console.log("Starting Analysis Loop...");

  // Initialize lastAnalyzedId from DB if needed
  const lastPacket = db
    .prepare("SELECT MAX(id) as maxId FROM packets")
    .get() as { maxId: number };
  if (lastPacket.maxId) {
    lastAnalyzedId = lastPacket.maxId;
  }

  while (true) {
    try {
      // Fetch unanalyzed packets with hostnames
      const packets = db
        .prepare(
          `
        SELECT p.*, 
               h_src.hostname as src_host, 
               h_dst.hostname as dst_host
        FROM packets p
        LEFT JOIN hosts h_src ON p.source_ip = h_src.ip
        LEFT JOIN hosts h_dst ON p.dest_ip = h_dst.ip
        WHERE p.id > ? 
        ORDER BY p.id ASC 
        LIMIT ?
      `
        )
        .all(lastAnalyzedId, BATCH_SIZE) as any[];

      if (packets.length > 0) {
        const currentBatchId = Date.now().toString();
        const lastIdInBatch = packets[packets.length - 1].id;
        
        // Track batch as processing
        processingBatches.set(currentBatchId, {
          batchId: currentBatchId,
          startTime: Date.now(),
          packetCount: packets.length,
          packetIds: packets.map((p: any) => p.id),
        });

        // Prepare prompt with local/external classification
        const packetSummaries = packets.map((p) => {
          const srcIsLocal = isLocalIP(p.source_ip);
          const dstIsLocal = isLocalIP(p.dest_ip);
          const trafficType = srcIsLocal && dstIsLocal 
            ? "Local→Local" 
            : srcIsLocal && !dstIsLocal 
            ? "Local→External" 
            : !srcIsLocal && dstIsLocal 
            ? "External→Local" 
            : "External→External";
          
          return {
            id: p.id,
            time: p.timestamp,
            src: p.source_ip,
            src_host: p.src_host,
            src_type: srcIsLocal ? "LOCAL" : "EXTERNAL",
            dst: p.dest_ip,
            dst_host: p.dst_host,
            dst_type: dstIsLocal ? "LOCAL" : "EXTERNAL",
            traffic_type: trafficType,
            proto: p.protocol,
            info: p.info,
          };
        });

        // Analyze patterns
        const externalToLocalCount = packetSummaries.filter(p => p.traffic_type === "External→Local").length;
        const localToExternalCount = packetSummaries.filter(p => p.traffic_type === "Local→External").length;
        const localToLocalCount = packetSummaries.filter(p => p.traffic_type === "Local→Local").length;
        const uniqueExternalIPs = new Set(
          packetSummaries
            .filter(p => !isLocalIP(p.src) && !isLocalIP(p.dst))
            .flatMap(p => [p.src, p.dst])
            .filter(ip => !isLocalIP(ip))
        ).size;
        const uniqueLocalIPs = new Set(
          packetSummaries
            .flatMap(p => [p.src, p.dst])
            .filter(ip => isLocalIP(ip))
        ).size;

        const prompt = `
          You are a Senior Network Security Analyst performing batch analysis for a LOCAL NETWORK traffic inspector.
          Your primary goal is to protect the local network from threats.
          
          CONTEXT: This is a LOCAL NETWORK traffic inspector. Your goal is to protect the local network.
          - LOCAL IPs: 192.168.x.x, 10.x.x.x, 172.16-31.x.x, 127.0.0.1, localhost, IPv6 link-local (fe80::)
          - EXTERNAL IPs: All other IPs (public internet addresses)
          
          TRAFFIC PATTERN ANALYSIS:
          - Total packets in batch: ${packets.length}
          - External→Local traffic: ${externalToLocalCount} packets (HIGHEST PRIORITY - possible intrusion attempts)
          - Local→External traffic: ${localToExternalCount} packets (HIGH PRIORITY - data exfiltration risk)
          - Local→Local traffic: ${localToLocalCount} packets (MEDIUM PRIORITY - internal threats)
          - Unique external IPs: ${uniqueExternalIPs}
          - Unique local IPs: ${uniqueLocalIPs}
          
          PRIORITY RULES:
          - External→Local traffic: HIGHEST PRIORITY (possible intrusion - investigate immediately)
          - Local→External traffic: HIGH PRIORITY (data exfiltration risk - investigate destinations)
          - Local→Local traffic: MEDIUM PRIORITY (internal threats, unknown hosts, suspicious patterns)
          - External→External traffic: LOW PRIORITY (usually not relevant for local network security)
          
          Analyze the following network traffic batch for potential security threats, anomalies, or suspicious patterns.
          
          TRAFFIC PATTERN DETECTION:
          - Look for frequent connections to the same external IP (potential C2 server)
          - Identify unknown local hosts (IPs without hostnames)
          - Detect unusual ports or protocols
          - Identify suspicious timing patterns
          - Flag external→local connections as HIGH RISK
          - Flag local→external connections to suspicious destinations
          
          Traffic Batch:
          ${JSON.stringify(packetSummaries, null, 2)}
          
          Respond ONLY with a JSON object in the following format:
          {
            "threat_level": (integer 0-10, where 10 is critical),
            "summary": "Brief explanation of the traffic patterns, focusing on security implications for the local network. Mention traffic types (External→Local, Local→External, Local→Local), suspicious patterns, and any unknown hosts.",
            "suspicious_packet_ids": [list of packet IDs that look suspicious. Prioritize External→Local packets, then Local→External to suspicious destinations, then Local→Local with unknown hosts or suspicious patterns],
            "traffic_category": "One of: Social Media, Streaming, Gaming, Development, Work/Productivity, General Web, Security Threat, Unknown",
            "needs_investigation": (boolean - true if any packets require deep inspection with payload analysis. ALWAYS set to true for External→Local traffic, Local→External to suspicious destinations, or Local→Local with unknown hosts/unusual patterns. Use this for high-risk traffic, unusual patterns, or potential threats that warrant detailed examination.)
          }
          
          IMPORTANT FOR summary:
          - Classify traffic patterns: mention counts of External→Local, Local→External, Local→Local
          - Identify suspicious patterns: frequent external connections, unknown local hosts, unusual ports
          - Prioritize security concerns: External→Local is highest risk, then Local→External to suspicious destinations
          - Mention unknown local hosts if detected
          - Focus on implications for LOCAL NETWORK security
        `;

        // Send to LLM
        let model;
        const loadedModels = await client.llm.listLoaded();

        // Try to find 'securityllm' or use the first available model
        model =
          loadedModels.find((m) => m.identifier === "securityllm") ||
          loadedModels[0];

        if (!model) {
          console.log("No models loaded. Attempting to load 'securityllm'...");
          try {
            model = await client.llm.load("securityllm", {
              identifier: "securityllm",
            });
          } catch (loadErr) {
            console.error("Failed to load 'securityllm':", loadErr);
          }
        }

        if (model) {
          const result = await model.respond(prompt, {
            structured: { type: "json" },
            temperature: 0.1,
          });

          const content = result.content;
          let analysis: AnalysisResult = {
            threat_level: 0,
            summary: "Analysis failed",
            suspicious_packet_ids: [],
            traffic_category: "Unknown",
            needs_investigation: false,
          };

          try {
            const jsonStr = content.replace(/```json\n?|\n?```/g, "");
            analysis = JSON.parse(jsonStr);
          } catch (e) {
            console.error("Failed to parse LLM response:", content);
            analysis.summary =
              "Failed to parse LLM response: " +
              content.substring(0, 50) +
              "...";
          }

          // Save Analysis
          // Ensure all values are properly formatted
          const timestamp = new Date().toISOString();
          const batchId = String(currentBatchId);
          const threatLevel = Number(analysis.threat_level) || 0;
          const summary = String(analysis.summary || "No summary");
          const suspiciousIds = JSON.stringify(analysis.suspicious_packet_ids || []);
          const trafficCategory = String(analysis.traffic_category || "Unknown");
          
          const insertStmt = db.prepare(
            `INSERT INTO analyses (timestamp, batch_id, threat_level, summary, suspicious_packet_ids, traffic_category)
             VALUES (?, ?, ?, ?, ?, ?)`
          );
          
          try {
            insertStmt.run(
              timestamp,
              batchId,
              threatLevel,
              summary,
              suspiciousIds,
              trafficCategory
            );
          } catch (dbErr: any) {
            console.error("Database insert error:", dbErr.message);
            console.error("Error details:", {
              timestamp: typeof timestamp,
              batchId: typeof batchId,
              threatLevel: typeof threatLevel,
              summary: typeof summary,
              suspiciousIds: typeof suspiciousIds,
              trafficCategory: typeof trafficCategory,
            });
            throw dbErr;
          }

          console.log(
            `Analyzed batch ${currentBatchId}: Threat Level ${analysis.threat_level}`
          );

          // Trigger investigation if needed
          if (
            analysis.needs_investigation &&
            analysis.suspicious_packet_ids.length > 0
          ) {
            console.log(
              `🚨 Investigation triggered for ${analysis.suspicious_packet_ids.length} suspicious packets`
            );

            for (const packetId of analysis.suspicious_packet_ids) {
              await investigatePacket(packetId);
            }
          }

          // Update cursor
          lastAnalyzedId = lastIdInBatch;
          
          // Remove from processing batches
          processingBatches.delete(currentBatchId);
        } else {
          console.log("Skipping analysis due to missing model.");
          // Remove from processing batches even if skipped
          processingBatches.delete(currentBatchId);
        }
      }
    } catch (err) {
      console.error("Analysis Error:", err);
    }

    // Wait for the next interval
    await new Promise((resolve) => setTimeout(resolve, BATCH_INTERVAL_MS));
  }
};
