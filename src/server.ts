import express from "express";
import cors from "cors";
import db from "./db";
import { getProcessingBatches } from "./analyze";

const app = express();
app.use(cors());
app.use(express.json());

// Get recent traffic
app.get("/api/traffic", (req, res) => {
  const limit = parseInt(req.query.limit as string) || 50;
  const offset = parseInt(req.query.offset as string) || 0;

  const packets = db
    .prepare(
      `
    SELECT 
      p.*, 
      COALESCE(h_src.hostname, p.source_ip) as src_host,
      COALESCE(h_dst.hostname, p.dest_ip) as dst_host,
      h_src.organization as src_org,
      h_dst.organization as dst_org
    FROM packets p
    LEFT JOIN hosts h_src ON p.source_ip = h_src.ip
    LEFT JOIN hosts h_dst ON p.dest_ip = h_dst.ip
    ORDER BY p.id DESC
    LIMIT ? OFFSET ?
  `
    )
    .all(limit, offset);

  res.json(packets);
});

// Get recent analyses
app.get("/api/analyses", (req, res) => {
  const limit = parseInt(req.query.limit as string) || 10;
  const analyses = db
    .prepare("SELECT * FROM analyses ORDER BY id DESC LIMIT ?")
    .all(limit);
  res.json(analyses);
});

// Get Stats
app.get("/api/stats", (req, res) => {
  const totalPackets = db
    .prepare("SELECT COUNT(*) as count FROM packets")
    .get() as { count: number };
  const avgThreat = db
    .prepare("SELECT AVG(threat_level) as avg FROM analyses")
    .get() as { avg: number };
  const protocolDist = db
    .prepare(
      "SELECT protocol, COUNT(*) as count FROM packets GROUP BY protocol ORDER BY count DESC LIMIT 5"
    )
    .all();

  res.json({
    total_packets: totalPackets.count,
    avg_threat_level: avgThreat.avg || 0,
    protocols: protocolDist,
  });
});

// Get quarantine (investigations)
app.get("/api/quarantine", (req, res) => {
  const limit = parseInt(req.query.limit as string) || 100;
  const offset = parseInt(req.query.offset as string) || 0;
  const threatFilter = req.query.threat as string;
  
  let query = `
    SELECT 
      q.*,
      h_src.organization as source_org,
      h_dst.organization as dest_org
    FROM quarantine q
    LEFT JOIN hosts h_src ON q.source_ip = h_src.ip
    LEFT JOIN hosts h_dst ON q.dest_ip = h_dst.ip
  `;
  const params: any[] = [];
  
  if (threatFilter && threatFilter !== "all") {
    query += " WHERE q.threat_assessment = ?";
    params.push(threatFilter);
  }
  
  query += " ORDER BY q.id DESC LIMIT ? OFFSET ?";
  params.push(limit, offset);
  
  const investigations = db.prepare(query).all(...params);
  res.json(investigations);
});

// Get quarantine stats
app.get("/api/quarantine/stats", (req, res) => {
  const total = db
    .prepare("SELECT COUNT(*) as count FROM quarantine")
    .get() as { count: number };
  
  const byThreat = db
    .prepare(
      "SELECT threat_assessment, COUNT(*) as count FROM quarantine GROUP BY threat_assessment"
    )
    .all();
  
  const byProtocol = db
    .prepare(
      "SELECT protocol, COUNT(*) as count FROM quarantine GROUP BY protocol ORDER BY count DESC LIMIT 10"
    )
    .all();
  
  const unencrypted = db
    .prepare("SELECT COUNT(*) as count FROM quarantine WHERE is_encrypted = 0")
    .get() as { count: number };
  
  const recent24h = db
    .prepare(
      "SELECT COUNT(*) as count FROM quarantine WHERE datetime(timestamp) > datetime('now', '-1 day')"
    )
    .get() as { count: number };
  
  res.json({
    total: total.count,
    by_threat: byThreat,
    by_protocol: byProtocol,
    unencrypted: unencrypted.count,
    recent_24h: recent24h.count,
  });
});

// Clear all quarantine items
app.delete("/api/quarantine", (req, res) => {
  try {
    const result = db.prepare("DELETE FROM quarantine").run();
    res.json({ 
      success: true, 
      deleted: result.changes 
    });
  } catch (err) {
    console.error("Failed to clear quarantine", err);
    res.status(500).json({ 
      success: false, 
      error: "Failed to clear quarantine" 
    });
  }
});

// Get all batches (processed)
app.get("/api/batches", (req, res) => {
  const limit = parseInt(req.query.limit as string) || 50;
  const offset = parseInt(req.query.offset as string) || 0;
  
  const batches = db
    .prepare(`
      SELECT 
        batch_id,
        timestamp,
        threat_level,
        traffic_category,
        COUNT(*) as packet_count,
        GROUP_CONCAT(suspicious_packet_ids) as all_suspicious_ids
      FROM analyses
      GROUP BY batch_id
      ORDER BY timestamp DESC
      LIMIT ? OFFSET ?
    `)
    .all(limit, offset);
  
  // Process the results
  const processedBatches = batches.map((batch: any) => {
    // Count unique suspicious packet IDs
    const suspiciousIds = batch.all_suspicious_ids 
      ? batch.all_suspicious_ids.split(',').filter((id: string) => id && id.trim() !== '[]' && id.trim() !== '')
      : [];
    const uniqueSuspiciousIds = new Set(suspiciousIds.flatMap((id: string) => {
      try {
        const parsed = JSON.parse(id);
        return Array.isArray(parsed) ? parsed : [parsed];
      } catch {
        return id ? [id] : [];
      }
    }));
    
    return {
      batch_id: batch.batch_id,
      timestamp: batch.timestamp,
      threat_level: batch.threat_level,
      traffic_category: batch.traffic_category,
      packet_count: batch.packet_count,
      suspicious_count: uniqueSuspiciousIds.size,
    };
  });
  
  res.json(processedBatches);
});

// Get batch details (packets in a batch)
app.get("/api/batches/:batchId", (req, res) => {
  const batchId = req.params.batchId;
  
  // Get analysis for this batch
  const analysis = db
    .prepare("SELECT * FROM analyses WHERE batch_id = ? LIMIT 1")
    .get(batchId) as any;
  
  if (!analysis) {
    return res.status(404).json({ error: "Batch not found" });
  }
  
  // Parse suspicious packet IDs
  let suspiciousPacketIds: number[] = [];
  try {
    const parsed = JSON.parse(analysis.suspicious_packet_ids || "[]");
    suspiciousPacketIds = Array.isArray(parsed) ? parsed : [];
  } catch {
    // If parsing fails, try to extract numbers from string
    const matches = analysis.suspicious_packet_ids?.match(/\d+/g);
    if (matches) {
      suspiciousPacketIds = matches.map(Number);
    }
  }
  
  // Get packets that were analyzed in this batch
  // We need to estimate based on timestamp range or get from a range of IDs
  // For now, we'll get packets around the time of analysis
  let packets;
  
  if (suspiciousPacketIds.length > 0) {
    // Build IN clause safely
    const placeholders = suspiciousPacketIds.map(() => '?').join(',');
    const query = `
      SELECT 
        p.*,
        COALESCE(h_src.hostname, p.source_ip) as src_host,
        COALESCE(h_dst.hostname, p.dest_ip) as dst_host,
        h_src.organization as src_org,
        h_dst.organization as dst_org,
        CASE 
          WHEN p.id IN (${placeholders})
          THEN 1 
          ELSE 0 
        END as is_suspicious
      FROM packets p
      LEFT JOIN hosts h_src ON p.source_ip = h_src.ip
      LEFT JOIN hosts h_dst ON p.dest_ip = h_dst.ip
      WHERE datetime(p.timestamp) BETWEEN datetime(?, '-15 seconds') AND datetime(?, '+15 seconds')
      ORDER BY p.id ASC
      LIMIT 50
    `;
    packets = db.prepare(query).all(...suspiciousPacketIds, analysis.timestamp, analysis.timestamp);
  } else {
    const query = `
      SELECT 
        p.*,
        COALESCE(h_src.hostname, p.source_ip) as src_host,
        COALESCE(h_dst.hostname, p.dest_ip) as dst_host,
        h_src.organization as src_org,
        h_dst.organization as dst_org,
        0 as is_suspicious
      FROM packets p
      LEFT JOIN hosts h_src ON p.source_ip = h_src.ip
      LEFT JOIN hosts h_dst ON p.dest_ip = h_dst.ip
      WHERE datetime(p.timestamp) BETWEEN datetime(?, '-15 seconds') AND datetime(?, '+15 seconds')
      ORDER BY p.id ASC
      LIMIT 50
    `;
    packets = db.prepare(query).all(analysis.timestamp, analysis.timestamp);
  }
  
  res.json({
    batch_id: analysis.batch_id,
    timestamp: analysis.timestamp,
    threat_level: analysis.threat_level,
    summary: analysis.summary,
    traffic_category: analysis.traffic_category,
    suspicious_packet_ids: suspiciousPacketIds,
    packets: packets,
    packet_count: packets.length,
  });
});

// Get batches in processing
app.get("/api/batches/processing", (req, res) => {
  const processing = getProcessingBatches();
  res.json(processing);
});

// Get batch stats
app.get("/api/batches/stats", (req, res) => {
  const totalBatches = db
    .prepare("SELECT COUNT(DISTINCT batch_id) as count FROM analyses")
    .get() as { count: number };
  
  const avgThreat = db
    .prepare("SELECT AVG(threat_level) as avg FROM analyses")
    .get() as { avg: number };
  
  const byCategory = db
    .prepare(`
      SELECT traffic_category, COUNT(*) as count 
      FROM analyses 
      WHERE traffic_category IS NOT NULL
      GROUP BY traffic_category 
      ORDER BY count DESC
    `)
    .all();
  
  const recentBatches = db
    .prepare(`
      SELECT COUNT(DISTINCT batch_id) as count 
      FROM analyses 
      WHERE datetime(timestamp) > datetime('now', '-1 hour')
    `)
    .get() as { count: number };
  
  res.json({
    total_batches: totalBatches.count,
    avg_threat_level: avgThreat.avg || 0,
    by_category: byCategory,
    recent_1h: recentBatches.count,
  });
});

export const startServer = (port: number) => {
  app.listen(port, () => {
    console.log(`API Server running on port ${port}`);
  });
};
