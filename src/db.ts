import Database from "better-sqlite3";
import path from "path";

const dbPath = path.join(__dirname, "../traffic.db");
const db = new Database(dbPath);

// Initialize tables
db.exec(`
  CREATE TABLE IF NOT EXISTS packets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT,
    source_ip TEXT,
    dest_ip TEXT,
    protocol TEXT,
    length INTEGER,
    info TEXT,
    json_data TEXT
  );

  CREATE TABLE IF NOT EXISTS hosts (
    ip TEXT PRIMARY KEY,
    hostname TEXT,
    organization TEXT,
    last_resolved TEXT
  );

  CREATE TABLE IF NOT EXISTS analyses (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT,
    batch_id TEXT,
    threat_level INTEGER,
    summary TEXT,
    suspicious_packet_ids TEXT,
    traffic_category TEXT
  );

  CREATE TABLE IF NOT EXISTS quarantine (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    packet_id INTEGER,
    timestamp TEXT,
    source_ip TEXT,
    source_host TEXT,
    dest_ip TEXT,
    dest_host TEXT,
    protocol TEXT,
    payload_hex TEXT,
    payload_ascii TEXT,
    investigation_summary TEXT,
    threat_assessment TEXT,
    is_encrypted INTEGER DEFAULT 0,
    FOREIGN KEY (packet_id) REFERENCES packets(id)
  );
`);

// Migration: Add traffic_category column if it doesn't exist
try {
  db.prepare("SELECT traffic_category FROM analyses LIMIT 1").get();
} catch (err) {
  console.log(
    "Migrating database: Adding traffic_category column to analyses table..."
  );
  db.exec("ALTER TABLE analyses ADD COLUMN traffic_category TEXT");
}

// Migration: Add organization column to hosts if it doesn't exist
try {
  db.prepare("SELECT organization FROM hosts LIMIT 1").get();
} catch (err) {
  console.log(
    "Migrating database: Adding organization column to hosts table..."
  );
  db.exec("ALTER TABLE hosts ADD COLUMN organization TEXT");
}

// Migration: Add tool usage columns to quarantine if they don't exist
try {
  db.prepare("SELECT tools_used FROM quarantine LIMIT 1").get();
} catch (err) {
  console.log(
    "Migrating database: Adding tool usage columns to quarantine table..."
  );
  db.exec("ALTER TABLE quarantine ADD COLUMN tools_used TEXT");
  db.exec("ALTER TABLE quarantine ADD COLUMN suspicious_patterns TEXT");
  db.exec("ALTER TABLE quarantine ADD COLUMN recommended_actions TEXT");
}

// Migration: Add port columns to quarantine if they don't exist
try {
  db.prepare("SELECT source_port FROM quarantine LIMIT 1").get();
} catch (err) {
  console.log(
    "Migrating database: Adding port columns to quarantine table..."
  );
  db.exec("ALTER TABLE quarantine ADD COLUMN source_port INTEGER");
  db.exec("ALTER TABLE quarantine ADD COLUMN dest_port INTEGER");
}

export default db;
