import { useEffect, useState } from "react";
import axios from "axios";
import type { Packet, Analysis, Stats, Investigation } from "./types";
import { Activity, Shield, Network, AlertTriangle, LayoutDashboard, Menu, Package } from "lucide-react";
import Quarantine from "./Quarantine";
import Batches from "./Batches";
import "./index.css";

const API_URL = "http://localhost:3000/api";

function App() {
  const [view, setView] = useState<"dashboard" | "quarantine" | "batches">("dashboard");
  const [sidebarOpen, setSidebarOpen] = useState(true);
  const [packets, setPackets] = useState<Packet[]>([]);
  const [analyses, setAnalyses] = useState<Analysis[]>([]);
  const [stats, setStats] = useState<Stats | null>(null);
  const [investigations, setInvestigations] = useState<Investigation[]>([]);

  const fetchData = async () => {
    try {
      const [packetsRes, analysesRes, statsRes, investigationsRes] =
        await Promise.all([
          axios.get(`${API_URL}/traffic?limit=100`),
          axios.get(`${API_URL}/analyses?limit=20`),
          axios.get(`${API_URL}/stats`),
          axios.get(`${API_URL}/quarantine?limit=20`),
        ]);
      setPackets(packetsRes.data);
      setAnalyses(analysesRes.data);
      setStats(statsRes.data);
      setInvestigations(investigationsRes.data);
    } catch (err) {
      console.error("Failed to fetch data", err);
    }
  };

  useEffect(() => {
    if (view === "dashboard") {
      fetchData();
      const interval = setInterval(fetchData, 2000);
      return () => clearInterval(interval);
    }
  }, [view]);

  const navigationItems = [
    {
      id: "dashboard" as const,
      label: "Dashboard",
      icon: LayoutDashboard,
      description: "Visão geral do tráfego",
    },
    {
      id: "batches" as const,
      label: "Batches",
      icon: Package,
      description: "Batches processadas e em processamento",
    },
    {
      id: "quarantine" as const,
      label: "Quarentena",
      icon: Shield,
      description: "Investigações em quarentena",
      badge: investigations.length > 0 ? investigations.length : undefined,
    },
  ];

  return (
    <div className="app-layout">
      {/* Sidebar */}
      <aside className={`sidebar ${sidebarOpen ? "open" : "closed"}`}>
        <div className="sidebar-header">
          <div className="sidebar-logo">
            <Network size={24} />
            {sidebarOpen && <span>Traffic Inspector</span>}
          </div>
          <button
            className="sidebar-toggle"
            onClick={() => setSidebarOpen(!sidebarOpen)}
            aria-label="Toggle sidebar"
          >
            <Menu size={20} />
          </button>
        </div>
        <nav className="sidebar-nav">
          {navigationItems.map((item) => {
            const Icon = item.icon;
            return (
              <button
                key={item.id}
                className={`nav-item ${view === item.id ? "active" : ""}`}
                onClick={() => setView(item.id)}
                title={sidebarOpen ? undefined : item.label}
              >
                <Icon size={20} />
                {sidebarOpen && (
                  <>
                    <span className="nav-label">{item.label}</span>
                    {item.badge !== undefined && (
                      <span className="nav-badge">{item.badge}</span>
                    )}
                  </>
                )}
              </button>
            );
          })}
        </nav>
      </aside>

      {/* Main Content */}
      <main className={`main-content ${sidebarOpen ? "with-sidebar" : ""}`}>
        {view === "quarantine" ? (
          <Quarantine onBack={() => setView("dashboard")} />
        ) : view === "batches" ? (
          <Batches onBack={() => setView("dashboard")} />
        ) : (
          <div className="dashboard">
            <div className="header">
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
          <div>
            <h1>Local Traffic Inspector</h1>
            <p>Real-time Network Analysis with Local LLM</p>
          </div>
        </div>
      </div>

      <div className="stats-grid">
        <div className="card">
          <h3>
            <Activity size={16} /> Total Packets
          </h3>
          <div className="value">{stats?.total_packets || 0}</div>
        </div>
        <div className="card">
          <h3>
            <Shield size={16} /> Avg Threat Level
          </h3>
          <div
            className="value"
            style={{
              color:
                (stats?.avg_threat_level || 0) > 5
                  ? "var(--danger)"
                  : "var(--success)",
            }}
          >
            {stats?.avg_threat_level.toFixed(1) || 0}/10
          </div>
        </div>
        <div className="card">
          <h3>
            <Network size={16} /> Top Protocol
          </h3>
          <div className="value">{stats?.protocols[0]?.protocol || "-"}</div>
        </div>
      </div>

      <div className="traffic-section">
        <div className="card table-container">
          <h3>Live Traffic Feed</h3>
          <table>
            <thead>
              <tr>
                <th>Time</th>
                <th>Source</th>
                <th>Destination</th>
                <th>Protocol</th>
                <th>Info</th>
              </tr>
            </thead>
            <tbody>
              {packets.map((p) => (
                <tr key={p.id}>
                  <td>{new Date(p.timestamp).toLocaleTimeString()}</td>
                  <td title={p.source_ip}>
                    <div>{p.src_host}</div>
                    {p.src_org && (
                      <div style={{ fontSize: "0.85em", color: "#888" }}>
                        {p.src_org}
                      </div>
                    )}
                  </td>
                  <td title={p.dest_ip}>
                    <div>{p.dst_host}</div>
                    {p.dst_org && (
                      <div style={{ fontSize: "0.85em", color: "#888" }}>
                        {p.dst_org}
                      </div>
                    )}
                  </td>
                  <td>
                    <span className="badge low">{p.protocol}</span>
                  </td>
                  <td>{p.info}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        <div className="card analysis-feed">
          <h3>LLM Analysis Log</h3>
          {analyses.map((a) => (
            <div
              key={a.id}
              className={`analysis-item ${
                a.threat_level > 7
                  ? "critical"
                  : a.threat_level > 4
                  ? "suspicious"
                  : ""
              }`}
            >
              <div className="analysis-time">
                {new Date(a.timestamp).toLocaleTimeString()}
              </div>
              <div style={{ fontWeight: "bold", marginBottom: "0.5rem" }}>
                Threat Level: {a.threat_level}/10
              </div>
              {a.traffic_category && (
                <div
                  style={{
                    fontSize: "0.9rem",
                    marginBottom: "0.5rem",
                    color: "#888",
                  }}
                >
                  Category: {a.traffic_category}
                </div>
              )}
              <div>{a.summary}</div>
            </div>
          ))}
        </div>
      </div>

      {investigations.length > 0 && (
        <div className="card investigation-section">
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "1rem" }}>
            <h3>
              <AlertTriangle
                size={18}
                style={{ marginRight: "0.5rem", verticalAlign: "middle" }}
              />
              Quarantine - Deep Packet Investigations
            </h3>
            <button
              onClick={() => setView("quarantine")}
              style={{
                padding: "0.5rem 1rem",
                background: "transparent",
                border: "1px solid var(--accent)",
                borderRadius: "0.375rem",
                color: "var(--accent)",
                cursor: "pointer",
                fontSize: "0.875rem",
                fontWeight: "500",
                transition: "all 0.2s",
              }}
              onMouseEnter={(e) => {
                e.currentTarget.style.background = "rgba(59, 130, 246, 0.1)";
              }}
              onMouseLeave={(e) => {
                e.currentTarget.style.background = "transparent";
              }}
            >
              Ver Todos →
            </button>
          </div>
          <div className="investigations-container">
            {investigations.slice(0, 3).map((inv) => (
              <div
                key={inv.id}
                className={`investigation-item ${
                  inv.threat_assessment === "Critical"
                    ? "critical"
                    : inv.threat_assessment === "High"
                    ? "high"
                    : inv.threat_assessment === "Medium"
                    ? "medium"
                    : "low"
                }`}
              >
                <div className="investigation-header">
                  <div>
                    <strong>Packet #{inv.packet_id}</strong>
                    <span className="investigation-time">
                      {new Date(inv.timestamp).toLocaleString()}
                    </span>
                  </div>
                  <span
                    className={`threat-badge ${inv.threat_assessment.toLowerCase()}`}
                  >
                    {inv.threat_assessment}
                  </span>
                </div>

                <div className="investigation-details">
                  <div className="detail-row">
                    <span className="label">Source:</span>
                    <span>
                      {inv.source_host || inv.source_ip} ({inv.source_ip})
                    </span>
                  </div>
                  <div className="detail-row">
                    <span className="label">Destination:</span>
                    <span>
                      {inv.dest_host || inv.dest_ip} ({inv.dest_ip})
                    </span>
                  </div>
                  <div className="detail-row">
                    <span className="label">Protocol:</span>
                    <span className="badge low">{inv.protocol}</span>
                    {inv.is_encrypted === 1 && (
                      <span
                        className="badge"
                        style={{ marginLeft: "0.5rem", background: "#444" }}
                      >
                        🔒 Encrypted
                      </span>
                    )}
                  </div>
                </div>

                <details className="investigation-summary">
                  <summary>Investigation Summary:</summary>
                  <p>{inv.investigation_summary}</p>
                </details>
              </div>
            ))}
          </div>
        </div>
      )}
          </div>
        )}
      </main>
    </div>
  );
}

export default App;
