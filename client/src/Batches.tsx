import { useEffect, useState } from "react";
import axios from "axios";
import type { Batch, BatchDetail, BatchStats } from "./types";
import {
  Package,
  Clock,
  CheckCircle,
  AlertTriangle,
  ChevronRight,
  Loader2,
  Activity,
  TrendingUp,
} from "lucide-react";
import "./index.css";

const API_URL = "http://localhost:3000/api";

interface BatchesProps {
  onBack?: () => void;
}

export default function Batches({}: BatchesProps) {
  const [batches, setBatches] = useState<Batch[]>([]);
  const [processingBatches, setProcessingBatches] = useState<any[]>([]);
  const [stats, setStats] = useState<BatchStats | null>(null);
  const [selectedBatch, setSelectedBatch] = useState<BatchDetail | null>(null);
  const [loading, setLoading] = useState(true);

  const fetchData = async () => {
    try {
      const [batchesRes, processingRes, statsRes] = await Promise.all([
        axios.get(`${API_URL}/batches?limit=100`),
        axios.get(`${API_URL}/batches/processing`),
        axios.get(`${API_URL}/batches/stats`),
      ]);
      setBatches(batchesRes.data);
      setProcessingBatches(processingRes.data);
      setStats(statsRes.data);
      setLoading(false);
    } catch (err) {
      console.error("Failed to fetch batches data", err);
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchData();
    const interval = setInterval(fetchData, 3000);
    return () => clearInterval(interval);
  }, []);

  const fetchBatchDetails = async (batchId: string) => {
    try {
      const res = await axios.get(`${API_URL}/batches/${batchId}`);
      setSelectedBatch(res.data);
    } catch (err) {
      console.error("Failed to fetch batch details", err);
      alert("Erro ao carregar detalhes da batch");
    }
  };

  const getThreatColor = (threatLevel: number) => {
    if (threatLevel >= 7) return "var(--danger)";
    if (threatLevel >= 4) return "var(--warning)";
    return "var(--success)";
  };

  const getThreatLabel = (threatLevel: number) => {
    if (threatLevel >= 7) return "Crítico";
    if (threatLevel >= 4) return "Médio";
    return "Baixo";
  };

  if (loading) {
    return (
      <div className="bg-background p-8 max-w-7xl mx-auto">
        <div className="flex flex-col items-center justify-center min-h-[60vh] gap-4 text-muted-foreground">
          <Activity className="h-12 w-12 animate-spin" />
          <p>Carregando batches...</p>
        </div>
      </div>
    );
  }

  return (
    <div className="bg-background p-8 max-w-7xl mx-auto">
      {/* Header */}
      <div className="mb-8 pb-6 border-b-2 border-border">
        <div className="flex items-center justify-between gap-6 mb-4">
          <div className="flex items-center gap-4">
            <Package size={32} />
            <h1 className="text-3xl font-bold text-foreground">
              Gerenciamento de Batches
            </h1>
          </div>
        </div>

        {/* Stats */}
        {stats && (
          <div className="grid grid-cols-1 md:grid-cols-4 gap-4 mt-6">
            <div className="card">
              <h3 className="text-sm text-muted-foreground uppercase">
                Total de Batches
              </h3>
              <div className="text-2xl font-bold mt-2">{stats.total_batches}</div>
            </div>
            <div className="card">
              <h3 className="text-sm text-muted-foreground uppercase">
                Threat Médio
              </h3>
              <div
                className="text-2xl font-bold mt-2"
                style={{ color: getThreatColor(stats.avg_threat_level) }}
              >
                {stats.avg_threat_level.toFixed(1)}/10
              </div>
            </div>
            <div className="card">
              <h3 className="text-sm text-muted-foreground uppercase">
                Última Hora
              </h3>
              <div className="text-2xl font-bold mt-2">{stats.recent_1h}</div>
            </div>
            <div className="card">
              <h3 className="text-sm text-muted-foreground uppercase">
                Em Processamento
              </h3>
              <div className="text-2xl font-bold mt-2">
                {processingBatches.length}
              </div>
            </div>
          </div>
        )}
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Processing Batches */}
        <div className="lg:col-span-1">
          <div className="card">
            <div className="flex items-center gap-2 mb-4">
              <Loader2 size={20} className="animate-spin text-accent-color" />
              <h2 className="text-xl font-bold">Em Processamento</h2>
            </div>
            {processingBatches.length === 0 ? (
              <div className="text-center py-8 text-muted-foreground">
                <Clock size={48} className="mx-auto mb-4 opacity-50" />
                <p>Nenhuma batch em processamento</p>
              </div>
            ) : (
              <div className="space-y-3">
                {processingBatches.map((batch) => {
                  const elapsed = Math.floor(
                    (Date.now() - batch.start_time) / 1000
                  );
                  return (
                    <div
                      key={batch.batch_id}
                      className="p-4 bg-accent/10 border border-accent/30 rounded-lg"
                    >
                      <div className="flex items-center justify-between mb-2">
                        <span className="text-sm font-mono text-muted-foreground">
                          {batch.batch_id.slice(-8)}
                        </span>
                        <span className="text-xs text-muted-foreground">
                          {elapsed}s
                        </span>
                      </div>
                      <div className="text-sm">
                        <div className="flex items-center gap-2">
                          <Package size={14} />
                          <span>{batch.packet_count} pacotes</span>
                        </div>
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        </div>

        {/* Processed Batches */}
        <div className="lg:col-span-2">
          <div className="card">
            <div className="flex items-center gap-2 mb-4">
              <CheckCircle size={20} className="text-success" />
              <h2 className="text-xl font-bold">Batches Processadas</h2>
            </div>
            {batches.length === 0 ? (
              <div className="text-center py-8 text-muted-foreground">
                <Package size={48} className="mx-auto mb-4 opacity-50" />
                <p>Nenhuma batch processada ainda</p>
              </div>
            ) : (
              <div className="space-y-3 max-h-[600px] overflow-y-auto">
                {batches.map((batch) => (
                  <div
                    key={batch.batch_id}
                    className="p-4 bg-card-bg border border-border rounded-lg hover:border-accent-color transition-colors cursor-pointer"
                    onClick={() => fetchBatchDetails(batch.batch_id)}
                  >
                    <div className="flex items-start justify-between mb-3">
                      <div className="flex-1">
                        <div className="flex items-center gap-2 mb-2">
                          <span className="text-sm font-mono text-muted-foreground">
                            Batch {batch.batch_id.slice(-8)}
                          </span>
                          <span className="text-xs text-muted-foreground">
                            {new Date(batch.timestamp).toLocaleString()}
                          </span>
                        </div>
                        {batch.traffic_category && (
                          <div className="text-xs text-muted-foreground mb-2">
                            Categoria: {batch.traffic_category}
                          </div>
                        )}
                      </div>
                      <ChevronRight size={20} className="text-muted-foreground" />
                    </div>
                    <div className="flex items-center gap-4">
                      <div className="flex items-center gap-2">
                        <div
                          className="w-3 h-3 rounded-full"
                          style={{ backgroundColor: getThreatColor(batch.threat_level) }}
                        />
                        <span className="text-sm font-semibold">
                          Threat: {batch.threat_level}/10 ({getThreatLabel(batch.threat_level)})
                        </span>
                      </div>
                      <div className="text-sm text-muted-foreground">
                        {batch.packet_count} pacotes
                      </div>
                      {batch.suspicious_count > 0 && (
                        <div className="flex items-center gap-1 text-sm text-danger">
                          <AlertTriangle size={14} />
                          <span>{batch.suspicious_count} suspeitos</span>
                        </div>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      </div>

      {/* Batch Details Modal */}
      {selectedBatch && (
        <div
          className="fixed inset-0 bg-black/50 flex items-center justify-center z-50 p-4"
          onClick={() => setSelectedBatch(null)}
        >
          <div
            className="bg-card-bg border border-border rounded-lg max-w-4xl w-full max-h-[90vh] overflow-y-auto"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="p-6 border-b border-border">
              <div className="flex items-center justify-between mb-4">
                <h2 className="text-2xl font-bold">
                  Detalhes da Batch {selectedBatch.batch_id.slice(-8)}
                </h2>
                <button
                  onClick={() => setSelectedBatch(null)}
                  className="text-muted-foreground hover:text-foreground"
                >
                  ✕
                </button>
              </div>
              <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
                <div>
                  <div className="text-xs text-muted-foreground uppercase mb-1">
                    Threat Level
                  </div>
                  <div
                    className="text-lg font-bold"
                    style={{ color: getThreatColor(selectedBatch.threat_level) }}
                  >
                    {selectedBatch.threat_level}/10
                  </div>
                </div>
                <div>
                  <div className="text-xs text-muted-foreground uppercase mb-1">
                    Pacotes
                  </div>
                  <div className="text-lg font-bold">
                    {selectedBatch.packet_count}
                  </div>
                </div>
                <div>
                  <div className="text-xs text-muted-foreground uppercase mb-1">
                    Suspeitos
                  </div>
                  <div className="text-lg font-bold text-danger">
                    {selectedBatch.suspicious_packet_ids.length}
                  </div>
                </div>
                <div>
                  <div className="text-xs text-muted-foreground uppercase mb-1">
                    Data
                  </div>
                  <div className="text-sm">
                    {new Date(selectedBatch.timestamp).toLocaleString()}
                  </div>
                </div>
              </div>
              {selectedBatch.traffic_category && (
                <div className="mt-4">
                  <div className="text-xs text-muted-foreground uppercase mb-1">
                    Categoria
                  </div>
                  <div className="text-sm">{selectedBatch.traffic_category}</div>
                </div>
              )}
            </div>

            <div className="p-6">
              <h3 className="text-lg font-bold mb-4">Resumo da Análise</h3>
              <div className="p-4 bg-accent/10 rounded-lg mb-6">
                <p className="text-sm whitespace-pre-wrap">
                  {selectedBatch.summary}
                </p>
              </div>

              <h3 className="text-lg font-bold mb-4">Pacotes na Batch</h3>
              <div className="overflow-x-auto">
                <table className="w-full">
                  <thead>
                    <tr>
                      <th className="text-left p-2 text-xs text-muted-foreground">
                        ID
                      </th>
                      <th className="text-left p-2 text-xs text-muted-foreground">
                        Origem
                      </th>
                      <th className="text-left p-2 text-xs text-muted-foreground">
                        Destino
                      </th>
                      <th className="text-left p-2 text-xs text-muted-foreground">
                        Protocolo
                      </th>
                      <th className="text-left p-2 text-xs text-muted-foreground">
                        Info
                      </th>
                    </tr>
                  </thead>
                  <tbody>
                    {selectedBatch.packets.map((packet) => {
                      const isSuspicious = selectedBatch.suspicious_packet_ids.includes(
                        packet.id
                      );
                      return (
                        <tr
                          key={packet.id}
                          className={`border-t border-border ${
                            isSuspicious ? "bg-danger/10" : ""
                          }`}
                        >
                          <td className="p-2 text-sm">
                            {isSuspicious && (
                              <AlertTriangle
                                size={14}
                                className="inline mr-1 text-danger"
                              />
                            )}
                            {packet.id}
                          </td>
                          <td className="p-2 text-sm">
                            <div>{packet.src_host}</div>
                            {packet.src_org && (
                              <div className="text-xs text-muted-foreground">
                                {packet.src_org}
                              </div>
                            )}
                          </td>
                          <td className="p-2 text-sm">
                            <div>{packet.dst_host}</div>
                            {packet.dst_org && (
                              <div className="text-xs text-muted-foreground">
                                {packet.dst_org}
                              </div>
                            )}
                          </td>
                          <td className="p-2">
                            <span className="badge low">{packet.protocol}</span>
                          </td>
                          <td className="p-2 text-sm text-muted-foreground">
                            {packet.info}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

