import { useEffect, useState, useMemo } from "react";
import axios from "axios";
import type { Investigation } from "./types";
import {
  Shield,
  AlertTriangle,
  Search,
  Filter,
  Clock,
  Network,
  Lock,
  Unlock,
  FileText,
  TrendingUp,
  Activity,
  X,
  ChevronDown,
  ChevronUp,
  Copy,
  Trash2,
} from "lucide-react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Separator } from "@/components/ui/separator";
import { ScrollArea } from "@/components/ui/scroll-area";
import { cn } from "@/lib/utils";
// CSS styles are now handled by Tailwind CSS

const API_URL = "http://localhost:3000/api";

interface QuarantineStats {
  total: number;
  by_threat: { threat_assessment: string; count: number }[];
  by_protocol: { protocol: string; count: number }[];
  unencrypted: number;
  recent_24h: number;
}

interface QuarantineProps {
  onBack?: () => void;
}

export default function Quarantine({}: QuarantineProps) {
  const [investigations, setInvestigations] = useState<Investigation[]>([]);
  const [stats, setStats] = useState<QuarantineStats | null>(null);
  const [loading, setLoading] = useState(true);
  const [searchTerm, setSearchTerm] = useState("");
  const [threatFilter, setThreatFilter] = useState<string>("all");
  const [expandedItems, setExpandedItems] = useState<Set<number>>(new Set());

  const fetchData = async () => {
    try {
      const [investigationsRes, statsRes] = await Promise.all([
        axios.get(`${API_URL}/quarantine?limit=200`),
        axios.get(`${API_URL}/quarantine/stats`),
      ]);
      setInvestigations(investigationsRes.data);
      setStats(statsRes.data);
      setLoading(false);
    } catch (err) {
      console.error("Failed to fetch quarantine data", err);
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchData();
    const interval = setInterval(fetchData, 3000);
    return () => clearInterval(interval);
  }, []);

  const filteredInvestigations = useMemo(() => {
    let filtered = investigations;

    // Filter by threat level
    if (threatFilter !== "all") {
      filtered = filtered.filter(
        (inv) => inv.threat_assessment === threatFilter
      );
    }

    // Filter by search term
    if (searchTerm) {
      const term = searchTerm.toLowerCase();
      filtered = filtered.filter(
        (inv) =>
          inv.source_ip.toLowerCase().includes(term) ||
          inv.dest_ip.toLowerCase().includes(term) ||
          (inv.source_host && inv.source_host.toLowerCase().includes(term)) ||
          (inv.dest_host && inv.dest_host.toLowerCase().includes(term)) ||
          inv.protocol.toLowerCase().includes(term) ||
          inv.investigation_summary.toLowerCase().includes(term) ||
          inv.packet_id.toString().includes(term)
      );
    }

    return filtered;
  }, [investigations, threatFilter, searchTerm]);

  const toggleExpand = (id: number) => {
    const newExpanded = new Set(expandedItems);
    if (newExpanded.has(id)) {
      newExpanded.delete(id);
    } else {
      newExpanded.add(id);
    }
    setExpandedItems(newExpanded);
  };

  const copyToClipboard = (text: string) => {
    navigator.clipboard.writeText(text);
  };

  const clearAll = async () => {
    if (!confirm("Tem certeza que deseja limpar toda a quarentena? Esta ação não pode ser desfeita.")) {
      return;
    }
    
    try {
      await axios.delete(`${API_URL}/quarantine`);
      await fetchData();
    } catch (err) {
      console.error("Failed to clear quarantine", err);
      alert("Erro ao limpar a quarentena. Tente novamente.");
    }
  };

  /**
   * Normalize threat assessment to valid values
   * Returns: "Low", "Medium", "High", "Critical", or "Unknown"
   */
  const normalizeThreatAssessment = (threat: string | null | undefined): string => {
    if (!threat || typeof threat !== "string") {
      return "Unknown";
    }
    
    const normalized = threat.trim();
    const lower = normalized.toLowerCase();
    
    // Check exact matches first
    if (normalized === "Critical" || lower === "critical" || lower === "crítico") {
      return "Critical";
    }
    if (normalized === "High" || lower === "high" || lower === "alto") {
      return "High";
    }
    if (normalized === "Medium" || lower === "medium" || lower === "médio" || lower === "medio") {
      return "Medium";
    }
    if (normalized === "Low" || lower === "low" || lower === "baixo") {
      return "Low";
    }
    
    // Try to match partial strings
    if (lower.includes("critical") || lower.includes("crítico")) {
      return "Critical";
    }
    if (lower.includes("high") || lower.includes("alto")) {
      return "High";
    }
    if (lower.includes("medium") || lower.includes("médio") || lower.includes("medio")) {
      return "Medium";
    }
    if (lower.includes("low") || lower.includes("baixo")) {
      return "Low";
    }
    
    return "Unknown";
  };

  const getThreatColor = (threat: string) => {
    const normalized = normalizeThreatAssessment(threat);
    switch (normalized.toLowerCase()) {
      case "critical":
        return "bg-red-500";
      case "high":
        return "bg-orange-500";
      case "medium":
        return "bg-yellow-500";
      case "low":
        return "bg-green-500";
      default:
        return "bg-gray-500";
    }
  };

  const getThreatBgColor = (threat: string) => {
    const normalized = normalizeThreatAssessment(threat);
    switch (normalized.toLowerCase()) {
      case "critical":
        return "bg-red-500/15 border-red-500/30";
      case "high":
        return "bg-orange-500/15 border-orange-500/30";
      case "medium":
        return "bg-yellow-500/15 border-yellow-500/30";
      case "low":
        return "bg-green-500/15 border-green-500/30";
      default:
        return "bg-gray-500/15 border-gray-500/30";
    }
  };

  if (loading) {
    return (
      <div className="bg-background p-8 max-w-7xl mx-auto">
        <div className="flex flex-col items-center justify-center min-h-[60vh] gap-4 text-muted-foreground">
          <Activity className="h-12 w-12 animate-spin" />
          <p>Carregando dados de quarentena...</p>
        </div>
      </div>
    );
  }

  return (
    <div className="bg-background p-8 max-w-7xl mx-auto">
      {/* Header */}
      <div className="mb-8 pb-6 border-b-2 border-border">
        <div className="flex items-center justify-between gap-6 mb-2">
          <div className="flex items-center gap-6">
            <h1 className="flex items-center gap-4 text-3xl font-bold text-foreground">
              <Shield size={32} />
              Centro de Quarentena
            </h1>
          </div>
          {investigations.length > 0 && (
            <Button 
              variant="destructive" 
              onClick={clearAll} 
              className="gap-2"
            >
              <Trash2 size={20} />
              Limpar Tudo
            </Button>
          )}
        </div>
        <p className="text-foreground/75 text-base mt-2">
          Análise detalhada de pacotes suspeitos e investigações de segurança
        </p>
      </div>

      {/* Statistics Cards */}
      {stats && (
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-6 mb-8">
          <Card className="hover:shadow-lg transition-shadow">
            <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
              <CardTitle className="text-sm font-medium uppercase tracking-wider text-foreground/80">
                Total em Quarentena
              </CardTitle>
              <div className="h-12 w-12 rounded-lg bg-red-500/20 flex items-center justify-center text-red-500">
                <AlertTriangle size={24} />
              </div>
            </CardHeader>
            <CardContent>
              <div className="text-3xl font-bold">{stats.total}</div>
            </CardContent>
          </Card>

          <Card className="hover:shadow-lg transition-shadow">
            <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
              <CardTitle className="text-sm font-medium uppercase tracking-wider text-muted-foreground">
                Últimas 24h
              </CardTitle>
              <div className="h-12 w-12 rounded-lg bg-blue-500/20 flex items-center justify-center text-blue-500">
                <Clock size={24} />
              </div>
            </CardHeader>
            <CardContent>
              <div className="text-3xl font-bold">{stats.recent_24h}</div>
            </CardContent>
          </Card>

          <Card className="hover:shadow-lg transition-shadow">
            <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
              <CardTitle className="text-sm font-medium uppercase tracking-wider text-muted-foreground">
                Não Criptografados
              </CardTitle>
              <div className="h-12 w-12 rounded-lg bg-yellow-500/20 flex items-center justify-center text-yellow-500">
                <Unlock size={24} />
              </div>
            </CardHeader>
            <CardContent>
              <div className="text-3xl font-bold">{stats.unencrypted}</div>
            </CardContent>
          </Card>

          <Card className="hover:shadow-lg transition-shadow">
            <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
              <CardTitle className="text-sm font-medium uppercase tracking-wider text-muted-foreground">
                Críticos
              </CardTitle>
              <div className="h-12 w-12 rounded-lg bg-red-500/20 flex items-center justify-center text-red-500">
                <TrendingUp size={24} />
              </div>
            </CardHeader>
            <CardContent>
              <div className="text-3xl font-bold">
                {stats.by_threat.find((t) => t.threat_assessment === "Critical")
                  ?.count || 0}
              </div>
            </CardContent>
          </Card>
        </div>
      )}

      {/* Filters and Search */}
      <div className="flex flex-col sm:flex-row gap-4 mb-6">
        <div className="relative flex-1 min-w-[300px]">
          <Search className="absolute left-3 top-1/2 transform -translate-y-1/2 h-5 w-5 text-foreground/60" />
          <Input
            type="text"
            placeholder="Buscar por IP, hostname, protocolo ou resumo..."
            value={searchTerm}
            onChange={(e: React.ChangeEvent<HTMLInputElement>) =>
              setSearchTerm(e.target.value)
            }
            className="pl-10 pr-10"
          />
          {searchTerm && (
            <Button
              variant="ghost"
              size="icon"
              className="absolute right-1 top-1/2 transform -translate-y-1/2 h-8 w-8"
              onClick={() => setSearchTerm("")}
            >
              <X size={16} />
            </Button>
          )}
        </div>

        <div className="flex items-center gap-2 bg-card border border-border rounded-lg p-2">
          <Filter size={18} className="text-foreground/70 mr-1" />
          <Button
            variant={threatFilter === "all" ? "default" : "ghost"}
            size="sm"
            onClick={() => setThreatFilter("all")}
          >
            Todos
          </Button>
          <Button
            variant={threatFilter === "Critical" ? "default" : "ghost"}
            size="sm"
            onClick={() => setThreatFilter("Critical")}
          >
            Crítico
          </Button>
          <Button
            variant={threatFilter === "High" ? "default" : "ghost"}
            size="sm"
            onClick={() => setThreatFilter("High")}
          >
            Alto
          </Button>
          <Button
            variant={threatFilter === "Medium" ? "default" : "ghost"}
            size="sm"
            onClick={() => setThreatFilter("Medium")}
          >
            Médio
          </Button>
          <Button
            variant={threatFilter === "Low" ? "default" : "ghost"}
            size="sm"
            onClick={() => setThreatFilter("Low")}
          >
            Baixo
          </Button>
        </div>
      </div>

      {/* Results Count */}
      <div className="mb-4 text-sm text-foreground/80">
        <span>
          Mostrando{" "}
          <strong className="text-foreground font-semibold">
            {filteredInvestigations.length}
          </strong>{" "}
          de{" "}
          <strong className="text-foreground font-semibold">{investigations.length}</strong>{" "}
          investigações
        </span>
      </div>

      {/* Investigations List */}
      <div className="flex flex-col gap-5">
        {filteredInvestigations.length === 0 ? (
          <Card className="p-16">
            <div className="flex flex-col items-center justify-center text-center gap-4 text-foreground/70">
              <Shield size={64} className="opacity-50" />
              <h3 className="text-xl font-semibold text-foreground">
                Nenhuma investigação encontrada
              </h3>
              <p>
                {searchTerm || threatFilter !== "all"
                  ? "Tente ajustar os filtros de busca"
                  : "Nenhum pacote em quarentena no momento"}
              </p>
            </div>
          </Card>
        ) : (
          filteredInvestigations.map((inv) => {
            const isExpanded = expandedItems.has(inv.id);
            const toolsUsed = inv.tools_used
              ? (() => {
                  try {
                    return JSON.parse(inv.tools_used);
                  } catch {
                    return null;
                  }
                })()
              : null;
            const patterns = inv.suspicious_patterns
              ? (() => {
                  try {
                    return JSON.parse(inv.suspicious_patterns);
                  } catch {
                    return null;
                  }
                })()
              : null;
            const actions = inv.recommended_actions
              ? (() => {
                  try {
                    return JSON.parse(inv.recommended_actions);
                  } catch {
                    return null;
                  }
                })()
              : null;

            return (
              <Card
                key={inv.id}
                className={cn(
                  "border-l-4 transition-all hover:shadow-lg",
                  getThreatBgColor(inv.threat_assessment)
                )}
                style={{
                  borderLeftColor:
                    (() => {
                      const normalized = normalizeThreatAssessment(inv.threat_assessment).toLowerCase();
                      if (normalized === "critical") return "#ef4444";
                      if (normalized === "high") return "#f59e0b";
                      if (normalized === "medium") return "#f59e0b";
                      if (normalized === "low") return "#10b981";
                      return "#94a3b8";
                    })(),
                }}
              >
                <CardHeader>
                  <div className="flex justify-between items-start">
                    <div className="flex flex-col gap-2 flex-1 min-w-0">
                      <div className="flex items-center gap-2 text-lg font-bold text-foreground">
                        <Network size={18} />
                        <span>Pacote #{inv.packet_id}</span>
                      </div>
                      <div className="flex items-center gap-2 text-sm text-foreground/80">
                        <Clock size={14} />
                        <span>
                          {new Date(inv.timestamp).toLocaleString("pt-BR", {
                            dateStyle: "short",
                            timeStyle: "medium",
                          })}
                        </span>
                      </div>
                    </div>
                    <Button
                      variant="ghost"
                      size="icon"
                      onClick={() => toggleExpand(inv.id)}
                    >
                      {isExpanded ? (
                        <ChevronUp size={20} />
                      ) : (
                        <ChevronDown size={20} />
                      )}
                    </Button>
                  </div>
                </CardHeader>

                <CardContent>
                  <div className="grid grid-cols-1 md:grid-cols-3 gap-5 mb-4">
                    <Card className="bg-gradient-to-br from-black/30 to-black/20 border-border">
                      <CardHeader className="pb-3">
                        <div className="flex items-center gap-2 text-xs uppercase tracking-wider text-foreground/80 font-semibold">
                          <Network size={16} />
                          <span>Origem</span>
                        </div>
                      </CardHeader>
                      <CardContent className="space-y-2">
                        {inv.source_org && (
                          <div className="text-sm font-semibold text-primary">
                            {inv.source_org}
                          </div>
                        )}
                        {inv.source_host &&
                          inv.source_host !== inv.source_ip && (
                            <div className="text-sm font-medium text-foreground">
                              {inv.source_host}
                            </div>
                          )}
                        <div className="flex items-center gap-2 group">
                          <div className="text-xs font-mono text-foreground/90 bg-black/50 px-2 py-1.5 rounded border border-white/10 inline-block">
                            {inv.source_ip}
                            {inv.source_port && `:${inv.source_port}`}
                          </div>
                          <Button
                            variant="ghost"
                            size="icon"
                            className="h-6 w-6 opacity-0 group-hover:opacity-100 transition-opacity"
                            onClick={() => copyToClipboard(inv.source_port ? `${inv.source_ip}:${inv.source_port}` : inv.source_ip)}
                            title="Copiar IP de origem"
                          >
                            <Copy size={12} />
                          </Button>
                        </div>
                        {inv.source_port && (
                          <div className="flex items-center gap-2 mt-1">
                            <Badge className="bg-blue-500/25 text-blue-300 border-blue-500/40 text-[10px] px-2 py-0.5 font-mono">
                              Porta: {inv.source_port}
                            </Badge>
                          </div>
                        )}
                      </CardContent>
                    </Card>

                    <Card className={cn(
                      "bg-gradient-to-br border-2",
                      (() => {
                        const normalized = normalizeThreatAssessment(inv.threat_assessment);
                        return normalized === "Critical" || normalized === "High";
                      })()
                        ? "from-red-500/20 to-red-500/10 border-red-500/40"
                        : "from-black/30 to-black/20 border-border"
                    )}>
                      <CardHeader className="pb-3">
                        <div className="flex items-center justify-between">
                          <div className="flex items-center gap-2 text-xs uppercase tracking-wider text-foreground/90 font-semibold">
                            <Network size={16} />
                            <span>Destino</span>
                            {(() => {
                              const normalized = normalizeThreatAssessment(inv.threat_assessment);
                              return normalized === "Critical" || normalized === "High";
                            })() && (
                              <Badge className="bg-red-500/30 text-red-300 border-red-500/50 text-[10px] px-1.5 py-0">
                                Malicioso
                              </Badge>
                            )}
                          </div>
                        </div>
                      </CardHeader>
                      <CardContent className="space-y-2">
                        {inv.dest_org && (
                          <div className="text-sm font-semibold text-primary">
                            {inv.dest_org}
                          </div>
                        )}
                        {inv.dest_host && inv.dest_host !== inv.dest_ip && (
                          <div className="text-sm font-medium text-foreground">
                            {inv.dest_host}
                          </div>
                        )}
                        <div className="flex items-center gap-2 group">
                          <div className={cn(
                            "text-xs font-mono px-2 py-1.5 rounded border inline-block font-semibold",
                            (() => {
                              const normalized = normalizeThreatAssessment(inv.threat_assessment);
                              return normalized === "Critical" || normalized === "High";
                            })()
                              ? "text-red-200 bg-red-500/30 border-red-500/50"
                              : "text-foreground/90 bg-black/50 border-white/10"
                          )}>
                            {inv.dest_ip}
                            {inv.dest_port && `:${inv.dest_port}`}
                          </div>
                          <Button
                            variant="ghost"
                            size="icon"
                            className="h-6 w-6 opacity-0 group-hover:opacity-100 transition-opacity"
                            onClick={() => copyToClipboard(inv.dest_port ? `${inv.dest_ip}:${inv.dest_port}` : inv.dest_ip)}
                            title="Copiar IP de destino"
                          >
                            <Copy size={12} />
                          </Button>
                        </div>
                        {inv.dest_port && (
                          <div className="flex items-center gap-2 mt-1">
                            <Badge className="bg-blue-500/25 text-blue-300 border-blue-500/40 text-[10px] px-2 py-0.5 font-mono">
                              Porta: {inv.dest_port}
                            </Badge>
                          </div>
                        )}
                      </CardContent>
                    </Card>

                    <Card className="bg-gradient-to-br from-black/30 to-black/20 border-border">
                      <CardHeader className="pb-3">
                        <div className="text-xs uppercase tracking-wider text-foreground/80 font-semibold">
                          Protocolo
                        </div>
                      </CardHeader>
                      <CardContent className="space-y-2">
                        <div className="flex flex-wrap gap-2">
                          <Badge
                            variant="secondary"
                            className="bg-blue-500/25 text-blue-300 border-blue-500/40 font-medium"
                          >
                            {inv.protocol}
                          </Badge>
                          {inv.is_encrypted === 1 ? (
                            <Badge
                              variant="secondary"
                              className="bg-yellow-500/25 text-yellow-300 border-yellow-500/40 font-medium"
                            >
                              <Lock size={12} className="mr-1" />
                              Criptografado
                            </Badge>
                          ) : (
                            <Badge
                              variant="secondary"
                              className="bg-green-500/25 text-green-300 border-green-500/40 font-medium"
                            >
                              <Unlock size={12} className="mr-1" />
                              Não Criptografado
                            </Badge>
                          )}
                        </div>
                      </CardContent>
                    </Card>
                  </div>

                  {isExpanded && (
                    <div className="mt-6 pt-6 border-t border-border space-y-6">
                      <div className="space-y-3">
                        <div className="flex items-center gap-3 text-primary font-semibold">
                          <AlertTriangle size={18} />
                          <h4 className="text-sm uppercase tracking-wider">
                            Nível de Ameaça
                          </h4>
                        </div>
                        <div>
                          <Badge
                            className={cn(
                              "text-white font-bold uppercase tracking-wider",
                              getThreatColor(inv.threat_assessment)
                            )}
                          >
                            {normalizeThreatAssessment(inv.threat_assessment)}
                          </Badge>
                        </div>
                      </div>

                      <Separator />

                      <div className="space-y-3">
                        <div className="flex items-center gap-3 text-primary font-semibold">
                          <FileText size={18} />
                          <h4 className="text-sm uppercase tracking-wider">
                            Resumo da Investigação
                          </h4>
                        </div>
                        <div className="p-4 bg-black/30 rounded-lg border border-border/50">
                          <p className="text-sm leading-relaxed text-foreground/95 whitespace-pre-wrap break-words">
                            {inv.investigation_summary}
                          </p>
                        </div>
                      </div>

                      {toolsUsed && toolsUsed.length > 0 && (
                        <>
                          <Separator />
                          <div className="space-y-3">
                            <div className="flex items-center gap-3 text-primary font-semibold">
                              <Network size={18} />
                              <h4 className="text-sm uppercase tracking-wider">
                                Ferramentas Utilizadas
                              </h4>
                            </div>
                            <div className="flex flex-wrap gap-2">
                              {toolsUsed.map((tool: string, idx: number) => (
                                <Badge
                                  key={idx}
                                  variant="secondary"
                                  className="bg-blue-500/25 text-blue-300 border-blue-500/40 font-medium"
                                >
                                  {tool}
                                </Badge>
                              ))}
                            </div>
                          </div>
                        </>
                      )}

                      {patterns && patterns.length > 0 && (
                        <>
                          <Separator />
                          <div className="space-y-3">
                            <div className="flex items-center gap-3 text-primary font-semibold">
                              <AlertTriangle size={18} />
                              <h4 className="text-sm uppercase tracking-wider">
                                Padrões Suspeitos Detectados
                              </h4>
                            </div>
                            <ul className="list-disc pl-6 space-y-2">
                              {patterns.map((pattern: string, idx: number) => (
                                <li
                                  key={idx}
                                  className="text-sm text-yellow-300 leading-relaxed font-medium"
                                >
                                  {pattern}
                                </li>
                              ))}
                            </ul>
                          </div>
                        </>
                      )}

                      {actions && actions.length > 0 && (
                        <>
                          <Separator />
                          <div className="space-y-3">
                            <div className="flex items-center gap-3 text-primary font-semibold">
                              <TrendingUp size={18} />
                              <h4 className="text-sm uppercase tracking-wider">
                                Ações Recomendadas
                              </h4>
                            </div>
                            <ul className="list-disc pl-6 space-y-2">
                              {actions.map((action: string, idx: number) => (
                                <li
                                  key={idx}
                                  className="text-sm text-green-300 leading-relaxed font-medium"
                                >
                                  {action}
                                </li>
                              ))}
                            </ul>
                          </div>
                        </>
                      )}

                      {inv.payload_hex && (
                        <>
                          <Separator />
                          <div className="space-y-3">
                            <div className="flex items-center justify-between">
                              <div className="flex items-center gap-3 text-primary font-semibold">
                                <FileText size={18} />
                                <h4 className="text-sm uppercase tracking-wider">
                                  Payload (Hex)
                                </h4>
                              </div>
                              <Button
                                variant="ghost"
                                size="icon"
                                onClick={() => copyToClipboard(inv.payload_hex)}
                                title="Copiar"
                              >
                                <Copy size={16} />
                              </Button>
                            </div>
                            <ScrollArea className="h-[400px] w-full rounded-lg border border-border/50 bg-black/50 p-4">
                              <pre className="text-xs font-mono text-green-300 leading-relaxed">
                                {inv.payload_hex.substring(0, 1000)}
                                {inv.payload_hex.length > 1000 && "..."}
                              </pre>
                            </ScrollArea>
                          </div>
                        </>
                      )}

                      {inv.payload_ascii && inv.is_encrypted === 0 && (
                        <>
                          <Separator />
                          <div className="space-y-3">
                            <div className="flex items-center justify-between">
                              <div className="flex items-center gap-3 text-accent font-semibold">
                                <FileText size={18} />
                                <h4 className="text-sm uppercase tracking-wider">
                                  Payload (ASCII)
                                </h4>
                              </div>
                              <Button
                                variant="ghost"
                                size="icon"
                                onClick={() =>
                                  copyToClipboard(inv.payload_ascii)
                                }
                                title="Copiar"
                              >
                                <Copy size={16} />
                              </Button>
                            </div>
                            <ScrollArea className="h-[400px] w-full rounded-lg border border-border/50 bg-black/50 p-4">
                              <pre className="text-xs font-mono text-foreground/95 leading-relaxed">
                                {inv.payload_ascii.substring(0, 1000)}
                                {inv.payload_ascii.length > 1000 && "..."}
                              </pre>
                            </ScrollArea>
                          </div>
                        </>
                      )}
                    </div>
                  )}
                </CardContent>
              </Card>
            );
          })
        )}
      </div>
    </div>
  );
}
