import { LMStudioClient } from "@lmstudio/sdk";
import db from "./db";
import type { InvestigationReport, PacketData } from "./types";
import { getTools } from "./investigator-tools";

const client = new LMStudioClient();

/**
 * Extracts ports from packet JSON layers
 */
const extractPorts = (jsonData: string): { sourcePort: number | null; destPort: number | null } => {
  try {
    const layers = JSON.parse(jsonData);
    let sourcePort: number | null = null;
    let destPort: number | null = null;

    // Extract TCP ports
    if (layers.tcp) {
      if (layers.tcp.tcp_tcp_srcport) {
        sourcePort = parseInt(layers.tcp.tcp_tcp_srcport, 10);
      }
      if (layers.tcp.tcp_tcp_dstport) {
        destPort = parseInt(layers.tcp.tcp_tcp_dstport, 10);
      }
    }
    // Extract UDP ports
    else if (layers.udp) {
      if (layers.udp.udp_udp_srcport) {
        sourcePort = parseInt(layers.udp.udp_udp_srcport, 10);
      }
      if (layers.udp.udp_udp_dstport) {
        destPort = parseInt(layers.udp.udp_udp_dstport, 10);
      }
    }

    return { sourcePort, destPort };
  } catch (err) {
    console.error("Error extracting ports:", err);
    return { sourcePort: null, destPort: null };
  }
};

/**
 * Extracts payload data from packet JSON layers
 */
const extractPayload = (jsonData: string): { hex: string; ascii: string } => {
  try {
    const layers = JSON.parse(jsonData);

    // Try to find payload in various layer formats
    let payloadHex = "";
    let payloadAscii = "";

    // Check for raw data in frame
    if (layers.frame?.frame_frame_data) {
      payloadHex = layers.frame.frame_frame_data;
    }

    // Check for TCP/UDP payload
    if (layers.tcp?.tcp_tcp_payload) {
      payloadHex = layers.tcp.tcp_tcp_payload;
    } else if (layers.udp?.udp_udp_payload) {
      payloadHex = layers.udp.udp_udp_payload;
    }

    // Check for HTTP data
    if (layers.http?.http_http_file_data) {
      payloadHex = layers.http.http_http_file_data;
    }

    // Check for data layer (generic)
    if (layers.data?.data_data_data) {
      payloadHex = layers.data.data_data_data;
    }

    // Convert hex to ASCII (filter printable characters)
    if (payloadHex) {
      payloadAscii = hexToAscii(payloadHex);
    }

    return { hex: payloadHex, ascii: payloadAscii };
  } catch (err) {
    console.error("Error extracting payload:", err);
    return { hex: "", ascii: "" };
  }
};

/**
 * Convert hex string to ASCII (only printable characters)
 */
const hexToAscii = (hex: string): string => {
  // Remove colons and spaces if present
  const cleanHex = hex.replace(/[:\s]/g, "");

  let ascii = "";
  for (let i = 0; i < cleanHex.length; i += 2) {
    const byte = parseInt(cleanHex.substr(i, 2), 16);
    // Only include printable ASCII characters (32-126)
    if (byte >= 32 && byte <= 126) {
      ascii += String.fromCharCode(byte);
    } else {
      ascii += ".";
    }
  }
  return ascii;
};

/**
 * Check if traffic is encrypted based on protocol
 */
const isEncrypted = (protocol: string): boolean => {
  const encryptedProtocols = ["tls", "ssl", "https", "ssh", "sftp"];
  return encryptedProtocols.some((p) => protocol.toLowerCase().includes(p));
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

/**
 * Load or find Security LLM model
 */
const loadSecurityLLM = async () => {
  const loadedModels = await client.llm.listLoaded();
  let model = loadedModels.find((m) => m.identifier === "securityllm");

  if (!model) {
    console.log("Security LLM not loaded. Attempting to load 'securityllm'...");
    try {
      model = await client.llm.load("securityllm", {
        identifier: "securityllm",
      });
    } catch (loadErr) {
      console.error("Failed to load 'securityllm':", loadErr);
      return null;
    }
  }

  return model;
};

/**
 * Load or find Qwen model for tool use
 */
const loadQwenModel = async () => {
  const loadedModels = await client.llm.listLoaded();
  
  // First, try to find qwen3-4b-2507 or similar
  let qwenModel = loadedModels.find(
    (m) => m.trainedForToolUse && 
    (m.identifier.includes("qwen3-4b-2507") || 
     m.identifier.includes("qwen3-4b") ||
     m.identifier.includes("qwen3") ||
     m.identifier.includes("qwen2.5") ||
     m.identifier.includes("qwen"))
  );

  if (!qwenModel) {
    // Try any model with tool use support
    qwenModel = loadedModels.find((m) => m.trainedForToolUse);
  }

  if (!qwenModel) {
    console.log("No tool-use model loaded. Searching for compatible models...");
    
    // Try common model names that support tool use
    const toolUseModelNames = [
      "qwen/qwen3-4b-2507",
      "qwen3-4b-2507",
      "qwen3-4b",
      "qwen3",
      "qwen2.5-7b-instruct",
      "qwen2.5-3b-instruct",
      "qwen2.5",
      "qwen",
      "llama-3.1",
      "llama-3",
      "mistral",
      "mixtral",
      "deepseek",
    ];

    for (const modelName of toolUseModelNames) {
      try {
        const candidate = await client.llm.load(modelName, {
          identifier: modelName,
        });
        if (candidate.trainedForToolUse) {
          qwenModel = candidate;
          console.log(`✅ Loaded tool-use model: ${modelName}`);
          break;
        } else {
          await candidate.unload();
        }
      } catch (e) {
        // Model not found, continue
      }
    }
  }

  return qwenModel;
};

/**
 * Etapa 1: Security LLM - Análise Inicial
 * Decide se precisa investigação profunda e quais tools usar
 */
interface InitialAnalysisResult {
  needs_investigation: boolean;
  tools_to_use: string[];
  initial_assessment: string;
}

const analyzePacketInitial = async (
  packet: PacketData,
  payloadHex: string,
  payloadAscii: string,
  encrypted: boolean
): Promise<InitialAnalysisResult | null> => {
  try {
    console.log("📋 Etapa 1: Security LLM - Análise Inicial");

    const model = await loadSecurityLLM();
    if (!model) {
      console.error("Security LLM not available for initial analysis");
      return null;
    }

    // Determine if source and destination are local or external
    const sourceIsLocal = isLocalIP(packet.source_ip);
    const destIsLocal = isLocalIP(packet.dest_ip);
    const trafficType = sourceIsLocal && destIsLocal 
      ? "Local→Local" 
      : sourceIsLocal && !destIsLocal 
      ? "Local→External" 
      : !sourceIsLocal && destIsLocal 
      ? "External→Local" 
      : "External→External";

    const prompt = `
      You are a Senior Cybersecurity Investigator performing initial packet assessment for a LOCAL NETWORK traffic inspector.
      Your primary goal is to protect the local network from threats.
      
      CONTEXT: This is a LOCAL NETWORK traffic inspector. Your goal is to protect the local network.
      - LOCAL IPs: 192.168.x.x, 10.x.x.x, 172.16-31.x.x, 127.0.0.1, localhost, IPv6 link-local (fe80::)
      - EXTERNAL IPs: All other IPs (public internet addresses)
      
      TRAFFIC CLASSIFICATION:
      - Source IP: ${packet.source_ip} (${sourceIsLocal ? "LOCAL" : "EXTERNAL"})
      - Destination IP: ${packet.dest_ip} (${destIsLocal ? "LOCAL" : "EXTERNAL"})
      - Traffic Type: ${trafficType}
      
      PRIORITY RULES (based on traffic type):
      - External→Local traffic: HIGHEST PRIORITY (possible intrusion attempt - investigate immediately)
      - Local→External traffic: HIGH PRIORITY (data exfiltration risk - investigate destination)
      - Local→Local traffic: MEDIUM PRIORITY (internal threats, unknown hosts, suspicious patterns)
      - External→External traffic: LOW PRIORITY (usually not relevant for local network security)
      
      Analyze the following packet and determine if it requires deep investigation with additional tools.
      
      Packet Details:
      - ID: ${packet.id}
      - Timestamp: ${packet.timestamp}
      - Source: ${packet.source_ip} (${packet.src_host || "unknown"}) [${sourceIsLocal ? "LOCAL" : "EXTERNAL"}]
      - Destination: ${packet.dest_ip} (${packet.dst_host || "unknown"}) [${destIsLocal ? "LOCAL" : "EXTERNAL"}]
      - Protocol: ${packet.protocol}
      - Info: ${packet.info}
      - Encrypted: ${encrypted ? "Yes" : "No"}
      
      ${
        !encrypted && payloadAscii
          ? `Payload (ASCII):\n${payloadAscii.substring(0, 500)}`
          : encrypted
          ? "Payload is encrypted (TLS/SSL)"
          : "No payload data available"
      }
      
      Available investigation tools (ONLY these tools exist and can be used):
      - DNS Tools: lookupDomain, reverseLookup, getAllRecords
      - GeoIP Tools: getGeoIP, getDistanceFromReference
      - Port Tools: getPortInfo, isSuspiciousPort
      - WHOIS Tools: lookupWhois, isNewlyRegistered
      - SSL Tools: checkSSLCertificate, getCertificateRiskLevel
      
      CRITICAL: You MUST only use tool names from the list above. DO NOT invent or create new tool names.
      Valid tool names are EXACTLY: lookupDomain, reverseLookup, getAllRecords, getGeoIP, getDistanceFromReference, getPortInfo, isSuspiciousPort, lookupWhois, isNewlyRegistered, checkSSLCertificate, getCertificateRiskLevel
      
      Respond ONLY with a JSON object:
      {
        "needs_investigation": true/false,
        "tools_to_use": ["tool1", "tool2", ...] (empty array if needs_investigation is false),
        "initial_assessment": "Brief explanation of why investigation is needed or not needed"
      }
      
      IMPORTANT FOR initial_assessment:
      - If needs_investigation is false: Provide a FINAL assessment conclusion (e.g., "The packet appears safe and does not require further investigation")
      - If needs_investigation is true: Explain why investigation is needed, considering the traffic type and priority
      - Use past/present tense, not future tense
      - Describe what was found/observed, not what needs to be done
      - For External→Local: Emphasize the potential intrusion risk
      - For Local→External: Emphasize the destination and data exfiltration risk
      - For Local→Local: Emphasize unknown hosts or suspicious internal patterns
      
      IMPORTANT: The tools_to_use array must contain ONLY valid tool names from the list above. Do not include any tool names that are not in the valid list.
      
      Consider using tools if:
      - External→Local traffic (ALWAYS investigate external source IP)
      - Local→External traffic (investigate external destination IP, SSL certificates, geolocation)
      - Local→Local traffic with unknown hosts or suspicious patterns
      - Unknown or suspicious IPs/domains
      - Unusual ports or protocols
      - Potential security threats
      - Need for geolocation or domain information
      
      Tool selection guidelines:
      - For EXTERNAL IP addresses: ALWAYS use getGeoIP, reverseLookup (critical for security)
      - For LOCAL IP addresses: Use reverseLookup to identify unknown hosts
      - For domains: use lookupDomain, lookupWhois, getAllRecords
      - For ports: use getPortInfo, isSuspiciousPort
      - For HTTPS/TLS: use checkSSLCertificate, getCertificateRiskLevel
    `;

    const response = await model.respond(prompt, {
      structured: { type: "json" },
      temperature: 0.1,
    });

    const content = response.content;
    let analysis: InitialAnalysisResult = {
      needs_investigation: false,
      tools_to_use: [],
      initial_assessment: "Initial analysis failed",
    };

    // Valid tool names for validation
    const validToolNames = new Set([
      "lookupDomain",
      "reverseLookup",
      "getAllRecords",
      "getGeoIP",
      "getDistanceFromReference",
      "getPortInfo",
      "isSuspiciousPort",
      "lookupWhois",
      "isNewlyRegistered",
      "checkSSLCertificate",
      "getCertificateRiskLevel",
    ]);

    try {
      const jsonStr = content.replace(/```json\n?|\n?```/g, "").trim();
      const parsed = JSON.parse(jsonStr);

      if (typeof parsed.needs_investigation === "boolean") {
        // Validate and filter tools_to_use to only include valid tool names
        let validatedTools: string[] = [];
        if (Array.isArray(parsed.tools_to_use)) {
          validatedTools = parsed.tools_to_use.filter(
            (tool: string) =>
              typeof tool === "string" && validToolNames.has(tool)
          );
          
          // Log warning if invalid tools were suggested
          const invalidTools = parsed.tools_to_use.filter(
            (tool: string) =>
              typeof tool === "string" && !validToolNames.has(tool)
          );
          
          if (invalidTools.length > 0) {
            console.warn(
              `   ⚠️  LLM sugeriu ferramentas inválidas: ${invalidTools.join(", ")}. Removendo da lista.`
            );
          }
        }
        
        analysis = {
          needs_investigation: parsed.needs_investigation,
          tools_to_use: validatedTools, // Use only validated tools
          initial_assessment: parsed.initial_assessment || "No assessment provided",
        };
      }
    } catch (e) {
      console.error("Failed to parse initial analysis response:", content);
      analysis.initial_assessment =
        "Failed to parse LLM response: " + content.substring(0, 100);
    }

    if (analysis.needs_investigation) {
      console.log(`   ✓ Investigação necessária - Tools recomendadas: ${analysis.tools_to_use.length > 0 ? analysis.tools_to_use.join(", ") : "nenhuma"}`);
      console.log(`   📝 Avaliação: ${analysis.initial_assessment.substring(0, 100)}${analysis.initial_assessment.length > 100 ? "..." : ""}`);
    } else {
      console.log(`   ✓ Investigação não necessária - Packet parece seguro`);
    }

    return analysis;
  } catch (err) {
    console.error("Error in initial analysis:", err);
    return null;
  }
};

/**
 * Etapa 2: Qwen - Execução de Tools
 * Executa as tools recomendadas pelo Security LLM e retorna os resultados formatados
 * O Qwen apenas executa as tools, não faz análise
 */
interface ToolResult {
  toolName: string;
  result: any;
}

const collectToolData = async (
  packet: PacketData,
  payloadHex: string,
  payloadAscii: string,
  encrypted: boolean,
  toolsToUse: string[]
): Promise<ToolResult[]> => {
  try {
    console.log("🔧 Etapa 2: Qwen - Executando Tools");

    if (toolsToUse.length === 0) {
      console.log("   No tools to execute");
      return [];
    }

    const model = await loadQwenModel();
    if (!model) {
      console.warn("⚠️  Tool-use model not available. Skipping tool collection.");
      return [];
    }

    if (!model.trainedForToolUse) {
      console.warn("⚠️  Model does not support tool use. Skipping tool collection.");
      return [];
    }

    console.log(`   🤖 Modelo: ${model.identifier}`);

    // Get all available tools
    const allTools = getTools();
    
    // Filter tools based on toolsToUse list
    const availableToolNames = allTools.map((t) => t.name);
    const toolsToExecute = allTools.filter((t) =>
      toolsToUse.includes(t.name)
    );

    if (toolsToExecute.length > 0) {
      console.log(`   🔧 Executando ${toolsToExecute.length} tool(s): ${toolsToExecute.map((t) => t.name).join(", ")}`);
    } else {
      console.warn(`   ⚠️  Nenhuma tool disponível das solicitadas: ${toolsToUse.join(", ")}`);
      console.warn(`   ⚠️  Tools disponíveis: ${availableToolNames.join(", ")}`);
    }

    if (toolsToExecute.length === 0) {
      console.warn(
        `⚠️  None of the requested tools (${toolsToUse.join(", ")}) are available. Available tools: ${availableToolNames.join(", ")}`
      );
      return [];
    }

    // Determine if source and destination are local or external
    const sourceIsLocal = isLocalIP(packet.source_ip);
    const destIsLocal = isLocalIP(packet.dest_ip);
    const trafficType = sourceIsLocal && destIsLocal 
      ? "Local→Local" 
      : sourceIsLocal && !destIsLocal 
      ? "Local→External" 
      : !sourceIsLocal && destIsLocal 
      ? "External→Local" 
      : "External→External";

    // Build prompt for tool execution
    const toolPrompt = `
      You are a tool execution assistant. Your task is to execute the specified tools with the correct parameters from the packet data below.
      
      Packet Details:
      - Source IP: ${packet.source_ip}
      - Destination IP: ${packet.dest_ip}
      - Protocol: ${packet.protocol}
      - Info: ${packet.info}
      
      You MUST execute the following tools with appropriate parameters based on the packet data:
      ${toolsToUse.map((t) => `- ${t}`).join("\n")}
      
      For each tool:
      - Use the correct parameters (IP addresses, ports, domains, etc.) from the packet details above
      - Execute ALL tools listed - do not skip any
      - Return the results from each tool call
      
      Do not provide analysis or summaries - just execute the tools and return their results.
    `;

    // Collect tool results
    const toolResults: ToolResult[] = [];
    const toolResultsMap: Record<string, any> = {};
    // Map toolCallId to tool name
    const toolCallIdMap: Record<string, string> = {};

    try {
      const result = await model.act(toolPrompt, toolsToExecute, {
        onMessage: (message) => {
          const role = message.getRole();
          const messageAny = message as any;
          
          // Track assistant tool calls to map toolCallId to tool name
          if (role === "assistant") {
            try {
              const data = messageAny.data;
              if (data) {
                // Method 1: Check data.content array
                if (data.content && Array.isArray(data.content)) {
                  for (const item of data.content) {
                    if (item.type === "toolCall" && item.name && item.toolCallId) {
                      toolCallIdMap[item.toolCallId] = item.name;
                    } else if (item.toolCallId && item.name) {
                      toolCallIdMap[item.toolCallId] = item.name;
                    }
                  }
                }
                
                // Method 2: Check for toolCalls property
                if (data.toolCalls && Array.isArray(data.toolCalls)) {
                  for (const tc of data.toolCalls) {
                    if (tc.id && tc.name) {
                      toolCallIdMap[tc.id] = tc.name;
                    } else if (tc.toolCallId && tc.name) {
                      toolCallIdMap[tc.toolCallId] = tc.name;
                    }
                  }
                }
              }
              
              // Method 3: Check direct properties
              if (messageAny.toolCalls && Array.isArray(messageAny.toolCalls)) {
                for (const tc of messageAny.toolCalls) {
                  if (tc.id && tc.name) {
                    toolCallIdMap[tc.id] = tc.name;
                  }
                }
              }
            } catch (e) {
              // Silently handle errors
            }
          }
          
          // Check for tool role - tools return results
          if (role === "tool") {
            try {
              // The structure is: messageAny.data.content = [{type: "toolCallResult", toolCallId: "...", content: "..."}]
              const data = messageAny.data;
              
              if (data && data.content && Array.isArray(data.content)) {
                for (const item of data.content) {
                  if (item.type === "toolCallResult" && item.toolCallId) {
                    const toolCallId = item.toolCallId;
                    const toolName = toolCallIdMap[toolCallId] || "unknown";
                    
                    // Parse the content (it's a JSON string)
                    let toolResult: any;
                    try {
                      toolResult = JSON.parse(item.content);
                    } catch {
                      toolResult = item.content;
                    }
                    
                    if (toolName !== "unknown" && !toolResultsMap[toolName]) {
                      toolResults.push({
                        toolName,
                        result: toolResult,
                      });
                      toolResultsMap[toolName] = toolResult;
                      // Log a summary of the result
                      const resultSummary = typeof toolResult === "object" 
                        ? Object.keys(toolResult).slice(0, 3).join(", ")
                        : String(toolResult).substring(0, 50);
                      console.log(`   ✓ ${toolName}: ${resultSummary}${Object.keys(toolResult).length > 3 ? "..." : ""}`);
                    } else if (toolName === "unknown") {
                      // Fallback: Try to infer tool name from result
                      let inferredName: string | null = null;
                      
                      if (typeof toolResult === "object" && toolResult !== null) {
                        if ("ip" in toolResult || "country" in toolResult) {
                          inferredName = "getGeoIP";
                        } else if ("hostname" in toolResult || "hostnames" in toolResult) {
                          inferredName = "reverseLookup";
                        } else if ("domain" in toolResult || "records" in toolResult) {
                          inferredName = "lookupDomain";
                        } else if ("port" in toolResult || "service" in toolResult) {
                          inferredName = "getPortInfo";
                        } else if ("registrar" in toolResult || "creationDate" in toolResult) {
                          inferredName = "lookupWhois";
                        } else if ("subject" in toolResult || "issuer" in toolResult) {
                          inferredName = "checkSSLCertificate";
                        }
                      }
                      
                      if (inferredName && !toolResultsMap[inferredName]) {
                        toolResults.push({
                          toolName: inferredName,
                          result: toolResult,
                        });
                        toolResultsMap[inferredName] = toolResult;
                        const resultSummary = typeof toolResult === "object" 
                          ? Object.keys(toolResult).slice(0, 3).join(", ")
                          : String(toolResult).substring(0, 50);
                        console.log(`   ✓ ${inferredName} (inferido): ${resultSummary}${Object.keys(toolResult).length > 3 ? "..." : ""}`);
                      }
                    }
                  }
                }
              } else {
                // Fallback: try to get tool name and result directly
                let toolName: string | null = null;
                let toolResult: any = null;
                
                if (messageAny.toolName) {
                  toolName = messageAny.toolName;
                } else if (messageAny.name) {
                  toolName = messageAny.name;
                }
                
                try {
                  toolResult = message.getText();
                } catch {
                  toolResult = messageAny.content || messageAny.result || messageAny.data || messageAny;
                }
                
                if (toolName && toolName !== "unknown" && !toolResultsMap[toolName]) {
                  toolResults.push({
                    toolName,
                    result: toolResult,
                  });
                  toolResultsMap[toolName] = toolResult;
                  const resultSummary = typeof toolResult === "object" 
                    ? Object.keys(toolResult).slice(0, 3).join(", ")
                    : String(toolResult).substring(0, 50);
                  console.log(`   ✓ ${toolName}: ${resultSummary}${Object.keys(toolResult).length > 3 ? "..." : ""}`);
                }
              }
            } catch (e) {
              // Silently handle errors
            }
          }
        },
      });
    } catch (actErr) {
      console.error(`   ❌ Erro durante execução das tools: ${actErr}`);
      // Return partial results if any
    }

    return toolResults;
  } catch (err) {
    console.error("Error in tool collection:", err);
    return [];
  }
};

/**
 * Etapa 3: Security LLM - Análise Final
 * Recebe todos os dados e gera análise final completa
 */
interface FinalAnalysisResult {
  investigation_summary: string;
  threat_assessment: string;
  suspicious_patterns?: string[];
  recommended_actions?: string[];
  tools_used?: string[];
}

const analyzePacketFinal = async (
  packet: PacketData,
  payloadHex: string,
  payloadAscii: string,
  encrypted: boolean,
  initialAnalysis: InitialAnalysisResult,
  toolResults: ToolResult[]
): Promise<FinalAnalysisResult | null> => {
  try {
    console.log("📊 Etapa 3: Security LLM - Análise Final");

    const model = await loadSecurityLLM();
    if (!model) {
      console.error("Security LLM not available for final analysis");
      return null;
    }

    // Get list of actually executed tools
    const actuallyExecutedTools = toolResults.map((tr) => tr.toolName);
    
    // Format tool results for the prompt with better readability
    const toolResultsText =
      toolResults.length > 0
        ? toolResults
            .map((tr) => {
              const result = tr.result;
              let formatted = `\n- ${tr.toolName}:\n`;
              
              // Format based on tool type for better readability
              if (tr.toolName === "getGeoIP" && result && typeof result === "object") {
                const geo = result as any;
                formatted += `  IP: ${geo.ip || "N/A"}\n`;
                if (geo.country) formatted += `  Country: ${geo.country}\n`;
                if (geo.region) formatted += `  Region: ${geo.region}\n`;
                if (geo.city) formatted += `  City: ${geo.city}\n`;
                if (geo.latitude && geo.longitude) formatted += `  Coordinates: ${geo.latitude}, ${geo.longitude}\n`;
                if (geo.organization) formatted += `  Organization: ${geo.organization}\n`;
                if (geo.timezone) formatted += `  Timezone: ${geo.timezone}\n`;
                formatted += `  Success: ${geo.success || false}\n`;
              } else if (tr.toolName === "checkSSLCertificate" && result && typeof result === "object") {
                const ssl = result as any;
                formatted += `  Host: ${ssl.host || "N/A"}\n`;
                formatted += `  Port: ${ssl.port || "N/A"}\n`;
                formatted += `  Valid: ${ssl.valid || false}\n`;
                if (ssl.issuer) {
                  formatted += `  Issuer: ${ssl.issuer.organization || ssl.issuer.commonName || "N/A"}\n`;
                  if (ssl.issuer.commonName) formatted += `  Issuer CN: ${ssl.issuer.commonName}\n`;
                }
                if (ssl.subject) {
                  formatted += `  Subject: ${ssl.subject.commonName || ssl.subject.organization || "N/A"}\n`;
                }
                if (ssl.validFrom) formatted += `  Valid From: ${ssl.validFrom}\n`;
                if (ssl.validTo) formatted += `  Valid To: ${ssl.validTo}\n`;
                if (ssl.daysRemaining !== undefined) formatted += `  Days Remaining: ${ssl.daysRemaining}\n`;
                if (ssl.protocol) formatted += `  Protocol: ${ssl.protocol}\n`;
                if (ssl.cipher) formatted += `  Cipher: ${ssl.cipher}\n`;
                if (ssl.error) formatted += `  Error: ${ssl.error}\n`;
              } else if (tr.toolName === "reverseLookup" && result && typeof result === "object") {
                const dns = result as any;
                formatted += `  IP: ${dns.ip || "N/A"}\n`;
                if (dns.hostname) formatted += `  Hostname: ${dns.hostname}\n`;
                if (dns.hostnames && Array.isArray(dns.hostnames)) {
                  formatted += `  Hostnames: ${dns.hostnames.join(", ")}\n`;
                }
                formatted += `  Success: ${dns.success || false}\n`;
                if (dns.error) formatted += `  Error: ${dns.error}\n`;
              } else if (tr.toolName === "lookupDomain" && result && typeof result === "object") {
                const dns = result as any;
                formatted += `  Domain: ${dns.domain || "N/A"}\n`;
                if (dns.addresses && Array.isArray(dns.addresses)) {
                  formatted += `  IP Addresses: ${dns.addresses.join(", ")}\n`;
                }
                formatted += `  Success: ${dns.success || false}\n`;
                if (dns.error) formatted += `  Error: ${dns.error}\n`;
              } else if (tr.toolName === "lookupWhois" && result && typeof result === "object") {
                const whois = result as any;
                formatted += `  Domain: ${whois.domain || "N/A"}\n`;
                if (whois.registrar) formatted += `  Registrar: ${whois.registrar}\n`;
                if (whois.creationDate) formatted += `  Creation Date: ${whois.creationDate}\n`;
                if (whois.expirationDate) formatted += `  Expiration Date: ${whois.expirationDate}\n`;
                if (whois.updatedDate) formatted += `  Updated Date: ${whois.updatedDate}\n`;
                if (whois.nameServers && Array.isArray(whois.nameServers)) {
                  formatted += `  Name Servers: ${whois.nameServers.join(", ")}\n`;
                }
                formatted += `  Success: ${whois.success || false}\n`;
                if (whois.error) formatted += `  Error: ${whois.error}\n`;
              } else if (tr.toolName === "getPortInfo" && result && typeof result === "object") {
                const port = result as any;
                formatted += `  Port: ${port.port || "N/A"}\n`;
                if (port.service) formatted += `  Service: ${port.service}\n`;
                if (port.protocol) formatted += `  Protocol: ${port.protocol}\n`;
                if (port.description) formatted += `  Description: ${port.description}\n`;
                if (port.riskLevel) formatted += `  Risk Level: ${port.riskLevel}\n`;
              } else {
                // Fallback to JSON for other tools
                formatted += JSON.stringify(result, null, 2);
              }
              return formatted;
            })
            .join("\n")
        : "No tools were executed.";

    // Determine if source and destination are local or external
    const sourceIsLocal = isLocalIP(packet.source_ip);
    const destIsLocal = isLocalIP(packet.dest_ip);
    const trafficType = sourceIsLocal && destIsLocal 
      ? "Local→Local" 
      : sourceIsLocal && !destIsLocal 
      ? "Local→External" 
      : !sourceIsLocal && destIsLocal 
      ? "External→Local" 
      : "External→External";

    const prompt = `
      You are a Senior Cybersecurity Investigator performing final deep packet inspection analysis for a LOCAL NETWORK traffic inspector.
      Your primary goal is to protect the local network from threats.
      
      CONTEXT: This is a LOCAL NETWORK traffic inspector. Your goal is to protect the local network.
      - LOCAL IPs: 192.168.x.x, 10.x.x.x, 172.16-31.x.x, 127.0.0.1, localhost, IPv6 link-local (fe80::)
      - EXTERNAL IPs: All other IPs (public internet addresses)
      
      TRAFFIC CLASSIFICATION:
      - Source IP: ${packet.source_ip} (${sourceIsLocal ? "LOCAL" : "EXTERNAL"})
      - Destination IP: ${packet.dest_ip} (${destIsLocal ? "LOCAL" : "EXTERNAL"})
      - Traffic Type: ${trafficType}
      
      You have received:
      1. Initial assessment from first analysis
      2. Results from investigation tools
      3. Complete packet data
      
      Initial Assessment:
      ${initialAnalysis.initial_assessment}
      
      Packet Details:
      - ID: ${packet.id}
      - Timestamp: ${packet.timestamp}
      - Source: ${packet.source_ip} (${packet.src_host || "unknown"}) [${sourceIsLocal ? "LOCAL" : "EXTERNAL"}]
      - Destination: ${packet.dest_ip} (${packet.dst_host || "unknown"}) [${destIsLocal ? "LOCAL" : "EXTERNAL"}]
      - Protocol: ${packet.protocol}
      - Info: ${packet.info}
      - Encrypted: ${encrypted ? "Yes" : "No"}
      
      ${
        !encrypted && payloadAscii
          ? `Payload (ASCII):\n${payloadAscii.substring(0, 1000)}`
          : encrypted
          ? "Payload is encrypted (TLS/SSL)"
          : "No payload data available"
      }
      
      Tool Results (ALREADY EXECUTED - these are the actual results):
      ${toolResultsText}
      
      CRITICAL: The following tools were ALREADY EXECUTED and their results are shown above:
      ${actuallyExecutedTools.length > 0 ? actuallyExecutedTools.map(t => `- ${t}`).join("\n") : "- No tools were executed"}
      
      IMPORTANT: This is the FINAL analysis. The investigation is COMPLETE. All tools have been executed and their results are available above.
      
      Based on ALL the information above (initial assessment, tool results, and packet data), provide a comprehensive FINAL security analysis.
      
      PRIORITIZATION RULES for investigation_summary:
      - Start with the MOST SECURITY-RELEVANT finding, NOT necessarily the source IP
      - External→Local traffic: Start with EXTERNAL source details (HIGH RISK - possible intrusion attempt)
      - Local→External traffic: Start with EXTERNAL destination details (data exfiltration risk)
      - Local→Local traffic: Start with unknown hosts, suspicious patterns, or port information
      - Balance both source and destination information equally when both are relevant
      - If both are relevant, mention both in a balanced way, prioritizing by security risk
      - DO NOT always start with source IP - prioritize by security relevance
      
      The investigation_summary must:
      - Describe the ACTUAL FINDINGS from the investigation
      - Include SPECIFIC DETAILS from the tool results shown above:
        * If getGeoIP was used: Include the country, city, region, and organization (e.g., "IP located in [Country], [City] with organization '[Org]'")
        * If checkSSLCertificate was used: Include certificate validity, issuer, expiration date, and days remaining (e.g., "SSL certificate issued by [Issuer], valid until [Date], [X] days remaining")
        * If reverseLookup was used: Include the hostnames found (e.g., "IP resolves to hostname [hostname]")
        * If lookupDomain was used: Include the resolved IP addresses (e.g., "Domain resolves to [IPs]")
        * If lookupWhois was used: Include registrar, creation date, and domain age (e.g., "Domain registered with [Registrar] on [Date]")
        * If getPortInfo was used: Include service name, protocol, and risk level (e.g., "Port [X] runs [Service] with [Risk] risk level")
        * If isSuspiciousPort was used: Include whether the port is suspicious (e.g., "Port [X] is flagged as suspicious")
      - Include actual values and data from the tool results, not generic descriptions
      - Explain what was discovered about the packet based on the tool results
      - Provide conclusions about the security implications for the LOCAL NETWORK
      - DO NOT say "requires further scrutiny" or "we can gather" - the investigation is DONE
      - DO NOT use future tense - use past tense (e.g., "The investigation revealed..." not "The investigation will reveal...")
      - Focus on what WAS FOUND, not what needs to be done
      - Be specific and include actual data points from the tool results
      
      Examples of good investigation_summary (prioritized by security relevance):
      IMPORTANT: Use the ACTUAL IPs from the packet data above, not fictional examples.
      
      Example 1 (External→Local - HIGH RISK):
      "The investigation revealed an external connection attempt from IP [ACTUAL_EXTERNAL_IP] located in [Country], [City], with organization '[Organization]'. 
      The connection targets local host [ACTUAL_LOCAL_IP] on port [PORT] ([SERVICE]), which is flagged as suspicious for external access. 
      Reverse DNS lookup identified the hostname '[hostname]'. This represents a HIGH RISK intrusion attempt on the local network."
      
      Example 2 (Local→External - data exfiltration risk):
      "The investigation revealed a local host [ACTUAL_LOCAL_IP] connecting to external destination [ACTUAL_EXTERNAL_IP] located in [Country], [City]. 
      The SSL certificate for the destination host is valid, issued by '[Issuer]', and expires in [X] days. 
      Reverse DNS lookup identified the hostname '[hostname]'. The connection uses port [PORT] ([PROTOCOL]). 
      This external connection from a local host warrants attention for potential data exfiltration."
      
      Example 3 (Local→Local - internal threat):
      "The investigation revealed internal communication between local host [ACTUAL_LOCAL_IP_1] ([hostname or 'unknown hostname']) and [ACTUAL_LOCAL_IP_2] ([hostname]). 
      The connection uses port [PORT] ([SERVICE]), which is flagged as suspicious for internal traffic. 
      Reverse DNS lookup [failed to identify/successfully identified] the source hostname, indicating [an unknown device/a known device] on the local network."
      
      CRITICAL: Always use the ACTUAL IP addresses, hostnames, ports, and data from the packet details and tool results shown above. Never invent or use placeholder IPs like 192.168.1.100 if that IP is not in the actual packet data.
      
      Respond ONLY with a JSON object:
      {
        "investigation_summary": "Complete analysis with specific details from tool results. Use ONLY the ACTUAL IP addresses, hostnames, ports, and data from the packet details and tool results shown above. Include actual values like country, city, certificate issuer, hostnames, IPs, dates, etc. NEVER invent or use fictional IP addresses that are not in the actual packet data.",
        "threat_assessment": "Low|Medium|High|Critical",
        "suspicious_patterns": ["pattern1", "pattern2"],
        "recommended_actions": ["action1", "action2"],
        "tools_used": ${actuallyExecutedTools.length > 0 ? JSON.stringify(actuallyExecutedTools) : "[]"}
      }
      
      CRITICAL RULES FOR threat_assessment:
      - You MUST use EXACTLY one of these values: "Low", "Medium", "High", or "Critical"
      - DO NOT use any other text, descriptions, or variations
      - DO NOT use lowercase, mixed case, or any other format
      - The value must be EXACTLY: Low, Medium, High, or Critical (case-sensitive)
      - If unsure, use "Medium" as default
      
      IMPORTANT RULES FOR tools_used:
      - You MUST use EXACTLY the list of tools shown above that were actually executed
      - DO NOT invent, add, or remove any tool names
      - DO NOT use tool names that were not in the "ACTUALLY EXECUTED" list above
      - If no tools were executed, use an empty array: []
      - The tools_used array must match EXACTLY the tools listed in the "ACTUALLY EXECUTED" section
      - Valid tool names are: lookupDomain, reverseLookup, getAllRecords, getGeoIP, getDistanceFromReference, getPortInfo, isSuspiciousPort, lookupWhois, isNewlyRegistered, checkSSLCertificate, getCertificateRiskLevel
    `;

    const response = await model.respond(prompt, {
      structured: { type: "json" },
      temperature: 0.1,
    });

    const content = response.content;
    
    // Valid tool names (for validation)
    const validToolNames = new Set([
      "lookupDomain",
      "reverseLookup",
      "getAllRecords",
      "getGeoIP",
      "getDistanceFromReference",
      "getPortInfo",
      "isSuspiciousPort",
      "lookupWhois",
      "isNewlyRegistered",
      "checkSSLCertificate",
      "getCertificateRiskLevel",
    ]);
    
    // Valid threat assessment levels
    const validThreatLevels = new Set(["Low", "Medium", "High", "Critical"]);
    
    /**
     * Normalize and validate threat assessment
     * Returns a valid threat level or "Unknown" if invalid
     */
    const normalizeThreatAssessment = (threat: any): string => {
      if (!threat || typeof threat !== "string") {
        return "Unknown";
      }
      
      // Normalize: trim, capitalize first letter
      const normalized = threat.trim();
      const capitalized = normalized.charAt(0).toUpperCase() + normalized.slice(1).toLowerCase();
      
      // Check if it's a valid level
      if (validThreatLevels.has(capitalized)) {
        return capitalized;
      }
      
      // Try to match common variations
      const lower = normalized.toLowerCase();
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
      
      // If no match, return Unknown
      return "Unknown";
    };
    
    let analysis: FinalAnalysisResult = {
      investigation_summary: "Final analysis completed",
      threat_assessment: "Unknown",
      suspicious_patterns: [],
      recommended_actions: [],
      tools_used: actuallyExecutedTools, // Always use actually executed tools as default
    };

    try {
      const jsonStr = content.replace(/```json\n?|\n?```/g, "").trim();
      const parsed = JSON.parse(jsonStr);

      if (parsed.investigation_summary && parsed.threat_assessment) {
        // Validate and filter tools_used from LLM response
        let validatedToolsUsed: string[] = actuallyExecutedTools; // Default to actually executed tools
        
        if (Array.isArray(parsed.tools_used)) {
          // Filter to only include tools that were actually executed AND are valid tool names
          validatedToolsUsed = parsed.tools_used.filter(
            (tool: string) =>
              typeof tool === "string" &&
              validToolNames.has(tool) &&
              actuallyExecutedTools.includes(tool)
          );
          
          // If LLM returned invalid tools, log a warning and use actually executed tools
          const invalidTools = parsed.tools_used.filter(
            (tool: string) =>
              typeof tool === "string" &&
              (!validToolNames.has(tool) || !actuallyExecutedTools.includes(tool))
          );
          
          if (invalidTools.length > 0) {
            console.warn(
              `   ⚠️  LLM retornou ferramentas inválidas/não executadas: ${invalidTools.join(", ")}. Usando apenas ferramentas realmente executadas.`
            );
          }
          
          // If no valid tools after filtering, use actually executed tools
          if (validatedToolsUsed.length === 0 && actuallyExecutedTools.length > 0) {
            validatedToolsUsed = actuallyExecutedTools;
          }
        }
        
        // Validate and normalize threat_assessment
        const validatedThreatAssessment = normalizeThreatAssessment(parsed.threat_assessment);
        
        if (validatedThreatAssessment === "Unknown" && parsed.threat_assessment) {
          console.warn(
            `   ⚠️  LLM retornou nível de ameaça inválido: "${parsed.threat_assessment}". Usando "Unknown".`
          );
        }
        
        analysis = {
          investigation_summary: parsed.investigation_summary,
          threat_assessment: validatedThreatAssessment, // Use validated threat assessment
          suspicious_patterns: Array.isArray(parsed.suspicious_patterns)
            ? parsed.suspicious_patterns
            : [],
          recommended_actions: Array.isArray(parsed.recommended_actions)
            ? parsed.recommended_actions
            : [],
          tools_used: validatedToolsUsed, // Use validated tools
        };
      } else {
        analysis.investigation_summary = content.substring(0, 1000);
      }
    } catch (e) {
      console.error("Failed to parse final analysis response:", content);
      analysis.investigation_summary = content.substring(0, 1000);
      // Keep actuallyExecutedTools as tools_used on error
    }

    console.log(`   ✅ Análise finalizada - Threat Level: ${analysis.threat_assessment}`);
    if (analysis.tools_used && analysis.tools_used.length > 0) {
      console.log(`   🔧 Tools utilizadas: ${analysis.tools_used.join(", ")}`);
    }

    return analysis;
  } catch (err) {
    console.error("Error in final analysis:", err);
    return null;
  }
};

/**
 * Investigate a specific packet with deep inspection
 * Uses 3-stage approach:
 * 1. Security LLM decides if investigation is needed and which tools to use
 * 2. Qwen executes the tools and returns formatted results (no analysis)
 * 3. Security LLM performs final analysis with all collected data
 */
export const investigatePacket = async (
  packetId: number
): Promise<InvestigationReport | null> => {
  try {
    console.log(`\n🔍 Investigando packet ${packetId}...`);

    // Fetch packet details with hostnames
    const packet = db
      .prepare(
        `
        SELECT p.*, 
               h_src.hostname as src_host, 
               h_dst.hostname as dst_host
        FROM packets p
        LEFT JOIN hosts h_src ON p.source_ip = h_src.ip
        LEFT JOIN hosts h_dst ON p.dest_ip = h_dst.ip
        WHERE p.id = ?
      `
      )
      .get(packetId) as PacketData | undefined;

    if (!packet) {
      console.error(`Packet ${packetId} not found`);
      return null;
    }

    // Extract payload
    const { hex: payloadHex, ascii: payloadAscii } = extractPayload(
      packet.json_data
    );

    // Extract ports
    const { sourcePort, destPort } = extractPorts(packet.json_data);

    // Check if encrypted
    const encrypted = isEncrypted(packet.protocol);

    // ============================================
    // ETAPA 1: Security LLM - Análise Inicial
    // ============================================
    const initialAnalysis = await analyzePacketInitial(
      packet,
      payloadHex,
      payloadAscii,
      encrypted
    );

    if (!initialAnalysis) {
      console.error("Failed to perform initial analysis");
      return null;
    }

    let finalAnalysis: FinalAnalysisResult | null = null;
    let toolResults: ToolResult[] = [];

    // ============================================
    // ETAPA 2: Qwen - Execução de Tools
    // ============================================
    if (initialAnalysis.needs_investigation) {
      toolResults = await collectToolData(
        packet,
        payloadHex,
        payloadAscii,
        encrypted,
        initialAnalysis.tools_to_use
      );

      // ============================================
      // ETAPA 3: Security LLM - Análise Final
      // ============================================
      finalAnalysis = await analyzePacketFinal(
        packet,
        payloadHex,
        payloadAscii,
        encrypted,
        initialAnalysis,
        toolResults
      );
    } else {
      // Se não precisa investigação, usar a avaliação inicial como resumo final
      // O prompt inicial já foi ajustado para gerar uma conclusão final quando não precisa investigação
      finalAnalysis = {
        investigation_summary: initialAnalysis.initial_assessment,
        threat_assessment: "Low",
        suspicious_patterns: [],
        recommended_actions: [],
        tools_used: [],
      };
    }

    if (!finalAnalysis) {
      console.error("Failed to perform final analysis");
      return null;
    }

    // Create investigation report
    const report: InvestigationReport = {
      packetId: packet.id,
      timestamp: new Date().toISOString(),
      sourceIp: packet.source_ip,
      sourceHost: packet.src_host || null,
      destIp: packet.dest_ip,
      destHost: packet.dst_host || null,
      protocol: packet.protocol,
      payloadHex: payloadHex.substring(0, 10000), // Limit to 10KB
      payloadAscii: payloadAscii.substring(0, 10000),
      investigationSummary: finalAnalysis.investigation_summary,
      threatAssessment: finalAnalysis.threat_assessment,
      isEncrypted: encrypted,
    };

    // Save to quarantine table
    db.prepare(
      `
      INSERT INTO quarantine (
        packet_id, timestamp, source_ip, source_host, source_port, dest_ip, dest_host, dest_port,
        protocol, payload_hex, payload_ascii, investigation_summary,
        threat_assessment, is_encrypted, tools_used, suspicious_patterns, recommended_actions
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `
    ).run(
      report.packetId,
      report.timestamp,
      report.sourceIp,
      report.sourceHost,
      sourcePort,
      report.destIp,
      report.destHost,
      destPort,
      report.protocol,
      report.payloadHex,
      report.payloadAscii,
      report.investigationSummary,
      report.threatAssessment,
      report.isEncrypted ? 1 : 0,
      finalAnalysis.tools_used ? JSON.stringify(finalAnalysis.tools_used) : null,
      finalAnalysis.suspicious_patterns
        ? JSON.stringify(finalAnalysis.suspicious_patterns)
        : null,
      finalAnalysis.recommended_actions
        ? JSON.stringify(finalAnalysis.recommended_actions)
        : null
    );

    console.log(
      `✅ Investigação completa - Packet ${packetId} | Threat: ${report.threatAssessment}`
    );

    return report;
  } catch (err) {
    console.error(`Error investigating packet ${packetId}:`, err);
    return null;
  }
};
