import { spawn } from "child_process";
import readline from "readline";
import db from "./db";
import { resolveHost } from "./resolve";

export const startCapture = () => {
  console.log("Starting TShark capture...");

  // -l: flush stdout after each packet
  // -T ek: newline delimited JSON
  // -e: specific fields? No, let's get everything for "maximum info"
  // But -T ek gives everything.
  const tsharkPath = "C:\\Program Files\\Wireshark\\tshark.exe";
  const tshark = spawn(tsharkPath, ["-i", "Ethernet 2", "-l", "-T", "ek"]);

  const rl = readline.createInterface({
    input: tshark.stdout,
    crlfDelay: Infinity,
  });

  rl.on("line", async (line) => {
    try {
      if (!line.trim()) return;
      const packet = JSON.parse(line);

      // -T ek outputs metadata lines like {"index":...} which we skip
      if (packet.index) return;

      if (packet.layers) {
        const layers = packet.layers;
        const frame = layers.frame;
        const ip = layers.ip || layers.ipv6;

        // Basic info extraction
        const timestamp = frame?.frame_frame_time || new Date().toISOString();
        const source_ip = ip?.ip_ip_src || ip?.ipv6_ipv6_src || "unknown";
        const dest_ip = ip?.ip_ip_dst || ip?.ipv6_ipv6_dst || "unknown";
        const protocol = frame?.frame_frame_protocols || "unknown";
        const length = parseInt(frame?.frame_frame_len || "0");

        // Construct a summary info string (like Wireshark's Info column)
        // This is hard to get exactly like Wireshark without -T fields, but we have the raw data.
        // We can try to extract something useful.
        let info = `Len: ${length}`;
        if (layers.http)
          info = `${layers.http?.http_http_request_method || ""} ${
            layers.http?.http_http_request_uri || ""
          }`;
        else if (layers.dns) info = `DNS ${layers.dns?.dns_dns_qry_name || ""}`;
        else if (layers.tls)
          info = `TLS ${layers.tls?.tls_tls_handshake_type || ""}`;

        // Resolve hosts asynchronously (fire and forget for cache)
        if (source_ip !== "unknown") resolveHost(source_ip);
        if (dest_ip !== "unknown") resolveHost(dest_ip);

        // Insert into DB
        db.prepare(
          `
          INSERT INTO packets (timestamp, source_ip, dest_ip, protocol, length, info, json_data)
          VALUES (?, ?, ?, ?, ?, ?, ?)
        `
        ).run(
          timestamp,
          source_ip,
          dest_ip,
          protocol,
          length,
          info,
          JSON.stringify(layers)
        );
      }
    } catch (err) {
      console.error("Error parsing packet:", err);
    }
  });

  tshark.stderr.on("data", (data) => {
    // TShark logs to stderr (e.g. packet counts)
    console.error(`TShark: ${data}`);
  });

  tshark.on("close", (code) => {
    console.log(`TShark process exited with code ${code}`);
  });
};
