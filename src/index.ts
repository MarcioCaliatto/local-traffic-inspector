import { startCapture } from "./capture";
import { startAnalysisLoop } from "./analyze";
import { startServer } from "./server";

const PORT = 3000;

const main = async () => {
  console.log("Initializing Local Traffic Inspector...");

  // Start API Server
  startServer(PORT);

  // Start Traffic Capture
  startCapture();

  // Start LLM Analysis Loop
  startAnalysisLoop();
};

main().catch(console.error);
