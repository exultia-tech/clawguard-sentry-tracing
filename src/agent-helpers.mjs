import { createToolset } from "./tools.mjs";

export function createToolsForMode({ mode, provider = "gemini", targetServer, targetBaseUrl, reportsDir }) {
  return createToolset({
    mode,
    provider,
    phaseGetter: () => targetServer.getState().phase,
    setPhaseFn: (phase) => targetServer.setPhase(phase),
    targetServer,
    targetBaseUrl,
    reportsDir,
  });
}
