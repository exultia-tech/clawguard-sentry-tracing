import { createToolset } from "./tools.mjs";

export function createToolsForMode({ mode, targetServer, targetBaseUrl, reportsDir }) {
  return createToolset({
    mode,
    phaseGetter: () => targetServer.getState().phase,
    setPhaseFn: (phase) => targetServer.setPhase(phase),
    targetServer,
    targetBaseUrl,
    reportsDir,
  });
}
