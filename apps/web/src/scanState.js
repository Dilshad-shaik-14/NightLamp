export const initialScanState = {
  screen: "landing",
  stageMessage: "QUEUING DIAGNOSTIC SCAN...",
  report: null,
  error: null,
};

/**
 * Pure state transitions for Nightlamp v2 scan flow.
 * Preserves errors when returning to "input" and updates live stage messages from SSE.
 */
export function scanReducer(state, action) {
  switch (action.type) {
    case "ENTER_INPUT":
      return {
        screen: "input",
        stageMessage: "QUEUING DIAGNOSTIC SCAN...",
        report: null,
        error: null,
      };
    case "SCAN_START":
      return {
        ...state,
        screen: "loading",
        stageMessage: "QUEUING DIAGNOSTIC SCAN...",
        error: null,
      };
    case "SCAN_PROGRESS":
      return {
        ...state,
        stageMessage: action.message || state.stageMessage,
      };
    case "SCAN_SUCCESS":
      return {
        screen: "report",
        stageMessage: "SCAN COMPLETED.",
        report: action.report,
        error: null,
      };
    case "SCAN_ERROR":
      return {
        ...state,
        screen: "input",
        error: action.error,
      };
    case "RESET_TO_INPUT":
      return {
        ...state,
        screen: "input",
        error: null,
      };
    default:
      return state;
  }
}
