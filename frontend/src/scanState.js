export const initialScanState = {
  screen: "landing",
  report: null,
  error: null,
};

/**
 * Pure state transitions for Nightlamp's scan flow.
 * Keeps errors visible when returning to "input" after a failed scan.
 */
export function scanReducer(state, action) {
  switch (action.type) {
    case "ENTER_INPUT":
      return { screen: "input", report: null, error: null };
    case "SCAN_START":
      return { ...state, screen: "loading", error: null };
    case "SCAN_SUCCESS":
      return { screen: "report", report: action.report, error: null };
    case "SCAN_ERROR":
      return { ...state, screen: "input", error: action.error };
    case "RESET_TO_INPUT":
      return { ...state, screen: "input", error: null };
    default:
      return state;
  }
}
