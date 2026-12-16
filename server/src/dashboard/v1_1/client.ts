import { script as hermesMemoryEvidence } from "./client/hermes-memory-evidence.js";
import { castleWallLocalPlatformSubject } from "../../castle-wall/provision-state.js";
import { script as section3 } from "./client/agent-initials.js";
import { script as section7 } from "./client/agent-proof.js";
import { script as overviewRoster } from "./client/overview-roster.js";
import { script as section9 } from "./client/approval-decision-label.js";
import { script as section0 } from "./client/bootstrap.js";
import { script as section14 } from "./client/connect-stream.js";
import { LOCAL_CASTLE_WALL_SUBJECT_PLACEHOLDER } from "./client/contracts.js";
import { script as section15 } from "./client/event-bindings.js";
import { script as section2 } from "./client/inbox-actions.js";
import { script as section5 } from "./client/normalize-inbox-prefs.js";
import { script as section11 } from "./client/panel-reads.js";
import { script as section13 } from "./client/perform-inbox-action.js";
import { script as section12 } from "./client/posture-layer-lines.js";
import { script as section1 } from "./client/read-response.js";
import { script as section8 } from "./client/render-posture-agent-rows.js";
import { script as section4 } from "./client/render-privacy-page.js";
import { script as section10 } from "./client/render-server-fleet-roster.js";
import { script as section6 } from "./client/set-evidence-filter.js";
export { DASHBOARD_CLIENT_MODE_NOT_SERVED_ERROR, DASHBOARD_CLIENT_MODE_NOT_SERVED_MESSAGE, DASHBOARD_CLIENT_MODE_NOT_SERVED_MODE, DASHBOARD_CLIENT_MODE_NOT_SERVED_STATUS } from "./client/contracts.js";

/** Preserve declaration order and formatting for browser execution and script consumers. */
export function getClientScript(platform: NodeJS.Platform = process.platform): string {
  return [
    section0,
    section1,
    section2,
    section3,
    section4,
    section5,
    hermesMemoryEvidence,
    section6,
    section7,
    overviewRoster,
    section8,
    section9,
    section10,
    section11,
    section12,
    section13,
    section14,
    section15,
  ].join("\n").replaceAll(LOCAL_CASTLE_WALL_SUBJECT_PLACEHOLDER, castleWallLocalPlatformSubject(platform));
}
