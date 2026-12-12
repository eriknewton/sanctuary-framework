/** Operator decision tokens shared by audit events and IPC messages. */
export type DecisionValue =
  | "allow_once"
  | "allow_always"
  | "deny_once"
  | "deny_always"
  | "timeout_default_deny";
