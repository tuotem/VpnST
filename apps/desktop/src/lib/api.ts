import { invoke } from "@tauri-apps/api/core";

export type VpnState =
  | "disconnected" | "connecting" | "connected" | "reconnecting" | "disconnecting" | "error";
export type HelperState = "ready" | "missing" | "needs_approval" | "unreachable";

export interface Profile { id: string; name: string; servers: string[]; favorite: boolean }
export interface Notice { line: number; directive: string; reason: string }
export interface AppError { code: string; detail: string }
export interface Challenge { text: string; echo: boolean }
export interface Prompt {
  id: number;
  retry: boolean;
  kind:
    | { type: "login"; challenge: Challenge | null }
    | { type: "code"; challenge: Challenge }
    | { type: "key_passphrase" };
}
export interface LogLine { seq: number; unix_time: number; text: string }
export interface Status {
  state: VpnState;
  profile_id: string | null;
  vpn_ip: string | null;
  vpn_ip6: string | null;
  server: string | null;
  connected_secs: number | null;
  bytes_in: number;
  bytes_out: number;
  rate_in: number;
  rate_out: number;
  prompt: Prompt | null;
  error: AppError | null;
  warning: string | null;
  log: LogLine[];
}
export interface Update { helper: HelperState; status: Status }
export interface Answer { username: string; password: string; code: string }
export type ImportResult =
  | { type: "imported"; profile: Profile; notices: Notice[] }
  | { type: "needs_approval"; path: string; files: string[] };

export const api = {
  listProfiles: () => invoke<Profile[]>("list_profiles"),
  pickProfile: () => invoke<string | null>("pick_profile"),
  importProfile: (path: string, approved: string[] = []) =>
    invoke<ImportResult>("import_profile", { path, approved }),
  rename: (id: string, name: string) => invoke<void>("rename_profile", { id, name }),
  setFavorite: (id: string, favorite: boolean) => invoke<void>("set_favorite", { id, favorite }),
  remove: (id: string) => invoke<void>("delete_profile", { id }),
  connect: (id: string) => invoke<void>("connect", { id }),
  disconnect: () => invoke<void>("disconnect"),
  respond: (promptId: number, answer: Answer) => invoke<void>("respond", { promptId, answer }),
  refresh: () => invoke<Update | null>("refresh"),
  installHelper: () => invoke<void>("install_helper"),
  openHelperSettings: () => invoke<void>("open_helper_settings"),
};

export function asError(e: unknown): AppError {
  if (typeof e === "object" && e !== null && "code" in e && "detail" in e) return e as AppError;
  return { code: "internal", detail: String(e) };
}
