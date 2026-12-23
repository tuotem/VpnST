import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import type { Status, Update } from "./lib/api";

const calls: [string, unknown][] = [];
let replies: Record<string, unknown> = {};
let push: (u: Update) => void = () => {};
let drop: (e: unknown) => void = () => {};

vi.mock("@tauri-apps/api/core", () => ({
  invoke: async (cmd: string, args: unknown) => {
    calls.push([cmd, args]);
    const r = replies[cmd];
    if (r instanceof Error) throw JSON.parse(r.message);
    return r ?? null;
  },
}));
vi.mock("@tauri-apps/api/event", () => ({
  listen: async (_: string, f: (e: { payload: Update }) => void) => {
    push = (payload) => f({ payload });
    return () => {};
  },
}));
vi.mock("@tauri-apps/api/webview", () => ({
  getCurrentWebview: () => ({ onDragDropEvent: async (f: (e: unknown) => void) => ((drop = f), () => {}) }),
}));

import { App } from "./App";
import { bytes, duration, mergeLog } from "./lib/format";

const office = { id: "a", name: "Office", servers: ["vpn.example.com"], favorite: false };
const home = { id: "b", name: "Home", servers: ["home.example.com"], favorite: true };
const idle: Status = {
  state: "disconnected", profile_id: null, vpn_ip: null, vpn_ip6: null, server: null, connected_secs: null,
  bytes_in: 0, bytes_out: 0, rate_in: 0, rate_out: 0, prompt: null, error: null, warning: null, log: [],
};
const send = (s: Partial<Status>, helper: Update["helper"] = "ready") =>
  act(async () => push({ helper, status: { ...idle, ...s } }));
const pick = (name: string) => fireEvent.click(within(screen.getByRole("list")).getByText(name));
const called = (cmd: string) => calls.filter(([c]) => c === cmd).map(([, a]) => a);

async function open(profiles = [office, home]) {
  replies.list_profiles = profiles;
  render(<App />);
  await waitFor(() => expect(called("refresh").length).toBe(1));
  await send({});
}

beforeEach(() => {
  calls.length = 0;
  replies = {};
});
afterEach(cleanup);

test("connects the selected profile and shows the details", async () => {
  await open();
  pick("Office");
  fireEvent.click(screen.getByRole("button", { name: "Connect" }));
  expect(called("connect")).toEqual([{ id: "a" }]);
  await send({ state: "connected", profile_id: "a", vpn_ip: "10.8.0.2", server: "192.0.2.1", connected_secs: 3661, rate_in: 1500 });
  expect(screen.getByRole("status").textContent).toBe("Connected");
  for (const text of ["10.8.0.2", "192.0.2.1", "01:01:01", "1.5 KB/s"]) screen.getByText(text);
  fireEvent.click(screen.getByRole("button", { name: "Disconnect" }));
  expect(called("disconnect").length).toBe(1);
});

test("asks again after a wrong password and keeps the user name", async () => {
  await open();
  const kind = { type: "login" as const, challenge: null };
  pick("Office");
  await send({ state: "connecting", profile_id: "a", prompt: { id: 1, retry: false, kind } });
  fireEvent.change(screen.getByLabelText("Username"), { target: { value: "alice" } });
  fireEvent.change(screen.getByLabelText("Password"), { target: { value: "wrong" } });
  fireEvent.click(screen.getByRole("button", { name: "Sign in" }));
  expect(called("respond")).toEqual([{ promptId: 1, answer: { username: "alice", password: "wrong", code: "" } }]);
  await send({ state: "connecting", profile_id: "a", prompt: { id: 2, retry: true, kind } });
  screen.getByText(/is wrong. Try again/);
  expect(screen.getByLabelText<HTMLInputElement>("Username").value).toBe("alice");
  expect(screen.getByLabelText<HTMLInputElement>("Password").value).toBe("");
});

test("one-time code is required and hidden when the server says so", async () => {
  await open();
  await send({ state: "connecting", profile_id: "a", prompt: { id: 1, retry: false, kind: { type: "code", challenge: { text: "PIN", echo: false } } } });
  expect(screen.getByLabelText<HTMLInputElement>("PIN").type).toBe("password");
  expect(screen.getByRole<HTMLButtonElement>("button", { name: "Sign in" }).disabled).toBe(true);
});

test("explains errors in plain words", async () => {
  await open();
  pick("Office");
  await send({ state: "error", profile_id: "a", error: { code: "certificate_invalid", detail: "VERIFY ERROR" } });
  screen.getByText(/certificate is not trusted/);
});

test("unsafe profiles show the reason", async () => {
  await open([]);
  screen.getByText("Add your first VPN");
  replies.import_profile = new Error(JSON.stringify({ code: "profile_forbidden", detail: 'Line 4: "up" is not allowed' }));
  await act(async () => drop({ payload: { type: "drop", paths: ["/x/a.ovpn"] } }));
  await screen.findByText(/unsafe setting/);
  screen.getByText(/Line 4/);
});

test("files outside the folder need consent", async () => {
  await open([]);
  replies.import_profile = { type: "needs_approval", path: "/x/a.ovpn", files: ["/etc/ca.crt"] };
  await act(async () => drop({ payload: { type: "drop", paths: ["/x/a.ovpn"] } }));
  await screen.findByText("/etc/ca.crt");
  replies.import_profile = { type: "imported", profile: office, notices: [] };
  await act(async () => fireEvent.click(screen.getByRole("button", { name: "Read and import" })));
  expect(called("import_profile")[1]).toEqual({ path: "/x/a.ovpn", approved: ["/etc/ca.crt"] });
});

test("search, favorites first, and delete with confirmation", async () => {
  await open();
  const names = () => screen.getAllByRole("listitem").map((l) => l.textContent);
  expect(names()[0]).toContain("Home");
  fireEvent.change(screen.getByRole("searchbox"), { target: { value: "vpn.ex" } });
  expect(names()).toHaveLength(1);
  pick("Office");
  fireEvent.click(screen.getByRole("button", { name: "Delete" }));
  expect(called("delete_profile")).toEqual([]);
  const buttons = screen.getAllByRole("button", { name: "Delete" });
  await act(async () => fireEvent.click(buttons[buttons.length - 1]!));
  expect(called("delete_profile")).toEqual([{ id: "a" }]);
});

test("without the helper it offers to install it and blocks connecting", async () => {
  await open();
  await send({}, "missing");
  expect(screen.getByRole<HTMLButtonElement>("button", { name: "Connect" }).disabled).toBe(true);
  fireEvent.click(screen.getByRole("button", { name: "Install helper" }));
  expect(called("install_helper").length).toBe(1);
});

test("formats values and merges log lines", () => {
  expect([bytes(0), bytes(999), bytes(1500), bytes(123456789)]).toEqual(["0 B", "999 B", "1.5 KB", "123 MB"]);
  expect(duration(3661)).toBe("01:01:01");
  const l = (seq: number) => ({ seq, unix_time: 0, text: String(seq) });
  expect(mergeLog([l(1), l(2)], [l(2), l(3)]).map((x) => x.seq)).toEqual([1, 2, 3]);
});
