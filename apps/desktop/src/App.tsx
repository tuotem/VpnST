import { getCurrentWebview } from "@tauri-apps/api/webview";
import { listen } from "@tauri-apps/api/event";
import { ShieldPlus, X } from "lucide-react";
import { useCallback, useEffect, useRef, useState } from "react";
import { Connection } from "./components/Connection";
import { Dialog } from "./components/Dialog";
import { LoginDialog } from "./components/LoginDialog";
import { Sidebar } from "./components/Sidebar";
import { api, asError, type AppError, type LogLine, type Notice, type Profile, type Update } from "./lib/api";
import { mergeLog } from "./lib/format";
import { t } from "./lib/strings";

type Modal =
  | { type: "rename" | "delete"; profile: Profile }
  | { type: "notices"; profile: Profile; notices: Notice[] }
  | { type: "outside"; path: string; files: string[] };

export function App() {
  const [profiles, setProfiles] = useState<Profile[]>([]);
  const [selected, setSelected] = useState<string | null>(null);
  const [update, setUpdate] = useState<Update | null>(null);
  const [log, setLog] = useState<LogLine[]>([]);
  const [modal, setModal] = useState<Modal | null>(null);
  const [error, setError] = useState<AppError | null>(null);
  const [importing, setImporting] = useState(false);
  const [dragging, setDragging] = useState(false);
  // Names typed since the app was opened. Phase 3 saves them if the user agrees.
  const names = useRef(new Map<string, string>());

  const reload = useCallback(async () => setProfiles(await api.listProfiles()), []);
  const attempt = useCallback(async (f: () => Promise<unknown>) => {
    setError(null);
    try {
      await f();
    } catch (e) {
      setError(asError(e));
    }
  }, []);

  const importFile = useCallback(
    async (path: string, approved: string[] = []) => {
      setImporting(true);
      await attempt(async () => {
        const r = await api.importProfile(path, approved);
        if (r.type === "needs_approval") {
          setModal({ type: "outside", path: r.path, files: r.files });
          return;
        }
        await reload();
        setSelected(r.profile.id);
        if (r.notices.length > 0) setModal({ type: "notices", profile: r.profile, notices: r.notices });
      });
      setImporting(false);
    },
    [attempt, reload],
  );

  useEffect(() => {
    void attempt(reload);
    const status = listen<Update>("vpn-status", ({ payload }) => {
      setUpdate(payload);
      setLog((old) => mergeLog(old, payload.status.log));
    });
    const drop = getCurrentWebview().onDragDropEvent(({ payload }) => {
      setDragging(payload.type === "enter" || payload.type === "over");
      if (payload.type !== "drop") return;
      const file = payload.paths.find((p) => /\.(ovpn|conf)$/i.test(p));
      if (file) void importFile(file);
      else setError({ code: "profile_invalid", detail: "Only .ovpn and .conf files can be imported" });
    });
    void status.then(() => api.refresh()).then((u) => u && setUpdate((now) => now ?? u));
    return () => {
      void status.then((stop) => stop());
      void drop.then((stop) => stop());
    };
  }, [attempt, importFile, reload]);

  const status = update?.status;
  const inUse = status && !["disconnected", "error"].includes(status.state) ? status.profile_id : null;
  const profile = profiles.find((p) => p.id === selected) ?? profiles.find((p) => p.id === inUse) ?? profiles[0];
  const pick = () =>
    attempt(async () => {
      const path = await api.pickProfile();
      if (path) await importFile(path);
    });
  const act = (f: () => Promise<unknown>) => attempt(async () => {
    await f();
    await reload();
  });

  return (
    <div className="flex h-full flex-col">
      {update && update.helper !== "ready" && (
        <div role="alert" className="flex items-center gap-3 bg-(--warn-soft) px-4 py-2.5 text-(--warn)">
          <span className="flex-1">{t.helper[update.helper]}</span>
          {update.helper === "missing" && (
            <button className="btn" onClick={() => attempt(api.installHelper)}>{t.installHelper}</button>
          )}
          {update.helper === "needs_approval" && (
            <button className="btn" onClick={() => attempt(api.openHelperSettings)}>{t.openSettings}</button>
          )}
        </div>
      )}
      {error && (
        <div role="alert" className="flex items-start gap-3 bg-(--bad-soft) px-4 py-2.5 text-(--bad)">
          <div className="min-w-0 flex-1">
            <p className="font-medium">{t.errors[error.code] ?? t.unknownError}</p>
            <p className="text-xs break-words select-text">{error.detail}</p>
          </div>
          <button aria-label={t.close} className="p-1" onClick={() => setError(null)}><X size={16} /></button>
        </div>
      )}

      <div className="flex min-h-0 flex-1">
        <Sidebar
          profiles={profiles}
          selected={profile?.id ?? null}
          active={status?.state === "connected" ? status.profile_id : null}
          importing={importing}
          onSelect={setSelected}
          onImport={pick}
          onFavorite={(p) => act(() => api.setFavorite(p.id, !p.favorite))}
        />
        {profile && status ? (
          <Connection
            key={profile.id}
            profile={profile}
            status={status}
            helper={update.helper}
            other={inUse && inUse !== profile.id ? (profiles.find((p) => p.id === inUse) ?? null) : null}
            log={status.profile_id === profile.id ? log : []}
            onConnect={() => {
              setLog([]);
              void attempt(() => api.connect(profile.id));
            }}
            onDisconnect={() => attempt(api.disconnect)}
            onRename={() => setModal({ type: "rename", profile })}
            onDelete={() => setModal({ type: "delete", profile })}
          />
        ) : (
          profiles.length === 0 && (
            <main className="grid flex-1 place-items-center p-8 text-center">
              <div className="max-w-xs">
                <ShieldPlus size={48} strokeWidth={1.5} className="mx-auto mb-4 text-(--accent)" aria-hidden />
                <h1 className="mb-1 text-lg font-semibold">{t.emptyTitle}</h1>
                <p className="mb-5 text-(--muted)">{t.emptyText}</p>
                <button className="btn btn-primary" onClick={pick} disabled={importing}>{t.import}</button>
              </div>
            </main>
          )
        )}
      </div>

      {dragging && (
        <div className="pointer-events-none fixed inset-3 z-30 grid place-items-center rounded-2xl border-2 border-dashed border-(--accent) bg-(--soft) text-lg font-semibold">
          {t.dropHere}
        </div>
      )}
      {status?.prompt && !modal && (
        <LoginDialog
          key={status.prompt.id}
          prompt={status.prompt}
          username={names.current.get(status.profile_id ?? "") ?? ""}
          onCancel={() => attempt(api.disconnect)}
          onSubmit={(answer) => {
            if (answer.username) names.current.set(status.profile_id ?? "", answer.username);
            const id = status.prompt?.id;
            if (id !== undefined) void attempt(() => api.respond(id, answer));
          }}
        />
      )}
      {modal?.type === "notices" && (
        <Dialog title={t.importedTitle(modal.profile.name)} onClose={() => setModal(null)}>
          <p className="mb-2 text-(--muted)">{t.importedText}</p>
          <ul className="mb-4 space-y-2">
            {modal.notices.map((n, i) => (
              <li key={i} className="rounded-lg bg-(--bg) px-3 py-2">
                {t.line(n.line)}<code className="font-semibold">{n.directive}</code> – {n.reason}
              </li>
            ))}
          </ul>
          <div className="flex justify-end">
            <button className="btn btn-primary" autoFocus onClick={() => setModal(null)}>{t.close}</button>
          </div>
        </Dialog>
      )}
      {modal?.type === "outside" && (
        <Dialog title={t.outsideTitle} onClose={() => setModal(null)}>
          <p className="mb-2 text-(--muted)">{t.outsideText}</p>
          <ul className="mb-4 space-y-1">
            {modal.files.map((f) => <li key={f} className="rounded-lg bg-(--bg) px-3 py-2 font-mono text-xs break-all">{f}</li>)}
          </ul>
          <div className="flex justify-end gap-2">
            <button className="btn" autoFocus onClick={() => setModal(null)}>{t.cancel}</button>
            <button
              className="btn btn-primary"
              onClick={() => {
                setModal(null);
                void importFile(modal.path, modal.files);
              }}
            >
              {t.outsideOk}
            </button>
          </div>
        </Dialog>
      )}
      {modal?.type === "delete" && (
        <Dialog title={t.deleteTitle(modal.profile.name)} onClose={() => setModal(null)}>
          <p className="mb-4 text-(--muted)">{t.deleteText}</p>
          <div className="flex justify-end gap-2">
            <button className="btn" autoFocus onClick={() => setModal(null)}>{t.cancel}</button>
            <button
              className="btn text-(--bad)"
              onClick={() => {
                setModal(null);
                void act(() => api.remove(modal.profile.id));
              }}
            >
              {t.delete}
            </button>
          </div>
        </Dialog>
      )}
      {modal?.type === "rename" && (
        <Dialog title={t.renameTitle} onClose={() => setModal(null)}>
          <form
            onSubmit={(e) => {
              e.preventDefault();
              const name = String(new FormData(e.currentTarget).get("name") ?? "").trim();
              if (!name) return;
              setModal(null);
              void act(() => api.rename(modal.profile.id, name));
            }}
          >
            <input className="field mb-4" name="name" aria-label={t.name} defaultValue={modal.profile.name} maxLength={80} autoFocus onFocus={(e) => e.target.select()} />
            <div className="flex justify-end gap-2">
              <button type="button" className="btn" onClick={() => setModal(null)}>{t.cancel}</button>
              <button type="submit" className="btn btn-primary">{t.save}</button>
            </div>
          </form>
        </Dialog>
      )}
    </div>
  );
}
