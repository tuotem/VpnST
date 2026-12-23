import { ArrowDown, ArrowUp, Pencil, Shield, ShieldAlert, ShieldCheck, Trash2 } from "lucide-react";
import { useEffect, useRef } from "react";
import type { HelperState, LogLine, Profile, Status } from "../lib/api";
import { bytes, duration } from "../lib/format";
import { t } from "../lib/strings";

interface Props {
  profile: Profile;
  status: Status;
  helper: HelperState;
  /** Another profile that is in use, if any. */
  other: Profile | null;
  log: LogLine[];
  onConnect: () => void;
  onDisconnect: () => void;
  onRename: () => void;
  onDelete: () => void;
}

export function Connection(props: Props) {
  const { profile, helper, other, log, onConnect, onDisconnect, onRename, onDelete } = props;
  const mine = props.status.profile_id === profile.id;
  const s = mine ? props.status : null;
  const state = s?.state ?? "disconnected";
  const moving = state === "connecting" || state === "reconnecting" || state === "disconnecting";
  const running = moving || state === "connected";
  const Icon = state === "connected" ? ShieldCheck : state === "error" ? ShieldAlert : Shield;
  const tone =
    state === "connected" ? "text-(--accent)" : state === "error" ? "text-(--bad)" : "text-(--muted)";

  return (
    <main className="flex min-w-0 flex-1 flex-col overflow-y-auto p-6">
      <header className="flex items-start gap-2">
        <div className="min-w-0 flex-1">
          <h1 className="truncate text-xl font-semibold">{profile.name}</h1>
          <p className="truncate text-(--muted)">{profile.servers.join(", ")}</p>
        </div>
        <button className="btn px-2.5!" aria-label={t.rename} title={t.rename} onClick={onRename}><Pencil size={15} /></button>
        <button className="btn px-2.5!" aria-label={t.delete} title={t.delete} onClick={onDelete} disabled={running}><Trash2 size={15} /></button>
      </header>

      <section className="my-7 flex flex-col items-center gap-4">
        <div className={`relative grid size-28 place-items-center rounded-full bg-(--panel) ${tone}`}>
          <span
            className={`absolute inset-0 rounded-full border-4 ${
              moving ? "turning border-(--line) border-t-(--accent)" : state === "connected" ? "border-(--accent)" : "border-(--line)"
            }`}
          />
          <Icon size={44} strokeWidth={1.7} aria-hidden />
        </div>
        <p role="status" className="text-lg font-semibold">{t.state[state]}</p>
        {running ? (
          <button className="btn min-w-40" onClick={onDisconnect} disabled={state === "disconnecting"}>
            {state === "connecting" ? t.cancel : t.disconnect}
          </button>
        ) : (
          <button className="btn btn-primary min-w-40" onClick={onConnect} disabled={helper !== "ready" || other !== null}>
            {t.connect}
          </button>
        )}
        {other && !running && <p className="text-center text-(--muted)">{t.busyOther(other.name)}</p>}
        {s?.error && (
          <div role="alert" className="w-full max-w-lg rounded-lg bg-(--bad-soft) px-4 py-3 text-(--bad)">
            <p className="font-medium">{t.errors[s.error.code] ?? t.unknownError}</p>
            <details className="mt-1 text-xs">
              <summary>{t.details}</summary>
              <p className="mt-1 break-words select-text">{s.error.detail}</p>
            </details>
          </div>
        )}
        {s?.warning && (
          <p role="alert" className="w-full max-w-lg rounded-lg bg-(--warn-soft) px-4 py-3 text-(--warn)">
            {t.warnings[s.warning] ?? t.unknownError}
          </p>
        )}
      </section>

      {s && state === "connected" && (
        <dl className="mb-6 grid shrink-0 grid-cols-3 gap-px overflow-hidden rounded-xl border border-(--line) bg-(--line)">
          <Fact label={t.vpnIp} value={s.vpn_ip ?? s.vpn_ip6 ?? "–"} note={s.vpn_ip ? s.vpn_ip6 : null} />
          <Fact label={t.server} value={s.server ?? "–"} />
          <Fact label={t.time} value={duration(s.connected_secs ?? 0)} />
          <Fact label={t.download} icon={<ArrowDown size={13} />} value={`${bytes(s.rate_in)}/s`} note={t.total(bytes(s.bytes_in))} />
          <Fact label={t.upload} icon={<ArrowUp size={13} />} value={`${bytes(s.rate_out)}/s`} note={t.total(bytes(s.bytes_out))} />
          <div className="bg-(--panel)" />
        </dl>
      )}

      <Log lines={log} />
    </main>
  );
}

function Fact({ label, value, note, icon }: { label: string; value: string; note?: string | null; icon?: React.ReactNode }) {
  return (
    <div className="min-w-0 bg-(--panel) px-4 py-3">
      <dt className="flex items-center gap-1 text-xs text-(--muted)">{icon}{label}</dt>
      <dd className="truncate text-base font-medium tabular-nums select-text" title={value}>{value}</dd>
      {note && <dd className="truncate text-xs text-(--muted) tabular-nums" title={note}>{note}</dd>}
    </div>
  );
}

function Log({ lines }: { lines: LogLine[] }) {
  const box = useRef<HTMLDivElement>(null);
  const atEnd = useRef(true);
  useEffect(() => {
    if (atEnd.current && box.current) box.current.scrollTop = box.current.scrollHeight;
  }, [lines]);
  return (
    <details className="rounded-xl border border-(--line) bg-(--panel)">
      <summary className="px-4 py-2.5 font-medium">{t.log}</summary>
      <div
        ref={box}
        tabIndex={0}
        className="h-52 overflow-auto border-t border-(--line) px-4 py-2 font-mono text-xs leading-5 select-text"
        onScroll={(e) => {
          const b = e.currentTarget;
          atEnd.current = b.scrollHeight - b.scrollTop - b.clientHeight < 24;
        }}
      >
        {lines.length === 0 && <p className="font-sans text-(--muted)">{t.logEmpty}</p>}
        {lines.map((l) => (
          <p key={l.seq} className="break-words">
            <span className="text-(--muted)">{new Date(l.unix_time * 1000).toLocaleTimeString()} </span>
            {l.text}
          </p>
        ))}
      </div>
    </details>
  );
}
