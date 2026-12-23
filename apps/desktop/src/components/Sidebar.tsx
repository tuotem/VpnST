import { Plus, Search, Star } from "lucide-react";
import { useState } from "react";
import type { Profile } from "../lib/api";
import { t } from "../lib/strings";

interface Props {
  profiles: Profile[];
  selected: string | null;
  active: string | null;
  importing: boolean;
  onSelect: (id: string) => void;
  onImport: () => void;
  onFavorite: (p: Profile) => void;
}

export function Sidebar({ profiles, selected, active, importing, onSelect, onImport, onFavorite }: Props) {
  const [query, setQuery] = useState("");
  const q = query.trim().toLowerCase();
  const shown = profiles
    .filter((p) => !q || [p.name, ...p.servers].some((s) => s.toLowerCase().includes(q)))
    .sort((a, b) => Number(b.favorite) - Number(a.favorite) || a.name.localeCompare(b.name));

  return (
    <aside className="flex w-64 shrink-0 flex-col border-r border-(--line) bg-(--panel)">
      <div className="relative p-3">
        <Search size={15} className="absolute top-1/2 left-6 -translate-y-1/2 text-(--muted)" aria-hidden />
        <input
          className="field pl-8!"
          type="search"
          placeholder={t.search}
          aria-label={t.search}
          value={query}
          onChange={(e) => setQuery(e.target.value)}
        />
      </div>
      <ul className="min-h-0 flex-1 overflow-y-auto px-2">
        {shown.map((p) => (
          <li
            key={p.id}
            className={`mb-0.5 flex items-center rounded-lg ${p.id === selected ? "bg-(--soft)" : "hover:bg-(--bg)"}`}
          >
            <button
              className="min-w-0 flex-1 rounded-lg px-3 py-2 text-left"
              aria-current={p.id === selected}
              onClick={() => onSelect(p.id)}
            >
              <span className="flex items-center gap-2 font-medium">
                {p.id === active && <span className="size-2 shrink-0 rounded-full bg-(--accent)" title={t.state.connected} />}
                <span className="truncate">{p.name}</span>
              </span>
              <span className="block truncate text-xs text-(--muted)">{p.servers[0]}</span>
            </button>
            <button
              className="mr-1 rounded-md p-2 text-(--muted)"
              aria-label={`${p.favorite ? t.unfavorite : t.favorite}: ${p.name}`}
              aria-pressed={p.favorite}
              onClick={() => onFavorite(p)}
            >
              <Star size={15} className={p.favorite ? "fill-(--accent) text-(--accent)" : ""} />
            </button>
          </li>
        ))}
        {profiles.length > 0 && shown.length === 0 && <li className="px-3 py-2 text-(--muted)">{t.noMatch}</li>}
      </ul>
      <div className="p-3">
        <button className="btn w-full" onClick={onImport} disabled={importing}>
          <Plus size={16} aria-hidden /> {importing ? t.importing : t.import}
        </button>
      </div>
    </aside>
  );
}
