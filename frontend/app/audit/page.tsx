"use client";

import { useEffect, useState } from "react";
import { apiGet } from "../../lib/api";

type Entry = {
  audit_id: number;
  timestamp: string;
  actor: string;
  action: string;
  entity_type?: string;
  entity_id?: string;
};

export default function AuditPage() {
  const [entries, setEntries] = useState<Entry[]>([]);

  useEffect(() => {
    apiGet<{ entries: Entry[] }>("/audit")
      .then((data) => setEntries(data.entries))
      .catch(() => setEntries([]));
  }, []);

  return (
    <div className="space-y-4">
      <h2 className="text-2xl font-semibold">Audit trail</h2>
      <p className="text-sm text-slate-400">Every detection, investigation, and approval decision is recorded.</p>
      <div className="rounded-xl border border-slate-800 bg-panel">
        {entries.map((entry) => (
          <div key={entry.audit_id} className="border-b border-slate-800 px-4 py-3 text-sm last:border-0">
            <p className="font-medium">
              {entry.actor} · {entry.action}
            </p>
            <p className="text-slate-400">
              {entry.timestamp} · {entry.entity_type} {entry.entity_id}
            </p>
          </div>
        ))}
        {!entries.length && <p className="p-4 text-slate-400">No audit records yet.</p>}
      </div>
    </div>
  );
}
