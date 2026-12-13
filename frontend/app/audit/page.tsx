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

function actionLabel(action: string) {
  const labels: Record<string, string> = {
    "alert.created": "Detection alert created",
    "investigation.completed": "AI investigation completed",
    "response.approved": "Response recommendation approved",
    "response.rejected": "Response recommendation rejected",
    "response.simulated": "Approved response simulated (demo only)",
  };
  return labels[action] || action.replace(/[._-]+/g, " ").replace(/\b\w/g, (letter) => letter.toUpperCase());
}

export default function AuditPage() {
  const [entries, setEntries] = useState<Entry[]>([]);

  useEffect(() => {
    apiGet<{ entries: Entry[] }>("/audit")
      .then((data) => setEntries(data.entries))
      .catch(() => setEntries([]));
  }, []);

  return (
    <div className="space-y-7">
      <header className="flex flex-col gap-4 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <p className="mb-2 text-xs font-bold uppercase tracking-[0.16em] text-teal-700">Governance & compliance</p>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900 sm:text-3xl">Audit trail</h1>
          <p className="mt-2 text-sm text-slate-600">A transparent record of detections, investigations, and approval decisions.</p>
        </div>
        <div className="surface-card flex items-center gap-3 px-4 py-3">
          <span className="flex h-9 w-9 items-center justify-center rounded-lg bg-blue-50 text-blue-700">
            <svg aria-hidden="true" viewBox="0 0 20 20" fill="none" className="h-5 w-5"><path d="M5 3.5h8l2 2V16H5V3.5Z" stroke="currentColor" strokeWidth="1.5" strokeLinejoin="round" /><path d="M8 8h4m-4 3h4m-4 3h2" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" /></svg>
          </span>
          <span><span className="block text-xl font-semibold text-slate-900">{entries.length}</span><span className="block text-[11px] font-medium uppercase tracking-wide text-slate-500">Recorded actions</span></span>
        </div>
      </header>
      <section className="table-shell">
        <div className="border-b border-slate-100 px-5 py-5">
          <h2 className="font-semibold text-slate-900">Activity history</h2>
          <p className="mt-1 text-xs text-slate-500">Chronological evidence of analyst and system activity</p>
        </div>
        <div className="divide-y divide-slate-100">
          {entries.map((entry) => (
            <div key={entry.audit_id} className="flex gap-4 px-5 py-4 transition-colors hover:bg-slate-50/80">
              <span className="mt-0.5 flex h-9 w-9 shrink-0 items-center justify-center rounded-full bg-slate-100 text-slate-500">
                <svg aria-hidden="true" viewBox="0 0 20 20" fill="none" className="h-4 w-4"><circle cx="10" cy="10" r="6.5" stroke="currentColor" strokeWidth="1.5" /><path d="M10 6v4l2.5 1.5" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" /></svg>
              </span>
              <div className="min-w-0 flex-1">
                <div className="flex flex-col gap-1 sm:flex-row sm:items-center sm:justify-between sm:gap-4">
                  <p className="text-sm font-semibold text-slate-800">
                    {entry.actor} <span className="font-normal text-slate-500">·</span> {actionLabel(entry.action)}
                  </p>
                  <time className="shrink-0 text-xs text-slate-500">{entry.timestamp}</time>
                </div>
                {(entry.entity_type || entry.entity_id) && (
                  <p className="mt-1 text-xs text-slate-500">
                    {entry.entity_type && <span className="mr-2 rounded bg-slate-100 px-2 py-0.5 font-medium text-slate-600">{entry.entity_type}</span>}
                    <span className="font-mono">{entry.entity_id}</span>
                  </p>
                )}
              </div>
            </div>
          ))}
          {!entries.length && (
            <div className="px-6 py-14 text-center">
              <p className="font-medium text-slate-700">No audit records yet</p>
              <p className="mt-1 text-sm text-slate-500">System and analyst actions will be recorded here.</p>
            </div>
          )}
        </div>
      </section>
    </div>
  );
}
