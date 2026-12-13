"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import { apiGet } from "../../lib/api";

type Incident = {
  incident_id: string;
  updated_at: string;
  source_ip?: string;
  dest_ip?: string;
  status: string;
  risk_score: number;
  severity: string;
  attack_type?: string;
  event_count: number;
};

export default function IncidentsPage() {
  const [incidents, setIncidents] = useState<Incident[]>([]);

  useEffect(() => {
    apiGet<{ incidents: Incident[] }>("/incidents")
      .then((data) => setIncidents(data.incidents))
      .catch(() => setIncidents([]));
  }, []);

  return (
    <div className="space-y-7">
      <header className="flex flex-col gap-4 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <p className="mb-2 text-xs font-bold uppercase tracking-[0.16em] text-teal-700">Threat response</p>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900 sm:text-3xl">Incidents</h1>
          <p className="mt-2 text-sm text-slate-600">Correlated alerts grouped by source IP inside a 5-minute window.</p>
        </div>
        <div className="surface-card flex items-center gap-3 px-4 py-3">
          <span className="flex h-9 w-9 items-center justify-center rounded-lg bg-rose-50 text-rose-700">
            <svg aria-hidden="true" viewBox="0 0 20 20" fill="none" className="h-5 w-5"><path d="M10 2.5 18 17H2l8-14.5Z" stroke="currentColor" strokeWidth="1.5" strokeLinejoin="round" /><path d="M10 7v4m0 2.5v.1" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" /></svg>
          </span>
          <span><span className="block text-xl font-semibold text-slate-900">{incidents.length}</span><span className="block text-[11px] font-medium uppercase tracking-wide text-slate-500">Tracked incidents</span></span>
        </div>
      </header>
      <div className="space-y-3">
        {incidents.map((incident) => (
          <Link
            key={incident.incident_id}
            href={`/incidents/${incident.incident_id}`}
            className="surface-card group block p-5 hover:-translate-y-0.5 hover:border-teal-200 hover:shadow-lg hover:shadow-slate-900/5"
          >
            <div className="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
              <div className="min-w-0">
                <div className="mb-2 flex flex-wrap items-center gap-2">
                  <span className="rounded-full bg-rose-50 px-2.5 py-1 text-[11px] font-bold uppercase tracking-wide text-rose-700 ring-1 ring-inset ring-rose-200">
                    {incident.severity}
                  </span>
                  <span className="text-xs text-slate-500">{incident.status}</span>
                </div>
                <p className="truncate font-semibold text-slate-900 group-hover:text-teal-800">
                  {incident.attack_type || "Unclassified activity"}
                </p>
                <p className="mt-1 font-mono text-xs text-slate-500">
                  {incident.source_ip || "Unknown source"} <span className="px-1">→</span> {incident.dest_ip || "Unknown destination"}
                </p>
                <p className="mt-2 text-xs text-slate-500">
                  {incident.event_count} {incident.event_count === 1 ? "event" : "events"} · Updated {incident.updated_at}
                </p>
              </div>
              <div className="flex items-center justify-between gap-5 border-t border-slate-100 pt-3 sm:border-0 sm:pt-0">
                <div className="text-right">
                  <span className="block text-[10px] font-semibold uppercase tracking-wider text-slate-500">Risk score</span>
                  <span className="text-xl font-semibold tabular-nums text-slate-900">{incident.risk_score}</span>
                </div>
                <span aria-hidden="true" className="flex h-9 w-9 items-center justify-center rounded-full bg-slate-50 text-slate-400 group-hover:bg-teal-50 group-hover:text-teal-700">→</span>
              </div>
            </div>
          </Link>
        ))}
        {!incidents.length && (
          <div className="surface-card px-6 py-14 text-center">
            <span className="mx-auto mb-3 flex h-11 w-11 items-center justify-center rounded-full bg-teal-50 text-teal-700">
              <svg aria-hidden="true" viewBox="0 0 20 20" fill="none" className="h-5 w-5"><path d="M3 10h3l2-5 4 10 2-5h3" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" /></svg>
            </span>
            <p className="font-medium text-slate-800">No incidents to review</p>
            <p className="mt-1 text-sm text-slate-500">Correlated threats will appear here as activity is detected.</p>
          </div>
        )}
      </div>
    </div>
  );
}
