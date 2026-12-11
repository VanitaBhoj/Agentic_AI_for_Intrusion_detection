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
    <div className="space-y-4">
      <h2 className="text-2xl font-semibold">Incidents</h2>
      <p className="text-sm text-slate-400">Correlated alerts grouped by source IP inside a 5-minute window.</p>
      <div className="space-y-3">
        {incidents.map((incident) => (
          <Link
            key={incident.incident_id}
            href={`/incidents/${incident.incident_id}`}
            className="block rounded-xl border border-slate-800 bg-panel p-4 hover:border-cyan-700"
          >
            <div className="flex items-center justify-between">
              <div>
                <p className="font-medium">
                  {incident.attack_type || "Unclassified"} · {incident.source_ip} → {incident.dest_ip}
                </p>
                <p className="text-sm text-slate-400">
                  {incident.event_count} event(s) · {incident.status} · {incident.severity}
                </p>
              </div>
              <p className="text-xl font-semibold text-cyan-300">{incident.risk_score}</p>
            </div>
          </Link>
        ))}
        {!incidents.length && <p className="text-slate-400">No incidents yet. Run the demo ingest script.</p>}
      </div>
    </div>
  );
}
