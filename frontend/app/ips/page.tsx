"use client";

import { useEffect, useState } from "react";
import { apiGet } from "../../lib/api";

type IpRow = {
  source_ip: string;
  dest_ip?: string;
  event_count: number;
  attack_count: number;
  last_prediction?: string;
  last_attack_type?: string;
  last_risk?: number;
  last_seen: string;
};

type IpResponse = {
  unique_ips: number;
  attacking_ips: number;
  processed_flows: number;
  ips: IpRow[];
};

export default function IpsPage() {
  const [data, setData] = useState<IpResponse | null>(null);

  useEffect(() => {
    const load = () =>
      apiGet<IpResponse>("/ips?limit=200")
        .then(setData)
        .catch(() => setData(null));
    load();
    const timer = setInterval(load, 4000);
    return () => clearInterval(timer);
  }, []);

  return (
    <div className="space-y-7">
      <header className="flex flex-col gap-4 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <p className="mb-2 text-xs font-bold uppercase tracking-[0.16em] text-teal-700">Network inventory</p>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900 sm:text-3xl">Monitored IPs</h1>
          <p className="mt-2 text-sm text-slate-600">Live view of source addresses observed in network traffic.</p>
        </div>
        <span className="w-fit rounded-full border border-emerald-200 bg-emerald-50 px-3 py-1.5 text-xs font-semibold text-emerald-800">
          <span className="mr-2 inline-block h-1.5 w-1.5 rounded-full bg-emerald-500" />
          Auto-refreshing
        </span>
      </header>

      <section aria-label="IP monitoring metrics" className="grid gap-4 sm:grid-cols-3">
        <IpMetric label="Unique sources" value={data?.unique_ips ?? 0} tone="blue" />
        <IpMetric label="Sources with attacks" value={data?.attacking_ips ?? 0} tone="rose" />
        <IpMetric label="Flows processed" value={data?.processed_flows ?? 0} tone="teal" />
      </section>

      <section className="table-shell">
        <div className="flex items-center justify-between border-b border-slate-100 px-5 py-5">
          <div>
            <h2 className="font-semibold text-slate-900">Source address inventory</h2>
            <p className="mt-1 text-xs text-slate-500">Most recently observed source IPs and their detection history</p>
          </div>
          <span className="rounded-full bg-slate-100 px-3 py-1 text-xs font-semibold text-slate-600">{data?.ips.length ?? 0} sources</span>
        </div>
        <div className="overflow-x-auto">
          <table className="dashboard-table w-full min-w-[760px] text-left text-sm">
            <thead>
            <tr>
              <th>Source IP</th>
              <th>Destination</th>
              <th>Flows</th>
              <th>Attacks</th>
              <th>Last verdict</th>
              <th>Risk</th>
            </tr>
          </thead>
          <tbody>
            {(data?.ips || []).map((row) => (
              <tr key={row.source_ip}>
                <td className="font-mono text-xs font-medium text-slate-800">{row.source_ip}</td>
                <td className="font-mono text-xs text-slate-600">{row.dest_ip || "—"}</td>
                <td className="tabular-nums text-slate-700">{row.event_count}</td>
                <td>
                  <span className={`font-semibold tabular-nums ${row.attack_count ? "text-rose-700" : "text-slate-600"}`}>
                    {row.attack_count}
                  </span>
                </td>
                <td>
                  <span className={`inline-flex rounded-full px-2.5 py-1 text-[11px] font-bold tracking-wide ${
                    row.last_prediction === "ATTACK"
                      ? "bg-rose-50 text-rose-700 ring-1 ring-inset ring-rose-200"
                      : "bg-emerald-50 text-emerald-700 ring-1 ring-inset ring-emerald-200"
                  }`}>
                    {row.last_prediction || "Unknown"}
                  </span>
                  {row.last_attack_type && <span className="ml-2 text-xs text-slate-500">{row.last_attack_type}</span>}
                </td>
                <td className="font-semibold tabular-nums text-slate-800">{row.last_risk ?? "—"}</td>
              </tr>
            ))}
            {!data?.ips.length && (
              <tr>
                <td colSpan={6} className="px-4 py-12 text-center text-sm text-slate-500">
                  {data ? "No source IPs have been observed yet." : "Loading monitored IP addresses…"}
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
      </section>
    </div>
  );
}

function IpMetric({
  label,
  value,
  tone,
}: {
  label: string;
  value: number;
  tone: "blue" | "rose" | "teal";
}) {
  const accent = { blue: "bg-blue-500", rose: "bg-rose-500", teal: "bg-teal-500" }[tone];
  return (
    <div className="surface-card flex items-center gap-4 p-5">
      <span className={`h-10 w-1 rounded-full ${accent}`} />
      <div>
        <p className="text-xs font-semibold uppercase tracking-[0.1em] text-slate-500">{label}</p>
        <p className="mt-1 text-2xl font-semibold tabular-nums text-slate-900">{value.toLocaleString("en-US")}</p>
      </div>
    </div>
  );
}
