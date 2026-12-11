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
    <div className="space-y-4">
      <h2 className="text-2xl font-semibold">All monitored IPs</h2>
      <p className="text-sm text-slate-400">
        {data?.unique_ips ?? 0} unique sources · {data?.attacking_ips ?? 0} with attacks ·{" "}
        {data?.processed_flows ?? 0} flows processed
      </p>
      <div className="overflow-x-auto rounded-xl border border-slate-800 bg-panel">
        <table className="w-full text-left text-sm">
          <thead className="text-slate-400">
            <tr>
              <th className="px-4 py-2">Source IP</th>
              <th>Dest</th>
              <th>Flows</th>
              <th>Attacks</th>
              <th>Last verdict</th>
              <th>Risk</th>
            </tr>
          </thead>
          <tbody>
            {(data?.ips || []).map((row) => (
              <tr key={row.source_ip} className="border-t border-slate-800">
                <td className="px-4 py-2 font-mono">{row.source_ip}</td>
                <td>{row.dest_ip}</td>
                <td>{row.event_count}</td>
                <td className={row.attack_count ? "text-rose-400" : ""}>{row.attack_count}</td>
                <td>
                  {row.last_prediction} {row.last_attack_type || ""}
                </td>
                <td>{row.last_risk}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
