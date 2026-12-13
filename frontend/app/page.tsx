"use client";

import { useEffect, useRef, useState } from "react";
import Link from "next/link";
import { API_BASE, apiGet, apiPost } from "../lib/api";

type Stats = {
  total_events: number;
  total_attacks: number;
  benign_events: number;
  avg_risk: number;
  open_incidents: number;
  unique_ips?: number;
  attacking_ips?: number;
  processed_flows?: number;
  stream?: {
    running: boolean;
    processed: number;
    attacks: number;
    unique_ips: number;
    last_source_ip?: string | null;
    last_prediction?: string | null;
    dataset?: string;
    error?: string | null;
  };
};

type StreamStatus = {
  running: boolean;
  task_active?: boolean;
  processed: number;
  attacks: number;
  unique_ips: number;
  last_source_ip: string | null;
  last_prediction: string | null;
  dataset: string;
  error: string | null;
};

type EventRow = {
  event_id: string;
  timestamp: string;
  source_ip?: string;
  dest_ip?: string;
  prediction: string;
  final_detection_label?: string;
  ml_model_label?: number | null;
  attack_type?: string;
  risk_score: number;
  severity: string;
  incident_id?: string;
};

export default function OverviewPage() {
  const [stats, setStats] = useState<Stats | null>(null);
  const [events, setEvents] = useState<EventRow[]>([]);
  const [error, setError] = useState<string>("");
  const [live, setLive] = useState<string>("idle");
  const [streamRunning, setStreamRunning] = useState(false);
  const [streamStatusReady, setStreamStatusReady] = useState(false);
  const [streamRequestPending, setStreamRequestPending] = useState(false);
  const streamRequestPendingRef = useRef(false);
  const streamRunningRef = useRef(false);
  const streamStatusVersionRef = useRef(0);

  function updateStreamRunning(running: boolean) {
    streamRunningRef.current = running;
    setStreamRunning(running);
  }

  async function refresh() {
    const streamStatusVersion = streamStatusVersionRef.current;
    try {
      const [s, e] = await Promise.all([
        apiGet<Stats>("/stats"),
        apiGet<{ events: EventRow[] }>("/events?limit=25"),
      ]);
      setStats(s);
      if (streamStatusVersion === streamStatusVersionRef.current) {
        updateStreamRunning(s.stream?.running ?? false);
      }
      setStreamStatusReady(true);
      setEvents(e.events);
      setError(s.stream?.error || "");
    } catch {
      setStreamStatusReady(true);
      setError("Backend is not reachable on http://127.0.0.1:8000. Start FastAPI first.");
    }
  }

  useEffect(() => {
    refresh();
    const timer = setInterval(refresh, 4000);
    const wsUrl = API_BASE.replace("http", "ws") + "/ws/alerts";
    let socket: WebSocket | null = null;
    let disposed = false;
    const connectTimer = setTimeout(() => {
      if (disposed) return;
      socket = new WebSocket(wsUrl);
      socket.onopen = () => {
        if (!disposed) setLive("websocket connected");
      };
      socket.onmessage = (msg) => {
        if (disposed) return;
        const data = JSON.parse(msg.data);
        if (
          data.type === "status" &&
          typeof data.task_active === "boolean"
        ) {
          streamStatusVersionRef.current += 1;
          updateStreamRunning(data.task_active);
        } else if (
          data.type === "status" &&
          !data.finished &&
          !data.stopped &&
          typeof data.running === "boolean"
        ) {
          streamStatusVersionRef.current += 1;
          updateStreamRunning(data.running);
        }
        if (data.type === "error") {
          setError(data.error || "CSV replay failed.");
        }
        if (data.type === "alert") {
          setLive(`${data.prediction} ${data.source_ip} ${data.attack_type || ""}`.trim());
          setEvents((current) => [
            {
              event_id: data.event_id,
              timestamp: new Date().toISOString(),
              source_ip: data.source_ip,
              dest_ip: data.dest_ip,
              prediction: data.prediction,
              attack_type: data.attack_type,
              risk_score: data.risk_score,
              severity: data.severity,
              incident_id: data.incident_id,
            },
            ...current,
          ].slice(0, 25));
        }
      };
      socket.onerror = () => {
        if (!disposed) setLive("websocket unavailable");
      };
      socket.onclose = () => {
        if (!disposed) setLive("websocket disconnected");
      };
    }, 0);
    return () => {
      disposed = true;
      clearTimeout(connectTimer);
      clearInterval(timer);
      socket?.close();
    };
  }, []);

  async function startStream() {
    if (
      streamRequestPendingRef.current ||
      streamRunningRef.current ||
      !streamStatusReady
    ) {
      return;
    }

    streamRequestPendingRef.current = true;
    streamStatusVersionRef.current += 1;
    setStreamRequestPending(true);
    setError("");
    try {
      const status = await apiPost<StreamStatus>("/stream/start", {
        rate: 80,
        limit: null,
      });
      streamStatusVersionRef.current += 1;
      updateStreamRunning(status.running);
      setStats((current) =>
        current ? { ...current, stream: status } : current,
      );
      await refresh();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : String(reason));
      if (
        reason instanceof Error &&
        reason.message.includes("already running.")
      ) {
        streamStatusVersionRef.current += 1;
        updateStreamRunning(true);
      }
    } finally {
      streamRequestPendingRef.current = false;
      setStreamRequestPending(false);
    }
  }

  async function stopStream() {
    if (streamRequestPendingRef.current || !streamRunningRef.current) return;

    streamRequestPendingRef.current = true;
    streamStatusVersionRef.current += 1;
    setStreamRequestPending(true);
    setError("");
    try {
      const status = await apiPost<StreamStatus>("/stream/stop", {});
      streamStatusVersionRef.current += 1;
      updateStreamRunning(status.running);
      setStats((current) =>
        current ? { ...current, stream: status } : current,
      );
      await refresh();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : String(reason));
    } finally {
      streamRequestPendingRef.current = false;
      setStreamRequestPending(false);
    }
  }

  return (
    <div className="space-y-7">
      <section className="relative overflow-hidden rounded-2xl bg-gradient-to-br from-slate-950 via-slate-900 to-teal-950 px-6 py-7 text-white shadow-xl shadow-slate-900/10 sm:px-8 sm:py-8">
        <div aria-hidden="true" className="pointer-events-none absolute -right-10 -top-20 h-72 w-72 rounded-full border border-teal-300/10" />
        <div aria-hidden="true" className="pointer-events-none absolute -right-2 -top-12 h-56 w-56 rounded-full border border-teal-300/10" />
        <div className="relative flex flex-col gap-6 xl:flex-row xl:items-end xl:justify-between">
          <div className="max-w-2xl">
            <p className="mb-3 flex items-center gap-2 text-xs font-semibold uppercase tracking-[0.18em] text-teal-300">
              <span className="h-1.5 w-1.5 rounded-full bg-teal-300" />
              Security operations center
            </p>
            <h2 className="text-2xl font-semibold tracking-tight sm:text-3xl">Threat monitoring overview</h2>
            <p className="mt-2 max-w-xl text-sm leading-6 text-slate-300">
              Monitor network activity, surface suspicious behavior, and coordinate incident response from one workspace.
            </p>
            <p className="mt-4 flex items-center gap-2 text-xs text-slate-400">
              <span className={`h-2 w-2 rounded-full ${streamRunning ? "animate-pulse bg-emerald-400" : "bg-slate-500"}`} />
              {streamRunning ? "Live traffic replay is active" : "Traffic replay is idle"}
              <span className="text-slate-600">·</span>
              CICIDS2017 dataset
            </p>
          </div>
          <div className="flex flex-wrap gap-2">
            <button
              onClick={startStream}
              disabled={!streamStatusReady || streamRunning || streamRequestPending}
              className="rounded-lg bg-teal-400 px-4 py-2.5 text-sm font-semibold text-slate-950 shadow-lg shadow-teal-950/20 hover:bg-teal-300 disabled:cursor-not-allowed disabled:opacity-50"
            >
              {streamRequestPending && !streamRunning
                ? "Starting…"
                : streamRunning
                  ? "Stream running"
                  : "Start live stream"}
            </button>
            <button
              onClick={stopStream}
              disabled={!streamRunning || streamRequestPending}
              className="rounded-lg border border-white/15 bg-white/5 px-4 py-2.5 text-sm font-medium text-white hover:bg-white/10 disabled:cursor-not-allowed disabled:opacity-40"
            >
              Stop stream
            </button>
            <button
              onClick={refresh}
              className="rounded-lg border border-white/15 bg-white/5 px-4 py-2.5 text-sm font-medium text-white hover:bg-white/10"
            >
              Refresh
            </button>
          </div>
        </div>
      </section>

      {error && (
        <p role="alert" className="rounded-xl border border-amber-200 bg-amber-50 px-4 py-3 text-sm text-amber-900 shadow-sm">
          {error}
        </p>
      )}
      {streamRunning && (
        <p className="flex flex-wrap items-center gap-x-2 gap-y-1 rounded-xl border border-teal-100 bg-teal-50 px-4 py-3 text-sm text-teal-900">
          <span className="font-semibold">Replay in progress</span>
          <span className="text-teal-700">·</span>
          {stats?.stream?.processed ?? 0} flows processed
          <span className="text-teal-700">·</span>
          {stats?.stream?.attacks ?? 0} attacks detected
          <span className="text-teal-700">·</span>
          Last source {stats?.stream?.last_source_ip || "unknown"}
        </p>
      )}

      <section aria-label="Detection metrics" className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <Stat label="Processed flows" value={stats?.processed_flows ?? stats?.stream?.processed ?? 0} hint="Network records analyzed" tone="blue" />
        <Stat label="Unique IPs" value={stats?.unique_ips ?? 0} hint="Observed source addresses" tone="teal" />
        <Stat label="Attacking IPs" value={stats?.attacking_ips ?? 0} hint="Sources with attack activity" tone="rose" />
        <Stat label="Open incidents" value={stats?.open_incidents ?? 0} hint="Requiring analyst attention" tone="amber" />
      </section>

      <section aria-labelledby="recent-alerts-heading" className="table-shell">
        <div className="flex flex-col gap-3 border-b border-slate-100 px-5 py-5 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <h3 id="recent-alerts-heading" className="font-semibold text-slate-900">Recent alerts</h3>
            <p className="mt-1 text-xs text-slate-500">Latest detection events from the monitored network</p>
          </div>
          <span className="w-fit rounded-full border border-slate-200 bg-slate-50 px-3 py-1 text-xs font-medium text-slate-600">
            {events.length} {events.length === 1 ? "event" : "events"} shown
          </span>
        </div>
        <div className="overflow-x-auto">
          <table className="dashboard-table w-full min-w-[850px] text-left text-sm">
            <thead>
              <tr>
                <th>Time</th>
                <th>Source → destination</th>
                <th>Verdict</th>
                <th>Attack type</th>
                <th>Risk</th>
                <th>Incident</th>
              </tr>
            </thead>
            <tbody>
              {events.map((event) => (
                <tr key={event.event_id}>
                  <td className="whitespace-nowrap font-mono text-xs text-slate-500">
                    {event.timestamp?.slice(11, 19) || "—"}
                  </td>
                  <td className="font-mono text-xs text-slate-700">
                    {event.source_ip || "?"} <span className="px-1 text-slate-400">→</span> {event.dest_ip || "?"}
                  </td>
                  <td>
                    <span className={`inline-flex rounded-full px-2.5 py-1 text-[11px] font-bold tracking-wide ${
                      event.prediction === "ATTACK"
                        ? "bg-rose-50 text-rose-700 ring-1 ring-inset ring-rose-200"
                        : "bg-emerald-50 text-emerald-700 ring-1 ring-inset ring-emerald-200"
                    }`}>
                      {event.final_detection_label || event.prediction}
                    </span>
                    <span className="mt-1 block text-[11px] text-slate-500">
                      ML model:{" "}
                      {event.ml_model_label === 0
                        ? "BENIGN"
                        : event.ml_model_label === 1
                          ? "ATTACK"
                          : "Unavailable"}
                    </span>
                  </td>
                  <td className="text-slate-600">{event.attack_type || "—"}</td>
                  <td>
                    <span className="font-semibold tabular-nums text-slate-800">{event.risk_score}</span>
                    <span className="ml-1.5 text-xs text-slate-500">{event.severity}</span>
                  </td>
                  <td>
                    {event.incident_id ? (
                      <Link className="font-semibold text-teal-700 hover:text-teal-900" href={`/incidents/${event.incident_id}`}>
                        View incident <span aria-hidden="true">→</span>
                      </Link>
                    ) : (
                      <span className="text-slate-400">—</span>
                    )}
                  </td>
                </tr>
              ))}
              {!events.length && (
                <tr>
                  <td colSpan={6} className="px-4 py-12 text-center">
                    <span className="mx-auto mb-3 flex h-10 w-10 items-center justify-center rounded-full bg-slate-100 text-slate-500">
                      <svg aria-hidden="true" viewBox="0 0 20 20" fill="none" className="h-5 w-5">
                        <path d="M3 10h3l2-5 4 10 2-5h3" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" />
                      </svg>
                    </span>
                    <p className="font-medium text-slate-700">No detection events yet</p>
                    <p className="mt-1 text-xs text-slate-500">Start the live stream to begin monitoring CICIDS2017 traffic.</p>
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

function Stat({
  label,
  value,
  hint,
  tone,
}: {
  label: string;
  value: number;
  hint: string;
  tone: "blue" | "teal" | "rose" | "amber";
}) {
  const accent = {
    blue: "bg-blue-500",
    teal: "bg-teal-500",
    rose: "bg-rose-500",
    amber: "bg-amber-500",
  }[tone];
  return (
    <div className="surface-card group relative overflow-hidden p-5 hover:-translate-y-0.5 hover:shadow-lg hover:shadow-slate-900/5">
      <span className={`absolute inset-x-0 top-0 h-1 ${accent}`} />
      <div className="flex items-start justify-between gap-3">
        <div>
          <p className="text-xs font-semibold uppercase tracking-[0.12em] text-slate-500">{label}</p>
          <p className="mt-3 text-3xl font-semibold tracking-tight text-slate-900 tabular-nums">{value.toLocaleString("en-US")}</p>
          <p className="mt-1.5 text-xs text-slate-500">{hint}</p>
        </div>
        <span className={`mt-0.5 h-2.5 w-2.5 rounded-full ${accent} ring-4 ring-slate-50`} />
      </div>
    </div>
  );
}
