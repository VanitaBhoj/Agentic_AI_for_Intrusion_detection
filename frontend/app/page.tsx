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
    <div className="space-y-8">
      <div className="flex items-end justify-between">
        <div>
          <h2 className="text-2xl font-semibold">Live CICIDS2017 detection</h2>
          <p className="text-sm text-slate-400">
            Replays every flow across all 10.0.0.0/16 source IPs. {live}
          </p>
        </div>
        <div className="flex gap-2">
          <button
            onClick={startStream}
            disabled={!streamStatusReady || streamRunning || streamRequestPending}
            className="rounded bg-cyan-700 px-3 py-1 text-sm disabled:cursor-not-allowed disabled:opacity-50"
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
            className="rounded border border-slate-700 px-3 py-1 text-sm disabled:cursor-not-allowed disabled:opacity-50"
          >
            Stop
          </button>
          <button onClick={refresh} className="rounded border border-slate-700 px-3 py-1 text-sm">
            Refresh
          </button>
        </div>
      </div>
      {error && <p className="rounded border border-amber-700 bg-amber-950/40 p-3 text-amber-200">{error}</p>}
      {streamRunning && (
        <p className="text-sm text-cyan-300">
          Streaming {stats?.stream?.processed ?? 0} flows ·{" "}
          {stats?.stream?.attacks ?? 0} attacks · last IP{" "}
          {stats?.stream?.last_source_ip || "unknown"}
        </p>
      )}
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <Stat label="Processed flows" value={stats?.processed_flows ?? stats?.stream?.processed ?? 0} />
        <Stat label="Unique IPs" value={stats?.unique_ips ?? 0} />
        <Stat label="Attacking IPs" value={stats?.attacking_ips ?? 0} />
        <Stat label="Open incidents" value={stats?.open_incidents ?? 0} />
      </div>
      <section className="rounded-xl border border-slate-800 bg-panel p-4">
        <h3 className="mb-3 font-medium">Recent alerts</h3>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="text-slate-400">
              <tr>
                <th className="py-2">Time</th>
                <th>Src → Dst</th>
                <th>Verdict</th>
                <th>Type</th>
                <th>Risk</th>
                <th>Incident</th>
              </tr>
            </thead>
            <tbody>
              {events.map((event) => (
                <tr key={event.event_id} className="border-t border-slate-800">
                  <td className="py-2 text-slate-400">{event.timestamp?.slice(11, 19)}</td>
                  <td>
                    {event.source_ip || "?"} → {event.dest_ip || "?"}
                  </td>
                  <td>
                    <span className={event.prediction === "ATTACK" ? "text-rose-400" : "text-emerald-400"}>
                      {event.final_detection_label || event.prediction}
                    </span>
                    <span className="block text-xs text-slate-500">
                      ML model:{" "}
                      {event.ml_model_label === 0
                        ? "BENIGN"
                        : event.ml_model_label === 1
                          ? "ATTACK"
                          : "Unavailable"}
                    </span>
                  </td>
                  <td>{event.attack_type || "-"}</td>
                  <td>
                    {event.risk_score} / {event.severity}
                  </td>
                  <td>
                    {event.incident_id ? (
                      <Link className="text-cyan-400" href={`/incidents/${event.incident_id}`}>
                        open
                      </Link>
                    ) : (
                      "-"
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}

function Stat({ label, value }: { label: string; value: number }) {
  return (
    <div className="rounded-xl border border-slate-800 bg-panel p-4">
      <p className="text-xs uppercase tracking-wide text-slate-400">{label}</p>
      <p className="mt-2 text-2xl font-semibold">{value}</p>
    </div>
  );
}
