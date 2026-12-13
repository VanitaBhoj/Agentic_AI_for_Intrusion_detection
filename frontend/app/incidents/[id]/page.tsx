"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import { useParams } from "next/navigation";
import { API_BASE, apiGet, apiPost } from "../../../lib/api";

type JsonRecord = Record<string, unknown>;
type AgentStatus = "WAITING" | "RUNNING" | "COMPLETED" | "FAILED";

type Investigation = {
  title?: string;
  summary?: string;
  investigation_summary?: string;
  tools_used?: string[];
  source_ip?: string;
  dest_ip?: string;
  destination_ip?: string;
  failed_login_count?: number;
  login_attempts?: JsonRecord[];
  previous_alerts?: JsonRecord[];
  ip_history?: JsonRecord[];
  related_connections?: JsonRecord[];
  rule_evidence?: JsonRecord[];
  evidence?: JsonRecord[];
  alert_ids?: string[];
  asset?: JsonRecord;
  asset_context?: JsonRecord;
};

type MitreMapping = {
  tactic_name?: string | null;
  tactic_id?: string | null;
  technique_name?: string | null;
  technique_id?: string | null;
  justification?: string | null;
  confidence?: number | null;
  evidence_ids?: string[];
  mapping_status?: string;
};

type RiskAssessment = {
  risk_score?: number | null;
  severity?: string | null;
  confidence?: number | null;
  risk_factors?: string[];
  assessment_summary?: string | null;
};

type ActionRationale = {
  action?: string;
  rationale?: string;
};

type SimulationResult = {
  mode?: string;
  simulated_at?: string;
  target?: Record<string, unknown>;
  actions?: Array<{ description: string; status: string }>;
  message?: string;
};

type Recommendation = {
  incident_id?: string;
  playbook_id?: string | null;
  recommended_actions?: string[];
  action_rationales?: ActionRationale[];
  disruptive_actions?: string[];
  non_disruptive_actions?: string[];
  disruptive?: boolean | null;
  requires_approval?: boolean | null;
  status?: string;
  risk_level?: string | null;
  execution_status?: string;
  simulation_result?: SimulationResult | null;
  rationale?: string | null;
  response_action_id?: string;
  workflow_metadata?: {
    approval_status?: string;
    decision?: string | null;
    decided_by?: string | null;
    decided_at?: string | null;
    execution_status?: string;
    simulation_result?: SimulationResult | null;
  };
};

type Analysis = {
  title?: string;
  narrative?: string;
  llm_used?: boolean;
  attack_type?: string | null;
  confidence?: number | null;
  evidence_ids?: string[];
  alert_ids?: string[];
  mitre_agent?: MitreMapping;
  risk_assessment?: RiskAssessment;
};

type IncidentReport = {
  report_id?: string;
  incident_id?: string;
  generated_at?: string;
  executive_summary?: string | null;
  incident_information?: JsonRecord;
  detection_details?: JsonRecord;
  investigation_findings?: JsonRecord;
  incident_timeline?: JsonRecord[];
  attack_details?: JsonRecord | null;
  mitre_mapping?: JsonRecord | null;
  risk_assessment?: JsonRecord | null;
  response_details?: Recommendation | null;
  human_approval_history?: JsonRecord[];
  evidence_references?: string[];
  recommendations?: string[];
};

type IncidentEvent = JsonRecord & {
  event_id?: string;
  timestamp?: string;
  prediction?: string;
  attack_type?: string | null;
  risk_score?: number;
  severity?: string;
};

type ResponseAction = {
  action_id: string;
  playbook_id?: string | null;
  status: string;
  actions: string[];
  decided_by?: string | null;
  decided_at?: string | null;
};

type AgentRun = {
  run_id: string;
  created_at: string;
  investigation?: Investigation;
  analysis?: Analysis;
  recommendation?: Recommendation;
  report?: IncidentReport;
  steps?: Array<{ step: number; name: string; status: string }>;
  errors?: string[];
};

type Incident = {
  incident_id: string;
  status: string;
  risk_score: number | null;
  severity: string | null;
  attack_type?: string | null;
  source_ip?: string | null;
  dest_ip?: string | null;
  event_count: number;
  events: IncidentEvent[];
  agent_runs: AgentRun[];
  response_actions: ResponseAction[];
};

type WorkflowResult = {
  steps?: Array<{ step: number; name: string; status: string }>;
  errors?: string[];
  report?: IncidentReport | null;
};

const STAGES = [
  { step: 1, name: "Investigation Agent", accent: "border-cyan-800" },
  { step: 2, name: "Threat Analysis Agent", accent: "border-violet-800" },
  { step: 3, name: "MITRE ATT&CK Agent", accent: "border-fuchsia-800" },
  { step: 4, name: "Risk Assessment Agent", accent: "border-amber-800" },
  { step: 5, name: "Response Agent", accent: "border-rose-300" },
  { step: 6, name: "Reporting Agent", accent: "border-emerald-300" },
];

function text(value: unknown, fallback = "Unavailable"): string {
  if (value === null || value === undefined || value === "") return fallback;
  return String(value);
}

function confidence(value: number | null | undefined): string {
  return typeof value === "number" ? `${(value * 100).toFixed(0)}%` : "Unavailable";
}

function getStageStatus(
  stage: (typeof STAGES)[number],
  incident: Incident | null,
  execution: WorkflowResult | null,
  workflowRunning: boolean,
): AgentStatus {
  if (workflowRunning) return "WAITING";

  const explicitStep = execution?.steps?.find(
    (item) => item.step === stage.step || item.name === stage.name,
  );
  if (explicitStep) {
    if (explicitStep.status === "complete") return "COMPLETED";
    if (explicitStep.status === "error") return "FAILED";
    return "WAITING";
  }

  const run = incident?.agent_runs?.[0];
  if (!run) return "WAITING";
  const analysis = run.analysis;
  switch (stage.step) {
    case 1:
      return run.investigation ? "COMPLETED" : "WAITING";
    case 2:
      return analysis?.narrative || analysis?.attack_type
        ? "COMPLETED"
        : "WAITING";
    case 3: {
      const mapping = analysis?.mitre_agent;
      if (!mapping) return "WAITING";
      return mapping.justification?.toLowerCase().includes("mapping failed")
        ? "FAILED"
        : "COMPLETED";
    }
    case 4: {
      const risk = analysis?.risk_assessment;
      if (!risk) return "WAITING";
      return risk.assessment_summary
        ?.startsWith("Risk assessment could not be completed")
        ? "FAILED"
        : "COMPLETED";
    }
    case 5:
      return run.recommendation ? "COMPLETED" : "WAITING";
    case 6:
      return run.report ? "COMPLETED" : "WAITING";
    default:
      return "WAITING";
  }
}

function statusFromSteps(
  incident: Incident | null,
  execution: WorkflowResult | null,
  workflowRunning: boolean,
  requestFailed: boolean,
): AgentStatus {
  if (workflowRunning) return "RUNNING";
  if (requestFailed) return "FAILED";
  const statuses = STAGES.map((stage) =>
    getStageStatus(stage, incident, execution, false),
  );
  if (statuses.includes("FAILED")) return "FAILED";
  return statuses.every((status) => status === "COMPLETED")
    ? "COMPLETED"
    : "WAITING";
}

function StatusBadge({ status }: { status: AgentStatus }) {
  const colors: Record<AgentStatus, string> = {
    WAITING: "border-slate-300 bg-slate-100 text-slate-700",
    RUNNING: "border-cyan-300 bg-cyan-50 text-cyan-800",
    COMPLETED: "border-emerald-300 bg-emerald-50 text-emerald-700",
    FAILED: "border-rose-300 bg-rose-50 text-rose-700",
  };
  return (
    <span
      className={`inline-flex rounded-full border px-2.5 py-1 text-xs font-semibold tracking-wide ${colors[status]}`}
    >
      {status}
    </span>
  );
}

function ApprovalBadge({ status }: { status: string }) {
  const colors: Record<string, string> = {
    PENDING_APPROVAL: "border-amber-300 bg-amber-50 text-amber-800",
    APPROVED: "border-emerald-300 bg-emerald-50 text-emerald-700",
    REJECTED: "border-rose-300 bg-rose-50 text-rose-700",
    RECOMMENDED: "border-cyan-300 bg-cyan-50 text-cyan-800",
  };
  return (
    <span
      className={`inline-flex rounded-full border px-2.5 py-1 text-xs font-semibold tracking-wide ${
        colors[status] || "border-slate-300 bg-slate-100 text-slate-700"
      }`}
    >
      {status}
    </span>
  );
}

function JsonBlock({ value, showRaw = true }: { value: unknown; showRaw?: boolean }) {
  if (value === null || value === undefined) {
    return <p className="text-sm text-slate-500">Not available.</p>;
  }
  if (Array.isArray(value)) {
    if (!value.length) return <p className="text-sm text-slate-500">No items recorded.</p>;
    return (
      <>
        <ul className="space-y-2">
          {value.map((item, index) => (
            <li key={index} className="rounded-lg border border-slate-200 bg-white p-3">
              <JsonValue value={item} />
            </li>
          ))}
        </ul>
        {showRaw && <RawJson value={value} />}
      </>
    );
  }
  if (typeof value === "object") {
    const entries = Object.entries(value as Record<string, unknown>);
    if (!entries.length) return <p className="text-sm text-slate-500">No details recorded.</p>;
    return (
      <>
        <dl className="grid gap-x-6 gap-y-3 sm:grid-cols-2">
          {entries.map(([key, item]) => (
            <div key={key} className="min-w-0">
              <dt className="text-[11px] font-semibold uppercase tracking-wide text-slate-500">
                {formatFieldName(key)}
              </dt>
              <dd className="mt-1 break-words text-sm text-slate-800">
                <JsonValue value={item} />
              </dd>
            </div>
          ))}
        </dl>
        {showRaw && <RawJson value={value} />}
      </>
    );
  }
  return (
    <div className="text-sm leading-6 text-slate-700">{String(value)}</div>
  );
}

function JsonValue({ value }: { value: unknown }) {
  if (value === null || value === undefined || value === "") {
    return <span className="text-slate-400">Not available</span>;
  }
  if (typeof value === "boolean") return <span>{value ? "Yes" : "No"}</span>;
  if (typeof value === "object") return <JsonBlock value={value} showRaw={false} />;
  return <span>{String(value)}</span>;
}

function RawJson({ value }: { value: unknown }) {
  return (
    <details className="mt-3 border-t border-slate-200 pt-2">
      <summary className="cursor-pointer text-xs font-medium text-slate-500 hover:text-teal-700">
        View raw JSON (developer)
      </summary>
      <pre className="mt-2 max-h-80 overflow-auto whitespace-pre-wrap break-words rounded-lg border border-slate-200 bg-slate-50 p-3 text-xs leading-5 text-slate-700">
        {JSON.stringify(value, null, 2)}
      </pre>
    </details>
  );
}

function formatFieldName(value: string) {
  return value
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .replace(/[_-]+/g, " ")
    .replace(/\b\w/g, (letter) => letter.toUpperCase());
}

function DataList({
  title,
  items,
}: {
  title: string;
  items?: unknown[];
}) {
  return (
    <div className="space-y-2">
      <h4 className="text-xs font-semibold uppercase tracking-wide text-slate-600">
        {title}
      </h4>
      {items?.length ? (
        <ul className="space-y-2">
          {items.map((item, index) => (
            <li
              key={index}
              className="rounded-lg border border-slate-200 bg-slate-50 p-3 text-sm text-slate-700"
            >
              {typeof item === "string" ? (
                item
              ) : (
                <JsonBlock value={item} />
              )}
            </li>
          ))}
        </ul>
      ) : (
        <p className="text-sm text-slate-600">No recorded data.</p>
      )}
    </div>
  );
}

function Field({
  label,
  value,
}: {
  label: string;
  value: unknown;
}) {
  return (
    <div>
      <dt className="text-xs uppercase tracking-wide text-slate-600">{label}</dt>
      <dd className="mt-1 break-words text-sm text-slate-800">{text(value)}</dd>
    </div>
  );
}

function StageCard({
  stage,
  status,
  defaultOpen,
  children,
}: {
  stage: (typeof STAGES)[number];
  status: AgentStatus;
  defaultOpen?: boolean;
  children: React.ReactNode;
}) {
  return (
    <details
      className={`group rounded-xl border ${stage.accent} bg-panel`}
      open={defaultOpen}
    >
      <summary className="flex cursor-pointer list-none items-center justify-between gap-3 p-4 marker:hidden">
        <div>
          <p className="font-semibold text-slate-900">
            <span className="mr-2 font-mono text-slate-600">
              {String(stage.step).padStart(2, "0")}
            </span>
            {stage.name}
          </p>
          <p className="mt-1 text-xs text-slate-600">Expand for agent output</p>
        </div>
        <StatusBadge status={status} />
      </summary>
      <div className="space-y-5 border-t border-slate-200 p-4">{children}</div>
    </details>
  );
}

export default function IncidentDetailPage() {
  const params = useParams<{ id: string }>();
  const incidentId = params.id;
  const [incident, setIncident] = useState<Incident | null>(null);
  const [execution, setExecution] = useState<WorkflowResult | null>(null);
  const [report, setReport] = useState<IncidentReport | null>(null);
  const [reportVisible, setReportVisible] = useState(false);
  const [loadingIncident, setLoadingIncident] = useState(true);
  const [workflowRunning, setWorkflowRunning] = useState(false);
  const [workflowRequestFailed, setWorkflowRequestFailed] = useState(false);
  const [workflowRequestError, setWorkflowRequestError] = useState("");
  const [pageError, setPageError] = useState("");
  const [message, setMessage] = useState("");
  const [decisionPendingId, setDecisionPendingId] = useState<string | null>(null);
  const [reportLoading, setReportLoading] = useState(false);
  const [reportError, setReportError] = useState("");
  const workflowRequestPendingRef = useRef(false);
  const decisionRequestPendingRef = useRef(false);

  const load = useCallback(async () => {
    const data = await apiGet<Incident>(
      `/incidents/${encodeURIComponent(incidentId)}`,
    );
    setIncident(data);
    setReport(data.agent_runs?.[0]?.report ?? null);
    return data;
  }, [incidentId]);

  const loadReport = useCallback(async (show = true) => {
    setReportLoading(true);
    setReportError("");
    try {
      const data = await apiGet<IncidentReport>(
        `/reports/${encodeURIComponent(incidentId)}`,
      );
      setReport(data);
      if (show) setReportVisible(true);
    } catch (error) {
      setReportError(
        error instanceof Error ? error.message : "Could not load incident report.",
      );
    } finally {
      setReportLoading(false);
    }
  }, [incidentId]);

  useEffect(() => {
    let active = true;
    setLoadingIncident(true);
    setPageError("");
    setIncident(null);
    setExecution(null);
    setReport(null);
    setReportVisible(false);
    setWorkflowRequestFailed(false);
    setWorkflowRequestError("");
    setMessage("");
    setReportError("");
    workflowRequestPendingRef.current = false;
    decisionRequestPendingRef.current = false;
    load()
      .catch((error) => {
        if (active) {
          setPageError(
            error instanceof Error ? error.message : "Could not load incident.",
          );
        }
      })
      .finally(() => {
        if (active) setLoadingIncident(false);
      });
    return () => {
      active = false;
    };
  }, [load]);

  async function investigate() {
    if (workflowRequestPendingRef.current) return;
    workflowRequestPendingRef.current = true;
    setWorkflowRunning(true);
    setWorkflowRequestFailed(false);
    setWorkflowRequestError("");
    setExecution(null);
    setMessage("");
    setPageError("");
    try {
      const result = await apiPost<WorkflowResult>(
        `/incidents/${encodeURIComponent(incidentId)}/investigate`,
        {},
      );
      setExecution(result);
      try {
        await load();
        if (reportVisible) await loadReport();
      } catch (error) {
        setPageError(
          `Workflow returned results, but incident refresh failed: ${
            error instanceof Error ? error.message : "unknown error"
          }`,
        );
      }
      if (result.errors?.length) {
        setMessage(`Workflow finished with errors: ${result.errors.join("; ")}`);
      } else {
        setMessage("AI investigation workflow finished.");
      }
    } catch (error) {
      const details =
        error instanceof Error ? error.message : "Agent workflow failed.";
      setWorkflowRequestFailed(true);
      setWorkflowRequestError(details);
    } finally {
      workflowRequestPendingRef.current = false;
      setWorkflowRunning(false);
    }
  }

  async function decide(actionId: string, decision: "APPROVED" | "REJECTED") {
    if (decisionRequestPendingRef.current) return;
    decisionRequestPendingRef.current = true;
    setDecisionPendingId(actionId);
    setPageError("");
    setMessage("");
    try {
      await apiPost(`/responses/${encodeURIComponent(actionId)}/decide`, {
        decision,
        analyst: "soc-analyst",
      });
      await load();
      await loadReport(false);
      setMessage(`Response recommendation ${decision.toLowerCase()}.`);
    } catch (error) {
      setPageError(
        error instanceof Error
          ? error.message
          : `Could not ${decision.toLowerCase()} response recommendation.`,
      );
    } finally {
      decisionRequestPendingRef.current = false;
      setDecisionPendingId(null);
    }
  }

  const latestRun = incident?.agent_runs?.[0];
  const investigation = latestRun?.investigation;
  const analysis = latestRun?.analysis;
  const mapping = analysis?.mitre_agent;
  const risk = analysis?.risk_assessment;
  const recommendation = latestRun?.recommendation;
  const recommendationActionId = recommendation?.response_action_id;
  const latestResponseAction = incident?.response_actions?.find(
    (action) => action.action_id === recommendationActionId,
  );
  const sortedActions = incident?.response_actions ?? [];
  const hasReport = Boolean(report || latestRun?.report);
  const targetAssetName =
    investigation?.asset?.name || investigation?.asset_context?.name;
  const investigationRuleNames = Array.from(
    new Set(
      (investigation?.rule_evidence ?? [])
        .map((item) => item.name)
        .filter((name): name is string => typeof name === "string" && Boolean(name)),
    ),
  );
  const statuses = STAGES.map((stage) => ({
    stage,
    status: getStageStatus(stage, incident, execution, workflowRunning),
  }));
  const overallStatus = statusFromSteps(
    incident,
    execution,
    workflowRunning,
    workflowRequestFailed,
  );
  const evidenceIds = Array.from(
    new Set([
      ...(analysis?.evidence_ids ?? []),
      ...(analysis?.alert_ids ?? []),
      ...(investigation?.alert_ids ?? []),
    ]),
  );
  const mappingUnknown =
    !mapping ||
    mapping.mapping_status === "unknown" ||
    (!mapping.technique_id && !mapping.technique_name);
  const reportData = report ?? latestRun?.report ?? null;

  if (loadingIncident && !incident) {
    return <p className="text-slate-600">Loading incident...</p>;
  }
  if (!incident) {
    return (
      <section className="rounded-xl border border-rose-300 bg-rose-50 p-5">
        <h2 className="font-semibold text-rose-800">Incident unavailable</h2>
        <p className="mt-2 text-sm text-rose-700">
          {pageError || "The incident could not be loaded."}
        </p>
      </section>
    );
  }

  return (
    <div className="space-y-6">
      <header className="rounded-xl border border-slate-200 bg-panel p-5">
        <div className="flex flex-col gap-4 lg:flex-row lg:items-start lg:justify-between">
          <div className="space-y-2">
            <p className="text-xs uppercase tracking-wide text-cyan-700">
              Incident · {incident.incident_id}
            </p>
            <h1 className="text-2xl font-semibold text-slate-900">
              {incident.attack_type || "Unclassified activity"}
            </h1>
            <p className="text-sm text-slate-600">
              {text(incident.source_ip)} → {text(incident.dest_ip)} · Incident
              lifecycle: {text(incident.status)} · risk{" "}
              {text(incident.risk_score)} ({text(incident.severity)})
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-3">
            <div className="flex items-center gap-2">
              <span className="text-xs uppercase tracking-wide text-slate-600">
                Workflow
              </span>
              <StatusBadge status={overallStatus} />
            </div>
            <button
              onClick={investigate}
              disabled={workflowRunning || loadingIncident}
              className="rounded bg-cyan-700 px-4 py-2 text-sm font-medium text-white hover:bg-cyan-600 disabled:cursor-not-allowed disabled:opacity-50"
            >
              {workflowRunning ? "Investigation running..." : "Run AI Investigation"}
            </button>
          </div>
        </div>
        {workflowRunning && (
          <p className="mt-4 rounded-lg border border-cyan-300 bg-cyan-50 p-3 text-sm text-cyan-800">
            The workflow is running. This API returns per-agent outcomes after
            the sequential run completes; individual stage progress is not
            streamed.
          </p>
        )}
        {message && (
          <p className="mt-4 rounded-lg border border-emerald-300 bg-emerald-50 p-3 text-sm text-emerald-800">
            {message}
          </p>
        )}
        {(pageError || workflowRequestError) && (
          <p className="mt-4 rounded-lg border border-rose-300 bg-rose-50 p-3 text-sm text-rose-800">
            {pageError || workflowRequestError}
          </p>
        )}
      </header>

      <section aria-label="Six-agent workflow" className="space-y-3">
        <div className="flex flex-wrap items-end justify-between gap-2">
          <div>
            <h2 className="font-semibold text-slate-900">Investigation workflow</h2>
            <p className="text-xs text-slate-600">
              Stage outcomes come from the workflow response or saved agent
              results; unavailable outcomes remain WAITING.
            </p>
          </div>
          {latestRun?.created_at && (
            <p className="text-xs text-slate-600">
              Latest run: {latestRun.created_at}
            </p>
          )}
        </div>

        <div className="grid gap-3 lg:grid-cols-2">
          {statuses.map(({ stage, status }) => (
            <StageCard
              key={stage.step}
              stage={stage}
              status={status}
              defaultOpen={stage.step === 1}
            >
              {stage.step === 1 && (
                <div className="space-y-4">
                  {investigation ? (
                    <>
                      <p className="text-sm leading-6 text-slate-700">
                        Reviewed {incident.event_count} correlated{" "}
                        {incident.event_count === 1 ? "event" : "events"} from{" "}
                        <span className="font-mono text-slate-900">
                          {investigation.source_ip || incident.source_ip || "unknown source"}
                        </span>{" "}
                        to{" "}
                        <span className="font-mono text-slate-900">
                          {investigation.dest_ip ||
                            investigation.destination_ip ||
                            incident.dest_ip ||
                            "unknown destination"}
                        </span>
                        .
                        {typeof targetAssetName === "string" &&
                          targetAssetName && (
                          <span className="text-slate-500">
                            {" "}Target asset:{" "}
                            {targetAssetName}
                          </span>
                        )}
                      </p>
                      <dl className="grid grid-cols-2 gap-3 sm:grid-cols-4">
                        {[
                          {
                            label: "Prior alerts reviewed",
                            value: investigation.previous_alerts?.length ?? 0,
                          },
                          {
                            label: "Related flows reviewed",
                            value: investigation.related_connections?.length ?? 0,
                          },
                          {
                            label: "Failed logins",
                            value: investigation.failed_login_count ?? 0,
                          },
                          {
                            label: "Unique rules",
                            value: investigationRuleNames.length,
                          },
                        ].map((item) => (
                          <div
                            key={item.label}
                            className="rounded-lg border border-slate-200 bg-slate-50 px-3 py-2.5"
                          >
                            <dt className="text-[10px] font-semibold uppercase tracking-wide text-slate-500">
                              {item.label}
                            </dt>
                            <dd className="mt-1 text-lg font-semibold tabular-nums text-slate-900">
                              {item.value}
                            </dd>
                          </div>
                        ))}
                      </dl>
                      <div>
                        <h4 className="mb-2 text-xs font-semibold uppercase tracking-wide text-slate-600">
                          Key rule signals
                        </h4>
                        {investigationRuleNames.length ? (
                          <div className="flex flex-wrap gap-2">
                            {investigationRuleNames.slice(0, 3).map((name) => (
                              <span
                                key={name}
                                className="rounded-full border border-amber-200 bg-amber-50 px-2.5 py-1 text-xs font-medium text-amber-800"
                              >
                                {name}
                              </span>
                            ))}
                            {investigationRuleNames.length > 3 && (
                              <span className="self-center text-xs text-slate-500">
                                +{investigationRuleNames.length - 3} more
                              </span>
                            )}
                          </div>
                        ) : (
                          <p className="text-sm text-slate-500">No rule signals recorded.</p>
                        )}
                      </div>
                      <details className="rounded-lg border border-slate-200 bg-white">
                        <summary className="cursor-pointer px-3 py-2.5 text-sm font-medium text-slate-700 hover:text-teal-700">
                          View supporting records and telemetry
                        </summary>
                        <div className="grid gap-4 border-t border-slate-200 p-3 md:grid-cols-2">
                          <DataList title="Prior alerts" items={investigation.previous_alerts} />
                          <DataList title="Related connections" items={investigation.related_connections} />
                          <DataList title="Authentication telemetry" items={investigation.login_attempts} />
                          <DataList title="Rule evidence" items={investigation.rule_evidence} />
                          <DataList title="Collected evidence" items={investigation.evidence} />
                          <DataList title="Alert identifiers" items={investigation.alert_ids} />
                          <DataList title="Detection events" items={incident.events} />
                        </div>
                      </details>
                    </>
                  ) : (
                    <p className="text-sm text-slate-600">
                      No persisted investigation result is available yet.
                    </p>
                  )}
                </div>
              )}

              {stage.step === 2 && (
                <div className="space-y-4">
                  <dl className="grid gap-3 sm:grid-cols-2">
                    <Field
                      label="Threat classification"
                      value={analysis?.attack_type || incident.attack_type}
                    />
                    <Field
                      label="Latest ML detector confidence"
                      value={confidence(analysis?.confidence)}
                    />
                    <Field
                      label="Narrative source"
                      value={
                        analysis?.llm_used
                          ? "LLM-assisted, evidence-grounded narrative"
                          : analysis
                            ? "Deterministic fallback narrative"
                            : undefined
                      }
                    />
                  </dl>
                  <p className="text-xs leading-5 text-slate-500">
                    Confidence is the latest flow&apos;s binary ML detector probability; it is not an LLM-generated confidence score.
                  </p>
                  <div>
                    <h4 className="mb-2 text-xs font-semibold uppercase tracking-wide text-slate-600">
                      Attack explanation
                    </h4>
                    <p className="rounded-lg border border-slate-200 bg-slate-50 p-3 text-sm leading-6 text-slate-800">
                      {analysis?.narrative || "Threat analysis unavailable."}
                    </p>
                  </div>
                  <DataList title="Supporting evidence IDs" items={evidenceIds} />
                </div>
              )}

              {stage.step === 3 && (
                <div className="space-y-4">
                  {mappingUnknown && (
                    <p className="rounded-lg border border-amber-300 bg-amber-50 p-3 text-sm text-amber-800">
                      Mapping is unknown or unavailable. No ATT&CK technique is
                      inferred by this page.
                    </p>
                  )}
                  <dl className="grid gap-3 sm:grid-cols-2">
                    <Field label="Mapping status" value={mapping?.mapping_status || "unknown"} />
                    <Field label="Tactic name" value={mapping?.tactic_name} />
                    <Field label="Tactic ID" value={mapping?.tactic_id} />
                    <Field label="Technique name" value={mapping?.technique_name} />
                    <Field label="Technique ID" value={mapping?.technique_id} />
                    <Field
                      label="Mapping confidence"
                      value={confidence(mapping?.confidence)}
                    />
                  </dl>
                  <div>
                    <h4 className="mb-2 text-xs font-semibold uppercase tracking-wide text-slate-600">
                      Mapping justification
                    </h4>
                    <p className="text-sm leading-6 text-slate-700">
                      {mapping?.justification || "No mapping justification recorded."}
                    </p>
                  </div>
                  <DataList
                    title="Evidence supporting mapping"
                    items={mapping?.evidence_ids}
                  />
                </div>
              )}

              {stage.step === 4 && (
                <div className="space-y-4">
                  <dl className="grid gap-3 sm:grid-cols-2">
                    <Field
                      label="Risk score (0–100)"
                      value={
                        typeof risk?.risk_score === "number"
                          ? `${risk.risk_score}/100`
                          : undefined
                      }
                    />
                    <Field label="Severity" value={risk?.severity} />
                    <Field
                      label="Detection confidence"
                      value={confidence(risk?.confidence)}
                    />
                  </dl>
                  <DataList title="Risk factors" items={risk?.risk_factors} />
                  <div>
                    <h4 className="mb-2 text-xs font-semibold uppercase tracking-wide text-slate-600">
                      Assessment explanation
                    </h4>
                    <p className="text-sm leading-6 text-slate-700">
                      {risk?.assessment_summary || "Risk assessment unavailable."}
                    </p>
                  </div>
                </div>
              )}

              {stage.step === 5 && (
                <div className="space-y-5">
                  {recommendation ? (
                    <>
                      <dl className="grid gap-3 sm:grid-cols-2">
                        <Field label="Playbook" value={recommendation.playbook_id} />
                        <Field
                          label="Approval status"
                          value={
                            latestResponseAction?.status ||
                            recommendation.workflow_metadata?.approval_status ||
                            recommendation.status
                          }
                        />
                        <Field
                          label="Risk level"
                          value={recommendation.risk_level}
                        />
                        <Field
                          label="Execution status"
                          value={
                            recommendation.execution_status ||
                            recommendation.workflow_metadata?.execution_status
                          }
                        />
                      </dl>
                      {recommendation.execution_status === "SIMULATED" ? (
                        <div className="space-y-2 rounded-lg border border-emerald-200 bg-emerald-50 p-3 text-sm text-emerald-900">
                          <p className="font-semibold">Approved response simulated</p>
                          <p>{recommendation.simulation_result?.message || "Demo simulation completed; no system changes were made."}</p>
                        </div>
                      ) : (
                        <p className="rounded-lg border border-amber-300 bg-amber-50 p-3 text-sm text-amber-800">
                          An approval runs a demo simulation only. No firewall,
                          host, or account changes are made.
                        </p>
                      )}
                      {recommendation.simulation_result && (
                        <div className="rounded-lg border border-emerald-100 bg-white p-3">
                          <p className="mb-2 text-xs font-semibold uppercase tracking-wide text-slate-600">
                            Simulated response steps
                          </p>
                          <p className="mb-3 text-xs text-slate-500">
                            Target: {text(recommendation.simulation_result.target?.source_ip)} → {text(recommendation.simulation_result.target?.dest_ip)}
                            {recommendation.simulation_result.simulated_at
                              ? ` · ${recommendation.simulation_result.simulated_at}`
                              : ""}
                          </p>
                          <DataList
                            title="Recorded outcomes"
                            items={recommendation.simulation_result.actions}
                          />
                        </div>
                      )}
                      <p className="text-sm leading-6 text-slate-700">
                        {recommendation.rationale ||
                          "No response rationale recorded."}
                      </p>
                      <div className="grid gap-4 md:grid-cols-2">
                        <DataList
                          title="Disruptive actions"
                          items={recommendation.disruptive_actions}
                        />
                        <DataList
                          title="Non-disruptive actions"
                          items={recommendation.non_disruptive_actions}
                        />
                      </div>
                      <DataList
                        title="Action descriptions and rationale"
                        items={recommendation.action_rationales}
                      />
                      <div className="space-y-3">
                        <h4 className="text-xs font-semibold uppercase tracking-wide text-slate-600">
                          Approval controls and history
                        </h4>
                        {sortedActions.length ? (
                          sortedActions.map((action) => (
                            <div
                              key={action.action_id}
                              className="rounded-lg border border-slate-200 bg-slate-50 p-3"
                            >
                              <div className="flex flex-wrap items-center justify-between gap-2">
                                <span className="text-sm font-medium text-slate-800">
                                  {action.playbook_id || "Response action"}
                                </span>
                                <ApprovalBadge status={action.status} />
                              </div>
                              <DataList title="Actions" items={action.actions} />
                              <p className="mt-2 text-xs text-slate-600">
                                Decision: {action.status}
                                {action.decided_by
                                  ? ` by ${action.decided_by}`
                                  : ""}
                                {action.decided_at
                                  ? ` · ${action.decided_at}`
                                  : ""}
                              </p>
                              {action.status === "PENDING_APPROVAL" && (
                                <div className="mt-3 flex gap-2">
                                  <button
                                    onClick={() =>
                                      decide(action.action_id, "APPROVED")
                                    }
                                    disabled={decisionPendingId !== null}
                                    className="rounded bg-emerald-700 px-3 py-1.5 text-sm disabled:opacity-50"
                                  >
                                    {decisionPendingId === action.action_id
                                      ? "Saving..."
                                      : "Approve"}
                                  </button>
                                  <button
                                    onClick={() =>
                                      decide(action.action_id, "REJECTED")
                                    }
                                    disabled={decisionPendingId !== null}
                                    className="rounded bg-slate-500 px-3 py-1.5 text-sm text-white disabled:opacity-50"
                                  >
                                    Reject
                                  </button>
                                </div>
                              )}
                            </div>
                          ))
                        ) : (
                          <p className="text-sm text-slate-600">
                            No persisted response actions.
                          </p>
                        )}
                      </div>
                    </>
                  ) : (
                    <p className="text-sm text-slate-600">
                      No response recommendation is available yet.
                    </p>
                  )}
                </div>
              )}

              {stage.step === 6 && (
                <div className="space-y-4">
                  <p className="text-sm text-slate-700">
                    Report generation status:{" "}
                    <strong>{status}</strong>
                  </p>
                  <div className="flex flex-wrap gap-2">
                    <button
                      onClick={() => loadReport()}
                      disabled={!hasReport || reportLoading}
                      className="rounded bg-emerald-800 px-3 py-2 text-sm text-white disabled:cursor-not-allowed disabled:opacity-50"
                    >
                      {reportLoading ? "Loading report..." : "View report"}
                    </button>
                    {hasReport && (
                      <a
                        href={`${API_BASE}/reports/${encodeURIComponent(
                          incident.incident_id,
                        )}/download`}
                        className="rounded border border-emerald-300 px-3 py-2 text-sm text-emerald-700 hover:bg-emerald-50"
                      >
                        Download Markdown
                      </a>
                    )}
                  </div>
                  {reportError && (
                    <p className="text-sm text-rose-700">{reportError}</p>
                  )}
                  {!hasReport && (
                    <p className="text-sm text-slate-600">
                      No persisted report is available for this run.
                    </p>
                  )}
                  {reportVisible && reportData && (
                    <div className="space-y-3 border-t border-slate-200 pt-4">
                      <p className="text-xs text-slate-600">
                        Report {text(reportData.report_id)} · generated{" "}
                        {text(reportData.generated_at)}
                      </p>
                      <p className="text-sm leading-6 text-slate-800">
                        {reportData.executive_summary || "Summary unavailable."}
                      </p>
                      <ReportDetail title="Incident details" value={reportData.incident_information} />
                      <ReportDetail title="Detection details" value={reportData.detection_details} />
                      <ReportDetail title="Investigation findings" value={reportData.investigation_findings} />
                      <ReportDetail title="Threat analysis" value={reportData.attack_details} />
                      <ReportDetail title="MITRE ATT&CK mapping" value={reportData.mitre_mapping} />
                      <ReportDetail title="Risk assessment" value={reportData.risk_assessment} />
                      <ReportDetail title="Response and approval history" value={{
                        response: reportData.response_details,
                        approvals: reportData.human_approval_history,
                      }} />
                      <ReportDetail title="Evidence and timeline" value={{
                        evidence_references: reportData.evidence_references,
                        timeline: reportData.incident_timeline,
                      }} />
                      <ReportDetail title="Analyst recommendations" value={reportData.recommendations} />
                    </div>
                  )}
                </div>
              )}
            </StageCard>
          ))}
        </div>
      </section>
    </div>
  );
}

function ReportDetail({ title, value }: { title: string; value: unknown }) {
  return (
    <details className="rounded-lg border border-slate-200 bg-slate-50">
      <summary className="cursor-pointer px-3 py-2 text-sm font-medium text-slate-700">
        {title}
      </summary>
      <div className="p-3 pt-1">
        <JsonBlock value={value} />
      </div>
    </details>
  );
}
