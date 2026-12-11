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
  rationale?: string | null;
  response_action_id?: string;
  workflow_metadata?: {
    approval_status?: string;
    decision?: string | null;
    decided_by?: string | null;
    decided_at?: string | null;
    execution_status?: string;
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
  { step: 5, name: "Response Agent", accent: "border-rose-900" },
  { step: 6, name: "Reporting Agent", accent: "border-emerald-900" },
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
    WAITING: "border-slate-700 bg-slate-900 text-slate-300",
    RUNNING: "border-cyan-700 bg-cyan-950 text-cyan-200",
    COMPLETED: "border-emerald-800 bg-emerald-950 text-emerald-300",
    FAILED: "border-rose-800 bg-rose-950 text-rose-300",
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
    PENDING_APPROVAL: "border-amber-800 bg-amber-950 text-amber-200",
    APPROVED: "border-emerald-800 bg-emerald-950 text-emerald-300",
    REJECTED: "border-rose-800 bg-rose-950 text-rose-300",
    RECOMMENDED: "border-cyan-800 bg-cyan-950 text-cyan-200",
  };
  return (
    <span
      className={`inline-flex rounded-full border px-2.5 py-1 text-xs font-semibold tracking-wide ${
        colors[status] || "border-slate-700 bg-slate-900 text-slate-300"
      }`}
    >
      {status}
    </span>
  );
}

function JsonBlock({ value }: { value: unknown }) {
  if (value === null || value === undefined) {
    return <p className="text-sm text-slate-500">Unavailable.</p>;
  }
  return (
    <pre className="max-h-80 overflow-auto whitespace-pre-wrap break-words rounded-lg border border-slate-800 bg-slate-950/70 p-3 text-xs leading-5 text-slate-300">
      {typeof value === "string" ? value : JSON.stringify(value, null, 2)}
    </pre>
  );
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
      <h4 className="text-xs font-semibold uppercase tracking-wide text-slate-400">
        {title}
      </h4>
      {items?.length ? (
        <ul className="space-y-2">
          {items.map((item, index) => (
            <li
              key={index}
              className="rounded-lg border border-slate-800 bg-slate-950/50 p-3 text-sm text-slate-300"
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
        <p className="text-sm text-slate-500">No recorded data.</p>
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
      <dt className="text-xs uppercase tracking-wide text-slate-500">{label}</dt>
      <dd className="mt-1 break-words text-sm text-slate-200">{text(value)}</dd>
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
          <p className="font-semibold text-slate-100">
            <span className="mr-2 font-mono text-slate-400">
              {String(stage.step).padStart(2, "0")}
            </span>
            {stage.name}
          </p>
          <p className="mt-1 text-xs text-slate-500">Expand for agent output</p>
        </div>
        <StatusBadge status={status} />
      </summary>
      <div className="space-y-5 border-t border-slate-800 p-4">{children}</div>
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
    return <p className="text-slate-400">Loading incident...</p>;
  }
  if (!incident) {
    return (
      <section className="rounded-xl border border-rose-900 bg-rose-950/30 p-5">
        <h2 className="font-semibold text-rose-200">Incident unavailable</h2>
        <p className="mt-2 text-sm text-rose-300">
          {pageError || "The incident could not be loaded."}
        </p>
      </section>
    );
  }

  return (
    <div className="space-y-6">
      <header className="rounded-xl border border-slate-800 bg-panel p-5">
        <div className="flex flex-col gap-4 lg:flex-row lg:items-start lg:justify-between">
          <div className="space-y-2">
            <p className="text-xs uppercase tracking-wide text-cyan-400">
              Incident · {incident.incident_id}
            </p>
            <h1 className="text-2xl font-semibold text-slate-100">
              {incident.attack_type || "Unclassified activity"}
            </h1>
            <p className="text-sm text-slate-400">
              {text(incident.source_ip)} → {text(incident.dest_ip)} · Incident
              lifecycle: {text(incident.status)} · risk{" "}
              {text(incident.risk_score)} ({text(incident.severity)})
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-3">
            <div className="flex items-center gap-2">
              <span className="text-xs uppercase tracking-wide text-slate-400">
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
          <p className="mt-4 rounded-lg border border-cyan-900 bg-cyan-950/30 p-3 text-sm text-cyan-200">
            The workflow is running. This API returns per-agent outcomes after
            the sequential run completes; individual stage progress is not
            streamed.
          </p>
        )}
        {message && (
          <p className="mt-4 rounded-lg border border-emerald-900 bg-emerald-950/30 p-3 text-sm text-emerald-200">
            {message}
          </p>
        )}
        {(pageError || workflowRequestError) && (
          <p className="mt-4 rounded-lg border border-rose-900 bg-rose-950/30 p-3 text-sm text-rose-200">
            {pageError || workflowRequestError}
          </p>
        )}
      </header>

      <section aria-label="Six-agent workflow" className="space-y-3">
        <div className="flex flex-wrap items-end justify-between gap-2">
          <div>
            <h2 className="font-semibold text-slate-100">Investigation workflow</h2>
            <p className="text-xs text-slate-500">
              Stage outcomes come from the workflow response or saved agent
              results; unavailable outcomes remain WAITING.
            </p>
          </div>
          {latestRun?.created_at && (
            <p className="text-xs text-slate-500">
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
                <div className="space-y-5">
                  {investigation ? (
                    <>
                      <p className="text-sm leading-6 text-slate-200">
                        {investigation.summary ||
                          investigation.investigation_summary ||
                          "Investigation summary unavailable."}
                      </p>
                      <dl className="grid gap-3 sm:grid-cols-2">
                        <Field
                          label="Suspicious source IP"
                          value={investigation.source_ip || incident.source_ip}
                        />
                        <Field
                          label="Destination IP"
                          value={
                            investigation.dest_ip ||
                            investigation.destination_ip ||
                            incident.dest_ip
                          }
                        />
                        <Field
                          label="Asset"
                          value={
                            investigation.asset?.name ||
                            investigation.asset_context?.name
                          }
                        />
                        <Field
                          label="Failed login attempts"
                          value={investigation.failed_login_count}
                        />
                      </dl>
                      <DataList
                        title="Collected evidence"
                        items={[
                          ...(investigation.evidence ?? []),
                          ...(investigation.rule_evidence ?? []),
                        ]}
                      />
                      <div className="grid gap-4 md:grid-cols-2">
                        <DataList
                          title="Prior alerts"
                          items={investigation.previous_alerts}
                        />
                        <DataList
                          title="Related connections"
                          items={investigation.related_connections}
                        />
                        <DataList
                          title="Authentication telemetry"
                          items={investigation.login_attempts}
                        />
                        <DataList
                          title="Alert identifiers"
                          items={investigation.alert_ids}
                        />
                      </div>
                    </>
                  ) : (
                    <p className="text-sm text-slate-500">
                      No persisted investigation result is available yet.
                    </p>
                  )}
                  <DataList title="Relevant detection events" items={incident.events} />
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
                      label="Analysis confidence"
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
                  <div>
                    <h4 className="mb-2 text-xs font-semibold uppercase tracking-wide text-slate-400">
                      Attack explanation
                    </h4>
                    <p className="rounded-lg border border-slate-800 bg-slate-950/50 p-3 text-sm leading-6 text-slate-200">
                      {analysis?.narrative || "Threat analysis unavailable."}
                    </p>
                  </div>
                  <DataList title="Supporting evidence IDs" items={evidenceIds} />
                </div>
              )}

              {stage.step === 3 && (
                <div className="space-y-4">
                  {mappingUnknown && (
                    <p className="rounded-lg border border-amber-900 bg-amber-950/30 p-3 text-sm text-amber-200">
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
                    <h4 className="mb-2 text-xs font-semibold uppercase tracking-wide text-slate-400">
                      Mapping justification
                    </h4>
                    <p className="text-sm leading-6 text-slate-300">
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
                    <h4 className="mb-2 text-xs font-semibold uppercase tracking-wide text-slate-400">
                      Assessment explanation
                    </h4>
                    <p className="text-sm leading-6 text-slate-300">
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
                      <p className="rounded-lg border border-amber-900 bg-amber-950/20 p-3 text-sm text-amber-100">
                        Approval is not execution. This prototype does not
                        execute containment actions.
                      </p>
                      <p className="text-sm leading-6 text-slate-300">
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
                        <h4 className="text-xs font-semibold uppercase tracking-wide text-slate-400">
                          Approval controls and history
                        </h4>
                        {sortedActions.length ? (
                          sortedActions.map((action) => (
                            <div
                              key={action.action_id}
                              className="rounded-lg border border-slate-800 bg-slate-950/50 p-3"
                            >
                              <div className="flex flex-wrap items-center justify-between gap-2">
                                <span className="text-sm font-medium text-slate-200">
                                  {action.playbook_id || "Response action"}
                                </span>
                                <ApprovalBadge status={action.status} />
                              </div>
                              <DataList title="Actions" items={action.actions} />
                              <p className="mt-2 text-xs text-slate-500">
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
                                    className="rounded bg-slate-700 px-3 py-1.5 text-sm disabled:opacity-50"
                                  >
                                    Reject
                                  </button>
                                </div>
                              )}
                            </div>
                          ))
                        ) : (
                          <p className="text-sm text-slate-500">
                            No persisted response actions.
                          </p>
                        )}
                      </div>
                    </>
                  ) : (
                    <p className="text-sm text-slate-500">
                      No response recommendation is available yet.
                    </p>
                  )}
                </div>
              )}

              {stage.step === 6 && (
                <div className="space-y-4">
                  <p className="text-sm text-slate-300">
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
                        className="rounded border border-emerald-800 px-3 py-2 text-sm text-emerald-200 hover:bg-emerald-950/50"
                      >
                        Download Markdown
                      </a>
                    )}
                  </div>
                  {reportError && (
                    <p className="text-sm text-rose-300">{reportError}</p>
                  )}
                  {!hasReport && (
                    <p className="text-sm text-slate-500">
                      No persisted report is available for this run.
                    </p>
                  )}
                  {reportVisible && reportData && (
                    <div className="space-y-3 border-t border-slate-800 pt-4">
                      <p className="text-xs text-slate-500">
                        Report {text(reportData.report_id)} · generated{" "}
                        {text(reportData.generated_at)}
                      </p>
                      <p className="text-sm leading-6 text-slate-200">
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
    <details className="rounded-lg border border-slate-800 bg-slate-950/40">
      <summary className="cursor-pointer px-3 py-2 text-sm font-medium text-slate-300">
        {title}
      </summary>
      <div className="p-3 pt-1">
        <JsonBlock value={value} />
      </div>
    </details>
  );
}
