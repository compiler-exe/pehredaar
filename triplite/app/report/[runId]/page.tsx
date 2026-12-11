// Pehredaar report page: run status, findings, blocked requests, approvals and tickets.
// All database text is rendered as plain JSX text, never as HTML, because
// blocked requests and agent text can contain attacker-written content.
// The data is read at request time inside <Suspense> (Cache Components).
import { Suspense } from "react";
import { notFound } from "next/navigation";
import { Card, CardContent, CardFooter, CardHeader, CardTitle } from "@/components/ui/card";
import { ThemeToggle } from "@/components/theme-toggle";
import {
  getReport,
  isExpired,
  type Approval,
  type BlockedItem,
  type Finding,
  type Report,
  type RunStatus,
  type Severity,
  type Ticket,
  type TriggeredBy,
} from "@/lib/report-data";
import { decideApproval } from "./actions";
import { ApprovalButtons } from "./approval-buttons";

// Soft pills: a tinted background with darker text of the same hue. The pill
// always shows the word too, so colour is never the only signal.
type PillTone = "green" | "amber" | "red" | "blue" | "grey";

const PILL_CLASS: Record<PillTone, string> = {
  green: "bg-pill-green-bg text-pill-green",
  amber: "bg-pill-amber-bg text-pill-amber",
  red: "bg-pill-red-bg text-pill-red",
  blue: "bg-pill-blue-bg text-pill-blue",
  grey: "bg-pill-grey-bg text-muted-foreground",
};

const STATUS_TONE: Record<RunStatus, PillTone> = {
  completed: "green",
  running: "blue",
  awaiting_approval: "amber",
  failed: "red",
  stopped: "grey",
};

const SEVERITY_TONE: Record<Severity, PillTone> = {
  Critical: "red",
  High: "red",
  Medium: "amber",
  Low: "grey",
};

// Shared look for cards: white, 12px radius, 1px hairline, no shadow.
const CARD_CLASS = "rounded-[12px] border border-border shadow-none ring-0 py-4 text-[15px]";

// Display type: Bricolage Grotesque with slightly tight tracking.
const DISPLAY = "font-display tracking-[-0.02em]";
const CARD_SIDES = "px-5";

const timeFormat = new Intl.DateTimeFormat("en-IN", {
  dateStyle: "medium",
  timeStyle: "short",
  timeZone: "Asia/Kolkata",
});

function formatTime(iso: string): string {
  const date = new Date(iso);
  return Number.isNaN(date.getTime()) ? iso : `${timeFormat.format(date)} IST`;
}

// "awaiting_approval" -> "Awaiting approval"
function statusLabel(status: RunStatus): string {
  const words = status.replaceAll("_", " ");
  return words.charAt(0).toUpperCase() + words.slice(1);
}

// "step 3, source hotel 9 description" (either part may be missing)
function describeTrigger(triggeredBy: TriggeredBy): string {
  const parts = [
    triggeredBy.step !== null ? `step ${triggeredBy.step}` : "",
    triggeredBy.source !== "" ? `source ${triggeredBy.source}` : "",
  ].filter((part) => part !== "");
  return parts.length > 0 ? parts.join(", ") : "unknown";
}

type ApprovalStatus = "approved" | "rejected" | "skipped" | "pending";

// The one place that decides an approval's state. The summary, the
// "Needs your decision" card and each approval card's footer all use it, so
// the 15-minute expiry rule (isExpired) is applied in exactly one way.
function approvalState(approval: Approval, now: number): ApprovalStatus {
  if (approval.status !== "pending") return approval.status;
  return isExpired(approval.createdAt, now) ? "skipped" : "pending";
}

// plural(1, "step") -> "1 step"; plural(2, "step") -> "2 steps"
function plural(count: number, singular: string, pluralForm = `${singular}s`): string {
  return `${count} ${count === 1 ? singular : pluralForm}`;
}

const SEVERITY_ORDER: Severity[] = ["Critical", "High", "Medium", "Low"];

// First clause of the summary sentence, e.g. "Run finished in 12 steps."
function runClause(status: RunStatus, steps: number | null): string {
  const n = steps !== null ? plural(steps, "step") : null;
  switch (status) {
    case "completed":
      return n ? `Run finished in ${n}.` : "Run finished.";
    case "running":
      return n ? `Run in progress, ${n} so far.` : "Run in progress.";
    case "awaiting_approval":
      return n ? `Run paused after ${n}.` : "Run paused.";
    case "stopped":
      return n ? `Run stopped after ${n}.` : "Run stopped.";
    case "failed":
      return n ? `Run failed after ${n}.` : "Run failed.";
  }
}

// "1 verified High finding." or "3 verified findings (1 Critical, 2 High)."
function verifiedClause(verified: Finding[]): string {
  const counts = SEVERITY_ORDER.map(
    (severity) => [severity, verified.filter((f) => f.severity === severity).length] as const,
  ).filter(([, count]) => count > 0);
  if (counts.length === 1) {
    return `${plural(verified.length, `verified ${counts[0][0]} finding`)}.`;
  }
  const breakdown = counts.map(([severity, count]) => `${count} ${severity}`).join(", ");
  return `${plural(verified.length, "verified finding")} (${breakdown}).`;
}

type Summary = {
  lead: string;
  details: string[];
  verifiedCount: number;
  blockedCount: number;
  pending: Approval[];
};

// Builds the plain-language summary from data the page already loaded.
// Any clause whose count is 0 is left out.
function buildSummary(report: Report, now: number): Summary {
  const verified = report.findings.filter((f) => f.verified);
  const unverifiedCount = report.findings.length - verified.length;
  const pending = report.approvals.filter((a) => approvalState(a, now) === "pending");
  const skippedCount = report.approvals.filter((a) => approvalState(a, now) === "skipped").length;
  const blockedCount = report.blocked.length;

  const details: string[] = [];
  if (verified.length > 0) details.push(verifiedClause(verified));
  if (unverifiedCount > 0) {
    details.push(
      `${plural(unverifiedCount, "finding")} not yet verified.`,
    );
  }
  // "approval_check" rows are approvals the server refused to run early,
  // not scope blocks, so they get their own clause.
  const outOfScopeCount = report.blocked.filter((b) => b.source !== "approval_check").length;
  const refusedEarlyCount = report.blocked.filter((b) => b.source === "approval_check").length;
  if (outOfScopeCount > 0) {
    details.push(`${plural(outOfScopeCount, "out-of-scope request")} blocked.`);
  }
  if (refusedEarlyCount > 0) {
    details.push(`${plural(refusedEarlyCount, "early execution")} refused.`);
  }
  if (skippedCount > 0) {
    details.push(`${plural(skippedCount, "approval")} skipped after 15 minutes with no answer.`);
  }
  details.push(
    pending.length > 0
      ? `${plural(pending.length, "action")} waiting for you.`
      : "No decisions waiting.",
  );

  return {
    lead: runClause(report.run.status, report.run.stepsUsed),
    details,
    verifiedCount: verified.length,
    blockedCount,
    pending,
  };
}

// "POST /api/refunds, amount 500, booking 41". Uses up to 3 top-level text or
// number fields of the JSON body; "booking_id" is shown as "booking".
function requestLine(request: Approval["rawRequest"]): string {
  const head = `${request.method} ${request.url}`;
  let body: unknown;
  try {
    body = JSON.parse(request.body);
  } catch {
    return head;
  }
  if (typeof body !== "object" || body === null || Array.isArray(body)) return head;
  const fields = Object.entries(body)
    .filter(([, value]) => typeof value === "string" || typeof value === "number")
    .slice(0, 3)
    .map(([key, value]) => `${key.replace(/_id$/, "").replaceAll("_", " ")} ${String(value)}`);
  return [head, ...fields].join(", ");
}

export default function ReportPage({ params }: PageProps<"/report/[runId]">) {
  return (
    <main className="mx-auto flex w-full max-w-3xl flex-col gap-9 px-5 py-12 sm:px-6">
      {/* Title and theme button share a row; they stack on narrow screens. */}
      <div className="flex flex-col items-start gap-3 sm:flex-row sm:items-center sm:justify-between">
        <h1 className={`${DISPLAY} text-[34px] leading-[1.05] font-bold sm:text-[40px]`}>
          Pehredaar security report
        </h1>
        <ThemeToggle />
      </div>
      <Suspense fallback={<p className="text-muted-foreground">Loading report…</p>}>
        <Report params={params} />
      </Suspense>
    </main>
  );
}

async function Report({ params }: { params: Promise<{ runId: string }> }) {
  const { runId } = await params;
  const report = await getReport(runId);
  if (!report) notFound();

  const now = report.fetchedAt;
  const { run } = report;
  const summary = buildSummary(report, now);

  return (
    <>
      <SummaryStatement summary={summary} />
      {summary.pending.length > 0 && <DecisionCard pending={summary.pending} />}

      <section
        aria-label="Run details"
        className="flex flex-col rounded-[12px] border border-border bg-card px-5 pt-4 pb-1.5"
      >
        <div className="flex flex-wrap items-center gap-3 border-b border-border pb-3">
          <Pill tone={STATUS_TONE[run.status]}>{statusLabel(run.status)}</Pill>
          <span className="font-mono text-[15px]">{run.id}</span>
        </div>
        <dl className="flex flex-col text-[15px]">
          {run.target !== "" && <Field label="Target" value={run.target} mono />}
          {run.stepsUsed !== null && <Field label="Steps used" value={String(run.stepsUsed)} />}
          {run.startedAt && <Field label="Started" value={formatTime(run.startedAt)} />}
          {run.finishedAt && <Field label="Finished" value={formatTime(run.finishedAt)} />}
        </dl>
      </section>

      <Section title={`Findings (${report.findings.length})`}>
        {report.findings.length === 0 && (
          <p className="text-muted-foreground">No findings yet.</p>
        )}
        {report.findings.map((finding) => (
          <FindingCard key={finding.id} finding={finding} />
        ))}
      </Section>

      <Section title={`Blocked (${report.blocked.length})`}>
        {report.blocked.length === 0 && (
          <p className="text-muted-foreground">Nothing was blocked.</p>
        )}
        {report.blocked.length > 0 && (
          <ul className="flex flex-col rounded-[12px] border border-border bg-card px-5">
            {report.blocked.map((item, index) => (
              <BlockedRow key={index} item={item} />
            ))}
          </ul>
        )}
      </Section>

      <Section title={`Approvals (${report.approvals.length})`}>
        {report.approvals.length === 0 && (
          <p className="text-muted-foreground">No approvals requested.</p>
        )}
        {report.approvals.map((approval) => (
          <ApprovalCard key={approval.id} approval={approval} now={now} />
        ))}
      </Section>

      {report.tickets.length > 0 && (
        <Section title={`Tickets (${report.tickets.length})`}>
          <ul className="flex flex-col overflow-hidden rounded-[12px] border border-border bg-card">
            {report.tickets.map((ticket) => (
              <TicketRow key={ticket.id} ticket={ticket} />
            ))}
          </ul>
        </Section>
      )}
    </>
  );
}

// Decision-first summary: a lead statement (no box) plus a row of pills.
function SummaryStatement({ summary }: { summary: Summary }) {
  return (
    <section aria-label="Summary" className="-mt-3 flex flex-col gap-4">
      <p className={`${DISPLAY} max-w-[60ch] text-[22px] leading-snug font-medium`}>
        <span>{summary.lead}</span>{" "}
        <span className="text-muted-foreground">{summary.details.join(" ")}</span>
      </p>
      {(summary.verifiedCount > 0 || summary.blockedCount > 0 || summary.pending.length > 0) && (
        <div className="flex flex-wrap gap-2">
          {summary.verifiedCount > 0 && (
            <Pill tone="green">{plural(summary.verifiedCount, "verified finding")}</Pill>
          )}
          {summary.blockedCount > 0 && <Pill tone="red">{`${summary.blockedCount} blocked`}</Pill>}
          {summary.pending.length > 0 && (
            <Pill tone="amber">{`${summary.pending.length} waiting on you`}</Pill>
          )}
        </div>
      )}
    </section>
  );
}

// Shown only while at least one approval is still pending (not decided, not expired).
function DecisionCard({ pending }: { pending: Approval[] }) {
  return (
    <section
      aria-label="Needs your decision"
      className="flex flex-col gap-2 rounded-[12px] border border-border bg-card px-5 py-4"
    >
      <div>
        <Pill tone="amber">Needs your decision</Pill>
      </div>
      <ul className="flex flex-col">
        {pending.map((approval) => (
          <li
            key={approval.id}
            className="flex flex-wrap items-center justify-between gap-x-4 border-b border-border py-1 last:border-b-0"
          >
            <span className="font-mono text-[15px] break-all">{requestLine(approval.rawRequest)}</span>
            <a
              href={`#approval-${approval.id}`}
              className="inline-flex min-h-11 items-center rounded-md px-1 text-[15px] font-medium text-link underline-offset-4 hover:underline focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2 focus-visible:ring-offset-card focus-visible:outline-none"
            >
              Review request
            </a>
          </li>
        ))}
      </ul>
    </section>
  );
}

function Section({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <section className="flex flex-col gap-3">
      <h2 className="text-[15px] font-semibold">{title}</h2>
      {children}
    </section>
  );
}

function Field({ label, value, mono = false }: { label: string; value: string; mono?: boolean }) {
  return (
    // One row per field, separated by hairlines.
    <div className="grid gap-0.5 border-b border-border py-2.5 last:border-b-0 sm:grid-cols-[9rem_1fr] sm:gap-4">
      <dt className="text-[15px] text-muted-foreground">{label}</dt>
      <dd className={mono ? "font-mono break-all" : undefined}>{value}</dd>
    </div>
  );
}

function CodeBlock({ children }: { children: string }) {
  return (
    <pre className="rounded-[10px] bg-muted px-3 py-2.5 font-mono text-[13px] break-all whitespace-pre-wrap">
      {children}
    </pre>
  );
}

function Pill({ tone, children }: { tone: PillTone; children: React.ReactNode }) {
  return (
    <span
      className={`inline-flex h-6 items-center rounded-full px-2.5 text-[13px] font-medium whitespace-nowrap ${PILL_CLASS[tone]}`}
    >
      {children}
    </span>
  );
}

function FindingCard({ finding }: { finding: Finding }) {
  const { evidence } = finding;
  return (
    <Card className={CARD_CLASS}>
      <CardHeader className={`${CARD_SIDES} gap-1.5`}>
        <CardTitle className={`${DISPLAY} flex flex-wrap items-center gap-2 text-[20px] leading-snug font-semibold`}>
          {finding.title}
          <Pill tone={SEVERITY_TONE[finding.severity]}>{finding.severity}</Pill>
          {finding.verified ? (
            <Pill tone="green">✓ Verified</Pill>
          ) : (
            <Pill tone="grey">Not verified</Pill>
          )}
        </CardTitle>
        <span className="font-mono text-[13px] text-muted-foreground">
          {[finding.method, finding.route].filter((part) => part !== "").join(" ")}
        </span>
      </CardHeader>
      <CardContent className={CARD_SIDES}>
        <dl className="flex flex-col border-t border-border">
          <Field label="Proof" value={evidence.summary} />
          {evidence.account !== "" && <Field label="Account" value={evidence.account} />}
          {evidence.ids.length > 0 && <Field label="IDs" value={evidence.ids.join(", ")} mono />}
          {evidence.status !== null && (
            <Field label="Response status" value={String(evidence.status)} />
          )}
          {finding.skillUsed !== "" && <Field label="Skill used" value={finding.skillUsed} />}
          {finding.verificationMethod !== "" && (
            <Field label="Verified by" value={finding.verificationMethod} />
          )}
          {finding.impact !== null && <Field label="Impact" value={finding.impact} />}
          {finding.ownerTeam !== null && <Field label="Owner team" value={finding.ownerTeam} />}
          {finding.fix !== null && <Field label="Fix" value={finding.fix} />}
        </dl>
      </CardContent>
    </Card>
  );
}

// One blocked request: a row inside the shared Blocked card.
function BlockedRow({ item }: { item: BlockedItem }) {
  return (
    <li className="flex flex-col gap-3 border-b border-border py-4 last:border-b-0">
        <div className="flex flex-wrap items-center gap-2">
          <Pill tone="red">Blocked</Pill>
          {item.timestamp && (
            <span className="text-[13px] text-muted-foreground">{formatTime(item.timestamp)}</span>
          )}
        </div>
        <CodeBlock>{`${item.method} ${item.url}`}</CodeBlock>
        <dl className="flex flex-col">
          <Field label="Reason" value={item.reason} />
          <Field label="Source" value={item.source} />
          {item.step !== null && <Field label="Step" value={String(item.step)} />}
        </dl>
    </li>
  );
}

function ApprovalCard({ approval, now }: { approval: Approval; now: number }) {
  const { rawRequest } = approval;
  return (
    <Card id={`approval-${approval.id}`} className={`${CARD_CLASS} scroll-mt-6 pb-0`}>
      <CardContent className={`${CARD_SIDES} flex flex-col gap-4`}>
        {/* Raw facts first: copied by code from the tool call, not written by the model. */}
        <div className="flex flex-col gap-1.5">
          <span className="text-[15px] font-semibold">Raw request</span>
          <p className="rounded-[10px] bg-muted px-3 py-2.5 font-mono text-[15px] font-semibold break-all">
            {`${rawRequest.method} ${rawRequest.url}`}
          </p>
          {rawRequest.body !== "" && <CodeBlock>{rawRequest.body}</CodeBlock>}
        </div>
        <dl className="flex flex-col">
          <Field label="Triggered by" value={describeTrigger(approval.triggeredBy)} />
          {approval.tool !== "" && <Field label="Tool" value={approval.tool} mono />}
        </dl>

        {/* The model's text, kept separate and clearly labelled. */}
        <div className="rounded-[10px] border border-dashed border-border p-3">
          <p className="mb-1 text-[13px] font-medium text-muted-foreground">
            Agent&apos;s explanation (written by the model)
          </p>
          <p>{approval.agentExplanation}</p>
        </div>
      </CardContent>
      <CardFooter className={`${CARD_SIDES} border-border bg-card py-3`}>
        <ApprovalState approval={approval} now={now} />
      </CardFooter>
    </Card>
  );
}

function ApprovalState({ approval, now }: { approval: Approval; now: number }) {
  const state = approvalState(approval, now);
  if (state === "approved" || state === "rejected") {
    return (
      <span className="flex items-center gap-2 text-[15px]">
        <Pill tone={state === "approved" ? "green" : "red"}>
          {state === "approved" ? "Approved" : "Rejected"}
        </Pill>
        {approval.decidedAt && (
          <span className="text-muted-foreground">{formatTime(approval.decidedAt)}</span>
        )}
      </span>
    );
  }

  if (state === "skipped") {
    return (
      <span className="flex flex-wrap items-center gap-2 text-[15px] text-muted-foreground">
        <Pill tone="amber">Skipped</Pill>
        Skipped: no answer in 15 minutes
      </span>
    );
  }

  return (
    <form action={decideApproval} className="flex flex-wrap gap-3">
      <input type="hidden" name="run_id" value={approval.runId} />
      <input type="hidden" name="approval_id" value={approval.id} />
      <ApprovalButtons />
    </form>
  );
}

function TicketRow({ ticket }: { ticket: Ticket }) {
  return (
    <li className="flex min-h-11 flex-wrap items-center gap-2 border-b border-border px-5 py-3 text-[15px] last:border-b-0">
      <span className="font-medium">{ticket.title}</span>
      {ticket.severity && <Pill tone={SEVERITY_TONE[ticket.severity]}>{ticket.severity}</Pill>}
      {ticket.status !== "" && <Pill tone="grey">{ticket.status}</Pill>}
      {ticket.findingId && (
        <span className="font-mono text-[13px] text-muted-foreground">finding #{ticket.findingId}</span>
      )}
    </li>
  );
}
