import { useMemo } from "react";

function progressBar(score) {
  const total = 24;
  const filled = Math.round((score / 100) * total);
  return `[${"#".repeat(filled)}${".".repeat(total - filled)}] ${score}%`;
}

function makeFlags(reasons = []) {
  const text = reasons.join(" ").toLowerCase();
  const flags = [];
  if (text.includes("allowlist")) flags.push("allowlisted");
  if (text.includes("keyword")) flags.push("phishing keywords");
  if (text.includes("hyphen")) flags.push("many hyphens");
  if (text.includes("subdomain")) flags.push("many subdomains");
  if (text.includes("similar") || text.includes("brand")) flags.push("brand impersonation");
  if (!flags.length) flags.push("no strong flags");
  return flags.join(" + ");
}

// ✅ Uses backend field: event.age_days
function getAge(event) {
  const d = event?.age_days;

  if (d === -1 || d === undefined || d === null) return "Unknown";
  if (d < 1) return "Today";
  if (d === 1) return "1 day";
  if (d < 30) return `${d} days`;
  if (d < 365) return `${Math.floor(d / 30)} months`;
  return `${Math.floor(d / 365)} years`;
}

export default function TerminalView({ events = [] }) {
  const latest = events?.[0];

  const summary = useMemo(() => {
    const total = events.length;
    const blocked = events.filter((e) => e.action === "BLOCK").length;
    const safe = total - blocked;
    const detection = total ? Math.round((blocked / total) * 100) : 0;
    return { total, safe, blocked, detection };
  }, [events]);

  const lines = useMemo(() => {
    const show = events.slice(0, 5).reverse(); // oldest -> newest on screen
    return show
      .map((e) => {
        const age = getAge(e); // ✅ fixed
        return [
          `Domain : ${e.domain}`,
          `Age    : ${age} | Score: ${e.score}% | [${e.action}] ${e.action}`,
          `Bar    : ${progressBar(e.score)}`,
          `Flags  : ${makeFlags(e.reasons)}`,
          ``,
        ].join("\n");
      })
      .join("\n");
  }, [events]);

  return (
    <div style={{ ...box, marginTop: 12 }}>
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 12 }}>
        <h3 style={{ margin: 0 }}>Terminal View (Hackathon Mode)</h3>
        <span style={{ color: "#9aa4b2", fontSize: 12 }}>Updates from /events + WebSocket</span>
      </div>

      <div style={terminal}>
        <div style={{ color: "#e6edf3", fontWeight: 800, marginBottom: 10 }}>
          PHISHGUARD - AI PHISHING DETECTION v1.0 &nbsp;&nbsp; React + FastAPI + ML
        </div>

        <pre style={pre}>{lines || "No events yet. Check a domain to see terminal logs..."}</pre>

        <div style={{ marginTop: 10, color: "#e6edf3" }}>
          SUMMARY → Total: {summary.total} | Safe: {summary.safe} | Blocked: {summary.blocked} | Detection:{" "}
          {summary.detection}%
        </div>
      </div>

      {latest && (
        <div style={{ marginTop: 10, color: "#667085", fontSize: 13 }}>
          Latest: <b>{latest.domain}</b> — Age <b>{getAge(latest)}</b>, Score <b>{latest.score}%</b>, Action{" "}
          <b>{latest.action}</b>
        </div>
      )}
    </div>
  );
}

const box = {
  border: "1px solid #eee",
  borderRadius: 16,
  padding: 14,
  background: "#fff",
  boxShadow: "0 6px 18px rgba(0,0,0,0.04)",
};

const terminal = {
  marginTop: 10,
  borderRadius: 14,
  border: "1px solid #1f2937",
  background: "#0b1220",
  padding: 14,
};

const pre = {
  margin: 0,
  whiteSpace: "pre-wrap",
  lineHeight: 1.4,
  color: "#d1d5db",
  fontFamily:
    "ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, Liberation Mono, Courier New, monospace",
  fontSize: 13,
};
