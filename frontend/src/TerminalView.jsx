import { useMemo } from "react";

function progressBar(score) {
  const total = 24;
  const filled = Math.round((score / 100) * total);
  return `[${"#".repeat(filled)}${".".repeat(total - filled)}] ${score}%`;
}

function makeFlags(reasons = []) {
  const text = reasons.join(" ").toLowerCase();
  const flags = [];
  if (text.includes("allowlist"))                                              flags.push("allowlisted");
  if (text.includes("keyword"))                                                flags.push("phishing keywords");
  if (text.includes("hyphen"))                                                 flags.push("many hyphens");
  if (text.includes("subdomain"))                                              flags.push("many subdomains");
  if (text.includes("similar") || text.includes("brand"))                     flags.push("brand impersonation");
  if (text.includes("confusable") || text.includes("typosquat") || text.includes("digits mixed")) flags.push("typosquatting");
  if (text.includes("new domain") || text.includes("recently registered") || text.includes("very new")) flags.push("new domain");
  if (text.includes("long domain"))                                            flags.push("long domain");
  if (!flags.length) flags.push("clean — no strong flags");
  return flags.join(" + ");
}

// ✅ Uses backend field: event.age_days
function getAge(event) {
  const d = event?.age_days;
  if (d === undefined || d === null) return "Unknown";
  if (d === -1) return "Unknown (WHOIS failed)";
  if (d < 1)   return "< 1 day (brand new!)";
  if (d === 1) return "1 day old";
  if (d < 7)   return `${d} days old ⚠ NEW`;
  if (d < 30)  return `${d} days old`;
  if (d < 365) return `${Math.floor(d / 30)} months old`;
  return `${(d / 365).toFixed(1)} years old`;
}

function decisionLabel(e) {
  if (e.action === "BLOCK" && e.label === "PHISHING")   return "🚫 BLOCKED";
  if (e.action === "BLOCK" && e.label === "SUSPICIOUS") return "⚠  SUSPICIOUS";
  return "✅ SAFE";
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
    const show = events.slice(0, 6).reverse();
    return show.map((e) => {
      const age       = getAge(e);
      const bar       = progressBar(e.score);
      const flags     = makeFlags(e.reasons);
      const decision  = decisionLabel(e);
      const reasonLines = (e.reasons || []).map((r) => `           └ ${r}`).join("\n");
      return [
        `Domain : ${e.domain}`,
        `Age    : ${age}   Score: ${e.score}%   ${decision}`,
        `Bar    : ${bar}`,
        `Flags  : ${flags}`,
        reasonLines,
        ``,
      ].join("\n");
    }).join("\n");
  }, [events]);

  return (
    <div style={{ ...box, marginTop: 12 }}>
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 12 }}>
        <h3 style={{ margin: 0 }}>Terminal View (Hackathon Mode)</h3>
        <span style={{ color: "#9aa4b2", fontSize: 12 }}>Updates from /events + WebSocket</span>
      </div>

      <div style={terminal}>
        <div style={{ color: "#00d4ff", fontWeight: 800, marginBottom: 10, letterSpacing: 1 }}>
          PHISHGUARD — AI PHISHING DETECTION v1.0 &nbsp;&nbsp; React + FastAPI + ML
        </div>

        <pre style={pre}>{lines || "No events yet. Check a domain to see terminal logs..."}</pre>

        <div style={{ marginTop: 10, color: "#e6edf3", borderTop: "1px solid #1e3050", paddingTop: 10 }}>
          SUMMARY → Total:{" "}
          <span style={{ color: "#00d4ff", fontWeight: 700 }}>{summary.total}</span>
          {"  |  "}Safe:{" "}
          <span style={{ color: "#00e676", fontWeight: 700 }}>{summary.safe}</span>
          {"  |  "}Blocked:{" "}
          <span style={{ color: "#ff3b5c", fontWeight: 700 }}>{summary.blocked}</span>
          {"  |  "}Detection Rate:{" "}
          <span style={{ color: "#ffaa00", fontWeight: 700 }}>{summary.detection}%</span>
        </div>
      </div>

      {latest && (
        <div style={{ marginTop: 10, color: "#667085", fontSize: 13, fontFamily: "monospace" }}>
          Latest: <b style={{ color: "#d0dff0" }}>{latest.domain}</b>
          {" — Age: "}<b style={{ color: "#a0c0e0" }}>{getAge(latest)}</b>
          {" · Score: "}<b style={{ color: latest.score >= 70 ? "#ff3b5c" : latest.score >= 30 ? "#ffaa00" : "#00e676" }}>{latest.score}%</b>
          {" · "}<b style={{ color: latest.action === "BLOCK" ? "#ff3b5c" : "#00e676" }}>{latest.action}</b>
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
  lineHeight: 1.6,
  color: "#d1d5db",
  fontFamily:
    "ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, Liberation Mono, Courier New, monospace",
  fontSize: 13,
};
