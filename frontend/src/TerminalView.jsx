import { useMemo } from "react";

function progressBar(score) {
  const total = 24;
  const filled = Math.round((score / 100) * total);
  const color = score >= 70 ? "#ff3b5c" : score >= 30 ? "#ffaa00" : "#00e676";
  return { bar: `[${"#".repeat(filled)}${".".repeat(total - filled)}] ${score}%`, color };
}

function makeFlags(reasons = []) {
  const text = reasons.join(" ").toLowerCase();
  const flags = [];
  if (text.includes("allowlist"))                         flags.push("allowlisted");
  if (text.includes("keyword"))                           flags.push("phishing keywords");
  if (text.includes("hyphen"))                            flags.push("many hyphens");
  if (text.includes("subdomain"))                         flags.push("many subdomains");
  if (text.includes("similar") || text.includes("brand")) flags.push("brand impersonation");
  if (text.includes("confusable") || text.includes("digit") || text.includes("typosquat"))
                                                          flags.push("typosquatting");
  if (text.includes("long domain"))                       flags.push("long domain");
  if (text.includes("new domain") || text.includes("recently registered")) flags.push("new domain");
  if (!flags.length) flags.push("clean — no strong flags");
  return flags.join(" + ");
}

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

function decisionIcon(action, label) {
  if (action === "BLOCK" && label === "PHISHING")    return "🚫 BLOCKED";
  if (action === "BLOCK" && label === "SUSPICIOUS")  return "⚠  SUSPICIOUS";
  return "✅ SAFE";
}

export default function TerminalView({ events = [] }) {
  const latest = events?.[0];

  const summary = useMemo(() => {
    const total     = events.length;
    const blocked   = events.filter((e) => e.action === "BLOCK").length;
    const safe      = total - blocked;
    const detection = total ? Math.round((blocked / total) * 100) : 0;
    return { total, safe, blocked, detection };
  }, [events]);

  const lines = useMemo(() => {
    const show = events.slice(0, 6).reverse();
    return show.map((e) => {
      const age   = getAge(e);
      const { bar, color } = progressBar(e.score);
      const flags = makeFlags(e.reasons);
      const dec   = decisionIcon(e.action, e.label);
      const scoreColor = e.score >= 70 ? "#ff3b5c" : e.score >= 30 ? "#ffaa00" : "#00e676";

      return { e, age, bar, color, scoreColor, flags, dec };
    });
  }, [events]);

  return (
    <div style={{ marginTop: 12 }}>
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 8 }}>
        <h3 style={{ margin: 0, color: "#e6edf3", fontFamily: "monospace" }}>
          🛡️ PHISHGUARD — AI Detection Terminal
        </h3>
        <span style={{ color: "#9aa4b2", fontSize: 12 }}>Live from /events + WebSocket</span>
      </div>

      <div style={terminalStyle}>
        {/* Header */}
        <div style={{ color: "#00d4ff", fontWeight: 800, marginBottom: 14, fontFamily: "monospace", letterSpacing: 2 }}>
          ╔══════════════════════════════════════════════════════════╗
        </div>
        <div style={{ color: "#00d4ff", fontWeight: 800, marginBottom: 2, fontFamily: "monospace", letterSpacing: 2 }}>
          ║     PHISHGUARD  AI PHISHING DETECTION  React + FastAPI  ║
        </div>
        <div style={{ color: "#00d4ff", fontWeight: 800, marginBottom: 14, fontFamily: "monospace", letterSpacing: 2 }}>
          ╚══════════════════════════════════════════════════════════╝
        </div>

        {lines.length === 0 ? (
          <div style={{ color: "#4a6a8a", fontFamily: "monospace", letterSpacing: 1 }}>
            No events yet. Check a domain to see terminal output...
          </div>
        ) : (
          lines.map(({ e, age, bar, color, scoreColor, flags, dec }, i) => (
            <div key={e.id || i} style={{ marginBottom: 16 }}>
              <div style={{ color: "#d0dff0", fontFamily: "monospace" }}>
                Domain : <span style={{ color: "#ffffff", fontWeight: 600 }}>{e.domain}</span>
              </div>
              <div style={{ color: "#d0dff0", fontFamily: "monospace" }}>
                Age    : <span style={{ color: "#a0c0e0" }}>{age}</span>
                {"  |  "}Score: <span style={{ color: scoreColor, fontWeight: 700 }}>{e.score}%</span>
                {"  |  "}<span style={{ color: color, fontWeight: 700 }}>{dec}</span>
              </div>
              <div style={{ color: "#d0dff0", fontFamily: "monospace" }}>
                Bar    : <span style={{ color: color }}>{bar}</span>
              </div>
              <div style={{ color: "#d0dff0", fontFamily: "monospace" }}>
                Flags  : <span style={{ color: "#c0a060" }}>{flags}</span>
              </div>
              {e.reasons && e.reasons.length > 0 && (
                <div style={{ color: "#4a6a8a", fontFamily: "monospace", fontSize: 12, marginTop: 2, paddingLeft: 9 }}>
                  {e.reasons.map((r, j) => (
                    <div key={j}>└ {r}</div>
                  ))}
                </div>
              )}
              <div style={{ color: "#1e3050", fontFamily: "monospace" }}>{"─".repeat(60)}</div>
            </div>
          ))
        )}

        {/* Summary */}
        <div style={{ marginTop: 10, borderTop: "1px solid #1e3050", paddingTop: 12 }}>
          <div style={{ color: "#00d4ff", fontFamily: "monospace", fontWeight: 700, marginBottom: 6, letterSpacing: 1 }}>
            LIVE DASHBOARD SUMMARY
          </div>
          <div style={{ color: "#d0dff0", fontFamily: "monospace" }}>
            Total    : <span style={{ color: "#00d4ff", fontWeight: 700 }}>{summary.total}</span>
            {"     "}Safe: <span style={{ color: "#00e676", fontWeight: 700 }}>{summary.safe}</span>
            {"     "}Blocked: <span style={{ color: "#ff3b5c", fontWeight: 700 }}>{summary.blocked}</span>
            {"     "}Detection Rate: <span style={{ color: "#ffaa00", fontWeight: 700 }}>{summary.detection}%</span>
          </div>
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

const terminalStyle = {
  marginTop: 10,
  borderRadius: 14,
  border: "1px solid #1f2937",
  background: "#0b1220",
  padding: "18px 20px",
  minHeight: 200,
};
