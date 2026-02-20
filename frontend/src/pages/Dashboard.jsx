import { useEffect, useMemo, useState } from "react";
import axios from "axios";
import StatCard from "../components/StatCard";
import SafeOpenModal from "../components/SafeOpenModal";

const API_BASE = import.meta.env.VITE_API_BASE || "http://localhost:8000";
const WS_BASE = API_BASE.startsWith("https")
  ? API_BASE.replace("https", "wss")
  : API_BASE.replace("http", "ws");

function normalizeOpenUrl(u) {
  if (!u) return u;
  return u.includes("://") ? u : `https://${u}`;
}

export default function Dashboard() {
  const [url, setUrl] = useState("");
  const [latest, setLatest] = useState(null);
  const [events, setEvents] = useState([]);
  const [confirmOpen, setConfirmOpen] = useState(null);

  const counts = useMemo(() => {
    const c = { SAFE: 0, SUSPICIOUS: 0, PHISHING: 0 };
    for (const e of events) c[e.label] = (c[e.label] || 0) + 1;
    return c;
  }, [events]);

  // ✅ helper: tag a reason (for nice badges)
  function getReasonTag(reason = "") {
    const r = String(reason).toLowerCase();
    if (r.includes("dns") || r.includes("nxdomain")) return "DNS";
    if (r.includes("domain age") || r.includes("whois")) return "WHOIS";
    if (r.includes("tld")) return "TLD";
    if (r.includes("subdomain") || r.includes("url")) return "URL";
    if (r.includes("confusable") || r.includes("typo") || r.includes("digits")) return "TYPO";
    return "RULE";
  }

  // ✅ NEW: top reasons (frequency) from last events (with normalization)
  const reasonStats = useMemo(() => {
    const map = new Map();

    const normalizeReason = (x) => {
      const r = String(x || "").trim();
      if (!r) return r;

      // group all different domain age values into one bucket
      if (r.toLowerCase().startsWith("domain age:")) return "Domain age (WHOIS)";

      // (optional) group NXDOMAIN variants
      if (r.toLowerCase().includes("nxdomain")) return "Domain does not exist / DNS lookup failed (NXDOMAIN)";

      return r;
    };

    for (const e of events) {
      const reasons = Array.isArray(e.reasons) ? e.reasons : [];
      for (const raw of reasons.slice(0, 5)) {
        const key = normalizeReason(raw);
        if (!key) continue;
        map.set(key, (map.get(key) || 0) + 1);
      }
    }

    return Array.from(map.entries())
      .sort((a, b) => b[1] - a[1])
      .slice(0, 6);
  }, [events]);

  // ✅ NEW: percent bars for distribution
  const labelPercent = useMemo(() => {
    const total = events.length || 1;
    return {
      SAFE: Math.round((counts.SAFE / total) * 100),
      SUSPICIOUS: Math.round((counts.SUSPICIOUS / total) * 100),
      PHISHING: Math.round((counts.PHISHING / total) * 100),
    };
  }, [counts, events.length]);

  // ✅ NEW: explainable flow for latest check
  const flowSteps = useMemo(() => {
    const status = latest?.status;
    const score = latest?.score ?? null;
    const label = latest?.label;
    const action = latest?.action;

    return [
      { k: "Input", v: latest?.domain ? "Captured" : "—" },
      { k: "DNS", v: status === "NOT_FOUND" ? "NXDOMAIN" : status ? "Resolved" : "—" },
      { k: "Features", v: latest ? "Extracted" : "—" },
      { k: "Score", v: score !== null ? String(score) : "—" },
      { k: "Decision", v: action || label || "—" },
    ];
  }, [latest]);

  async function loadEvents() {
    const r = await axios.get(`${API_BASE}/events?limit=50`);
    setEvents(r.data);
  }

  useEffect(() => {
    loadEvents();

    const ws = new WebSocket(`${WS_BASE}/ws/events`);
    ws.onopen = () => ws.send("hi");
    ws.onmessage = (msg) => {
      try {
        const data = JSON.parse(msg.data);
        if (data.type === "event") {
          setLatest(data);
          setEvents((prev) => [data, ...prev].slice(0, 50));
        }
      } catch {}
    };

    const interval = setInterval(() => {
      if (ws.readyState === 1) ws.send("ping");
    }, 5000);

    return () => {
      clearInterval(interval);
      ws.close();
    };
  }, []);

  async function onCheck(e) {
    e.preventDefault();
    if (!url.trim()) return;

    const r = await axios.post(`${API_BASE}/check`, { url });
    setLatest(r.data);
    await loadEvents();
    setUrl("");

    if (r.data.status === "NOT_FOUND") {
      alert("❌ Domain not found / does not exist (DNS NXDOMAIN). BLOCKED.");
      return;
    }
    if (r.data.action === "BLOCK") {
      alert("⚠ High risk phishing detected. BLOCKED.");
      return;
    }

    setConfirmOpen({ url: r.data.url, domain: r.data.domain, score: r.data.score });
  }

  return (
    <div className="page">
      <div className="pageHeader">
        <div>
          <h1 className="h1">Dashboard</h1>
          <p className="muted">Explainable scoring, real-time events, and safe-open workflow.</p>
        </div>
        <button className="btn" onClick={loadEvents}>
          Refresh
        </button>
      </div>

      <div className="statsGrid">
        <StatCard title="SAFE" value={counts.SAFE} tone="safe" />
        <StatCard title="SUSPICIOUS" value={counts.SUSPICIOUS} tone="warn" />
        <StatCard title="PHISHING" value={counts.PHISHING} tone="danger" />
      </div>

      <div className="grid2">
        <section className="card">
          <h3 className="h3">Check a URL / Domain</h3>

          <form onSubmit={onCheck} className="row">
            <input
              className="input"
              value={url}
              onChange={(e) => setUrl(e.target.value)}
              placeholder="e.g. paypaI-login-security.com/account/login"
            />
            <button className="btn primary">Check</button>
          </form>

          {latest && (
            <div className="resultBox">
              <div className="resultTop">
                <div>
                  <div className="labelSmall">Domain</div>
                  <div className="valueStrong">{latest.domain}</div>
                  <div className="labelSmall">
                    Status: <b>{latest.status}</b> • Category: <b>{latest.category}</b>
                  </div>
                </div>

                <div className="resultPills">
                  <div className="pill">
                    <div className="labelSmall">Score</div>
                    <div className="score">{latest.score}</div>
                  </div>
                  <div className={`chip ${latest.label?.toLowerCase()}`}>{latest.label}</div>
                  <div className="chip outline">{latest.action}</div>
                </div>
              </div>

              <div className="resultReasons">
                <div className="labelSmall">Top Reasons</div>
                <ul className="list">
                  {latest.reasons?.slice(0, 5).map((r, i) => (
                    <li key={i}>{r}</li>
                  ))}
                </ul>
              </div>
            </div>
          )}
        </section>

        {/* ✅ Threat Analytics */}
        <aside className="card">
          <h3 className="h3">Threat Analytics</h3>

          <div className="analyticsBlock">
            <div className="labelSmall">Last 50 events — Distribution</div>

            <div className="dist">
              <div className="distRow">
                <span className="chip safe">SAFE</span>
                <div className="bar">
                  <div className="barFill safe" style={{ width: `${labelPercent.SAFE}%` }} />
                </div>
                <b>{counts.SAFE}</b>
              </div>

              <div className="distRow">
                <span className="chip suspicious">SUSPICIOUS</span>
                <div className="bar">
                  <div className="barFill warn" style={{ width: `${labelPercent.SUSPICIOUS}%` }} />
                </div>
                <b>{counts.SUSPICIOUS}</b>
              </div>

              <div className="distRow">
                <span className="chip phishing">PHISHING</span>
                <div className="bar">
                  <div className="barFill danger" style={{ width: `${labelPercent.PHISHING}%` }} />
                </div>
                <b>{counts.PHISHING}</b>
              </div>
            </div>
          </div>

          <div className="analyticsBlock">
            <div className="labelSmall">Top Reasons (frequency)</div>

            {reasonStats.length === 0 ? (
              <div className="muted">No reasons available yet.</div>
            ) : (
              <div className="reasonsTable">
                {reasonStats.map(([reason, n]) => (
                  <div key={reason} className="reasonItem">
                    <div className="reasonLeft">
                      <div className="reasonBadge">{getReasonTag(reason)}</div>
                      <div className="reasonMsg" title={reason}>
                        {reason}
                      </div>
                    </div>
                    <div className="reasonNum">{n}</div>
                  </div>
                ))}
              </div>
            )}
          </div>

          <div className="analyticsBlock">
            <div className="labelSmall">Explainable Flow (latest check)</div>

            <div className="flowGrid">
              {flowSteps.map((s) => (
                <div key={s.k} className="flowStep">
                  <div className="flowK">{s.k}</div>
                  <div className="flowV">{s.v}</div>
                </div>
              ))}
            </div>
          </div>
        </aside>
      </div>

      {confirmOpen && (
        <SafeOpenModal
          domain={confirmOpen.domain}
          score={confirmOpen.score}
          onClose={() => setConfirmOpen(null)}
          onOpen={() => {
            window.open(normalizeOpenUrl(confirmOpen.url), "_blank", "noopener,noreferrer");
            setConfirmOpen(null);
          }}
        />
      )}
    </div>
  );
}
