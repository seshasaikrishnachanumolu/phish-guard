import { useEffect, useState, useMemo } from "react";
import axios from "axios";

const API_BASE = import.meta.env.VITE_API_BASE || "http://localhost:8000";

const WINDOW_KEYS   = ["1day", "1week", "1month"];
const WINDOW_LABELS = { "1day": "Last 24 Hours", "1week": "Last 7 Days", "1month": "Last 30 Days" };

// ── Tiny reusable components ──────────────────────────────────────────────────

function RiskBadge({ level }) {
  const map = {
    CRITICAL: { bg: "rgba(255,59,92,0.18)",  border: "#ff3b5c", color: "#ff3b5c" },
    HIGH:     { bg: "rgba(255,107,53,0.18)", border: "#ff6b35", color: "#ff6b35" },
    MEDIUM:   { bg: "rgba(255,170,0,0.18)",  border: "#ffaa00", color: "#ffaa00" },
    LOW:      { bg: "rgba(255,209,102,0.18)",border: "#ffd166", color: "#ffd166" },
    NONE:     { bg: "rgba(0,196,98,0.14)",   border: "#00c462", color: "#00c462" },
  };
  const s = map[level] || map.NONE;
  return (
    <span style={{ padding: "3px 10px", borderRadius: 999, fontSize: 11, fontWeight: 800,
                   background: s.bg, border: `1px solid ${s.border}`, color: s.color, letterSpacing: 0.4 }}>
      {level}
    </span>
  );
}

function MiniBar({ value, max, color }) {
  const pct = max > 0 ? Math.min(100, (value / max) * 100) : 0;
  return (
    <div style={{ height: 8, borderRadius: 999, background: "rgba(255,255,255,0.07)", overflow: "hidden", flex: 1 }}>
      <div style={{ height: "100%", width: `${pct}%`, background: color,
                    borderRadius: 999, transition: "width 0.7s ease", boxShadow: `0 0 8px ${color}88` }} />
    </div>
  );
}

function StatBox({ label, value, color, sub }) {
  return (
    <div style={{ padding: "12px 14px", borderRadius: 14, background: "rgba(255,255,255,0.05)",
                  border: "1px solid rgba(255,255,255,0.08)" }}>
      <div style={{ fontSize: 11, color: "rgba(234,240,255,0.55)", fontWeight: 700, letterSpacing: 0.4 }}>{label}</div>
      <div style={{ fontSize: 26, fontWeight: 1000, color, marginTop: 2, lineHeight: 1 }}>{value}</div>
      {sub && <div style={{ fontSize: 11, color: "rgba(234,240,255,0.45)", marginTop: 3 }}>{sub}</div>}
    </div>
  );
}

// ── Brand Card ────────────────────────────────────────────────────────────────

function BrandCard({ brand, window, maxPhish, maxHits, rank }) {
  const [expanded, setExpanded] = useState(false);
  const wd = brand.windows[window];
  if (!wd) return null;

  const isTop = rank === 1;

  return (
    <div style={{
      borderRadius: 18, padding: "0",
      border: isTop ? `1.5px solid ${brand.color}` : "1px solid rgba(255,255,255,0.09)",
      background: isTop
        ? `linear-gradient(160deg, ${brand.bg}55, rgba(10,16,32,0.97))`
        : "linear-gradient(180deg, rgba(255,255,255,0.07), rgba(255,255,255,0.03))",
      boxShadow: isTop ? `0 0 30px ${brand.color}33` : "0 8px 32px rgba(0,0,0,0.35)",
      overflow: "hidden",
      transition: "box-shadow 0.3s ease",
    }}>

      {/* ── Header ── */}
      <div style={{ padding: "16px 18px 14px", borderBottom: "1px solid rgba(255,255,255,0.07)" }}>
        <div style={{ display: "flex", alignItems: "center", gap: 12, justifyContent: "space-between" }}>
          <div style={{ display: "flex", alignItems: "center", gap: 12 }}>
            {/* Rank badge */}
            <div style={{ width: 36, height: 36, borderRadius: 10, display: "grid", placeItems: "center",
                          background: isTop ? brand.color : "rgba(255,255,255,0.07)",
                          color: isTop ? "#000" : "rgba(255,255,255,0.5)", fontWeight: 900, fontSize: 16 }}>
              #{rank}
            </div>
            <div style={{ fontSize: 28 }}>{brand.emoji}</div>
            <div>
              <div style={{ fontWeight: 1000, fontSize: 17, letterSpacing: 0.2 }}>{brand.label}</div>
              <div style={{ fontSize: 11, color: "rgba(234,240,255,0.45)", fontFamily: "monospace", marginTop: 2 }}>
                API: {brand.api_key}
              </div>
            </div>
          </div>
          <RiskBadge level={wd.risk_level} />
        </div>
      </div>

      {/* ── Stats ── */}
      <div style={{ padding: "14px 18px", display: "grid", gridTemplateColumns: "1fr 1fr", gap: 10 }}>
        <StatBox label="PHISHING ATTEMPTS"   value={wd.phishing_count} color="#ff3b5c" sub={wd.label} />
        <StatBox label="USERS HIT"           value={wd.user_hits}      color={brand.color} sub="total scans" />
      </div>

      {/* ── Progress bars ── */}
      <div style={{ padding: "0 18px 14px", display: "grid", gap: 8 }}>
        <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
          <span style={{ fontSize: 11, color: "rgba(234,240,255,0.5)", width: 68, flexShrink: 0 }}>Phishing</span>
          <MiniBar value={wd.phishing_count} max={maxPhish} color="#ff3b5c" />
          <span style={{ fontSize: 12, fontWeight: 800, color: "#ff3b5c", width: 28, textAlign: "right" }}>{wd.phishing_count}</span>
        </div>
        <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
          <span style={{ fontSize: 11, color: "rgba(234,240,255,0.5)", width: 68, flexShrink: 0 }}>User Hits</span>
          <MiniBar value={wd.user_hits} max={maxHits} color={brand.color} />
          <span style={{ fontSize: 12, fontWeight: 800, color: brand.color, width: 28, textAlign: "right" }}>{wd.user_hits}</span>
        </div>
        {wd.avg_score > 0 && (
          <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
            <span style={{ fontSize: 11, color: "rgba(234,240,255,0.5)", width: 68, flexShrink: 0 }}>Avg Score</span>
            <MiniBar value={wd.avg_score} max={100} color="#ffaa00" />
            <span style={{ fontSize: 12, fontWeight: 800, color: "#ffaa00", width: 28, textAlign: "right" }}>{wd.avg_score}%</span>
          </div>
        )}
      </div>

      {/* ── Why targeted ── */}
      <div style={{ margin: "0 18px 14px", padding: "12px", borderRadius: 12,
                    background: "rgba(0,0,0,0.25)", border: "1px solid rgba(255,255,255,0.06)" }}>
        <div style={{ fontSize: 11, fontWeight: 800, color: "rgba(234,240,255,0.5)", letterSpacing: 0.4, marginBottom: 8 }}>
          WHY PHISHERS TARGET {brand.label.toUpperCase()}
        </div>
        {brand.why_targeted.map((reason, i) => (
          <div key={i} style={{ display: "flex", gap: 8, marginBottom: 5, alignItems: "flex-start" }}>
            <span style={{ color: brand.color, fontSize: 12, flexShrink: 0, marginTop: 1 }}>›</span>
            <span style={{ fontSize: 12, color: "rgba(234,240,255,0.75)", lineHeight: 1.5 }}>{reason}</span>
          </div>
        ))}
      </div>

      {/* ── Top Reasons toggle ── */}
      {wd.top_reasons?.length > 0 && (
        <div style={{ margin: "0 18px 14px" }}>
          <button
            onClick={() => setExpanded(v => !v)}
            style={{ width: "100%", padding: "9px 14px", borderRadius: 10, cursor: "pointer",
                     background: "rgba(255,255,255,0.05)", border: "1px solid rgba(255,255,255,0.10)",
                     color: "rgba(234,240,255,0.8)", fontSize: 12, fontWeight: 800, textAlign: "left",
                     display: "flex", justifyContent: "space-between", alignItems: "center" }}>
            <span>🧠 AI Detection Reasons ({wd.top_reasons.length})</span>
            <span>{expanded ? "▲" : "▼"}</span>
          </button>

          {expanded && (
            <div style={{ marginTop: 8, display: "grid", gap: 6 }}>
              {wd.top_reasons.map((r, i) => (
                <div key={i} style={{ display: "flex", justifyContent: "space-between", alignItems: "center",
                                      gap: 10, padding: "8px 12px", borderRadius: 10,
                                      background: "rgba(255,255,255,0.04)", border: "1px solid rgba(255,255,255,0.06)" }}>
                  <div style={{ display: "flex", gap: 8, alignItems: "center", minWidth: 0 }}>
                    <span style={{ fontSize: 10, padding: "2px 7px", borderRadius: 999, fontWeight: 800,
                                   background: "rgba(124,58,237,0.2)", border: "1px solid rgba(124,58,237,0.3)",
                                   color: "#a78bfa", flexShrink: 0 }}>RULE</span>
                    <span style={{ fontSize: 12, color: "rgba(234,240,255,0.75)", lineHeight: 1.4 }}>{r.reason}</span>
                  </div>
                  <span style={{ fontSize: 13, fontWeight: 900, color: "#ff3b5c", flexShrink: 0 }}>×{r.count}</span>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* ── Recent phishing domains ── */}
      {wd.unique_domains?.length > 0 && (
        <div style={{ margin: "0 18px 16px", padding: "10px 12px", borderRadius: 12,
                      background: "rgba(255,59,92,0.06)", border: "1px solid rgba(255,59,92,0.18)" }}>
          <div style={{ fontSize: 11, fontWeight: 800, color: "#ff7096", letterSpacing: 0.4, marginBottom: 6 }}>
            🚫 PHISHING DOMAINS DETECTED
          </div>
          {wd.unique_domains.slice(0, 4).map((d, i) => (
            <div key={i} style={{ fontSize: 11, color: "rgba(234,240,255,0.6)", fontFamily: "monospace",
                                  padding: "3px 0", borderBottom: i < 3 ? "1px solid rgba(255,255,255,0.04)" : "none" }}>
              {d}
            </div>
          ))}
          {wd.unique_domains.length > 4 && (
            <div style={{ fontSize: 11, color: "rgba(234,240,255,0.35)", marginTop: 4 }}>
              +{wd.unique_domains.length - 4} more…
            </div>
          )}
        </div>
      )}

    </div>
  );
}

// ── Main Compare page ─────────────────────────────────────────────────────────

export default function Compare() {
  const [data,    setData]    = useState(null);
  const [loading, setLoading] = useState(true);
  const [error,   setError]   = useState("");
  const [window,  setWindow]  = useState("1day");
  const [apiOpen, setApiOpen] = useState(false);

  async function load() {
    setLoading(true); setError("");
    try {
      const r = await axios.get(`${API_BASE}/compare/brands`);
      setData(r.data);
    } catch (e) {
      setError(e?.response?.data?.detail || "Failed to load. Is the backend running?");
    }
    setLoading(false);
  }

  useEffect(() => { load(); }, []);

  const { maxPhish, maxHits } = useMemo(() => {
    if (!data) return { maxPhish: 1, maxHits: 1 };
    const mp = Math.max(1, ...data.brands.map(b => b.windows[window]?.phishing_count ?? 0));
    const mh = Math.max(1, ...data.brands.map(b => b.windows[window]?.user_hits ?? 0));
    return { maxPhish: mp, maxHits: mh };
  }, [data, window]);

  const totalPhish = useMemo(() =>
    data ? data.brands.reduce((s, b) => s + (b.windows[window]?.phishing_count ?? 0), 0) : 0,
    [data, window]
  );

  const totalHits = useMemo(() =>
    data ? data.brands.reduce((s, b) => s + (b.windows[window]?.user_hits ?? 0), 0) : 0,
    [data, window]
  );

  // Sorted brands for the current window
  const sortedBrands = useMemo(() => {
    if (!data) return [];
    return [...data.brands].sort(
      (a, b) => (b.windows[window]?.phishing_count ?? 0) - (a.windows[window]?.phishing_count ?? 0)
    ).map((b, i) => ({ ...b, rank: i + 1 }));
  }, [data, window]);

  return (
    <div className="page">

      {/* ── Page Header ── */}
      <div className="pageHeader">
        <div>
          <h1 className="h1">Brand Comparison</h1>
          <p className="muted">Which brands are most targeted by phishers? Live comparison across time windows.</p>
        </div>
        <div style={{ display: "flex", gap: 10 }}>
          <button className="btn" onClick={() => setApiOpen(v => !v)}>🔑 API Keys</button>
          <button className="btn" onClick={load}>Refresh</button>
        </div>
      </div>

      {/* ── API Key panel ── */}
      {apiOpen && data && (
        <div className="card" style={{ background: "rgba(0,0,0,0.35)", border: "1px solid rgba(124,58,237,0.3)" }}>
          <div style={{ fontWeight: 900, marginBottom: 10, color: "#a78bfa" }}>🔑 Brand API Keys</div>
          <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fill, minmax(280px, 1fr))", gap: 10 }}>
            {data.brands.map(b => (
              <div key={b.brand} style={{ padding: "10px 14px", borderRadius: 12,
                                          background: "rgba(255,255,255,0.04)", border: "1px solid rgba(255,255,255,0.08)" }}>
                <div style={{ fontSize: 13, fontWeight: 800 }}>{b.emoji} {b.label}</div>
                <div style={{ fontFamily: "monospace", fontSize: 12, color: b.color, marginTop: 4,
                               wordBreak: "break-all", userSelect: "all" }}>
                  {b.api_key}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* ── Error ── */}
      {error && (
        <div className="errorBox">{error}</div>
      )}

      {/* ── Loading ── */}
      {loading && (
        <div className="card" style={{ textAlign: "center", padding: 40, color: "rgba(234,240,255,0.5)" }}>
          <div style={{ fontSize: 32, marginBottom: 12 }}>⟳</div>
          Loading brand comparison data…
        </div>
      )}

      {!loading && data && (
        <>
          {/* ── Window selector ── */}
          <div style={{ display: "flex", gap: 10, flexWrap: "wrap" }}>
            {WINDOW_KEYS.map(wk => (
              <button key={wk}
                onClick={() => setWindow(wk)}
                style={{
                  padding: "10px 20px", borderRadius: 999, cursor: "pointer", fontWeight: 900, fontSize: 13,
                  border: window === wk ? "1px solid rgba(124,58,237,0.5)" : "1px solid rgba(255,255,255,0.12)",
                  background: window === wk
                    ? "linear-gradient(90deg, rgba(124,58,237,0.28), rgba(6,182,212,0.16))"
                    : "rgba(255,255,255,0.05)",
                  color: window === wk ? "#e8f4ff" : "rgba(234,240,255,0.65)",
                  transition: "all 0.2s ease",
                }}>
                {WINDOW_LABELS[wk]}
              </button>
            ))}
          </div>

          {/* ── Summary bar ── */}
          <div className="card" style={{ padding: "14px 18px" }}>
            <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fill, minmax(180px, 1fr))", gap: 14 }}>
              <div>
                <div style={{ fontSize: 11, color: "rgba(234,240,255,0.5)", fontWeight: 700, letterSpacing: 0.4 }}>
                  MOST PHISHED BRAND
                </div>
                <div style={{ fontSize: 20, fontWeight: 1000, marginTop: 4 }}>
                  {sortedBrands[0]?.emoji} {sortedBrands[0]?.label}
                </div>
                <div style={{ fontSize: 12, color: "rgba(234,240,255,0.45)", marginTop: 2 }}>
                  {sortedBrands[0]?.windows[window]?.phishing_count ?? 0} phishing attempts
                </div>
              </div>
              <div>
                <div style={{ fontSize: 11, color: "rgba(234,240,255,0.5)", fontWeight: 700, letterSpacing: 0.4 }}>
                  TOTAL PHISHING
                </div>
                <div style={{ fontSize: 28, fontWeight: 1000, color: "#ff3b5c", marginTop: 4 }}>{totalPhish}</div>
                <div style={{ fontSize: 12, color: "rgba(234,240,255,0.45)", marginTop: 2 }}>{WINDOW_LABELS[window]}</div>
              </div>
              <div>
                <div style={{ fontSize: 11, color: "rgba(234,240,255,0.5)", fontWeight: 700, letterSpacing: 0.4 }}>
                  TOTAL USER HITS
                </div>
                <div style={{ fontSize: 28, fontWeight: 1000, color: "#00d4ff", marginTop: 4 }}>{totalHits}</div>
                <div style={{ fontSize: 12, color: "rgba(234,240,255,0.45)", marginTop: 2 }}>across all brands</div>
              </div>
              <div>
                <div style={{ fontSize: 11, color: "rgba(234,240,255,0.5)", fontWeight: 700, letterSpacing: 0.4 }}>
                  BRANDS TRACKED
                </div>
                <div style={{ fontSize: 28, fontWeight: 1000, color: "#a78bfa", marginTop: 4 }}>{data.brands.length}</div>
                <div style={{ fontSize: 12, color: "rgba(234,240,255,0.45)", marginTop: 2 }}>active monitoring</div>
              </div>
            </div>

            {/* Stacked distribution bar */}
            {totalHits > 0 && (
              <div style={{ marginTop: 14 }}>
                <div style={{ fontSize: 11, color: "rgba(234,240,255,0.45)", marginBottom: 6 }}>Phishing distribution across brands</div>
                <div style={{ display: "flex", height: 10, borderRadius: 999, overflow: "hidden", gap: 1 }}>
                  {sortedBrands.map(b => {
                    const pct = totalPhish > 0 ? (b.windows[window]?.phishing_count ?? 0) / totalPhish * 100 : 0;
                    return pct > 0 ? (
                      <div key={b.brand} title={`${b.label}: ${b.windows[window]?.phishing_count} phishing`}
                           style={{ width: `${pct}%`, background: b.color, transition: "width 0.6s ease" }} />
                    ) : null;
                  })}
                </div>
                <div style={{ display: "flex", gap: 12, marginTop: 8, flexWrap: "wrap" }}>
                  {sortedBrands.filter(b => (b.windows[window]?.phishing_count ?? 0) > 0).map(b => (
                    <div key={b.brand} style={{ display: "flex", alignItems: "center", gap: 5, fontSize: 11 }}>
                      <div style={{ width: 8, height: 8, borderRadius: 999, background: b.color }} />
                      <span style={{ color: "rgba(234,240,255,0.6)" }}>{b.emoji} {b.label}</span>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>

          {/* ── Cross-window comparison table ── */}
          <div className="card">
            <div style={{ fontWeight: 900, marginBottom: 12, fontSize: 14 }}>📊 All Windows Comparison</div>
            <div style={{ overflowX: "auto" }}>
              <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 13 }}>
                <thead>
                  <tr>
                    {["Rank", "Brand", "API Key", "Last 24h", "Last 7 Days", "Last 30 Days", "Overall Score"].map(h => (
                      <th key={h} style={{ padding: "10px 12px", textAlign: "left", fontWeight: 800, fontSize: 11,
                                           color: "rgba(234,240,255,0.5)", borderBottom: "1px solid rgba(255,255,255,0.08)",
                                           whiteSpace: "nowrap" }}>{h}</th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {data.brands.map((b, i) => (
                    <tr key={b.brand} style={{ borderBottom: "1px solid rgba(255,255,255,0.05)" }}>
                      <td style={{ padding: "12px 12px" }}>
                        <span style={{ fontWeight: 900, color: i === 0 ? b.color : "rgba(234,240,255,0.6)" }}>#{b.rank}</span>
                      </td>
                      <td style={{ padding: "12px 12px", fontWeight: 900 }}>
                        {b.emoji} {b.label}
                      </td>
                      <td style={{ padding: "12px 12px", fontFamily: "monospace", fontSize: 11,
                                   color: "rgba(234,240,255,0.45)", maxWidth: 180, overflow: "hidden",
                                   textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                        {b.api_key}
                      </td>
                      {WINDOW_KEYS.map(wk => {
                        const cnt = b.windows[wk]?.phishing_count ?? 0;
                        const col = cnt >= 10 ? "#ff3b5c" : cnt >= 4 ? "#ffaa00" : cnt >= 1 ? "#ffd166" : "rgba(234,240,255,0.35)";
                        return (
                          <td key={wk} style={{ padding: "12px 12px", textAlign: "left" }}>
                            <div style={{ display: "flex", flexDirection: "column", gap: 2 }}>
                              <span style={{ fontWeight: 900, color: col, fontSize: 15 }}>{cnt}</span>
                              <span style={{ fontSize: 10, color: "rgba(234,240,255,0.35)" }}>
                                {b.windows[wk]?.user_hits ?? 0} hits
                              </span>
                            </div>
                          </td>
                        );
                      })}
                      <td style={{ padding: "12px 12px" }}>
                        <span style={{ fontWeight: 900, color: b.color, fontSize: 15 }}>{b.overall_score}</span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          {/* ── Brand Cards grid ── */}
          <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fill, minmax(340px, 1fr))", gap: 16 }}>
            {sortedBrands.map(b => (
              <BrandCard
                key={b.brand}
                brand={b}
                window={window}
                maxPhish={maxPhish}
                maxHits={maxHits}
                rank={b.rank}
              />
            ))}
          </div>

          {/* ── Footer timestamp ── */}
          <div style={{ textAlign: "center", color: "rgba(234,240,255,0.3)", fontSize: 12, paddingBottom: 8 }}>
            Last updated: {new Date(data.generated_at).toLocaleString()}
          </div>
        </>
      )}
    </div>
  );
}
