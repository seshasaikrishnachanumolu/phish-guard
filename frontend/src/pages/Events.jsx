// src/pages/Events.jsx
import { useEffect, useMemo, useState } from "react";
import axios from "axios";
import EventsTable from "../components/EventsTable";
import SafeOpenModal from "../components/SafeOpenModal";

const API_BASE = import.meta.env.VITE_API_BASE || "http://localhost:8000";

function exportCSV(rows, filename) {
  const headers = [
    "time",
    "domain",
    "url",
    "score",
    "label",
    "action",
    "status",
    "category",
    "age_days",
    "review_status",
  ];
  const csv = [
    headers.join(","),
    ...rows.map((r) =>
      [
        (r.ts || "").replace("T", " ").slice(0, 19),
        r.domain,
        r.url,
        r.score,
        r.label,
        r.action,
        r.status,
        r.category,
        r.age_days ?? "",
        r.review_status ?? "PENDING",
      ]
        .map((v) => `"${String(v ?? "").replaceAll('"', '""')}"`)
        .join(",")
    ),
  ].join("\n");

  const blob = new Blob([csv], { type: "text/csv;charset=utf-8;" });
  const link = document.createElement("a");
  link.href = URL.createObjectURL(blob);
  link.download = filename;
  link.click();
  URL.revokeObjectURL(link.href);
}

function normalizeOpenUrl(u) {
  if (!u) return u;
  return u.includes("://") ? u : `https://${u}`;
}

export default function Events() {
  const [events, setEvents] = useState([]);
  const [confirmOpen, setConfirmOpen] = useState(null);

  const [query, setQuery] = useState("");
  const [labelFilter, setLabelFilter] = useState("ALL");
  const [tab, setTab] = useState("ALL");

  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  // ✅ helper: patch one row in state
  function patchEvent(id, patch) {
    setEvents((prev) => prev.map((e) => (e.id === id ? { ...e, ...patch } : e)));
  }

  async function loadEvents() {
    try {
      setLoading(true);
      setError("");
      const r = await axios.get(`${API_BASE}/events?limit=50`);
      setEvents(r.data || []);
    } catch (e) {
      setError("Failed to load events. Check backend/API base URL.");
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    loadEvents();
  }, []);

  // ✅ Mark FP (only used in NOT_ALLOWED table)
  async function markFalsePositive(row) {
    // optimistic UI update
    patchEvent(row.id, {
      review_status: "CONFIRMED_FP",
      category: "ALLOWED",
      action: "ALLOW",
      status: "ACTIVE",
      label: "SAFE",
      score: 0,
    });

    try {
      const res = await axios.post(
        `${API_BASE}/events/${row.id}/false_positive`,
        { note: "Marked from Events page" },
        { timeout: 8000 }
      );

      if (res?.data?.id) {
        patchEvent(row.id, res.data);
      }
    } catch (err) {
      console.error("FP error:", err);
      const msg =
        err?.response?.data?.detail ||
        err?.response?.data?.error ||
        err?.message ||
        "Unknown error";
      alert("Failed to mark false positive: " + msg);
      await loadEvents();
    }
  }

  // ✅ Mark TP (only used in NOT_ALLOWED table)
  async function markTruePositive(row) {
    // optimistic UI update
    patchEvent(row.id, {
      review_status: "CONFIRMED_TP",
      category: "NOT_ALLOWED",
      action: "BLOCK",
      label: "PHISHING",
    });

    try {
      const res = await axios.post(
        `${API_BASE}/events/${row.id}/true_positive`,
        { note: "Marked from Events page" },
        { timeout: 8000 }
      );

      if (res?.data?.id) {
        patchEvent(row.id, res.data);
      }
    } catch (err) {
      console.error("TP error:", err);
      const msg =
        err?.response?.data?.detail ||
        err?.response?.data?.error ||
        err?.message ||
        "Unknown error";
      alert("Failed to mark true positive: " + msg);
      await loadEvents();
    }
  }

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();

    return events.filter((e) => {
      if (tab !== "ALL" && e.category !== tab) return false;
      if (labelFilter !== "ALL" && e.label !== labelFilter) return false;

      if (!q) return true;
      const hay = `${e.domain || ""} ${e.url || ""} ${e.status || ""} ${e.action || ""} ${
        e.category || ""
      }`.toLowerCase();
      return hay.includes(q);
    });
  }, [events, query, labelFilter, tab]);

  const allowedEvents = useMemo(
    () => filtered.filter((e) => e.category === "ALLOWED"),
    [filtered]
  );
  const notAllowedEvents = useMemo(
    () => filtered.filter((e) => e.category === "NOT_ALLOWED"),
    [filtered]
  );

  const stats = useMemo(() => {
    const s = {
      total: filtered.length,
      allowed: 0,
      blocked: 0,
      SAFE: 0,
      SUSPICIOUS: 0,
      PHISHING: 0,
      NOT_FOUND: 0,
    };
    for (const e of filtered) {
      if (e.category === "ALLOWED") s.allowed++;
      if (e.category === "NOT_ALLOWED") s.blocked++;
      if (e.label) s[e.label] = (s[e.label] || 0) + 1;
    }
    return s;
  }, [filtered]);

  function askOpen(e) {
    setConfirmOpen({ url: e.url || e.domain, domain: e.domain, score: e.score });
  }

  return (
    <div className="page pageWide">
      <div className="pageHeader">
        <div>
          <h1 className="h1">Events</h1>
          <p className="muted">Browse allowed vs blocked events, review decisions, and export reports.</p>
        </div>

        <div className="rowWrap">
          <button className="btn" onClick={loadEvents} disabled={loading}>
            {loading ? "Refreshing..." : "Refresh"}
          </button>
          <button
            className="btn"
            onClick={() => exportCSV(allowedEvents, "allowed.csv")}
            disabled={!allowedEvents.length}
          >
            Export Allowed
          </button>
          <button
            className="btn"
            onClick={() => exportCSV(notAllowedEvents, "not_allowed.csv")}
            disabled={!notAllowedEvents.length}
          >
            Export Not Allowed
          </button>
        </div>
      </div>

      <section className="card cardFull">
        <div className="eventsToolbar">
          <div className="tabs">
            <button className={`tabBtn ${tab === "ALL" ? "active" : ""}`} onClick={() => setTab("ALL")}>
              All <span className="tabCount">{stats.total}</span>
            </button>
            <button className={`tabBtn ${tab === "ALLOWED" ? "active" : ""}`} onClick={() => setTab("ALLOWED")}>
              Allowed <span className="tabCount">{stats.allowed}</span>
            </button>
            <button
              className={`tabBtn ${tab === "NOT_ALLOWED" ? "active" : ""}`}
              onClick={() => setTab("NOT_ALLOWED")}
            >
              Not Allowed <span className="tabCount">{stats.blocked}</span>
            </button>
          </div>

          <div className="filtersRight">
            <input
              className="input"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search domain / url / status..."
              style={{ minWidth: 260 }}
            />

            <select className="select" value={labelFilter} onChange={(e) => setLabelFilter(e.target.value)}>
              <option value="ALL">All Labels</option>
              <option value="SAFE">SAFE</option>
              <option value="SUSPICIOUS">SUSPICIOUS</option>
              <option value="PHISHING">PHISHING</option>
              <option value="NOT_FOUND">NOT_FOUND</option>
            </select>

            <button
              className="btn ghost"
              onClick={() => {
                setQuery("");
                setLabelFilter("ALL");
                setTab("ALL");
              }}
            >
              Reset
            </button>
          </div>
        </div>

        {error && <div className="errorBox">{error}</div>}
      </section>

      {/* ✅ Allowed table: NO FP/TP buttons */}
      {(tab === "ALL" || tab === "ALLOWED") && (
        <div className="cardFull">
          <EventsTable
            title="Allowed (DNS Active + Not Blocked)"
            rows={allowedEvents}
            onExport={() => exportCSV(allowedEvents, "allowed.csv")}
            onAskOpen={askOpen}
            // DO NOT pass onMarkFP/onMarkTP here
          />
        </div>
      )}

      {/* ✅ Not Allowed table: FP/TP buttons visible */}
      {(tab === "ALL" || tab === "NOT_ALLOWED") && (
        <div className="cardFull">
          <EventsTable
            title="Not Allowed (Blocked or Domain Not Found)"
            rows={notAllowedEvents}
            onExport={() => exportCSV(notAllowedEvents, "not_allowed.csv")}
            onAskOpen={askOpen}
            onMarkFP={markFalsePositive}
            onMarkTP={markTruePositive}
          />
        </div>
      )}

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