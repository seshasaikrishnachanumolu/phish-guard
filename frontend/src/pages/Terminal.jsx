import { useEffect, useState } from "react";
import axios from "axios";
import TerminalView from "../TerminalView";
import NetworkStats from "../components/NetworkStats"; // ✅ NEW

const API_BASE = import.meta.env.VITE_API_BASE || "http://localhost:8000";

export default function Terminal() {
  const [events,    setEvents]    = useState([]);
  const [uploading, setUploading] = useState(false);
  const [reportMsg, setReportMsg] = useState("");

  async function loadEvents() {
    const r = await axios.get(`${API_BASE}/events?limit=50`);
    setEvents(r.data);
  }

  useEffect(() => {
    loadEvents();
  }, []);

  async function handleBulkUpload(e) {
    const file = e.target.files[0];
    if (!file) return;

    // reset input so the same file can be re-uploaded if needed
    e.target.value = "";

    setUploading(true);
    setReportMsg("⟳ Scanning domains and generating PDF report...");

    const form = new FormData();
    form.append("file", file);

    try {
      const res = await fetch(`${API_BASE}/bulk-scan`, {
        method: "POST",
        body: form,
      });

      if (!res.ok) {
        const err = await res.json().catch(() => ({}));
        throw new Error(err.detail || `Server error ${res.status}`);
      }

      const blob = await res.blob();
      const url  = URL.createObjectURL(blob);
      const a    = document.createElement("a");
      a.href     = url;
      a.download = "phishguard_report.pdf";
      a.click();
      URL.revokeObjectURL(url);

      setReportMsg(`✅ Report downloaded! (${file.name} — ${domains_count(blob)} scanned)`);
    } catch (err) {
      setReportMsg(`❌ ${err.message || "Upload failed. Is the backend running?"}`);
    }

    setUploading(false);
  }

  // helper: we can't easily count from blob, just show filename
  function domains_count() {
    return "domains";
  }

  return (
    <div className="page">
      <div className="pageHeader">
        <div>
          <h1 className="h1">Terminal</h1>
          <p className="muted">Real-time stream view of detections.</p>
        </div>

        <div style={{ display: "flex", gap: 10, alignItems: "center", flexWrap: "wrap" }}>
          {/* Refresh button — unchanged */}
          <button className="btn" onClick={loadEvents}>
            Refresh
          </button>

          {/* Bulk scan upload button */}
          <label style={{ cursor: uploading ? "not-allowed" : "pointer" }}>
            <input
              type="file"
              accept=".csv,.txt"
              style={{ display: "none" }}
              onChange={handleBulkUpload}
              disabled={uploading}
            />
            <span
              style={{
                display: "inline-block",
                padding: "8px 18px",
                borderRadius: 8,
                fontWeight: 600,
                fontSize: 14,
                background: uploading ? "#6b7280" : "#00d4ff",
                color: "#000",
                cursor: uploading ? "not-allowed" : "pointer",
                userSelect: "none",
                transition: "background 0.2s",
              }}
            >
              {uploading ? "⟳ Generating..." : "📂 Bulk Scan → PDF"}
            </span>
          </label>
        </div>
      </div>

      {/* Upload status / result message */}
      {reportMsg && (
        <div
          style={{
            margin: "8px 0 12px",
            padding: "10px 16px",
            background: reportMsg.startsWith("✅") ? "#f0fdf4" : reportMsg.startsWith("❌") ? "#fff0f3" : "#f0f9ff",
            border: `1px solid ${reportMsg.startsWith("✅") ? "#bbf7d0" : reportMsg.startsWith("❌") ? "#fecdd3" : "#bae6fd"}`,
            borderRadius: 8,
            fontSize: 13,
            color: reportMsg.startsWith("✅") ? "#166534" : reportMsg.startsWith("❌") ? "#9f1239" : "#0369a1",
          }}
        >
          {reportMsg}
          <span
            onClick={() => setReportMsg("")}
            style={{ float: "right", cursor: "pointer", opacity: 0.5 }}
          >
            ✕
          </span>
        </div>
      )}

      {/* Upload instructions */}
      <div
        style={{
          marginBottom: 12,
          padding: "10px 16px",
          background: "#f8fafc",
          border: "1px solid #e2e8f0",
          borderRadius: 8,
          fontSize: 12,
          color: "#64748b",
        }}
      >
        <b>Bulk Scan:</b> Upload a <code>.csv</code> file with a <code>domain</code> column, or a <code>.txt</code> file with one domain per line.
        The system will scan every domain with the AI engine and download a PDF report automatically.
      </div>

      {/* ✅ Network Statistics panel */}
      <NetworkStats events={events} />

      <div className="card">
        <TerminalView events={events} />
      </div>
    </div>
  );
}
