import { useEffect, useState } from "react";
import axios from "axios";
import TerminalView from "../TerminalView";
import NetworkStats from "../components/NetworkStats"; // ✅ NEW

const API_BASE = import.meta.env.VITE_API_BASE || "http://localhost:8000";

export default function Terminal() {
  const [events, setEvents] = useState([]);

  async function loadEvents() {
    const r = await axios.get(`${API_BASE}/events?limit=50`);
    setEvents(r.data);
  }

  useEffect(() => {
    loadEvents();
  }, []);

  return (
    <div className="page">
      <div className="pageHeader">
        <div>
          <h1 className="h1">Terminal</h1>
          <p className="muted">Real-time stream view of detections.</p>
        </div>
        <button className="btn" onClick={loadEvents}>Refresh</button>
      </div>

      {/* ✅ NEW: Network Statistics panel */}
      <NetworkStats events={events} />

      <div className="card">
        <TerminalView events={events} />
      </div>
    </div>
  );
}