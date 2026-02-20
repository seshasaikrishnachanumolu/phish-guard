import { useEffect, useState } from "react";
import axios from "axios";

const API_BASE = import.meta.env.VITE_API_BASE || "http://localhost:8000";

export default function NetworkStats({ events = [] }) {
  const [net, setNet] = useState(null);

  async function loadNetStats() {
    try {
      const r = await axios.get(`${API_BASE}/netstats`);
      setNet(r.data);
    } catch {
      setNet({ status: "OFFLINE" });
    }
  }

  useEffect(() => {
    loadNetStats();

    // refresh every 5 seconds
    const timer = setInterval(loadNetStats, 5000);
    return () => clearInterval(timer);
  }, []);

  // calculate block rate
  const blocked = events.filter((e) => e.action === "BLOCK").length;
  const total = events.length || 1;
  const blockRate = Math.round((blocked / total) * 100);

  return (
    <div className="card" style={{ marginBottom: 14 }}>
      <h3 className="h3">Network Statistics</h3>

      <div className="netGrid">

        <div className="netBox">
          <div className="labelSmall">Status</div>
          <div className={`netValue ${net?.status === "OK" ? "ok" : "bad"}`}>
            {net?.status || "—"}
          </div>
        </div>

        <div className="netBox">
          <div className="labelSmall">DNS Resolver</div>
          <div className="netValue">{net?.dns_server || "—"}</div>
        </div>

        <div className="netBox">
          <div className="labelSmall">DNS Latency</div>
          <div className="netValue">{net?.dns_latency_ms ?? "—"} ms</div>
        </div>

        <div className="netBox">
          <div className="labelSmall">Local IP</div>
          <div className="netValue">{net?.local_ip || "—"}</div>
        </div>

        <div className="netBox">
          <div className="labelSmall">Block Rate</div>
          <div className="netValue">{blockRate}%</div>
        </div>

        <div className="netBox">
          <div className="labelSmall">Total Events</div>
          <div className="netValue">{events.length}</div>
        </div>

      </div>
    </div>
  );
}