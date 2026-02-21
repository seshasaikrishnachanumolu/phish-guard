// src/components/EventsTable.jsx
export default function EventsTable({
  title,
  rows = [],
  onExport,
  onAskOpen,
  onMarkFP,
  onMarkTP,
}) {
  const showReview = !!onMarkFP || !!onMarkTP;

  return (
    <section className="card cardFull">
      <div className="cardHeader">
        <h2 className="h2">{title}</h2>
        <div className="rowWrap">
          {onExport && (
            <button className="btn" onClick={onExport} disabled={!rows.length}>
              Export CSV
            </button>
          )}
        </div>
      </div>

      <div style={{ overflowX: "auto" }}>
        <table className="table">
          <thead>
            <tr>
              <th>Time</th>
              <th>Domain</th>
              <th>Status</th>
              <th>Score</th>
              <th>Label</th>
              <th>Action</th>
              {showReview && <th>Review</th>}
            </tr>
          </thead>

          <tbody>
            {!rows.length ? (
              <tr>
                <td colSpan={showReview ? 7 : 6} className="muted">
                  No events.
                </td>
              </tr>
            ) : (
              rows.map((r) => {
                // ✅ Open button ONLY for allowed rows
                const canOpen =
                  onAskOpen &&
                  r.category === "ALLOWED" &&
                  r.status !== "NOT_FOUND" &&
                  r.action !== "BLOCK";

                return (
                  <tr key={r.id}>
                    <td>{(r.ts || "").replace("T", " ").slice(0, 19)}</td>

                    <td style={{ fontWeight: 700 }}>
                      {r.domain || "-"}
                      {canOpen && (
                        <button
                          className="btn xs ghost"
                          style={{ marginLeft: 10 }}
                          onClick={() => onAskOpen(r)}
                          title="Open safely"
                        >
                          Open
                        </button>
                      )}
                    </td>

                    <td>{r.status || "-"}</td>
                    <td>{r.score ?? "-"}</td>
                    <td>{r.label || "-"}</td>
                    <td>{r.action || "-"}</td>

                    {showReview && (
                      <td>
                        <div className="rowWrap" style={{ gap: 10 }}>
                          <span className="muted" style={{ minWidth: 60 }}>
                            {r.review_status === "CONFIRMED_FP"
                              ? "FP"
                              : r.review_status === "CONFIRMED_TP"
                              ? "TP"
                              : "PENDING"}
                          </span>

                          {onMarkFP && (
                            <button className="btn xs" onClick={() => onMarkFP(r)}>
                              Mark FP
                            </button>
                          )}

                          {onMarkTP && (
                            <button className="btn xs" onClick={() => onMarkTP(r)}>
                              Mark TP
                            </button>
                          )}
                        </div>
                      </td>
                    )}
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>
    </section>
  );
}