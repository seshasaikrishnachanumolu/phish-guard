export default function StatCard({ title, value, tone }) {
  return (
    <div className={`card stat ${tone || ""}`}>
      <div className="labelSmall">{title}</div>
      <div className="statValue">{value}</div>
    </div>
  );
}
