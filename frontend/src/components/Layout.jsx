import { NavLink, Outlet } from "react-router-dom";

export default function Layout() {
  return (
    <div className="shell">
      {/* LEFT SIDEBAR */}
      <aside className="sidebar">
        <div className="sbBrand">
          <div className="sbLogo">PG</div>
          <div>
            <div className="sbTitle">PhishGuard</div>
            <div className="sbSub">AI + DNS Detection</div>
          </div>
        </div>

        <nav className="sbNav">
          <NavLink to="/" end className={({ isActive }) => (isActive ? "sbLink active" : "sbLink")}>
            <span className="sbDot" /> Dashboard
          </NavLink>

          <NavLink to="/events" className={({ isActive }) => (isActive ? "sbLink active" : "sbLink")}>
            <span className="sbDot" /> Events
          </NavLink>

          <NavLink to="/terminal" className={({ isActive }) => (isActive ? "sbLink active" : "sbLink")}>
            <span className="sbDot" /> Terminal
          </NavLink>

          {/* ← NEW: Brand Comparison page */}
          <NavLink to="/compare" className={({ isActive }) => (isActive ? "sbLink active" : "sbLink")}>
            <span className="sbDot" /> Brand Comparison
          </NavLink>

          <NavLink to="/settings" className={({ isActive }) => (isActive ? "sbLink active" : "sbLink")}>
            <span className="sbDot" /> Settings
          </NavLink>
        </nav>

        <div className="sbFooter">
          <div className="sbHint">Status</div>
          <div className="sbStatus">
            <span className="pulse" />
            Live monitoring
          </div>
        </div>
      </aside>

      {/* RIGHT CONTENT */}
      <div className="main">
        <header className="topStrip">
          <div className="topTitle">Security Console</div>
          <div className="topMeta">Explainable scoring • Real-time events</div>
        </header>

        <main className="content">
          <Outlet />
        </main>

        <footer className="foot">
          © {new Date().getFullYear()} PhishGuard • Secure browsing assistant
        </footer>
      </div>
    </div>
  );
}
