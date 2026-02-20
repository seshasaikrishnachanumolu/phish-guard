import { useEffect } from "react";

export default function SafeOpenModal({ domain, score, onClose, onOpen }) {

  // ESC key close
  useEffect(() => {
    function handleKey(e) {
      if (e.key === "Escape") onClose();
    }
    window.addEventListener("keydown", handleKey);
    return () => window.removeEventListener("keydown", handleKey);
  }, [onClose]);

  // close when clicking outside
  function handleOverlayClick(e) {
    if (e.target.classList.contains("modalOverlay")) {
      onClose();
    }
  }

  return (
    <div
      className="modalOverlay"
      role="dialog"
      aria-modal="true"
      onClick={handleOverlayClick}
    >
      <div className="modalBox modalAnim">

        {/* CLOSE BUTTON */}
        <button className="modalClose" onClick={onClose}>
          ✕
        </button>

        {/* HEADER */}
        <div className="modalHeader">
          <div className="shieldIcon">🛡️</div>
          <div>
            <h3 className="h3">Safe Domain Detected</h3>
            <div className="modalSub">AI security engine analysis completed</div>
          </div>
        </div>

        {/* DOMAIN CARD */}
        <div className="modalInfo">
          <div className="modalRow">
            <span className="k">Domain</span>
            <span className="v">{domain}</span>
          </div>

          <div className="modalRow">
            <span className="k">Risk Score</span>
            <span className="v">{score}%</span>
          </div>

          <div className="modalRow">
            <span className="k">Classification</span>
            <span className="safeBadge">SAFE</span>
          </div>
        </div>

        {/* DESCRIPTION */}
        <div className="modalDescription">
          Our phishing detection model found **no strong indicators of phishing**.
          You can safely continue to this website.
        </div>

        {/* ACTION BUTTONS */}
        <div className="modalActions">
          <button className="btn ghost" onClick={onClose}>
            Cancel
          </button>

          <button className="btn primary glowBtn" onClick={onOpen}>
            Open Website
          </button>
        </div>
      </div>
    </div>
  );
}
