import { useEffect, useRef, useState } from "react";
import { Send, X } from "lucide-react";

export default function NewAlertDialog({ open, onClose, onSubmit, submitting, submissionError }) {
  const dialogRef = useRef(null);
  const [source, setSource] = useState("manual");
  const [message, setMessage] = useState("");
  const [localError, setLocalError] = useState("");

  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog) return;
    if (open && !dialog.open) dialog.showModal();
    if (!open && dialog.open) dialog.close();
  }, [open]);

  const submit = async (event) => {
    event.preventDefault();
    if (message.trim().length < 3) {
      setLocalError("Enter an alert description with at least three characters.");
      return;
    }
    setLocalError("");
    const created = await onSubmit({
      source: source.trim() || "manual",
      raw_message: message.trim(),
    });
    if (created) {
      setMessage("");
      setSource("manual");
      onClose();
    }
  };

  return (
    <dialog
      ref={dialogRef}
      className="alert-dialog"
      aria-labelledby="new-alert-title"
      aria-describedby="new-alert-description"
      onCancel={(event) => {
        event.preventDefault();
        if (!submitting) onClose();
      }}
      onClick={(event) => {
        if (event.target === dialogRef.current && !submitting) onClose();
      }}
    >
      <div className="dialog-heading">
        <div>
          <h2 id="new-alert-title">Submit a manual alert</h2>
          <p id="new-alert-description">Creates and triages an alert. Investigation remains an explicit separate action.</p>
        </div>
        <button
          type="button"
          className="icon-button"
          aria-label="Close dialog"
          disabled={submitting}
          onClick={onClose}
        >
          <X size={17} />
        </button>
      </div>
      <form className="alert-form" onSubmit={submit}>
        <label className="form-field">
          <span>Source</span>
          <input
            value={source}
            maxLength={100}
            onChange={(event) => setSource(event.target.value)}
            placeholder="e.g. firewall-monitor"
            autoComplete="off"
          />
        </label>
        <label className="form-field">
          <span>Raw alert message</span>
          <textarea
            value={message}
            maxLength={10000}
            onChange={(event) => setMessage(event.target.value)}
            placeholder="Describe the event reported by the source…"
            rows={5}
            required
            autoFocus
          />
          <span className="form-help">{message.length.toLocaleString()} / 10,000 characters</span>
        </label>
        {(localError || submissionError) && (
          <p className="inline-error" role="alert">{localError || submissionError}</p>
        )}
        <div className="dialog-actions">
          <button type="button" className="button button-subtle" onClick={onClose} disabled={submitting}>
            Cancel
          </button>
          <button type="submit" className="button button-primary" disabled={submitting || message.trim().length < 3}>
            <Send size={14} />
            {submitting ? "Submitting…" : "Submit alert"}
          </button>
        </div>
      </form>
    </dialog>
  );
}
