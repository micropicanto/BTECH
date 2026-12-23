import { StrictMode, useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import "@fontsource-variable/inter";
import "@fontsource-variable/jetbrains-mono";
import App from "./App";
import { apiRequest } from "./services/api";
import "./styles.css";

function Workspace() {
  const [session, setSession] = useState(undefined);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    let active = true;
    const expire = () => setSession(null);
    async function logout() {
      try {
        await apiRequest("/auth/logout", { method: "POST" });
        window.location.replace("/");
        window.location.reload();
      } catch {
        window.alert("Sign out failed. Please reconnect and retry.");
      }
    }
    apiRequest("/auth/session").then(data => active && setSession(data)).catch(() => active && expire());
    window.addEventListener("soc-expired", expire);
    window.addEventListener("soc-logout", logout);
    return () => {
      active = false;
      window.removeEventListener("soc-expired", expire);
      window.removeEventListener("soc-logout", logout);
    };
  }, []);
  useEffect(() => {
    if (!session) return;
    const timer = setTimeout(() => setSession(null), session.expires * 1000 - Date.now());
    return () => clearTimeout(timer);
  }, [session]);

  async function login(event) {
    event.preventDefault();
    const form = event.currentTarget;
    const body = JSON.stringify(Object.fromEntries(new FormData(form)));
    form.reset();
    setBusy(true);
    setError("");
    try {
      setSession(await apiRequest("/auth/login", { method: "POST", body }));
    } catch (err) {
      setError(err.message.includes("Too many") ? "Too many attempts. Retry in five minutes." : "Unable to sign in. Check your credentials and connection.");
    } finally {
      setBusy(false);
    }
  }

  if (session) return <App role={session.role} />;
  return <main className="app-shell access" data-theme={localStorage.getItem("autonomous-soc-theme")}>
    <form onSubmit={login}>
      <img className="brand-logo" src="/autonomous-soc-logo.svg" alt="" />
      <h1>Autonomous SOC</h1>
      {session === undefined ? <p role="status">Checking session…</p> : <>
        <p>Sign in to the investigation workspace</p>
        <label>Username<input name="username" autoComplete="username" maxLength={64} required /></label>
        <label>Password<input name="password" type="password" autoComplete="current-password" maxLength={256} required /></label>
        {error && <p role="alert">{error}</p>}
        <button className="button button-primary" disabled={busy}>{busy ? "Signing in…" : "Sign in"}</button>
      </>}
    </form>
  </main>;
}

createRoot(document.getElementById("root")).render(<StrictMode><Workspace /></StrictMode>);
