import { useState } from "react";
import { ApiError, api } from "../api/client";
import { Me } from "../api/schemas";
import { useAuth } from "../auth";

export function Login() {
  const { signIn } = useAuth();
  const [name, setName] = useState("");
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError("");
    try {
      const me = await api.post("/api/v1/auth/login", { name, password, code }, Me);
      setPassword("");
      setCode("");
      signIn(me);
    } catch (err) {
      setCode("");
      setError(err instanceof ApiError ? err.message : "Something went wrong.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <main className="login">
      <form className="card login-card" onSubmit={submit}>
        <h1>NetShield</h1>
        <p className="intro">Sign in to administer your home network.</p>
        <label className="field">
          <span>Account</span>
          <input autoFocus autoComplete="username" autoCapitalize="none" spellCheck={false} value={name} onChange={(e) => setName(e.target.value)} required />
        </label>
        <label className="field">
          <span>Password</span>
          <input type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} required />
        </label>
        <label className="field">
          <span>Authenticator code</span>
          <input
            inputMode="numeric"
            autoComplete="one-time-code"
            pattern="[0-9]{6}"
            maxLength={6}
            placeholder="6 digits"
            value={code}
            onChange={(e) => setCode(e.target.value.replace(/\D/g, ""))}
            required
          />
        </label>
        {error && (
          <div className="notice notice-bad" role="alert">
            {error}
          </div>
        )}
        <button className="btn btn-primary btn-wide" disabled={busy || !name || !password || code.length !== 6}>
          {busy ? "Signing in…" : "Sign in"}
        </button>
        <p className="muted small">Accounts are created by the owner on the server. Sign-ins are recorded.</p>
      </form>
    </main>
  );
}
