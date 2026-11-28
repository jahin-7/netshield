import { useEffect, useState } from "react";
import { AuthProvider, useAuth } from "./auth";
import { Loading } from "./components/ui";
import { BandwidthPage } from "./pages/Bandwidth";
import { Devices } from "./pages/Devices";
import { DnsPage } from "./pages/Dns";
import { EndpointsPage } from "./pages/Endpoints";
import { Firewall } from "./pages/Firewall";
import { Login } from "./pages/Login";
import { Overview } from "./pages/Overview";
import { RemotePage } from "./pages/Remote";
import { NotificationsPage } from "./pages/Notifications";
import { ReportsPage } from "./pages/Reports";
import { ScannerPage } from "./pages/Scanner";
import { Security } from "./pages/Security";
import { SettingsPage } from "./pages/Settings";
import { Link, Router, useNav } from "./router";

const NAV: { to: string; label: string; icon: string; element: () => React.ReactNode; soon?: boolean }[] = [
  { to: "/", label: "Overview", icon: "◎", element: () => <Overview /> },
  { to: "/devices", label: "Devices", icon: "▣", element: () => <Devices /> },
  { to: "/bandwidth", label: "Bandwidth", icon: "≋", element: () => <BandwidthPage /> },
  { to: "/security", label: "Security", icon: "⚑", element: () => <Security /> },
  { to: "/dns", label: "DNS protection", icon: "◈", element: () => <DnsPage /> },
  { to: "/firewall", label: "Firewall", icon: "▤", element: () => <Firewall /> },
  { to: "/scanner", label: "File scanner", icon: "✚", element: () => <ScannerPage /> },
  { to: "/endpoints", label: "Endpoint agents", icon: "⌂", element: () => <EndpointsPage /> },
  { to: "/reports", label: "Reports", icon: "▥", element: () => <ReportsPage /> },
  { to: "/notifications", label: "Notifications", icon: "♢", element: () => <NotificationsPage /> },
  { to: "/remote", label: "Remote access", icon: "⇄", element: () => <RemotePage /> },
  { to: "/settings", label: "Settings", icon: "⚙", element: () => <SettingsPage /> },
];

function Shell() {
  const { me, signOut } = useAuth();
  const { path } = useNav();
  const [open, setOpen] = useState(false);
  useEffect(() => setOpen(false), [path]);
  const current = NAV.find((n) => (n.to === "/" ? path === "/" : path === n.to || path.startsWith(n.to + "/")));
  useEffect(() => {
    document.title = `${current?.label ?? "Not found"} · NetShield`;
  }, [current]);
  return (
    <div className="shell">
      <header className="topbar">
        <button className="menu-btn" aria-label="Menu" aria-expanded={open} aria-controls="nav" onClick={() => setOpen(!open)}>
          ☰
        </button>
        <strong className="brand">NetShield</strong>
        <span className="topbar-user">
          {me?.user} <span className="muted">({me?.role})</span>
        </span>
      </header>
      <nav id="nav" className={open ? "nav open" : "nav"} aria-label="Main">
        <div className="nav-brand">NetShield</div>
        {NAV.map((n) => (
          <Link key={n.to} to={n.to} className={n === current ? "nav-item active" : "nav-item"} aria-current={n === current ? "page" : undefined}>
            <span className="nav-icon" aria-hidden="true">
              {n.icon}
            </span>
            {n.label}
            {n.soon && <span className="soon">soon</span>}
          </Link>
        ))}
        <div className="nav-foot">
          <div className="small">
            {me?.user} <span className="muted">({me?.role})</span>
          </div>
          <button className="btn btn-small" onClick={() => void signOut()}>
            Sign out
          </button>
        </div>
      </nav>
      {open && <div className="scrim" onClick={() => setOpen(false)} />}
      <main className="content">
        {current ? (
          current.element()
        ) : (
          <div className="page">
            <h1>Page not found</h1>
            <p>
              <Link to="/">Back to the overview</Link>
            </p>
          </div>
        )}
      </main>
    </div>
  );
}

function Gatekeeper() {
  const { me, ready } = useAuth();
  if (!ready) return <Loading what="NetShield" />;
  return me ? <Shell /> : <Login />;
}

export default function App() {
  return (
    <AuthProvider>
      <Router>
        <Gatekeeper />
      </Router>
    </AuthProvider>
  );
}
