import { Planned as PlannedSchema } from "../api/schemas";
import { Card, Gate, Page } from "../components/ui";
import { useResource } from "../hooks";

const COPY: Record<string, { title: string; intro: string; will: string[] }> = {
  reports: {
    title: "Reports",
    intro: "Daily, weekly and monthly summaries and incident reports.",
    will: ["Built only from stored measurements, with data-coverage gaps called out", "PDF, CSV and JSON export, with the time window and timezone recorded", "Scheduled generation, and authenticated downloads that are audited"],
  },
  notifications: {
    title: "Notifications",
    intro: "Alert inbox, quiet hours and delivery status.",
    will: ["Self-hosted ntfy over the private network, with minimal message text", "De-duplication, cool-downs and severity filters", "Delivery history, so a failed notification is visible"],
  },
  remote: {
    title: "Remote access",
    intro: "Reaching this dashboard when you are away from home.",
    will: ["Tailscale Serve on the server, so the dashboard is reachable only on your private network", "No port forwarding and no public address", "Approved-device list and an access audit"],
  },
};

// A screen whose backend does not exist yet says so, instead of showing made-up figures.
export function PlannedPage({ screen }: { screen: "reports" | "notifications" | "remote" }) {
  const r = useResource(`/api/v1/${screen}`, PlannedSchema, 0);
  const c = COPY[screen];
  return (
    <Page title={c.title} intro={c.intro}>
      <Gate r={r} what={c.title}>
        {(p) => (
          <Card>
            <div className="notice notice-info" role="status">
              <strong>Not available yet.</strong> {p.reason}
            </div>
            <p>When it is built it will provide:</p>
            <ul>
              {c.will.map((w) => (
                <li key={w}>{w}</li>
              ))}
            </ul>
            <p className="muted small">Planned for phase {p.planned_phase}. Nothing is shown here until real data exists.</p>
          </Card>
        )}
      </Gate>
    </Page>
  );
}
