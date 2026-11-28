import { z } from "zod";

// Go encodes a nil slice as null; treat that as an empty list.
const list = <T extends z.ZodType>(s: T) =>
  z
    .array(s)
    .nullish()
    .transform((v) => v ?? []);
const counts = z.record(z.string(), z.number());
const iso = z.string(); // RFC 3339; year 1 means "not set"

export const Me = z.object({ user: z.string(), role: z.enum(["admin", "viewer"]), csrf: z.string(), expires: iso });
export type Me = z.infer<typeof Me>;

export const Protection = z.object({
  name: z.string(),
  state: z.enum(["ok", "degraded", "off", "unknown"]),
  detail: z.string().optional(),
});
export type Protection = z.infer<typeof Protection>;

export const Overview = z.object({
  as_of: iso,
  devices: counts,
  alerts_24h: counts,
  findings: counts,
  firewall: counts,
  scans: counts,
  agents: counts,
  protection: list(Protection),
  last_diagnostics: iso.optional(),
  open_diagnoses: z.number(),
  notes: list(z.string()),
});
export type Overview = z.infer<typeof Overview>;

export const Device = z.object({
  mac: z.string(),
  ip: z.string(),
  hostname: z.string(),
  display_name: z.string(),
  group: z.string(),
  source: z.string(),
  first_seen: z.number(),
  last_seen: z.number(),
});
export type Device = z.infer<typeof Device>;
export const Devices = z.object({ devices: list(Device), as_of: iso, online_window_minutes: z.number() });

export const Alert = z.object({
  id: z.number(),
  time: z.number(),
  last_time: z.number(),
  count: z.number(),
  src_ip: z.string(),
  src_port: z.number(),
  dst_ip: z.string(),
  dst_port: z.number(),
  proto: z.string(),
  sid: z.number(),
  signature: z.string(),
  category: z.string(),
  level: z.string(),
  action: z.string(),
  direction: z.string(),
  device_ip: z.string().optional(),
  device_name: z.string().optional(),
  suppressed: z.boolean(),
  suppress_reason: z.string().optional(),
});
export type Alert = z.infer<typeof Alert>;
export const Alerts = z.object({ alerts: list(Alert), as_of: iso });

export const Finding = z.object({
  alert_id: z.number(),
  ts: z.number(),
  last_ts: z.number(),
  device_ip: z.string().optional(),
  device_name: z.string().optional(),
  sid: z.number(),
  signature: z.string(),
  score: z.number(),
  level: z.string(),
  confidence: z.string(),
  attribution: z.string(),
  reasons: list(z.object({ rule: z.string(), points: z.number(), detail: z.string() })),
  evidence: list(z.object({ source: z.string(), id: z.number().optional(), summary: z.string() })),
});
export type Finding = z.infer<typeof Finding>;
export const Findings = z.object({ findings: list(Finding), as_of: iso, note: z.string() });

export const Sensor = z.object({
  running: z.boolean(),
  healthy: z.boolean(),
  version: z.number(),
  engine: z.string().optional(),
  kernel_drop_pct: z.number(),
  ingest_lag_bytes: z.number(),
  rules: list(z.object({ name: z.string(), state: z.string(), count: z.number(), detail: z.string().optional() })),
  error: z.string().optional(),
});
export type Sensor = z.infer<typeof Sensor>;

const Qdisc = z.object({
  kind: z.string(),
  handle: z.string(),
  root: z.boolean(),
  bytes: z.number(),
  packets: z.number(),
  drops: z.number(),
  overlimits: z.number(),
  backlog: z.number(),
});
const Probe = z.object({
  class: z.string(),
  name: z.string(),
  target: z.string(),
  ok: z.boolean(),
  loss_pct: z.number().optional(),
  rtt_avg_ms: z.number().optional(),
  latency_ms: z.number().optional(),
  primary: z.boolean().optional(),
});
export type Probe = z.infer<typeof Probe>;
export const Bandwidth = z.object({
  mode: z.string().optional(),
  upload_kbit: z.number().optional(),
  download_kbit: z.number().optional(),
  group_priority: z.record(z.string(), z.string()).nullish(),
  device_limits: list(
    z.object({
      ip: z.string(),
      name: z.string().optional(),
      group: z.string().optional(),
      priority: z.string().optional(),
      cap_up_kbit: z.number().optional(),
      cap_down_kbit: z.number().optional(),
    }),
  ),
  stats: z.object({ time: iso, mode: z.string(), upload: list(Qdisc), download: list(Qdisc) }).nullish(),
  stats_error: z.string().optional(),
  history: list(
    z.object({
      time: iso,
      probes: list(Probe),
      diagnoses: list(
        z.object({
          id: z.string(),
          title: z.string(),
          confidence: z.string(),
          evidence: list(z.string()),
          next_test: z.string(),
        }),
      ),
    }),
  ),
});
export type Bandwidth = z.infer<typeof Bandwidth>;

export const Dns = z.object({
  running: z.boolean(),
  healthy: z.boolean(),
  config_version: z.number(),
  error: z.string().optional(),
  stale_feeds: z.number(),
  feeds: list(
    z.object({
      name: z.string(),
      category: z.string(),
      state: z.string(),
      age_seconds: z.number(),
      count: z.number(),
      detail: z.string().optional(),
    }),
  ),
  rules: list(
    z.object({
      id: z.number(),
      kind: z.string(),
      domain: z.string(),
      device_ip: z.string().optional(),
      reason: z.string().optional(),
      created_at: iso,
      expires_at: iso.optional(),
    }),
  ),
  false_positives: list(
    z.object({
      id: z.number(),
      ts: z.number(),
      domain: z.string(),
      device_ip: z.string().optional(),
      note: z.string().optional(),
      status: z.string(),
    }),
  ),
  recent_queries: z.number(),
  recent_blocked: z.number(),
});
export type Dns = z.infer<typeof Dns>;
export const DnsQueries = z.object({
  queries: list(
    z.object({
      ts: z.number(),
      client_ip: z.string(),
      device_name: z.string().optional(),
      qname: z.string(),
      qtype: z.string(),
      decision: z.string(),
      reason: z.string().optional(),
    }),
  ),
});

export const Action = z.object({
  id: z.number(),
  kind: z.string(),
  target: z.string(),
  mac: z.string().optional(),
  ip: z.string().optional(),
  status: z.string(),
  reason: z.string(),
  source_alert: z.number().optional(),
  ttl_seconds: z.number(),
  requested_by: z.string(),
  approved_by: z.string().optional(),
  created_at: iso,
  approved_at: iso.optional(),
  expires_at: iso.optional(),
  ended_at: iso.optional(),
  end_reason: z.string().optional(),
  error: z.string().optional(),
});
export type Action = z.infer<typeof Action>;
export const Firewall = z.object({
  mode: z.string(),
  active: z.number(),
  pending: z.number(),
  protected: list(z.string()),
  table_loaded: z.boolean(),
  warning: z.string().optional(),
  actions: list(Action),
  max_ttl_seconds: z.number(),
  default_ttl_seconds: z.number(),
});
export type Firewall = z.infer<typeof Firewall>;
export const ActionResult = z.object({ action: Action, warnings: list(z.string()) });
export const FirewallAudit = z.object({
  entries: list(z.object({ id: z.number(), time: iso, actor: z.string(), os_user: z.string().optional(), event: z.string(), action_id: z.number().optional(), detail: z.string() })),
});

export const Scan = z.object({
  id: z.string(),
  name: z.string(),
  sha256: z.string(),
  size: z.number(),
  detected_type: z.string(),
  executable: z.boolean(),
  name_mismatch: z.boolean(),
  verdict: z.string(),
  signature: z.string().optional(),
  yara_matches: list(z.string()),
  reason: z.string().optional(),
  engine: z.string().optional(),
  location: z.string(),
  created_at: iso,
  released_at: iso.optional(),
  released_by: z.string().optional(),
  release_reason: z.string().optional(),
});
export type Scan = z.infer<typeof Scan>;
export const Scanner = z.object({
  engine: z.string(),
  engine_note: z.string().optional(),
  yara: z.boolean(),
  yara_rules_sha256: z.string().optional(),
  counts: counts,
  max_bytes: z.number(),
  uploads_per_minute: z.number(),
  timeout_seconds: z.number(),
  max_concurrent: z.number(),
  held: counts,
  scans: list(Scan),
});
export type Scanner = z.infer<typeof Scanner>;

const DeviceInfo = z.object({ mac: z.string(), ip: z.string(), name: z.string(), group: z.string().optional() });
export const Agent = z.object({
  id: z.string(),
  name: z.string(),
  ip: z.string(),
  os: z.string().optional(),
  version: z.string().optional(),
  api_status: z.string().optional(),
  last_keepalive: iso.optional(),
  last_event: iso.optional(),
  first_seen: iso,
  approved_name: z.string().optional(),
  device_mac: z.string().optional(),
  approved_by: z.string().optional(),
  approved_at: iso.optional(),
  note: z.string().optional(),
  revoked_at: iso.optional(),
  revoke_reason: z.string().optional(),
  health: z.string(),
  device: DeviceInfo.nullish(),
});
export type Agent = z.infer<typeof Agent>;
export const Endpoints = z.object({ agents: list(Agent), counters: counts });
export const EndpointEvents = z.object({
  events: list(
    z.object({
      id: z.number(),
      time: iso,
      agent_id: z.string(),
      agent_name: z.string(),
      rule_id: z.string(),
      level: z.number(),
      description: z.string(),
      groups: list(z.string()),
      path: z.string().optional(),
      fim_event: z.string().optional(),
      sha256: z.string().optional(),
      device: DeviceInfo.nullish(),
    }),
  ),
});


export const Settings = z.object({
  version: z.string(),
  server: z.object({
    now: iso,
    started: iso,
    uptime_seconds: z.number(),
    disk_free_bytes: z.number().optional(),
    disk_total_bytes: z.number().optional(),
  }),
  authentication: z.object({
    password_hash: z.string(),
    totp_required: z.boolean(),
    min_password_length: z.number(),
    session_idle_minutes: z.number(),
    session_max_hours: z.number(),
    lockout_after_failures: z.number(),
    lockout_minutes: z.number(),
  }),
  you: z.object({ user: z.string(), role: z.string() }),
  users: list(z.object({ name: z.string(), role: z.string(), enabled: z.boolean(), created_at: iso, last_login: iso.optional(), locked: z.boolean() })).optional(),
});
export type Settings = z.infer<typeof Settings>;
export const Audit = z.object({
  entries: list(z.object({ id: z.number(), time: iso, user: z.string(), role: z.string().optional(), ip: z.string().optional(), event: z.string(), detail: z.unknown().optional() })),
});

export const ReportKind = z.enum(["daily-ops", "weekly-network", "weekly-security", "monthly-owner", "incident"]);
export const ReportSummary = z.object({
  id: z.string(),
  kind: ReportKind,
  title: z.string(),
  subject: z.string().optional(),
  generated_at: iso,
  from: iso,
  to: iso,
  scheduled: z.boolean(),
  warnings: z.number(),
});
export type ReportSummary = z.infer<typeof ReportSummary>;
export const ReportList = z.object({ reports: list(ReportSummary), kinds: list(ReportKind), timezone: z.string(), damaged_files: z.number(), as_of: iso });

export const ReportCoverage = z.object({
  source: z.string(),
  status: z.enum(["ok", "no-data", "not-configured", "error"]),
  records: z.number(),
  first: z.string().optional(),
  last: z.string().optional(),
  hours_with_data: z.number().optional(),
  hours_in_window: z.number().optional(),
  note: z.string().optional(),
});
export const ReportTable = z.object({ name: z.string(), columns: list(z.string()), rows: list(list(z.string())) });
export const ReportSection = z.object({ title: z.string(), basis: z.enum(["measured", "inferred"]), note: z.string().optional(), tables: list(ReportTable) });
export const ReportBody = z.object({
  schema: z.number(),
  kind: ReportKind,
  title: z.string(),
  subject: z.string().optional(),
  generated_at: iso,
  from: iso,
  to: iso,
  timezone: z.string(),
  coverage: list(ReportCoverage),
  warnings: list(z.string()),
  sections: list(ReportSection),
});
export type ReportBody = z.infer<typeof ReportBody>;
export const ReportView = z.object({ id: z.string(), report: ReportBody });
export const ReportMade = z.object({ id: z.string() }).passthrough();

export const NotifyEntry = z.object({
  id: z.number(),
  ref: z.string(),
  ts: z.number(),
  severity: z.string(),
  source: z.string(),
  title: z.string(),
  status: z.string(),
  attempts: z.number(),
  error: z.string().optional(),
  delivery_ts: z.number(),
});
export const Notifications = z.object({
  enabled: z.boolean(),
  settings: z.object({
    min_level: z.string(),
    quiet_start: z.string(),
    quiet_end: z.string(),
    timezone: z.string(),
    critical_bypass_quiet: z.boolean(),
    cooldown_minutes: z.number(),
    max_per_hour: z.number(),
    server: z.string(),
    token_configured: z.boolean(),
  }),
  counts: counts,
  inbox: list(NotifyEntry),
});

export const RemoteNode = z.object({
  name: z.string(),
  dns_name: z.string().optional(),
  os: z.string().optional(),
  ips: list(z.string()),
  online: z.boolean(),
  last_seen: z.string().optional(),
  tags: list(z.string()),
});
export const Remote = z.object({
  available: z.boolean(),
  reason: z.string().optional(),
  state: z.string().optional(),
  self: RemoteNode.optional(),
  peers: list(RemoteNode),
  published: list(z.string()),
  checks: list(z.object({ name: z.string(), state: z.enum(["ok", "warn", "bad", "unknown"]), detail: z.string() })),
  access: list(z.object({ ts: z.string(), user: z.string(), ip: z.string(), event: z.string(), tailnet_user: z.string().optional() })),
  as_of: iso,
});
