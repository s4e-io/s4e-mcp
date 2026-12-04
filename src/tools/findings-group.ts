const UUID_RE =
  /\b[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\b/gi;

const SCANNER_WORDS_RE = /\b(scanner|checker)\b/gi;
const PUNCT_RE = /[^a-z0-9\s]/g;

function normalizePathSegment(segment: string): string {
  const uuidMasked = segment.replace(UUID_RE, "*");
  const digitsMasked = uuidMasked.replace(/\d+/g, "*");
  const tokenMasked = digitsMasked.replace(/[a-f0-9]{16,}/gi, "*");
  return tokenMasked;
}

function normalizePath(path: string): string {
  const safe = path.trim() || "/";
  const segments = safe.split("/").map((segment) => normalizePathSegment(segment));
  const joined = segments.join("/");
  return joined.startsWith("/") ? joined : `/${joined}`;
}

function normalizeQuery(searchParams: URLSearchParams): string {
  const keys = [...new Set([...searchParams.keys()])].sort();
  if (keys.length === 0) return "";
  return keys.map((key) => `${key}=*`).join("&");
}

function normalizedPort(
  explicitPort: number | undefined,
  fallbackPort: number | undefined,
  protocol: string | undefined
): string {
  const port = explicitPort ?? fallbackPort;
  if (!port || !Number.isFinite(port)) return "*";
  if ((protocol === "http" && port === 80) || (protocol === "https" && port === 443)) {
    return "web";
  }
  return String(port);
}

export function normalizeFindingName(name: string): string {
  return name
    .toLowerCase()
    .replace(SCANNER_WORDS_RE, " ")
    .replace(PUNCT_RE, " ")
    .replace(/\s+/g, " ")
    .trim();
}

export function normalizeFindingLocation(raw: string, port?: number): string {
  const text = raw.trim();
  const source = text || "/";
  const hasScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(source);
  const withScheme =
    hasScheme || source.startsWith("/") ? source : `https://${source}`;
  try {
    const parsed = hasScheme
      ? new URL(withScheme)
      : new URL(withScheme, "https://example.invalid");
    const protocol = parsed.protocol.replace(":", "").toLowerCase();
    const path = normalizePath(parsed.pathname || "/");
    const query = normalizeQuery(parsed.searchParams);
    const keyPort = normalizedPort(
      parsed.port ? Number(parsed.port) : undefined,
      port,
      protocol
    );
    return `${keyPort}${path}${query ? `?${query}` : ""}`;
  } catch {
    const [pathPart, queryPart] = source.split("?", 2);
    const path = normalizePath(pathPart || "/");
    const params = new URLSearchParams(queryPart ?? "");
    const query = normalizeQuery(params);
    const keyPort = normalizedPort(undefined, port, undefined);
    return `${keyPort}${path}${query ? `?${query}` : ""}`;
  }
}

export interface GroupableFinding {
  uniq_report_value?: string;
  slug?: string;
  scan_output_slug?: string;
  name?: string;
  asset?: string;
  severity?: number;
  location?: string;
  path?: string;
  url?: string;
  endpoint?: string;
  target?: string;
  port?: number;
}

export interface FindingGroup {
  key: string;
  name: string;
  asset: string;
  location: string;
  count: number;
  severity: number;
  members: string[];
  unaddressable: number;
}

function rowLocation(row: GroupableFinding): string {
  return (
    String(row.location ?? "").trim() ||
    String(row.url ?? "").trim() ||
    String(row.path ?? "").trim() ||
    String(row.endpoint ?? "").trim() ||
    String(row.target ?? "").trim() ||
    "/"
  );
}

function rowMemberId(row: GroupableFinding): string | null {
  const uniqReportValue = String(row.uniq_report_value ?? "").trim();
  if (uniqReportValue) return uniqReportValue;
  const slug = String(row.slug ?? row.scan_output_slug ?? "").trim();
  return slug || null;
}

export function findingGroupKey(row: GroupableFinding): {
  key: string;
  normalizedName: string;
  normalizedAsset: string;
  normalizedLocation: string;
} {
  const normalizedName = normalizeFindingName(String(row.name ?? ""));
  const normalizedAsset = String(row.asset ?? "").trim().toLowerCase();
  const normalizedLocation = normalizeFindingLocation(rowLocation(row), row.port);
  return {
    key: `${normalizedName}|${normalizedAsset}|${normalizedLocation}`,
    normalizedName,
    normalizedAsset,
    normalizedLocation,
  };
}

export function groupFindingRows(rows: GroupableFinding[]): FindingGroup[] {
  const groups = new Map<string, FindingGroup>();
  rows.forEach((row) => {
    const { key, normalizedName, normalizedAsset, normalizedLocation } =
      findingGroupKey(row);
    const current = groups.get(key) ?? {
      key,
      name: normalizedName || String(row.name ?? "unknown finding"),
      asset: String(row.asset ?? normalizedAsset ?? "unknown asset"),
      location: normalizedLocation,
      count: 0,
      severity: Number(row.severity ?? 0),
      members: [] as string[],
      unaddressable: 0,
    };
    current.count += 1;
    current.severity = Math.max(current.severity, Number(row.severity ?? 0));
    const memberId = rowMemberId(row);
    if (memberId) current.members.push(memberId);
    else current.unaddressable += 1;
    groups.set(key, current);
  });
  return [...groups.values()].sort(
    (left, right) => right.count - left.count || left.key.localeCompare(right.key)
  );
}
