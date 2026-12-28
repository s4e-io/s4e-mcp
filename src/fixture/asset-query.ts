/**
 * Small Asset Manager query evaluator for FixtureClient.
 * Covers the fields and operators the fixture catalog exercises; unknown
 * fields and bad operators return the public API query_error shape.
 */

export type FixtureAssetRow = {
  id: number;
  asset: string;
  asset_type: string;
  if_verified: boolean;
  if_premium?: boolean;
  if_local?: boolean;
  if_srs?: boolean;
  description?: string;
  created_at?: number;
  premium_changed_at?: number;
  source?: string;
  ips?: string[];
  tags?: string[];
};

export type QueryEvalOk = { ok: true; rows: FixtureAssetRow[] };
export type QueryEvalErr = {
  ok: false;
  message: string;
  position: number;
  query_error: true;
};
export type QueryEvalResult = QueryEvalOk | QueryEvalErr;

type Token = {
  kind: "word" | "string" | "symbol" | "lparen" | "rparen" | "comma" | "eof";
  value?: string;
  pos: number;
};

const SYMBOL_OPS = new Set(["=", "!=", "~", "!~", ">=", "<=", ">", "<"]);
const FIELDS = new Set([
  "asset",
  "name",
  "host",
  "description",
  "desc",
  "ip",
  "inet",
  "tag",
  "tags",
  "type",
  "asset_type",
  "source",
  "verified",
  "premium",
  "private",
  "local",
  "srs",
  "created",
  "created_at",
  "premium_changed",
]);

const WORD_RE = /[A-Za-z0-9_.:/\-]+/y;
const WS_RE = /\s+/y;

class ParseError extends Error {
  constructor(
    message: string,
    readonly position: number
  ) {
    super(message);
  }
}

function tokenize(text: string): Token[] {
  const tokens: Token[] = [];
  let i = 0;
  const n = text.length;
  while (i < n) {
    WS_RE.lastIndex = i;
    const ws = WS_RE.exec(text);
    if (ws && ws.index === i) {
      i = WS_RE.lastIndex;
      continue;
    }
    const ch = text[i]!;
    if (ch === '"' || ch === "'") {
      const quote = ch;
      let j = i + 1;
      let buf = "";
      while (j < n && text[j] !== quote) {
        if (text[j] === "\\" && j + 1 < n) {
          buf += text[j + 1];
          j += 2;
          continue;
        }
        buf += text[j];
        j += 1;
      }
      if (j >= n) throw new ParseError("Unterminated string", i);
      tokens.push({ kind: "string", value: buf, pos: i });
      i = j + 1;
      continue;
    }
    if (ch === "(") {
      tokens.push({ kind: "lparen", pos: i });
      i += 1;
      continue;
    }
    if (ch === ")") {
      tokens.push({ kind: "rparen", pos: i });
      i += 1;
      continue;
    }
    if (ch === ",") {
      tokens.push({ kind: "comma", pos: i });
      i += 1;
      continue;
    }
    const two = text.slice(i, i + 2);
    if (SYMBOL_OPS.has(two)) {
      tokens.push({ kind: "symbol", value: two, pos: i });
      i += 2;
      continue;
    }
    if (SYMBOL_OPS.has(ch)) {
      tokens.push({ kind: "symbol", value: ch, pos: i });
      i += 1;
      continue;
    }
    WORD_RE.lastIndex = i;
    const word = WORD_RE.exec(text);
    if (word && word.index === i) {
      tokens.push({ kind: "word", value: word[0], pos: i });
      i = WORD_RE.lastIndex;
      continue;
    }
    throw new ParseError(`Unexpected character ${JSON.stringify(ch)}`, i);
  }
  tokens.push({ kind: "eof", pos: n });
  return tokens;
}

type Ast =
  | { kind: "and" | "or"; left: Ast; right: Ast }
  | { kind: "not"; child: Ast }
  | { kind: "clause"; field: string; op: string; value: unknown; pos: number };

class Parser {
  private i = 0;
  constructor(private readonly tokens: Token[]) {}

  private get cur(): Token {
    return this.tokens[this.i]!;
  }

  private advance(): Token {
    const tok = this.cur;
    this.i += 1;
    return tok;
  }

  private isWord(...names: string[]): boolean {
    return this.cur.kind === "word" && names.includes((this.cur.value ?? "").toLowerCase());
  }

  parse(): Ast {
    if (this.cur.kind === "eof") throw new ParseError("Empty query", 0);
    const node = this.parseOr();
    const end = this.cur;
    if (end.kind !== "eof") throw new ParseError("Unexpected token", end.pos);
    return node;
  }

  private parseOr(): Ast {
    let left = this.parseAnd();
    while (this.isWord("or")) {
      this.advance();
      left = { kind: "or", left, right: this.parseAnd() };
    }
    return left;
  }

  private parseAnd(): Ast {
    let left = this.parseNot();
    while (this.isWord("and")) {
      this.advance();
      left = { kind: "and", left, right: this.parseNot() };
    }
    return left;
  }

  private parseNot(): Ast {
    if (this.isWord("not")) {
      this.advance();
      return { kind: "not", child: this.parseNot() };
    }
    return this.parsePrimary();
  }

  private parsePrimary(): Ast {
    if (this.cur.kind === "lparen") {
      this.advance();
      const inner = this.parseOr();
      const close = this.cur;
      if (close.kind !== "rparen") throw new ParseError("Expected )", close.pos);
      this.advance();
      return inner;
    }
    return this.parseClause();
  }

  private parseClause(): Ast {
    const fieldHead = this.cur;
    if (fieldHead.kind !== "word") throw new ParseError("Expected field", fieldHead.pos);
    const fieldTok = this.advance();
    const field = (fieldTok.value ?? "").toLowerCase();
    if (!FIELDS.has(field)) {
      throw new ParseError(`Unknown field ${fieldTok.value}`, fieldTok.pos);
    }
    if (this.isWord("is")) {
      throw new ParseError("Operator IS is not supported", this.cur.pos);
    }
    let op: string;
    const opTok = this.cur;
    const opPos = opTok.pos;
    if (opTok.kind === "symbol") {
      op = this.advance().value ?? "";
    } else if (
      this.isWord("not") &&
      this.tokens[this.i + 1]?.kind === "word" &&
      (this.tokens[this.i + 1]?.value ?? "").toLowerCase() === "in"
    ) {
      this.advance();
      this.advance();
      op = "not_in";
    } else if (opTok.kind === "word") {
      const raw = (this.advance().value ?? "").toLowerCase();
      if (raw === "in") op = "in";
      else if (raw === "startswith") op = "starts_with";
      else if (raw === "endswith") op = "ends_with";
      else if (raw === "contains") op = "contains";
      else throw new ParseError(`Unknown operator ${raw}`, opPos);
    } else {
      throw new ParseError("Expected operator", opPos);
    }
    const value = this.parseValue(op);
    return { kind: "clause", field, op, value, pos: fieldTok.pos };
  }

  private parseValue(op: string): unknown {
    if (op === "in" || op === "not_in") {
      const open = this.cur;
      if (open.kind === "lparen") {
        this.advance();
        const values: unknown[] = [];
        let look = this.tokens[this.i]!;
        if (look.kind === "rparen") {
          this.advance();
          return values;
        }
        values.push(this.parseAtom());
        look = this.tokens[this.i]!;
        while (look.kind === "comma") {
          this.advance();
          values.push(this.parseAtom());
          look = this.tokens[this.i]!;
        }
        if (look.kind !== "rparen") throw new ParseError("Expected )", look.pos);
        this.advance();
        return values;
      }
      return [this.parseAtom()];
    }
    return this.parseAtom();
  }

  private parseAtom(): unknown {
    const tok = this.cur;
    if (tok.kind === "string") return this.advance().value ?? "";
    if (tok.kind === "word") {
      const raw = this.advance().value ?? "";
      const lower = raw.toLowerCase();
      if (lower === "true") return true;
      if (lower === "false") return false;
      if (/^-?\d+$/.test(raw)) return Number(raw);
      return raw;
    }
    throw new ParseError("Expected value", tok.pos);
  }
}

function normalizeField(field: string): string {
  if (field === "name" || field === "host") return "asset";
  if (field === "desc") return "description";
  if (field === "inet") return "ip";
  if (field === "tags") return "tag";
  if (field === "asset_type") return "type";
  if (field === "local") return "private";
  if (field === "created_at") return "created";
  return field;
}

function normalizeOp(op: string): string {
  const map: Record<string, string> = {
    "=": "eq",
    "!=": "ne",
    "~": "contains",
    "!~": "not_contains",
    ">": "gt",
    ">=": "gte",
    "<": "lt",
    "<=": "lte",
    in: "in",
    not_in: "not_in",
    starts_with: "starts_with",
    ends_with: "ends_with",
    contains: "contains",
  };
  return map[op] ?? op;
}

function parseRelative(value: string, nowSec: number): number | null {
  const m = /^(-?\d+)([hdw])$/i.exec(value.trim());
  if (!m) return null;
  const n = Number(m[1]);
  const unit = m[2]!.toLowerCase();
  const mult = unit === "h" ? 3600 : unit === "d" ? 86400 : 604800;
  return nowSec + n * mult;
}

function parseDateValue(value: unknown, nowSec: number): number | null {
  if (typeof value === "number") return value;
  if (typeof value !== "string") return null;
  const rel = parseRelative(value, nowSec);
  if (rel !== null) return rel;
  const ms = Date.parse(value);
  if (Number.isFinite(ms)) return Math.floor(ms / 1000);
  return null;
}

function ipv4ToInt(ip: string): number | null {
  const parts = ip.split(".");
  if (parts.length !== 4) return null;
  let n = 0;
  for (const part of parts) {
    const octet = Number(part);
    if (!Number.isInteger(octet) || octet < 0 || octet > 255) return null;
    n = (n << 8) + octet;
  }
  return n >>> 0;
}

function ipMatchesCidr(ip: string, cidr: string): boolean {
  const [base, bitsRaw] = cidr.split("/");
  if (!base || bitsRaw === undefined) return ip === cidr;
  const ipN = ipv4ToInt(ip);
  const baseN = ipv4ToInt(base);
  const bits = Number(bitsRaw);
  if (ipN === null || baseN === null || !Number.isInteger(bits) || bits < 0 || bits > 32) {
    return false;
  }
  if (bits === 0) return true;
  const mask = bits === 32 ? 0xffffffff : (~((1 << (32 - bits)) - 1)) >>> 0;
  return (ipN & mask) === (baseN & mask);
}

function rowIps(row: FixtureAssetRow): string[] {
  if (row.ips && row.ips.length > 0) return row.ips;
  if (row.asset_type === "ipv4" || row.asset_type === "ipv6") return [row.asset];
  return [];
}

function compareText(left: string, op: string, right: unknown): boolean {
  const value = String(right ?? "");
  const l = left.toLowerCase();
  const r = value.toLowerCase();
  switch (op) {
    case "eq":
      return l === r;
    case "ne":
      return l !== r;
    case "contains":
      return l.includes(r);
    case "not_contains":
      return !l.includes(r);
    case "starts_with":
      return l.startsWith(r);
    case "ends_with":
      return l.endsWith(r);
    case "in":
      return (Array.isArray(right) ? right : [right]).some((item) => l === String(item).toLowerCase());
    case "not_in":
      return !(Array.isArray(right) ? right : [right]).some((item) => l === String(item).toLowerCase());
    default:
      return false;
  }
}

function evalClause(
  row: FixtureAssetRow,
  clause: Extract<Ast, { kind: "clause" }>,
  nowSec: number
): boolean {
  const field = normalizeField(clause.field);
  const op = normalizeOp(clause.op);
  if (field === "asset") return compareText(row.asset, op, clause.value);
  if (field === "description") return compareText(row.description ?? "", op, clause.value);
  if (field === "type") return compareText(row.asset_type, op, clause.value);
  if (field === "source") return compareText(row.source ?? "", op, clause.value);
  if (field === "tag") {
    const tags = row.tags ?? [];
    if (op === "eq") return tags.some((tag) => tag.toLowerCase() === String(clause.value).toLowerCase());
    if (op === "ne") return tags.every((tag) => tag.toLowerCase() !== String(clause.value).toLowerCase());
    if (op === "in") {
      const wanted = new Set(
        (Array.isArray(clause.value) ? clause.value : [clause.value]).map((v) => String(v).toLowerCase())
      );
      return tags.some((tag) => wanted.has(tag.toLowerCase()));
    }
    if (op === "not_in") {
      const wanted = new Set(
        (Array.isArray(clause.value) ? clause.value : [clause.value]).map((v) => String(v).toLowerCase())
      );
      return tags.every((tag) => !wanted.has(tag.toLowerCase()));
    }
    if (op === "starts_with") {
      return tags.some((tag) => tag.toLowerCase().startsWith(String(clause.value).toLowerCase()));
    }
    if (op === "ends_with") {
      return tags.some((tag) => tag.toLowerCase().endsWith(String(clause.value).toLowerCase()));
    }
    if (op === "contains") {
      return tags.some((tag) => tag.toLowerCase().includes(String(clause.value).toLowerCase()));
    }
    throw new ParseError(`Bad operator ${clause.op} for tag`, clause.pos);
  }
  if (field === "verified" || field === "premium" || field === "private" || field === "srs") {
    const actual =
      field === "verified"
        ? row.if_verified
        : field === "premium"
          ? Boolean(row.if_premium)
          : field === "private"
            ? Boolean(row.if_local)
            : Boolean(row.if_srs);
    if (op === "eq") return actual === Boolean(clause.value);
    if (op === "ne") return actual !== Boolean(clause.value);
    throw new ParseError(`Bad operator ${clause.op} for ${field}`, clause.pos);
  }
  if (field === "ip") {
    const ips = rowIps(row);
    const values = Array.isArray(clause.value) ? clause.value.map(String) : [String(clause.value)];
    const hit = ips.some((ip) => values.some((value) => ipMatchesCidr(ip, value) || ip === value));
    if (op === "eq" || op === "in" || op === "contains") return hit;
    if (op === "ne" || op === "not_in") return !hit;
    throw new ParseError(`Bad operator ${clause.op} for ip`, clause.pos);
  }
  if (field === "created" || field === "premium_changed") {
    const stamp = field === "created" ? row.created_at ?? 0 : row.premium_changed_at ?? 0;
    const bound = parseDateValue(clause.value, nowSec);
    if (bound === null) throw new ParseError("Invalid date value", clause.pos);
    if (op === "eq") return stamp === bound;
    if (op === "gt") return stamp > bound;
    if (op === "gte") return stamp >= bound;
    if (op === "lt") return stamp < bound;
    if (op === "lte") return stamp <= bound;
    throw new ParseError(`Bad operator ${clause.op} for ${field}`, clause.pos);
  }
  throw new ParseError(`Unknown field ${field}`, clause.pos);
}

function evalAst(row: FixtureAssetRow, node: Ast, nowSec: number): boolean {
  if (node.kind === "and") return evalAst(row, node.left, nowSec) && evalAst(row, node.right, nowSec);
  if (node.kind === "or") return evalAst(row, node.left, nowSec) || evalAst(row, node.right, nowSec);
  if (node.kind === "not") return !evalAst(row, node.child, nowSec);
  if (node.kind === "clause") return evalClause(row, node, nowSec);
  return false;
}

export function evaluateAssetQuery(
  query: string,
  rows: FixtureAssetRow[],
  nowSec: number = Math.floor(Date.now() / 1000)
): QueryEvalResult {
  try {
    const ast = new Parser(tokenize(query)).parse();
    return { ok: true, rows: rows.filter((row) => evalAst(row, ast, nowSec)) };
  } catch (error) {
    if (error instanceof ParseError) {
      return {
        ok: false,
        query_error: true,
        message: `Invalid query filter: ${error.message}`,
        position: error.position,
      };
    }
    throw error;
  }
}
