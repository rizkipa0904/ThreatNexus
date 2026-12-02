// Client-Side Apache Lucene Query Parser & Hunting Evaluator
// Supports field:value, numeric ranges [50 TO 100], wildcards *, regex, AND/OR/NOT, and groups.

export interface LuceneDoc {
  ioc: string;
  type: string;
  verdict: string;
  score: number;
  country?: string;
  asn?: string;
  org?: string;
  tags: string[];
  malware: string[];
  ports?: number[];
  kev: boolean;
  tlp?: string;
  summary?: string;
}

function wildcardToRegex(pattern: string): RegExp {
  const escaped = pattern
    .replace(/[.+^${}()|[\]\\]/g, '\\$&')
    .replace(/\*/g, '.*')
    .replace(/\?/g, '.');
  return new RegExp(`^${escaped}$`, 'i');
}

function matchSingleTerm(doc: LuceneDoc, field: string | null, rawVal: string): boolean {
  const val = rawVal.replace(/^["']|["']$/g, '');

  // Numeric range e.g. [50 TO 100]
  const rangeMatch = val.match(/^([\[{])\s*(\*|-?\d+(?:\.\d+)?)\s+TO\s+(\*|-?\d+(?:\.\d+)?)\s*([\]}])$/i);
  if (rangeMatch && (!field || field === 'score' || field === 'risk')) {
    const inclusiveMin = rangeMatch[1] === '[';
    const inclusiveMax = rangeMatch[4] === ']';
    const min = rangeMatch[2] === '*' ? -Infinity : Number(rangeMatch[2]);
    const max = rangeMatch[3] === '*' ? Infinity : Number(rangeMatch[3]);
    const okMin = inclusiveMin ? doc.score >= min : doc.score > min;
    const okMax = inclusiveMax ? doc.score <= max : doc.score < max;
    return okMin && okMax;
  }

  // Regex literal /.../
  let regex: RegExp | null = null;
  if (val.startsWith('/') && val.endsWith('/') && val.length > 2) {
    try {
      regex = new RegExp(val.slice(1, -1), 'i');
    } catch {
      regex = null;
    }
  } else if (val.includes('*') || val.includes('?')) {
    regex = wildcardToRegex(val);
  }

  const testStr = (candidate?: string | number | boolean | null): boolean => {
    if (candidate === undefined || candidate === null) return false;
    const s = String(candidate);
    if (regex) return regex.test(s);
    return s.toLowerCase().includes(val.toLowerCase());
  };

  const testExactOrRegex = (candidate?: string | number | boolean | null): boolean => {
    if (candidate === undefined || candidate === null) return false;
    const s = String(candidate);
    if (regex) return regex.test(s);
    return s.toLowerCase() === val.toLowerCase() || s.toLowerCase().includes(val.toLowerCase());
  };

  if (!field) {
    return (
      testStr(doc.ioc) ||
      testStr(doc.type) ||
      testStr(doc.verdict) ||
      testStr(doc.country) ||
      testStr(doc.asn) ||
      testStr(doc.org) ||
      testStr(doc.summary) ||
      doc.tags.some((t) => testStr(t)) ||
      doc.malware.some((m) => testStr(m)) ||
      (doc.ports || []).some((p) => String(p) === val)
    );
  }

  const f = field.toLowerCase();
  if (f === 'ioc' || f === 'indicator' || f === 'ip' || f === 'domain') return testStr(doc.ioc);
  if (f === 'type' || f === 'ioctype') return testExactOrRegex(doc.type);
  if (f === 'verdict' || f === 'status') return testExactOrRegex(doc.verdict);
  if (f === 'score' || f === 'risk') {
    if (val.startsWith('>=')) return doc.score >= Number(val.slice(2));
    if (val.startsWith('>')) return doc.score > Number(val.slice(1));
    if (val.startsWith('<=')) return doc.score <= Number(val.slice(2));
    if (val.startsWith('<')) return doc.score < Number(val.slice(1));
    return doc.score === Number(val);
  }
  if (f === 'country' || f === 'cc' || f === 'geo') return testExactOrRegex(doc.country);
  if (f === 'asn') return testStr(doc.asn);
  if (f === 'org' || f === 'isp') return testStr(doc.org);
  if (f === 'tag' || f === 'tags') return doc.tags.some((t) => testStr(t));
  if (f === 'malware' || f === 'family') return doc.malware.some((m) => testStr(m));
  if (f === 'port' || f === 'ports') return (doc.ports || []).some((p) => String(p) === val);
  if (f === 'kev') return String(doc.kev).toLowerCase() === val.toLowerCase();
  if (f === 'tlp') return testStr(doc.tlp);

  return false;
}

interface Token {
  kind: 'LP' | 'RP' | 'AND' | 'OR' | 'NOT' | 'TERM';
  field?: string | null;
  value?: string;
}

function tokenizeLucene(query: string): Token[] {
  const tokens: Token[] = [];
  let i = 0;
  const n = query.length;

  // Expand field:(a OR b) shorthand into (field:a OR field:b)
  const expanded = query.replace(
    /([a-zA-Z0-9_]+):\(([^)]+)\)/g,
    (_m, fld: string, inner: string) => {
      const parts = inner
        .trim()
        .split(/\s+(AND|OR)\s+/i)
        .map((seg) => {
          const upper = seg.toUpperCase();
          if (upper === 'AND' || upper === 'OR') return upper;
          return `${fld}:${seg.trim()}`;
        });
      return `(${parts.join(' ')})`;
    }
  );

  const src = expanded;
  const len = src.length;

  while (i < len) {
    if (/\s/.test(src[i])) {
      i++;
      continue;
    }
    if (src[i] === '(') {
      tokens.push({ kind: 'LP' });
      i++;
      continue;
    }
    if (src[i] === ')') {
      tokens.push({ kind: 'RP' });
      i++;
      continue;
    }
    if (src[i] === '-' && i + 1 < len && !/\s/.test(src[i + 1])) {
      tokens.push({ kind: 'NOT' });
      i++;
      continue;
    }
    if (src[i] === '+' && i + 1 < len && !/\s/.test(src[i + 1])) {
      i++;
      continue;
    }

    // Read word/token respecting quotes, brackets [...], and regex /.../
    let buf = '';
    let inQuotes = false;
    let inBracket = false;
    let inRegex = false;

    while (i < len) {
      const ch = src[i];
      if (ch === '"' && !inRegex) {
        inQuotes = !inQuotes;
        buf += ch;
        i++;
        continue;
      }
      if (ch === '[' || ch === '{') inBracket = true;
      if (ch === ']' || ch === '}') inBracket = false;
      if (ch === '/' && (buf === '' || buf.endsWith(':'))) {
        inRegex = true;
        buf += ch;
        i++;
        while (i < len && src[i] !== '/') {
          if (src[i] === '\\' && i + 1 < len) {
            buf += src[i] + src[i + 1];
            i += 2;
          } else {
            buf += src[i];
            i++;
          }
        }
        if (i < len && src[i] === '/') {
          buf += '/';
          i++;
        }
        inRegex = false;
        break;
      }

      if (!inQuotes && !inBracket && (/\s/.test(ch) || ch === '(' || ch === ')')) {
        break;
      }
      buf += ch;
      i++;
    }

    const upper = buf.toUpperCase();
    if (upper === 'AND' || upper === '&&') {
      tokens.push({ kind: 'AND' });
    } else if (upper === 'OR' || upper === '||') {
      tokens.push({ kind: 'OR' });
    } else if (upper === 'NOT' || upper === '!') {
      tokens.push({ kind: 'NOT' });
    } else if (buf) {
      const colonIdx = buf.indexOf(':');
      if (colonIdx > 0 && !buf.startsWith('"') && !buf.startsWith('/')) {
        tokens.push({
          kind: 'TERM',
          field: buf.slice(0, colonIdx),
          value: buf.slice(colonIdx + 1),
        });
      } else {
        tokens.push({ kind: 'TERM', field: null, value: buf });
      }
    }
  }
  return tokens;
}

export function evaluateLuceneQuery(query: string, doc: LuceneDoc): boolean {
  const trimmed = query.trim();
  if (!trimmed) return true;

  try {
    const tokens = tokenizeLucene(trimmed);
    if (tokens.length === 0) return true;
    let pos = 0;

    function parseOr(): boolean {
      let left = parseAnd();
      while (pos < tokens.length && tokens[pos].kind === 'OR') {
        pos++;
        const right = parseAnd();
        left = left || right;
      }
      return left;
    }

    function parseAnd(): boolean {
      let left = parseUnary();
      while (
        pos < tokens.length &&
        tokens[pos].kind !== 'OR' &&
        tokens[pos].kind !== 'RP'
      ) {
        if (tokens[pos].kind === 'AND') pos++;
        const right = parseUnary();
        left = left && right;
      }
      return left;
    }

    function parseUnary(): boolean {
      if (pos < tokens.length && tokens[pos].kind === 'NOT') {
        pos++;
        return !parseUnary();
      }
      if (pos < tokens.length && tokens[pos].kind === 'LP') {
        pos++;
        const val = parseOr();
        if (pos < tokens.length && tokens[pos].kind === 'RP') pos++;
        return val;
      }
      if (pos < tokens.length && tokens[pos].kind === 'TERM') {
        const tok = tokens[pos++];
        return matchSingleTerm(doc, tok.field || null, tok.value || '');
      }
      pos++;
      return true;
    }

    return parseOr();
  } catch {
    return doc.ioc.toLowerCase().includes(trimmed.toLowerCase());
  }
}
