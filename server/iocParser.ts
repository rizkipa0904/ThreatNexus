import { IOCType } from '../shared/types';
import {
  isBlockedInternalHostname,
  isBlockedInternalIpv4,
  isBlockedInternalIpv6,
} from './security';

export interface ParsedIOC {
  ioc: string;
  defanged: string;
  rawInput: string;
  type: IOCType;
  isPrivateOrInternal?: boolean;
  extractedHost?: string;
}

const IPV4_REGEX =
  /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/;

const IPV6_REGEX =
  /^(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}$|^::(?:[0-9a-fA-F]{1,4}:){0,6}[0-9a-fA-F]{1,4}$|^[0-9a-fA-F]{1,4}::(?:[0-9a-fA-F]{1,4}:){0,5}[0-9a-fA-F]{1,4}$|^(?:[0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}$/;

const MD5_REGEX = /^[a-fA-F0-9]{32}$/;
const SHA1_REGEX = /^[a-fA-F0-9]{40}$/;
const SHA256_REGEX = /^[a-fA-F0-9]{64}$/;
const CVE_REGEX = /^CVE-\d{4}-\d{4,7}$/i;
const DOMAIN_REGEX =
  /^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$/;

export function refangInput(raw: string): string {
  return raw
    .slice(0, 4096)
    .trim()
    .replace(/^["'`<\s]+|["'`>\s]+$/g, '')
    .replace(/\bhxxps:\/\//gi, 'https://')
    .replace(/\bhxxp:\/\//gi, 'http://')
    .replace(/\bfxp:\/\//gi, 'ftp://')
    .replace(/\[\.\]|\\\.\b|\(\.\)|\{\.\}|\[dot\]|\(dot\)/gi, '.')
    .replace(/\[:\]|\(:\)/g, ':')
    .replace(/\[\/\]/g, '/')
    .replace(/\[@\]|\(at\)/gi, '@');
}

export function defangIoc(ioc: string, type: IOCType): string {
  if (type === 'url') {
    return ioc
      .replace(/^https:\/\//i, 'hxxps://')
      .replace(/^http:\/\//i, 'hxxp://')
      .replace(/\./g, '[.]');
  }
  if (type === 'domain' || type === 'ipv4') {
    return ioc.replace(/\./g, '[.]');
  }
  if (type === 'ipv6') {
    return ioc.replace(/:/g, '[:]');
  }
  return ioc;
}

export function parseIOC(rawInput: string): ParsedIOC | null {
  if (!rawInput || typeof rawInput !== 'string' || rawInput.length > 4096) {
    return null;
  }
  const cleaned = refangInput(rawInput);
  if (!cleaned) return null;

  if (CVE_REGEX.test(cleaned)) {
    const normalized = cleaned.toUpperCase();
    return { ioc: normalized, defanged: normalized, rawInput, type: 'cve' };
  }

  if (SHA256_REGEX.test(cleaned)) {
    const normalized = cleaned.toLowerCase();
    return { ioc: normalized, defanged: normalized, rawInput, type: 'sha256' };
  }

  if (SHA1_REGEX.test(cleaned)) {
    const normalized = cleaned.toLowerCase();
    return { ioc: normalized, defanged: normalized, rawInput, type: 'sha1' };
  }

  if (MD5_REGEX.test(cleaned)) {
    const normalized = cleaned.toLowerCase();
    return { ioc: normalized, defanged: normalized, rawInput, type: 'md5' };
  }

  const ipPortMatch = cleaned.match(/^((?:\d{1,3}\.){3}\d{1,3}):(\d{1,5})$/);
  if (ipPortMatch && IPV4_REGEX.test(ipPortMatch[1])) {
    const ip = ipPortMatch[1];
    return {
      ioc: ip,
      defanged: defangIoc(ip, 'ipv4'),
      rawInput,
      type: 'ipv4',
      isPrivateOrInternal: isBlockedInternalIpv4(ip),
    };
  }

  if (IPV4_REGEX.test(cleaned)) {
    return {
      ioc: cleaned,
      defanged: defangIoc(cleaned, 'ipv4'),
      rawInput,
      type: 'ipv4',
      isPrivateOrInternal: isBlockedInternalIpv4(cleaned),
    };
  }

  if (IPV6_REGEX.test(cleaned)) {
    const normalized = cleaned.toLowerCase();
    return {
      ioc: normalized,
      defanged: defangIoc(normalized, 'ipv6'),
      rawInput,
      type: 'ipv6',
      isPrivateOrInternal: isBlockedInternalIpv6(normalized),
    };
  }

  if (/^https?:\/\//i.test(cleaned)) {
    try {
      const urlObj = new URL(cleaned);
      // Strip embedded credentials if any
      urlObj.username = '';
      urlObj.password = '';
      const host = urlObj.hostname.toLowerCase();
      const normalized = urlObj.toString();
      return {
        ioc: normalized,
        defanged: defangIoc(normalized, 'url'),
        rawInput,
        type: 'url',
        extractedHost: host,
        isPrivateOrInternal: isBlockedInternalHostname(host),
      };
    } catch {
      return null;
    }
  }

  if (cleaned.includes('/') && !cleaned.includes(' ')) {
    const firstSlash = cleaned.indexOf('/');
    const maybeDomain = cleaned.slice(0, firstSlash);
    if (DOMAIN_REGEX.test(maybeDomain) || IPV4_REGEX.test(maybeDomain)) {
      try {
        const urlObj = new URL(`http://${cleaned}`);
        const host = urlObj.hostname.toLowerCase();
        const normalized = urlObj.toString();
        return {
          ioc: normalized,
          defanged: defangIoc(normalized, 'url'),
          rawInput,
          type: 'url',
          extractedHost: host,
          isPrivateOrInternal: isBlockedInternalHostname(host),
        };
      } catch {
        // fall through
      }
    }
  }

  const cleanDomain = cleaned.replace(/\.$/, '').toLowerCase();
  if (DOMAIN_REGEX.test(cleanDomain)) {
    return {
      ioc: cleanDomain,
      defanged: defangIoc(cleanDomain, 'domain'),
      rawInput,
      type: 'domain',
      extractedHost: cleanDomain,
      isPrivateOrInternal: isBlockedInternalHostname(cleanDomain),
    };
  }

  return null;
}

export function extractIocsFromText(text: string, maxItems = 25): ParsedIOC[] {
  const safeSlice = text.slice(0, 32_768);
  const refanged = refangInput(safeSlice);
  const seen = new Set<string>();
  const results: ParsedIOC[] = [];

  const tokens = refanged.split(/[\s,;<>'"`()[\]{}|]+/);
  for (const token of tokens) {
    if (!token || results.length >= maxItems) continue;
    const stripped = token.replace(/^[,;()[\]{}"'`<]+|[,;()[\]{}"'`>.]+$/g, '');
    const parsed = parseIOC(stripped);
    if (
      parsed &&
      !parsed.isPrivateOrInternal &&
      !seen.has(`${parsed.type}:${parsed.ioc}`)
    ) {
      seen.add(`${parsed.type}:${parsed.ioc}`);
      results.push(parsed);
    }
  }

  return results;
}
