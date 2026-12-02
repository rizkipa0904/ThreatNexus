import { Request, Response, NextFunction } from 'express';

/**
 * Security Hardening Module for AegisOwl TI (Vercel Serverless & Express)
 * 1. SSRF & DNS-Rebinding Guard (blocks RFC1918, Loopback, Link-Local, Cloud Metadata 169.254.169.254, IPv6 internal, internal TLDs)
 * 2. Strict HTTP Security Headers (CSP, HSTS, X-Frame-Options, Referrer-Policy: no-referrer, Permissions-Policy)
 * 3. Sliding-Window Per-IP Rate Limiter against API abuse / DoS
 */

export function isBlockedInternalIpv4(ip: string): boolean {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) {
    return true;
  }
  const [a, b, c] = parts;
  if (a === 0) return true; // 0.0.0.0/8
  if (a === 10) return true; // 10.0.0.0/8 RFC1918
  if (a === 127) return true; // 127.0.0.0/8 Loopback
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 Cloud Metadata (AWS/GCP/Vercel IMDS)
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12 RFC1918
  if (a === 192 && b === 168) return true; // 192.168.0.0/16 RFC1918
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
  if (a === 192 && b === 0 && (c === 0 || c === 2)) return true; // IETF / TEST-NET-1
  if (a === 198 && (b === 18 || b === 19)) return true; // Benchmarking
  if (a === 198 && b === 51 && c === 100) return true; // TEST-NET-2
  if (a === 203 && b === 0 && c === 113) return true; // TEST-NET-3
  if (a >= 224) return true; // Multicast & Reserved 224.0.0.0/4+
  return false;
}

export function isBlockedInternalIpv6(ip: string): boolean {
  const norm = ip.trim().toLowerCase();
  if (norm === '::' || norm === '::1') return true;
  if (norm.startsWith('fe80:')) return true; // Link-local
  if (norm.startsWith('fc') || norm.startsWith('fd')) return true; // Unique local fc00::/7
  if (norm.startsWith('ff')) return true; // Multicast
  if (norm.startsWith('2001:db8:')) return true; // Documentation
  // IPv4-mapped IPv6 e.g. ::ffff:127.0.0.1 or ::ffff:169.254.169.254
  if (norm.includes('.')) {
    const lastPart = norm.slice(norm.lastIndexOf(':') + 1);
    if (isBlockedInternalIpv4(lastPart)) return true;
  }
  return false;
}

export function isBlockedInternalHostname(host: string): boolean {
  const h = host.trim().toLowerCase().replace(/\.$/, '');
  if (!h) return true;
  if (
    h === 'localhost' ||
    h.endsWith('.localhost') ||
    h.endsWith('.local') ||
    h.endsWith('.internal') ||
    h.endsWith('.home.arpa') ||
    h.endsWith('.lan') ||
    h.endsWith('.corp') ||
    h.endsWith('.intranet') ||
    h === 'metadata.google.internal' ||
    h === 'instance-data'
  ) {
    return true;
  }
  if (/^\d+\.\d+\.\d+\.\d+$/.test(h)) {
    return isBlockedInternalIpv4(h);
  }
  if (h.includes(':')) {
    return isBlockedInternalIpv6(h);
  }
  return false;
}

export function isSafePublicIp(ip: string): boolean {
  if (/^\d+\.\d+\.\d+\.\d+$/.test(ip)) {
    return !isBlockedInternalIpv4(ip);
  }
  if (ip.includes(':')) {
    return !isBlockedInternalIpv6(ip);
  }
  return false;
}

// ============================================================================
// HTTP Security Headers Middleware
// ============================================================================
export function securityHeadersMiddleware(
  _req: Request,
  res: Response,
  next: NextFunction
) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  // Crucial for Threat Intel platforms: never leak investigated IOCs in HTTP Referer headers!
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('X-XSS-Protection', '0');
  res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
  res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
  res.setHeader(
    'Permissions-Policy',
    'camera=(), microphone=(), geolocation=(), payment=(), usb=()'
  );
  res.setHeader(
    'Strict-Transport-Security',
    'max-age=63072000; includeSubDomains; preload'
  );
  res.setHeader(
    'Content-Security-Policy',
    [
      "default-src 'self'",
      "script-src 'self'",
      "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
      "font-src 'self' https://fonts.gstatic.com data:",
      "img-src 'self' data: blob:",
      "connect-src 'self'",
      "frame-ancestors 'none'",
      "base-uri 'self'",
      "form-action 'self'",
      "object-src 'none'",
    ].join('; ')
  );
  next();
}

// ============================================================================
// Sliding-Window Rate Limiter (Serverless & Local Safe)
// ============================================================================
interface RateBucket {
  timestamps: number[];
}

const rateBuckets = new Map<string, RateBucket>();

export function createRateLimiter(maxRequests: number, windowMs: number) {
  return (req: Request, res: Response, next: NextFunction) => {
    const forwarded = req.headers['x-forwarded-for'];
    const clientIp =
      (typeof forwarded === 'string' ? forwarded.split(',')[0].trim() : '') ||
      req.socket.remoteAddress ||
      'anon';

    const key = `${req.path}:${clientIp}`;
    const now = Date.now();
    const cutoff = now - windowMs;

    if (rateBuckets.size > 2000) {
      for (const [k, b] of rateBuckets.entries()) {
        if (b.timestamps.every((t) => t < cutoff)) rateBuckets.delete(k);
      }
    }

    const bucket = rateBuckets.get(key) || { timestamps: [] };
    bucket.timestamps = bucket.timestamps.filter((t) => t > cutoff);

    res.setHeader('X-RateLimit-Limit', String(maxRequests));
    res.setHeader(
      'X-RateLimit-Remaining',
      String(Math.max(0, maxRequests - bucket.timestamps.length - 1))
    );

    if (bucket.timestamps.length >= maxRequests) {
      res.status(429).json({
        error:
          'Terlalu banyak permintaan dalam waktu singkat (Rate Limit). Silakan tunggu beberapa detik / Too many requests, please wait a moment.',
      });
      return;
    }

    bucket.timestamps.push(now);
    rateBuckets.set(key, bucket);
    next();
  };
}
