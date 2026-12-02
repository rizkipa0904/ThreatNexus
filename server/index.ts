import express, { Request, Response } from 'express';
import cors from 'cors';
import compression from 'compression';
import path from 'path';
import fs from 'fs';
import { Language, PlaybookMode } from '../shared/types';
import { parseIOC, extractIocsFromText } from './iocParser';
import { clearShieldCache, getShieldStats } from './rateLimitShield';
import {
  ensureBotnetFeedsLoaded,
  ensureCisaKevLoaded,
  ensureInfraReputationLoaded,
  ensurePhishingFeedsLoaded,
  getCisaKevStats,
  getFeodoStats,
  getInfraReputationStats,
  getOpenPhishStats,
  searchCisaKev,
  searchFeodoC2,
  searchOpenPhish,
} from './feeds';
import { getProviderCatalog } from './analyzers';
import { runBulkTriage, runInvestigation } from './orchestrator';
import { createRateLimiter, securityHeadersMiddleware } from './security';

export function createApp() {
  const app = express();
  app.disable('x-powered-by');

  app.use(securityHeadersMiddleware);
  app.use(compression());
  app.use(cors({ origin: true, methods: ['GET', 'POST'] }));
  app.use(express.json({ limit: '256kb' }));

  const investigateLimiter = createRateLimiter(35, 60_000);
  const bulkLimiter = createRateLimiter(10, 60_000);

  app.get('/api/health', async (_req: Request, res: Response) => {
    const needsWarmup =
      getCisaKevStats().count === 0 ||
      getFeodoStats().count === 0 ||
      getInfraReputationStats().ipCount === 0;

    if (needsWarmup) {
      await Promise.race([
        Promise.all([
          ensureCisaKevLoaded(false),
          ensureBotnetFeedsLoaded(false),
          ensurePhishingFeedsLoaded(false),
          ensureInfraReputationLoaded(false),
        ]),
        new Promise<void>((resolve) => setTimeout(resolve, 4200)),
      ]);
    }

    const kev = getCisaKevStats();
    const feodo = getFeodoStats();
    const phish = getOpenPhishStats();
    const infra = getInfraReputationStats();
    const providers = getProviderCatalog();
    const shield = getShieldStats();

    res.json({
      status: 'ok',
      architecture: 'Stateless Serverless + Zero-Rate-Limit Failover Shield + Browser Storage',
      platform: 'ThreatNexus Enterprise v3.4',
      nodeVersion: process.version,
      memoryMb: Math.round(process.memoryUsage().rss / 1024 / 1024),
      activeAnalyzers: providers.length,
      totalAnalyzers: providers.length,
      cisaKevCount: kev.count,
      cisaKevLastUpdated: kev.lastUpdated,
      feodoC2Count: feodo.count,
      sslblCertCount: feodo.sslblCertCount,
      feodoLastUpdated: feodo.lastUpdated,
      openPhishCount: phish.count,
      maliciousIpFeedCount: infra.ipCount,
      cidrRangesCount: infra.cidrCount,
      shieldCachedCount: shield.cachedItems,
      vercelReady: true,
    });
  });

  app.post('/api/ioc/detect', (req: Request, res: Response) => {
    const { input } = req.body as { input?: string };
    if (!input || typeof input !== 'string') {
      res.json({ valid: false });
      return;
    }
    const parsed = parseIOC(input);
    if (!parsed) {
      const bulk = extractIocsFromText(input, 20);
      res.json({ valid: false, bulkCount: bulk.length });
      return;
    }
    res.json({ valid: true, parsed });
  });

  app.post('/api/investigate', investigateLimiter, async (req: Request, res: Response) => {
    try {
      const { ioc, playbook, forceRefresh, lang } = req.body as {
        ioc?: string;
        playbook?: PlaybookMode;
        forceRefresh?: boolean;
        lang?: Language;
      };
      if (!ioc || typeof ioc !== 'string' || !ioc.trim()) {
        res.status(400).json({ error: 'Valid IOC indicator required.' });
        return;
      }
      const report = await runInvestigation(ioc, {
        playbook: playbook || 'deep',
        forceRefresh: Boolean(forceRefresh),
        lang: lang === 'id' ? 'id' : 'en',
      });
      res.json(report);
    } catch (err: unknown) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Investigation failed.',
      });
    }
  });

  app.post('/api/investigate/bulk', bulkLimiter, async (req: Request, res: Response) => {
    try {
      const { text, playbook, lang } = req.body as {
        text?: string;
        playbook?: PlaybookMode;
        lang?: Language;
      };
      if (!text || typeof text !== 'string' || !text.trim()) {
        res.status(400).json({ error: 'Input text is required.' });
        return;
      }
      const { items, reports } = await runBulkTriage(
        text,
        playbook || 'fast',
        lang === 'id' ? 'id' : 'en'
      );
      res.json({ count: items.length, items, reports });
    } catch (err: unknown) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Bulk triage failed.',
      });
    }
  });

  app.get('/api/feeds/kev', async (req: Request, res: Response) => {
    const q = String(req.query.q || '').slice(0, 120);
    const ransomwareOnly = req.query.ransomware === 'true';
    const data = await searchCisaKev(q, ransomwareOnly, 80);
    res.json(data);
  });

  app.get('/api/feeds/feodo', async (req: Request, res: Response) => {
    const q = String(req.query.q || '').slice(0, 120);
    const data = await searchFeodoC2(q, 80);
    res.json(data);
  });

  app.get('/api/feeds/openphish', async (req: Request, res: Response) => {
    const q = String(req.query.q || '').slice(0, 120);
    const data = await searchOpenPhish(q, 80);
    res.json(data);
  });

  app.post('/api/feeds/refresh', investigateLimiter, async (_req: Request, res: Response) => {
    await Promise.all([
      ensureCisaKevLoaded(true),
      ensureBotnetFeedsLoaded(true),
      ensurePhishingFeedsLoaded(true),
      ensureInfraReputationLoaded(true),
    ]);
    res.json({
      ok: true,
      cisaKev: getCisaKevStats(),
      feodo: getFeodoStats(),
      openPhish: getOpenPhishStats(),
      infra: getInfraReputationStats(),
    });
  });

  app.get('/api/providers', (_req: Request, res: Response) => {
    res.json({
      providers: getProviderCatalog(),
      shield: getShieldStats(),
    });
  });

  app.post('/api/cache/clear-ram', (_req: Request, res: Response) => {
    clearShieldCache();
    res.json({ ok: true });
  });

  const distDir = path.resolve(process.cwd(), 'dist');
  if (fs.existsSync(distDir)) {
    app.use(express.static(distDir, { index: false, maxAge: '1d' }));
    app.get('*', (req: Request, res: Response) => {
      if (req.path.startsWith('/api/')) {
        res.status(404).json({ error: 'API endpoint not found.' });
        return;
      }
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  return app;
}

export function startServer() {
  const app = createApp();
  const port = process.env.PORT || 3001;
  const server = app.listen(port, () => {
    console.log(`[ThreatNexus Enterprise] Listening on http://localhost:${port}`);
    setTimeout(() => {
      void ensureCisaKevLoaded(false);
      void ensureBotnetFeedsLoaded(false);
      void ensurePhishingFeedsLoaded(false);
      void ensureInfraReputationLoaded(false);
    }, 150);
  });
  return server;
}

if (require.main === module) {
  startServer();
}
