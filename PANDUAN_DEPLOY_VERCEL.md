# Panduan Deploy ThreatNexus Enterprise ke Vercel (100% Gratis)

Aplikasi **ThreatNexus Enterprise v3.1** dirancang secara *native* untuk berjalan pada **Vercel Hobby (Free Tier)**:
- **Zero Database**: Seluruh riwayat investigasi, *bookmark*, dan *cache* disimpan langsung di **Browser `IndexedDB`** milik masing-masing analis.
- **Zero API Keys**: Seluruh **20 modul / 30+ sumber Threat Intelligence** (termasuk **VirusTotal Multi-AV** dan **AbuseIPDB S100**) berjalan otomatis tanpa perlu konfigurasi Environment Variables API Key di UI.
- **Vercel Serverless Ready**: Dilengkapi [api/index.ts](./api/index.ts) dan [vercel.json](./vercel.json) lengkap dengan header keamanan ketat (*CSP*, *HSTS*, *X-Frame-Options: DENY*, *Referrer-Policy: no-referrer*).

---

## Opsi 1: Deploy via GitHub Dashboard (Paling Mudah)

1. Push seluruh kode folder proyek ini ke repositori **GitHub** (Private maupun Public).
2. Buka **[vercel.com](https://vercel.com)** → klik **Add New...** → **Project**.
3. Pilih repositori GitHub Anda lalu klik **Import**.
4. Vercel otomatis mendeteksi `vercel.json` (`Build Command: npm run build:client`, `Output Directory: dist`).
5. Tidak perlu mengisi Environment Variables apa pun → langsung klik **Deploy**.
6. Dalam ~45 detik, platform Anda aktif di domain `https://nama-project.vercel.app` lengkap dengan sertifikat SSL otomatis!

---

## Opsi 2: Deploy Langsung dari Terminal (Vercel CLI)

```bash
# Install Vercel CLI jika belum ada
npm i -g vercel

# Login & deploy langsung ke produksi
vercel --prod
```
