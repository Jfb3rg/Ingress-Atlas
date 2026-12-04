import { createWriteStream } from 'node:fs';
import { mkdir } from 'node:fs/promises';
import { pipeline } from 'node:stream/promises';
import { createGunzip } from 'node:zlib';

const now = new Date();
const year = now.getUTCFullYear();
const month = now.getUTCMonth();
await mkdir('/app/geo', { recursive: true });

let installed = false;
for (const offset of [0, 1]) {
  const period = new Date(Date.UTC(year, month - offset, 1)).toISOString().slice(0, 7);
  const url = 'https://download.db-ip.com/free/dbip-city-lite-' + period + '.mmdb.gz';
  const response = await fetch(url, { signal: AbortSignal.timeout(90_000) });
  if (response.status === 404) continue;
  if (!response.ok || !response.body) throw new Error('DB-IP city database download failed: HTTP ' + response.status);
  await pipeline(response.body, createGunzip(), createWriteStream('/app/geo/dbip-city.mmdb'));
  console.log('Bundled DB-IP City Lite ' + period);
  installed = true;
  break;
}

if (!installed) throw new Error('No current or previous DB-IP City Lite database available');
