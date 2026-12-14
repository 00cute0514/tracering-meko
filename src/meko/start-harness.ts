import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { MekoLocalHarness } from './local-harness.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const APP_ROOT = path.resolve(__dirname, '../..');

const port = Number(process.env.MEKO_HARNESS_PORT ?? 7777);
const token = process.env.MEKO_API_KEY ?? 'tracering-local-harness-token';
const dbPath = process.env.MEKO_DB_PATH ?? path.join(APP_ROOT, 'data/meko-harness.db');

const harness = new MekoLocalHarness({
  port,
  host: '127.0.0.1',
  dbPath,
  authToken: token,
  cacheDir: path.join(APP_ROOT, '.cache/hf'),
});

const info = await harness.start();
console.log(
  JSON.stringify(
    {
      status: 'running',
      mode: 'local-harness',
      mcpUrl: info.mcpUrl,
      restUrl: info.restUrl,
      embedder: harness.getEmbedderInfo(),
    },
    null,
    2,
  ),
);

process.on('SIGINT', async () => {
  await harness.stop();
  process.exit(0);
});
