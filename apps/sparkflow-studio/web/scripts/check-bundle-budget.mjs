import { createReadStream, existsSync, readdirSync, statSync, readFileSync } from 'node:fs';
import { createGzip } from 'node:zlib';
import { pipeline } from 'node:stream/promises';
import { join } from 'node:path';

const dist = new URL('../dist/', import.meta.url).pathname;
if (!existsSync(dist)) {
  console.error('dist/ does not exist. Run pnpm run build first.');
  process.exit(1);
}
const html = readFileSync(join(dist, 'index.html'), 'utf8');
if (/<(?:script|link)[^>]+(?:https?:)?\/\//i.test(html)) {
  console.error('External CDN script/link detected in dist/index.html');
  process.exit(1);
}
const assets = readdirSync(join(dist, 'assets')).filter((name) => name.endsWith('.js'));
if (assets.length === 0) {
  console.error('No JavaScript bundle found.');
  process.exit(1);
}
const entryName = assets.find((name) => /^index-[^/]+\.js$/.test(name)) ?? assets[0];
const entry = { name: entryName, size: statSync(join(dist, 'assets', entryName)).size };
const chunks = assets.filter((name) => /(?:xyflow|monaco)/i.test(name));
if (chunks.length < 2) {
  console.error('Expected independent XYFlow and Monaco chunks.');
  process.exit(1);
}
const gzipSize = await new Promise((resolve, reject) => {
  let size = 0;
  const gzip = createGzip();
  gzip.on('data', (chunk) => { size += chunk.length; });
  gzip.on('error', reject);
  gzip.on('end', () => resolve(size));
  pipeline(createReadStream(join(dist, 'assets', entry.name)), gzip).catch(reject);
});
const budget = 250 * 1024;
console.log(`Entry ${entry.name}: ${(gzipSize / 1024).toFixed(1)} KiB gzip`);
console.log(`Split chunks: ${chunks.join(', ')}`);
if (gzipSize >= budget) {
  console.error(`Main entry gzip exceeds ${budget} bytes.`);
  process.exit(1);
}
