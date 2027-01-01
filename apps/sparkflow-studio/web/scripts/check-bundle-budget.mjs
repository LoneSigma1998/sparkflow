import {existsSync, readFileSync, readdirSync} from 'node:fs';
import {fileURLToPath} from 'node:url';
import {join, basename} from 'node:path';
import {gzip} from 'node:zlib';
import {promisify} from 'node:util';

const gzipAsync = promisify(gzip);
const dist = fileURLToPath(new URL('../dist', import.meta.url));
const htmlPath = join(dist, 'index.html');
if (!existsSync(htmlPath)) {
  console.error('dist/index.html does not exist. Run pnpm run build first.');
  process.exit(1);
}
const html = readFileSync(htmlPath, 'utf8');
if (/<(?:script|link)[^>]+(?:src|href)=[\"'](?:https?:)?\/\//i.test(html)) {
  console.error('External CDN script/link detected in dist/index.html');
  process.exit(1);
}
if (/<link[^>]+(?:modulepreload|stylesheet)[^>]+monaco/i.test(html)) {
  console.error('Monaco must not be modulepreloaded or stylesheet-preloaded in index.html');
  process.exit(1);
}
const references = [...html.matchAll(/<(?:script[^>]+src|link[^>]+href)=["']([^"']+)["'][^>]*>/gi)]
  .map((match) => match[1])
  .filter((ref) => /\.js(?:$|\?)/.test(ref));
const modulePreloads = [...html.matchAll(/<link[^>]+rel=["']modulepreload["'][^>]+href=["']([^"']+)["'][^>]*>/gi)].map((match) => match[1]);
const jsPaths = [...new Set([...references, ...modulePreloads])].map((ref) => join(dist, ref.replace(/^\//, '')));
const entry = jsPaths.find((path) => /^index-[^/]+\.js$/.test(basename(path)));
if (!entry) {
  console.error('No index-*.js entry found in dist/index.html');
  process.exit(1);
}
const total = (await Promise.all(jsPaths.map(async (path) => {
  if (!existsSync(path)) throw new Error(`Missing referenced JavaScript asset: ${path}`);
  return (await gzipAsync(readFileSync(path))).byteLength;
}))).reduce((sum, size) => sum + size, 0);
const chunks = readdirSync(join(dist, 'assets')).filter((file) => /(?:xyflow|monaco).*\.js$/i.test(file));
if (chunks.length < 2) {
  console.error('Expected independent XYFlow and Monaco chunks.');
  process.exit(1);
}
const budget = 250 * 1024;
console.log(`Initial JavaScript gzip total: ${(total / 1024).toFixed(1)} KiB`);
console.log(`Entry: ${basename(entry)}`);
console.log(`Split chunks: ${chunks.join(', ')}`);
if (total > budget) {
  console.error(`Initial JavaScript gzip total exceeds ${budget} bytes.`);
  process.exit(1);
}
