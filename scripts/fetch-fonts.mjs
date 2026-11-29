// Self-host webfonts so they load under the Worker's strict `'self'` CSP and leak
// nothing to Google at request time. Run once (committed output):  node scripts/fetch-fonts.mjs
// Downloads the `latin` woff2 for the weights the UI uses and emits public/fonts/fonts.css.
import { mkdir, writeFile } from 'node:fs/promises';

const OUT = new URL('../public/fonts/', import.meta.url);
const FAMILIES =
  'family=Inter:wght@400;500;600;700&family=Space+Grotesk:wght@500;600;700';
const CSS_URL = `https://fonts.googleapis.com/css2?${FAMILIES}&display=swap`;
// A modern-browser UA makes Google return woff2 (not ttf).
const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36';

const css = await fetch(CSS_URL, { headers: { 'User-Agent': UA } }).then((r) => r.text());

await mkdir(OUT, { recursive: true });

// Google emits one @font-face per family+weight+subset, each prefixed by a
// `/* <subset> */` comment. Keep only `latin` to stay small.
const blocks = css.split('/*').slice(1);
const faceRe =
  /font-family:\s*'([^']+)'[\s\S]*?font-weight:\s*(\d+)[\s\S]*?src:\s*url\((https:\/\/[^)]+\.woff2)\)/;

const out = [];
const seen = new Set();
for (const raw of blocks) {
  const subset = raw.slice(0, raw.indexOf('*/')).trim();
  if (subset !== 'latin') continue;
  const m = raw.match(faceRe);
  if (!m) continue;
  const [, family, weight, url] = m;
  const slug = family.toLowerCase().replace(/\s+/g, '-');
  const file = `${slug}-${weight}.woff2`;
  if (seen.has(file)) continue;
  seen.add(file);
  const buf = Buffer.from(await fetch(url, { headers: { 'User-Agent': UA } }).then((r) => r.arrayBuffer()));
  await writeFile(new URL(file, OUT), buf);
  out.push(
    `@font-face{font-family:'${family}';font-style:normal;font-weight:${weight};font-display:swap;src:url(/fonts/${file}) format('woff2')}`
  );
  console.log(`  ${file}  ${(buf.length / 1024).toFixed(1)} KiB`);
}

if (!out.length) throw new Error('No latin woff2 faces parsed — Google CSS format may have changed.');
await writeFile(new URL('fonts.css', OUT), out.join('\n') + '\n');
console.log(`Wrote ${out.length} faces → public/fonts/fonts.css`);
