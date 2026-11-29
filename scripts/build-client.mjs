// Bundle the client island (hono/jsx/dom) to public/app.js, served as a static
// asset under the strict `script-src 'self'` CSP. The server build (wrangler)
// compiles the same components with hono/jsx via tsconfig.
import { build } from 'esbuild';

await build({
  entryPoints: ['src/client/app.jsx'],
  outfile: 'public/app.js',
  bundle: true,
  format: 'esm',
  platform: 'browser',
  target: 'es2022',
  minify: true,
  jsx: 'automatic',
  jsxImportSource: 'hono/jsx/dom',
  legalComments: 'none',
});

console.log('Built public/app.js');
