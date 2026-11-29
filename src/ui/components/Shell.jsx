// Server-rendered document shell, top bar, and footer. The theme CSS is inlined
// once per page; the self-hosted fonts load from /fonts (served as static assets).
import { CSS } from '../theme.js';

export function Document({ title, desc, children }) {
  return (
    <html lang="en">
      <head>
        <meta charset="UTF-8" />
        <meta name="viewport" content="width=device-width, initial-scale=1.0, viewport-fit=cover" />
        <title>{title}</title>
        {desc ? <meta name="description" content={desc} /> : null}
        <link rel="preload" href="/fonts/inter-400.woff2" as="font" type="font/woff2" crossorigin="anonymous" />
        <link rel="preload" href="/fonts/space-grotesk-700.woff2" as="font" type="font/woff2" crossorigin="anonymous" />
        <link rel="stylesheet" href="/fonts/fonts.css" />
        <style dangerouslySetInnerHTML={{ __html: CSS }} />
      </head>
      <body>{children}</body>
    </html>
  );
}

function Mark() {
  return <span class="mark" aria-hidden="true">◈</span>;
}

export function TopBar({ variant }) {
  if (variant === 'app') {
    return (
      <nav class="topbar">
        <div class="wrap">
          <a class="brand" href="/">
            <Mark />
            FlareGuard
            <span class="sub">configuration auditor</span>
          </a>
          <div class="nav-links">
            <span class="pill-status"><span class="dot" />stateless · nothing stored</span>
            <a href="/">← Overview</a>
          </div>
        </div>
      </nav>
    );
  }
  return (
    <nav class="topbar">
      <div class="wrap">
        <a class="brand" href="/">
          <Mark />
          FlareGuard
        </a>
        <div class="nav-links">
          <a href="#checks">Checks</a>
          <a href="#how">How it works</a>
          <a href="https://github.com/harshadk99/flareguard" target="_blank" rel="noopener">GitHub</a>
          <a class="btn btn-primary btn-sm" href="/audit">Audit your zone →</a>
        </div>
      </div>
    </nav>
  );
}

export function Footer() {
  return (
    <footer>
      FlareGuard is an independent open-source project · Not affiliated with Cloudflare, Inc.
      <br />
      <a href="https://github.com/harshadk99/flareguard" target="_blank" rel="noopener">GitHub</a> ·{' '}
      <a href="/audit">Launch audit tool</a> ·{' '}
      Built by <a href="https://harshadsadashivkadam.com" target="_blank" rel="noopener">Harshad Sadashiv Kadam</a>
    </footer>
  );
}
