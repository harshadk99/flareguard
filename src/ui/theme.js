// FlareGuard design system — premium-dark ("Wiz / Vanta / Linear" lane).
// One shared stylesheet, inlined into every page's <head>. Deep charcoal ground
// with a faint grid, glassy cards, restrained glow on key numbers, mono for data,
// Cloudflare-orange → electric-blue accent. Single committed dark theme.
export const CSS = `
*,*::before,*::after{box-sizing:border-box;margin:0;padding:0}
:root{
  --bg:#07080b; --bg-2:#0a0c11; --panel:#0e1118; --panel-2:#12151d;
  --glass:linear-gradient(180deg,rgba(255,255,255,.045),rgba(255,255,255,.012));
  --border:rgba(255,255,255,.08); --border-2:rgba(255,255,255,.14);
  --fg:#eef1f6; --muted:#9aa4b4; --faint:#636d7e;
  --accent:#f6821f; --accent-2:#5b8cff; --accent-ink:#ffb366;
  --accent-grad:linear-gradient(135deg,#f6821f,#ff9a4d);
  --cool-grad:linear-gradient(135deg,#5b8cff,#8b5cf6);
  --crit:#b57bff; --high:#ff5f6d; --med:#ffb020; --low:#5b8cff;
  --pass:#2fd47a; --fail:#ff5f6d; --warn:#ffb020; --na:#6b7684; --error:#7c8898;
  --pass-dim:rgba(47,212,122,.12); --fail-dim:rgba(255,95,109,.12); --warn-dim:rgba(255,176,32,.12);
  --glow-accent:0 0 24px rgba(246,130,31,.25); --glow-cool:0 0 24px rgba(91,140,255,.22);
  --shadow:0 1px 0 rgba(255,255,255,.04) inset, 0 10px 34px rgba(0,0,0,.5);
  --shadow-sm:0 1px 0 rgba(255,255,255,.03) inset, 0 4px 16px rgba(0,0,0,.4);
  --mono:ui-monospace,"SF Mono","JetBrains Mono",Menlo,Consolas,monospace;
  --sans:"Inter",-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;
  --display:"Space Grotesk","Inter",system-ui,sans-serif;
  --wrap:1120px;
  color-scheme:dark;
}
html{scroll-behavior:smooth;-webkit-text-size-adjust:100%}
body{font-family:var(--sans);background:var(--bg);color:var(--fg);line-height:1.6;font-size:15px;
  min-height:100vh;overflow-x:hidden;position:relative}
/* ambient ground: top accent bloom + faint grid, both fixed and masked to fade out */
body::before{content:"";position:fixed;inset:0;z-index:-2;pointer-events:none;
  background:
    radial-gradient(1100px 520px at 72% -8%,rgba(246,130,31,.14),transparent 60%),
    radial-gradient(900px 500px at 8% 4%,rgba(91,140,255,.10),transparent 55%),
    var(--bg)}
body::after{content:"";position:fixed;inset:0;z-index:-1;pointer-events:none;opacity:.5;
  background-image:linear-gradient(rgba(255,255,255,.028) 1px,transparent 1px),
    linear-gradient(90deg,rgba(255,255,255,.028) 1px,transparent 1px);
  background-size:46px 46px;
  -webkit-mask-image:radial-gradient(1200px 700px at 50% -5%,#000,transparent 72%);
  mask-image:radial-gradient(1200px 700px at 50% -5%,#000,transparent 72%)}
h1,h2,h3,h4{font-family:var(--display);line-height:1.15;letter-spacing:-.015em;text-wrap:balance}
a{color:inherit}
.mono{font-family:var(--mono)}
.wrap{max-width:var(--wrap);margin:0 auto;padding-left:max(20px,env(safe-area-inset-left,0px));padding-right:max(20px,env(safe-area-inset-right,0px))}
::selection{background:rgba(246,130,31,.3);color:#fff}
:focus-visible{outline:2px solid var(--accent);outline-offset:2px;border-radius:6px}
button{font-family:inherit;cursor:pointer;color:inherit}
[hidden]{display:none!important}

/* ── topbar ───────────────────────────────────────────── */
.topbar{position:sticky;top:0;z-index:40;background:rgba(7,8,11,.72);backdrop-filter:blur(14px) saturate(140%);
  border-bottom:1px solid var(--border)}
.topbar .wrap{display:flex;align-items:center;gap:1rem;padding-block:.85rem}
.brand{display:flex;align-items:center;gap:.6rem;font-family:var(--display);font-weight:700;font-size:1.06rem;text-decoration:none;letter-spacing:-.01em}
.brand .mark{width:26px;height:26px;border-radius:8px;background:var(--accent-grad);display:grid;place-items:center;
  color:#1a0e00;font-size:.9rem;box-shadow:var(--glow-accent)}
.brand .sub{color:var(--faint);font-weight:500;font-size:.72rem;font-family:var(--sans);letter-spacing:0}
.nav-links{margin-left:auto;display:flex;gap:1.4rem;align-items:center}
.nav-links a{color:var(--muted);text-decoration:none;font-size:.86rem;font-weight:500;transition:color .15s}
.nav-links a:hover{color:var(--fg)}
.pill-status{display:inline-flex;align-items:center;gap:.4rem;font-size:.72rem;color:var(--muted);
  border:1px solid var(--border);border-radius:999px;padding:.28rem .7rem;background:rgba(255,255,255,.02)}
.pill-status .dot{width:7px;height:7px;border-radius:50%;background:var(--pass);box-shadow:0 0 8px var(--pass)}

/* ── buttons ──────────────────────────────────────────── */
.btn{display:inline-flex;align-items:center;gap:.45rem;border:1px solid var(--border-2);background:rgba(255,255,255,.04);
  color:var(--fg);border-radius:10px;padding:.6rem 1.1rem;font-size:.9rem;font-weight:600;text-decoration:none;
  transition:border-color .15s,background .15s,transform .05s}
.btn:hover{border-color:var(--accent);background:rgba(246,130,31,.08)}
.btn:active{transform:translateY(1px)}
.btn:disabled{opacity:.45;cursor:not-allowed}
.btn-primary{border:1px solid transparent;background:var(--accent-grad);color:#1a0e00;box-shadow:var(--glow-accent)}
.btn-primary:hover{filter:brightness(1.07);background:var(--accent-grad)}
.btn-sm{padding:.4rem .7rem;font-size:.78rem;border-radius:8px}
.btn-ghost{background:transparent;border-color:var(--border)}
.icon-btn{width:34px;height:34px;display:grid;place-items:center;border:1px solid var(--border);border-radius:9px;
  background:rgba(255,255,255,.02);color:var(--muted)}
.icon-btn:hover{color:var(--fg);border-color:var(--accent)}

/* ── cards / glass ────────────────────────────────────── */
.card{background:var(--glass);border:1px solid var(--border);border-radius:16px;box-shadow:var(--shadow);
  backdrop-filter:blur(10px);padding:1.5rem}
.card-sm{border-radius:13px;padding:1.1rem}
.card-title{font-size:.7rem;color:var(--faint);font-weight:700;text-transform:uppercase;letter-spacing:.14em;margin-bottom:1rem}
.eyebrow{display:inline-flex;align-items:center;gap:.5rem;font-size:.72rem;font-weight:700;letter-spacing:.14em;
  text-transform:uppercase;color:var(--accent-ink);border:1px solid var(--border-2);border-radius:999px;
  padding:.32rem .8rem;background:rgba(246,130,31,.06)}

/* ── hero ─────────────────────────────────────────────── */
.hero{position:relative}
.hero .wrap{padding-block:5rem 3.5rem;max-width:960px}
.hero h1{font-size:clamp(2.2rem,5.2vw,3.7rem);font-weight:700;margin:1.3rem 0 1rem}
.hero .grad-text{background:linear-gradient(120deg,#fff 20%,#ffb366 60%,#5b8cff);-webkit-background-clip:text;background-clip:text;color:transparent}
.hero p.lede{font-size:1.12rem;color:var(--muted);max-width:60ch;margin:0 0 1.6rem}
.hero .note{font-size:.88rem;color:var(--muted);border-left:2px solid var(--accent);padding:.1rem 0 .1rem .75rem;margin:1.4rem 0 0;max-width:56ch}
.hero .note b{color:var(--fg)}
.cta-row{display:flex;flex-wrap:wrap;gap:.75rem;align-items:center;margin-top:.4rem}
.cmd{display:flex;align-items:center;gap:.8rem;min-width:0;max-width:100%;
  font-family:var(--mono);font-size:.84rem;background:#05060a;border:1px solid var(--border);border-radius:11px;
  padding:.72rem .9rem;box-shadow:var(--shadow-sm)}
.cmd .dollar{color:var(--accent);font-weight:700}
.cmd code{white-space:nowrap;overflow:hidden;text-overflow:ellipsis;color:#cfd7e3}
.cmd .copy{margin-left:auto;flex-shrink:0;border:1px solid var(--border);background:rgba(255,255,255,.04);color:var(--muted);
  border-radius:7px;padding:.28rem .55rem;font-size:.7rem;font-weight:600;font-family:var(--sans)}
.cmd .copy:hover{color:var(--fg);border-color:var(--accent)}
.trust{display:flex;flex-wrap:wrap;gap:0;margin-top:2.4rem;border:1px solid var(--border);border-radius:14px;
  overflow:hidden;background:rgba(255,255,255,.015)}
.trust .t{flex:1;min-width:120px;padding:1.1rem 1rem;text-align:center;border-right:1px solid var(--border)}
.trust .t:last-child{border-right:none}
.trust .t .n{font-family:var(--display);font-size:1.6rem;font-weight:700;background:var(--accent-grad);
  -webkit-background-clip:text;background-clip:text;color:transparent}
.trust .t .l{font-size:.68rem;color:var(--muted);text-transform:uppercase;letter-spacing:.07em;margin-top:.2rem}

/* ── sections ─────────────────────────────────────────── */
section{max-width:var(--wrap);margin:0 auto;padding-block:3.5rem}
.section-label{font-size:.72rem;font-weight:700;text-transform:uppercase;letter-spacing:.16em;color:var(--accent-ink);margin-bottom:.8rem}
.section-title{font-size:clamp(1.5rem,3vw,2.1rem);font-weight:700;margin-bottom:.8rem}
.section-sub{color:var(--muted);font-size:1rem;max-width:62ch}
.divider{border:none;border-top:1px solid var(--border);max-width:var(--wrap);margin:0 auto}

/* ── summary header (score + tiles) ───────────────────── */
.summary{display:grid;grid-template-columns:minmax(260px,320px) 1fr;gap:1.1rem;align-items:stretch}
@media(max-width:720px){.summary{grid-template-columns:1fr}}
.score-card{display:flex;gap:1.1rem;align-items:center}
.ring{--v:0;--c:var(--accent);width:104px;height:104px;flex-shrink:0;border-radius:50%;position:relative;
  background:conic-gradient(var(--c) calc(var(--v)*1%),rgba(255,255,255,.07) 0);
  display:grid;place-items:center;filter:drop-shadow(0 0 16px color-mix(in srgb,var(--c) 45%,transparent))}
.ring::after{content:"";position:absolute;inset:8px;border-radius:50%;background:var(--panel);border:1px solid var(--border)}
.ring .v{position:relative;font-family:var(--display);font-weight:700;font-size:1.7rem;font-variant-numeric:tabular-nums}
.ring .lab{position:relative;font-size:.56rem;color:var(--faint);letter-spacing:.14em;margin-top:-2px}
.score-meta h2{font-size:1.05rem;font-weight:700}
.score-meta .assessed{font-size:.76rem;color:var(--muted);margin-top:.4rem;line-height:1.5}
.score-meta .assessed b{color:var(--fg)}
.tiles{display:grid;grid-template-columns:repeat(3,1fr);gap:.6rem}
@media(max-width:460px){.tiles{grid-template-columns:repeat(2,1fr)}}
.tile{background:rgba(255,255,255,.025);border:1px solid var(--border);border-radius:12px;padding:.7rem .8rem;position:relative;overflow:hidden}
.tile .n{font-family:var(--display);font-weight:700;font-size:1.55rem;font-variant-numeric:tabular-nums;line-height:1}
.tile .l{font-size:.64rem;color:var(--muted);text-transform:uppercase;letter-spacing:.06em;margin-top:.35rem}
.tile .edge{position:absolute;left:0;top:0;bottom:0;width:3px;background:var(--border-2)}
.tile.t-crit .n{color:var(--crit);text-shadow:0 0 18px rgba(181,123,255,.5)}.tile.t-crit .edge{background:var(--crit)}
.tile.t-fail .n{color:var(--fail);text-shadow:0 0 18px rgba(255,95,109,.5)}.tile.t-fail .edge{background:var(--fail)}
.tile.t-warn .n{color:var(--warn);text-shadow:0 0 18px rgba(255,176,32,.45)}.tile.t-warn .edge{background:var(--warn)}
.tile.t-pass .n{color:var(--pass);text-shadow:0 0 18px rgba(47,212,122,.45)}.tile.t-pass .edge{background:var(--pass)}
.tile.t-na .n{color:var(--na)}.tile.t-na .edge{background:var(--na)}

/* ── toolbar / filters ────────────────────────────────── */
.toolbar{display:flex;gap:.5rem;align-items:center;flex-wrap:wrap;margin:1.4rem 0 1rem}
.chips{display:flex;gap:.4rem;flex-wrap:wrap}
.chip{border:1px solid var(--border);background:rgba(255,255,255,.03);color:var(--muted);border-radius:999px;
  padding:.34rem .8rem;font-size:.78rem;font-weight:600;display:inline-flex;gap:.4rem;align-items:center;transition:all .15s}
.chip:hover{border-color:var(--border-2);color:var(--fg)}
.chip .ct{font-variant-numeric:tabular-nums;opacity:.7}
.chip[aria-pressed="true"]{background:rgba(255,255,255,.1);color:var(--fg);border-color:var(--border-2)}
.chip.c-fail[aria-pressed="true"]{background:var(--fail-dim);border-color:var(--fail);color:#ffb3b8}
.chip.c-warn[aria-pressed="true"]{background:var(--warn-dim);border-color:var(--warn);color:#ffd98a}
.chip.c-pass[aria-pressed="true"]{background:var(--pass-dim);border-color:var(--pass);color:#8ff0bd}
.toolbar .spacer{margin-left:auto}
.toolbar .exports{display:flex;gap:.4rem}

/* ── findings ─────────────────────────────────────────── */
.catgroup{margin-top:1.3rem}
.catgroup:first-child{margin-top:0}
.cathead{display:flex;align-items:center;gap:.7rem;margin:0 0 .65rem;padding-bottom:.45rem;border-bottom:1px solid var(--border)}
.cathead h4{font-size:.82rem;letter-spacing:.02em;color:var(--fg)}
.cathead .mini{margin-left:auto;font-size:.72rem;display:flex;gap:.7rem;font-variant-numeric:tabular-nums}
.cathead .mini i{font-style:normal;color:var(--faint)}
.cathead .mini .mf{color:var(--fail)}.cathead .mini .mw{color:var(--warn)}.cathead .mini .mp{color:var(--pass)}
.finding{background:rgba(255,255,255,.022);border:1px solid var(--border);border-left:3px solid var(--border-2);
  border-radius:0 13px 13px 0;margin-bottom:.6rem;overflow:hidden;transition:background .15s,box-shadow .15s}
.finding:hover{background:rgba(255,255,255,.04);box-shadow:var(--shadow-sm)}
.finding.st-FAIL{border-left-color:var(--fail)}.finding.st-WARNING{border-left-color:var(--warn)}
.finding.st-PASS{border-left-color:var(--pass)}.finding.st-NA{border-left-color:var(--na)}
.finding.st-ERROR{border-left-color:var(--error)}
.finding-main{display:flex;gap:.85rem;align-items:flex-start;padding:.85rem 1rem;width:100%;text-align:left;background:none;border:0}
.finding-main[role=button]{cursor:pointer}
.badges{display:flex;flex-direction:column;gap:.3rem;width:62px;flex-shrink:0}
.badge{font-size:.6rem;font-weight:700;letter-spacing:.04em;text-transform:uppercase;text-align:center;border-radius:6px;padding:.2rem .3rem}
.badge-status{background:transparent;border:1px solid currentColor}
.badge-status.PASS{color:var(--pass)}.badge-status.FAIL{color:var(--fail)}.badge-status.WARNING{color:var(--warn)}
.badge-status.NA{color:var(--na)}.badge-status.ERROR{color:var(--error)}
.badge-sev{color:#0a0a0a}
.badge-sev.CRITICAL{background:var(--crit)}.badge-sev.HIGH{background:var(--high)}
.badge-sev.MEDIUM{background:var(--med)}.badge-sev.LOW{background:var(--low);color:#fff}
.fbody{flex:1;min-width:0}
.ftitle{font-size:.9rem;font-weight:650;line-height:1.3;color:var(--fg)}
.fid{font-family:var(--mono);font-size:.72rem;color:var(--faint);margin-left:.25rem;font-weight:500}
.fmsg{font-size:.79rem;color:var(--muted);margin-top:.22rem}
.ctrls{display:flex;gap:.3rem;flex-wrap:wrap;margin-top:.55rem}
.ctrl{font-family:var(--mono);font-size:.67rem;padding:.14rem .45rem;border-radius:6px;background:rgba(255,255,255,.04);
  border:1px solid var(--border);color:var(--muted);white-space:nowrap}
.ctrl.nist{border-color:rgba(246,130,31,.4);color:var(--accent-ink)}
.ctrl.cis{border-color:rgba(91,140,255,.4);color:#9db8ff}
.ctrl.ai{border-color:rgba(181,123,255,.4);color:#cdb0ff}
.caret{margin-left:auto;color:var(--faint);font-size:.7rem;flex-shrink:0;padding-top:.2rem;transition:transform .2s}
.finding.open .caret{transform:rotate(180deg)}
.fdetail{padding:0 1rem .95rem calc(62px + 1.85rem);font-size:.82rem}
.finding:not(.open) .fdetail{display:none}
.remediation{font-size:.8rem;color:#ffd0c4;background:var(--fail-dim);padding:.55rem .75rem;border-radius:9px;margin:.7rem 0;border-left:3px solid var(--fail)}
.fixin{font-size:.78rem;color:var(--muted);margin:.4rem 0 .6rem}
.fixin b{color:var(--accent-ink);font-weight:600}
.ctrl-grid{display:grid;grid-template-columns:1fr 1fr;gap:.55rem;margin-top:.5rem}
@media(max-width:560px){.ctrl-grid{grid-template-columns:1fr}}
.ctrl-card{background:rgba(255,255,255,.025);border:1px solid var(--border);border-left:3px solid var(--border-2);border-radius:9px;padding:.7rem}
.ctrl-card.nist{border-left-color:var(--accent)}.ctrl-card.cis{border-left-color:var(--accent-2)}
.ctrl-card.ai{border-left-color:#8b5cf6}.ctrl-card.owasp{border-left-color:#06b6d4}
.ctrl-card .cid{font-family:var(--mono);font-size:.7rem;font-weight:700;color:var(--muted);margin-bottom:.25rem}
.ctrl-card.nist .cid{color:var(--accent-ink)}.ctrl-card.cis .cid{color:#9db8ff}
.ctrl-card .ct{font-size:.8rem;font-weight:650;margin-bottom:.2rem;color:var(--fg)}
.ctrl-card .cf{font-size:.7rem;color:var(--muted);margin-bottom:.4rem}
.ctrl-card .igs{display:flex;gap:.25rem;flex-wrap:wrap;margin-bottom:.4rem}
.ctrl-card .ig{font-size:.6rem;font-weight:700;padding:.1rem .35rem;border-radius:5px;background:rgba(91,140,255,.16);color:#9db8ff}
.ctrl-card a{font-size:.72rem;color:var(--accent-ink);text-decoration:none;font-weight:600}
.ctrl-card a:hover{text-decoration:underline}

/* ── forms / tabs / misc (dashboard) ──────────────────── */
.tabs{display:flex;gap:.2rem;border-bottom:1px solid var(--border);margin-bottom:1.5rem;flex-wrap:wrap}
.tab{font-family:var(--display);padding:.6rem 1.1rem;font-size:.88rem;font-weight:600;color:var(--muted);
  background:none;border:0;border-bottom:2px solid transparent;margin-bottom:-1px}
.tab.active{color:var(--fg);border-bottom-color:var(--accent)}
.tab-panel{display:none}.tab-panel.active{display:block}
.grid-2{display:grid;grid-template-columns:1fr 1fr;gap:1.25rem}
@media(max-width:760px){.grid-2{grid-template-columns:1fr}}
label{display:block;font-size:.84rem;font-weight:600;margin-bottom:.35rem;color:var(--fg)}
.form-group{margin-bottom:1rem}
input[type=text],input[type=password]{width:100%;padding:.62rem .8rem;border:1px solid var(--border-2);border-radius:9px;
  font-size:.9rem;background:#05060a;color:var(--fg);font-family:inherit;outline:none;transition:border-color .15s}
input::placeholder{color:var(--faint)}
input:focus{border-color:var(--accent);box-shadow:0 0 0 3px rgba(246,130,31,.12)}
.hint{font-size:.72rem;color:var(--muted);margin-top:.3rem;line-height:1.5}
.intro{font-size:.85rem;color:var(--muted);margin-bottom:1rem;line-height:1.55}
.divider-or{display:flex;align-items:center;gap:.6rem;margin:.9rem 0 .2rem;color:var(--faint);font-size:.66rem;letter-spacing:.1em}
.divider-or span{flex:1;height:1px;background:var(--border)}
.btn-row{display:flex;gap:.7rem;margin-top:1.2rem;flex-wrap:wrap}
.empty{text-align:center;color:var(--muted);padding:2.5rem 1.2rem;display:flex;flex-direction:column;align-items:center;gap:.5rem}
.empty .ico{width:52px;height:52px;border-radius:14px;background:var(--glass);border:1px solid var(--border);display:grid;place-items:center;font-size:1.4rem;box-shadow:var(--shadow-sm)}
.empty .t{font-family:var(--display);font-weight:700;color:var(--fg);font-size:.98rem}
.empty .s{font-size:.8rem;max-width:36ch}
.alert{padding:.75rem 1rem;border-radius:10px;margin-bottom:1rem;font-size:.85rem;border:1px solid var(--border)}
.alert-success{background:var(--pass-dim);border-color:rgba(47,212,122,.4);color:#9af0c2}
.alert-error{background:var(--fail-dim);border-color:rgba(255,95,109,.4);color:#ffb3b8}
.alert-info{background:rgba(91,140,255,.1);border-color:rgba(91,140,255,.4);color:#aec6ff}
.spinner{display:none;margin:2rem auto;width:34px;height:34px;border:3px solid var(--border);border-top-color:var(--accent);border-radius:50%;animation:spin .7s linear infinite}
@keyframes spin{to{transform:rotate(360deg)}}
@media(prefers-reduced-motion:reduce){*{animation-duration:.001ms!important;scroll-behavior:auto!important}}
table{width:100%;border-collapse:collapse;font-size:.85rem}
th{text-align:left;padding:.55rem .75rem;background:rgba(255,255,255,.03);font-size:.66rem;text-transform:uppercase;letter-spacing:.06em;color:var(--muted)}
td{padding:.55rem .75rem;border-bottom:1px solid var(--border)}
tr:hover td{background:rgba(255,255,255,.02)}
.score-pill{display:inline-block;padding:.16rem .6rem;border-radius:999px;font-weight:700;font-size:.8rem;color:#0a0a0a;font-variant-numeric:tabular-nums}
.c-pass{color:var(--pass)}.c-fail{color:var(--fail)}.c-warn{color:var(--warn)}.c-na{color:var(--na)}
.drift-row{display:flex;align-items:center;gap:.75rem;padding:.6rem .75rem;background:rgba(255,255,255,.025);border-radius:9px;margin-bottom:.5rem;font-size:.85rem}

/* ── landing extras ───────────────────────────────────── */
.gap-grid{display:grid;grid-template-columns:1fr 1fr;gap:1rem;margin-top:2rem}
@media(max-width:640px){.gap-grid{grid-template-columns:1fr}}
.gap-card .tool{font-size:.8rem;font-weight:700;color:var(--muted);margin-bottom:.35rem}
.gap-card .cov{font-size:.9rem;color:var(--fg);margin-bottom:.6rem}
.gap-card .blind{font-size:.8rem;color:#ffb3b8;background:var(--fail-dim);padding:.3rem .6rem;border-radius:7px;display:inline-block}
.gap-card.hl{border-color:rgba(246,130,31,.5);box-shadow:var(--glow-accent)}
.gap-card.hl .tool{color:var(--accent-ink)}
.gap-card.hl .blind{color:#8ff0bd;background:var(--pass-dim)}
.checks-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(270px,1fr));gap:1rem;margin-top:2rem}
.check-cat h4{font-size:.85rem;font-weight:700;margin-bottom:.75rem;display:flex;align-items:center;gap:.5rem}
.cat-count{font-family:var(--mono);background:rgba(246,130,31,.14);color:var(--accent-ink);font-size:.66rem;font-weight:700;padding:.1rem .45rem;border-radius:999px;border:1px solid rgba(246,130,31,.3)}
.check-list{list-style:none;display:flex;flex-direction:column;gap:.45rem}
.check-list li{font-size:.78rem;color:var(--muted);display:flex;align-items:flex-start;gap:.5rem}
.sev{font-size:.58rem;font-weight:700;padding:.12rem .38rem;border-radius:5px;flex-shrink:0;margin-top:.1rem;font-family:var(--mono)}
.sev-CRITICAL{background:rgba(181,123,255,.18);color:#cdb0ff}
.sev-HIGH{background:rgba(255,95,109,.16);color:#ffb3b8}
.sev-MEDIUM{background:rgba(255,176,32,.16);color:#ffd98a}
.sev-LOW{background:rgba(91,140,255,.16);color:#9db8ff}
.pillars{display:grid;grid-template-columns:repeat(3,1fr);gap:1.1rem;margin-top:2rem}
@media(max-width:760px){.pillars{grid-template-columns:1fr}}
.pillar .pi{font-size:1.5rem;margin-bottom:.75rem}
.pillar h3{font-size:.98rem;font-weight:700;margin-bottom:.5rem}
.pillar p{font-size:.82rem;color:var(--muted)}
.pillar .run-cmd{display:block;background:#05060a;border:1px solid var(--border);border-radius:8px;padding:.5rem .6rem;margin-top:.8rem;font-family:var(--mono);font-size:.72rem;color:var(--accent-ink);overflow-x:auto;white-space:nowrap}
.pillar .run-link{display:inline-block;margin-top:.9rem;font-size:.82rem;font-weight:700;color:var(--accent-ink);text-decoration:none}
.pillar .run-link:hover{text-decoration:underline}
.run-badge{display:inline-block;font-family:var(--mono);font-size:.6rem;font-weight:700;letter-spacing:.06em;text-transform:uppercase;padding:.16rem .5rem;border-radius:999px;margin-bottom:.7rem;border:1px solid rgba(246,130,31,.35);color:var(--accent-ink);background:rgba(246,130,31,.08)}
.run-badge.muted{border-color:var(--border);color:var(--muted);background:transparent}
footer{border-top:1px solid var(--border);padding:2.5rem 1.5rem;text-align:center;color:var(--muted);font-size:.8rem;margin-top:3rem}
footer a{color:var(--accent-ink);text-decoration:none}
.cta-band{text-align:center;padding-block:4.5rem;background:radial-gradient(700px 300px at 50% 120%,rgba(246,130,31,.1),transparent)}
.cta-band h2{font-size:clamp(1.6rem,3vw,2.2rem);margin-bottom:1rem}
.cta-band p{color:var(--muted);margin-bottom:1.8rem;max-width:52ch;margin-inline:auto}
`;
