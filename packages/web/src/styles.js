// Shadow DOM styles. Theme with CSS custom properties on the host page:
// --pq-ok, --pq-warn, --pq-bad, --pq-muted, --pq-fg, --pq-bg, --pq-border, --pq-radius, --pq-font.
export const CSS = `
:host {
  --_ok: var(--pq-ok, #12683f);
  --_warn: var(--pq-warn, #8a5300);
  --_bad: var(--pq-bad, #b3261e);
  --_muted: var(--pq-muted, #59606b);
  --_fg: var(--pq-fg, #15181d);
  --_bg: var(--pq-bg, #ffffff);
  --_border: var(--pq-border, #d5d9e0);
  --_radius: var(--pq-radius, 10px);
  --_font: var(--pq-font, ui-sans-serif, system-ui, -apple-system, "Segoe UI", Roboto, sans-serif);
  --_mono: var(--pq-mono, ui-monospace, "SF Mono", Menlo, Consolas, monospace);
  --_tone: var(--_muted);
  display: inline-block;
  max-width: 100%;
  font-family: var(--_font);
  font-size: 14px;
  line-height: 1.35;
  color: var(--_fg);
  vertical-align: middle;
}
@media (prefers-color-scheme: dark) {
  :host(:not([theme="light"])) {
    --_ok: var(--pq-ok, #5fd39a);
    --_warn: var(--pq-warn, #f0c35a);
    --_bad: var(--pq-bad, #ff8f86);
    --_muted: var(--pq-muted, #a3aab5);
    --_fg: var(--pq-fg, #eef1f5);
    --_bg: var(--pq-bg, #16191e);
    --_border: var(--pq-border, #343a44);
  }
}
:host([theme="dark"]) {
  --_ok: var(--pq-ok, #5fd39a);
  --_warn: var(--pq-warn, #f0c35a);
  --_bad: var(--pq-bad, #ff8f86);
  --_muted: var(--pq-muted, #a3aab5);
  --_fg: var(--pq-fg, #eef1f5);
  --_bg: var(--pq-bg, #16191e);
  --_border: var(--pq-border, #343a44);
}
:host([hidden]) { display: none; }
:host([state="verified"]) { --_tone: var(--_ok); }
:host([state="classical"]) { --_tone: var(--_warn); }
:host([state="unpinned"]) { --_tone: var(--_warn); }
:host([state="refused"]) { --_tone: var(--_bad); }
:host([state="error"]) { --_tone: var(--_bad); }
:host([state="missing"]) { --_tone: var(--_muted); }

.badge {
  box-sizing: border-box;
  background: var(--_bg);
  border: 1px solid var(--_border);
  border-left: 4px solid var(--_tone);
  border-radius: var(--_radius);
  min-width: 15rem;
  max-width: 34rem;
  overflow: hidden;
}
:host([compact]) .badge { min-width: 0; border-radius: 999px; border-left-width: 1px; border-color: var(--_tone); }
:host([compact][open]) .badge { border-radius: var(--_radius); }

.summary {
  all: unset;
  box-sizing: border-box;
  display: flex;
  align-items: center;
  gap: .6rem;
  width: 100%;
  padding: .6rem .75rem;
  cursor: pointer;
  color: var(--_fg);
}
:host([compact]) .summary { padding: .25rem .65rem .25rem .4rem; gap: .4rem; }
.summary:focus-visible { outline: 2px solid var(--_tone); outline-offset: -3px; border-radius: calc(var(--_radius) - 2px); }
.mark { color: var(--_tone); display: inline-flex; flex: none; }
:host([compact]) .mark svg { width: 20px; height: 20px; }
.text { display: flex; flex-direction: column; min-width: 0; flex: 1; }
.title { font-weight: 650; letter-spacing: .01em; }
:host([compact]) .title { font-size: 13px; }
.sub { color: var(--_muted); font-size: 12.5px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
:host([compact]) .sub { display: none; }
.chev { color: var(--_muted); display: inline-flex; transition: transform .15s ease; }
.summary[aria-expanded="true"] .chev { transform: rotate(180deg); }

.panel { border-top: 1px solid var(--_border); padding: .65rem .75rem .75rem; }
.panel[hidden] { display: none; }
.reason { margin: 0 0 .6rem; }
dl.facts { display: grid; grid-template-columns: max-content 1fr; gap: .2rem .8rem; margin: 0 0 .7rem; font-size: 13px; }
dl.facts dt { color: var(--_muted); }
dl.facts dd { margin: 0; overflow-wrap: anywhere; }
.mono { font-family: var(--_mono); font-size: 12.5px; }

ul.checks { list-style: none; margin: 0; padding: 0; font-size: 13px; }
ul.checks li { display: grid; grid-template-columns: 16px 1fr auto; gap: .1rem .55rem; padding: .32rem 0; border-top: 1px solid var(--_border); align-items: start; }
ul.checks li:first-child { border-top: 0; }
ul.checks .rm { padding-top: 1px; display: inline-flex; }
ul.checks .lbl { font-weight: 560; }
ul.checks .st { font-size: 12px; font-weight: 650; text-transform: uppercase; letter-spacing: .04em; }
ul.checks .dt { grid-column: 2 / 4; color: var(--_muted); font-size: 12.5px; overflow-wrap: anywhere; }
li[data-status="pass"] .rm, li[data-status="pass"] .st { color: var(--_ok); }
li[data-status="fail"] .rm, li[data-status="fail"] .st { color: var(--_bad); }
li[data-status="note"] .rm, li[data-status="note"] .st { color: var(--_warn); }
li[data-status="skip"] .rm, li[data-status="skip"] .st { color: var(--_muted); }

details.json { margin-top: .7rem; font-size: 13px; }
details.json summary { cursor: pointer; color: var(--_muted); }
details.json summary:focus-visible { outline: 2px solid var(--_tone); outline-offset: 2px; border-radius: 4px; }
details.json pre { margin: .4rem 0 0; max-height: 16rem; overflow: auto; padding: .5rem; border: 1px solid var(--_border); border-radius: 6px; font-family: var(--_mono); font-size: 11.5px; white-space: pre-wrap; overflow-wrap: anywhere; }
.foot { margin-top: .6rem; font-size: 12px; color: var(--_muted); }
.recheck { all: unset; cursor: pointer; text-decoration: underline; text-underline-offset: 2px; }
.recheck:focus-visible { outline: 2px solid var(--_tone); outline-offset: 2px; border-radius: 3px; }

.sr { position: absolute; width: 1px; height: 1px; margin: -1px; padding: 0; overflow: hidden; clip: rect(0 0 0 0); white-space: nowrap; border: 0; }

.spin { transform-origin: 12px 12px; animation: pq-spin 1s linear infinite; }
@keyframes pq-spin { to { transform: rotate(360deg); } }
@media (prefers-reduced-motion: reduce) { .spin { animation: none; } .chev { transition: none; } }
@media (forced-colors: active) { .badge { border-color: CanvasText; } .mark, .rm, .st { color: CanvasText; } }
`;
