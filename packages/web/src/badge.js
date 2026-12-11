// <pq-agent-badge>: a vanilla custom element (shadow DOM, no framework).
//
//   <pq-agent-badge src="https://peer.example/.well-known/pq-agent-card.json"></pq-agent-badge>
//   <pq-agent-badge origin="https://peer.example" network="courier_network"
//                   require="pq-hybrid" kids="kid1 kid2" checker="https://checker.example/check" compact>
//
// Attributes: src | card (card URL), origin, network, require, kids, checker, transport ("require-pq"),
//   on-missing ("warn"), tofu (pin the first key seen in localStorage, ratchet on rotation),
//   compact, open, theme ("light" | "dark"), label (accessible name prefix).
// Reflected: state (loading | verified | unpinned | classical | refused | missing | error), level, decision.
// Without kids or tofu a valid card gives state "unpinned" (decision "warn"), never "verified".
// Events: pq-verdict (detail: PeerVerdict), pq-error (detail: PeerVerdict, when the card could not be fetched).
// API: el.verify() -> Promise<PeerVerdict>, el.verdict, el.card.
//
// Card content is untrusted: it only ever reaches the DOM through textContent.

import { verifyPeer, shortKid } from './verify.js';
import { createLocalPinStore, createMemoryPinStore } from './pins.js';
import { buildRows, stateFor, STATE_TEXT } from './rows.js';
import { MARKS, ROW_MARKS, CHEVRON } from './marks.js';
import { CSS } from './styles.js';

let sharedPinStore;
function badgePinStore() {
  if (!sharedPinStore) sharedPinStore = createLocalPinStore() || createMemoryPinStore();
  return sharedPinStore;
}

const HTMLElementBase = typeof HTMLElement === 'undefined' ? class {} : HTMLElement;
let uid = 0;

const TEMPLATE = `
<div class="badge" part="badge">
  <button class="summary" part="summary" type="button" aria-expanded="false">
    <span class="mark" part="mark"></span>
    <span class="text"><span class="title" part="title"></span><span class="sub" part="subtitle"></span></span>
    <span class="chev">${CHEVRON}</span>
  </button>
  <div class="sr" role="status" aria-live="polite" aria-atomic="true"></div>
  <div class="panel" part="panel" hidden>
    <p class="reason"></p>
    <dl class="facts"></dl>
    <ul class="checks" aria-label="Verification checks"></ul>
    <details class="json"><summary>View card JSON</summary><pre class="mono" tabindex="0"></pre></details>
    <div class="foot"><span class="when"></span> <button class="recheck" type="button">Check again</button></div>
  </div>
</div>`;

export class PQAgentBadge extends HTMLElementBase {
  static get observedAttributes() {
    return ['src', 'card', 'origin', 'network', 'require', 'kids', 'tofu', 'checker', 'transport', 'on-missing', 'open', 'compact', 'label'];
  }

  constructor() {
    super();
    this._verdict = null;
    this._run = 0;
    this._abort = null;
    this._queued = false;
    const root = this.attachShadow({ mode: 'open' });
    const style = document.createElement('style');
    style.textContent = CSS;
    root.append(style);
    const wrap = document.createElement('div');
    wrap.innerHTML = TEMPLATE; // static markup only
    root.append(...wrap.childNodes);
    const id = `pq-panel-${++uid}`;
    this._el = {
      summary: root.querySelector('.summary'),
      mark: root.querySelector('.mark'),
      title: root.querySelector('.title'),
      sub: root.querySelector('.sub'),
      live: root.querySelector('[role="status"]'),
      panel: root.querySelector('.panel'),
      reason: root.querySelector('.reason'),
      facts: root.querySelector('.facts'),
      checks: root.querySelector('.checks'),
      json: root.querySelector('details.json'),
      pre: root.querySelector('pre'),
      when: root.querySelector('.when'),
      recheck: root.querySelector('.recheck'),
    };
    this._el.panel.id = id;
    this._el.summary.setAttribute('aria-controls', id);
    this._el.summary.addEventListener('click', () => this.toggle());
    this._el.recheck.addEventListener('click', () => { this.verify(); });
    root.addEventListener('keydown', (e) => {
      if (e.key === 'Escape' && this.hasAttribute('open')) {
        e.stopPropagation();
        this.toggle(false);
        this._el.summary.focus();
      }
    });
  }

  connectedCallback() {
    this._paint();
    this._schedule();
  }

  disconnectedCallback() {
    this._abort?.abort();
  }

  attributeChangedCallback(name, oldV, newV) {
    if (oldV === newV) return;
    if (name === 'open') { this._syncOpen(); this._paintLabel(); return; }
    if (name === 'compact' || name === 'label') { this._paint(); return; }
    if (this.isConnected) this._schedule();
  }

  /** Last verdict (or null while loading). */
  get verdict() { return this._verdict; }
  /** Last fetched card (untrusted until verdict.decision is "allow"). */
  get card() { return this._verdict?.card ?? null; }

  toggle(force) {
    const open = typeof force === 'boolean' ? force : !this.hasAttribute('open');
    this.toggleAttribute('open', open);
  }

  _syncOpen() {
    const open = this.hasAttribute('open');
    this._el.summary.setAttribute('aria-expanded', String(open));
    this._el.panel.hidden = !open;
  }

  _paintLabel() {
    // aria-expanded already announces open/closed, so the label stays stable.
    if (this._label) this._el.summary.setAttribute('aria-label', this._label);
  }

  _schedule() {
    if (this._queued) return;
    this._queued = true;
    queueMicrotask(() => { this._queued = false; this.verify(); });
  }

  _options() {
    const card = this.getAttribute('src') || this.getAttribute('card') || undefined;
    const origin = this.getAttribute('origin') || undefined;
    return {
      cardUrl: card,
      origin,
      networks: this.getAttribute('network') || undefined,
      kids: this.getAttribute('kids') || undefined,
      pinStore: this.hasAttribute('tofu') ? badgePinStore() : undefined,
      checker: this.getAttribute('checker') || undefined,
      policy: {
        require: this.getAttribute('require') || 'pq-hybrid',
        on_missing_card: this.getAttribute('on-missing') || 'refuse',
        transport: this.getAttribute('transport') || 'report',
      },
    };
  }

  /** Re-run verification. Resolves with the PeerVerdict. */
  async verify() {
    const run = ++this._run;
    this._abort?.abort();
    const ctl = new AbortController();
    this._abort = ctl;
    this._verdict = null;
    this._paint();
    const opts = this._options();
    const verdict = await verifyPeer({ ...opts, signal: ctl.signal });
    if (run !== this._run) return verdict; // superseded by a newer run
    this._verdict = verdict;
    this._paint();
    const init = { detail: verdict, bubbles: true, composed: true };
    this.dispatchEvent(new CustomEvent('pq-verdict', init));
    if (verdict.level === 'unreachable') this.dispatchEvent(new CustomEvent('pq-error', init));
    return verdict;
  }

  _paint() {
    const v = this._verdict;
    const state = stateFor(v);
    this.setAttribute('state', state);
    if (v) {
      this.setAttribute('level', v.level);
      this.setAttribute('decision', v.decision);
    } else {
      this.removeAttribute('level');
      this.removeAttribute('decision');
    }
    const el = this._el;
    const text = STATE_TEXT[state];
    let title = this.hasAttribute('compact') ? text.short : text.title;
    if (state === 'refused' && v?.level === 'classical-only') title = this.hasAttribute('compact') ? 'Classical only' : 'Refused: classical signature only';
    else if (state === 'refused' && v?.level === 'invalid') title = this.hasAttribute('compact') ? 'Not trusted' : 'Not trusted: verification failed';
    if (state === 'missing' && v?.decision === 'warn') title = this.hasAttribute('compact') ? 'No card' : 'No PQ agent card (allowed)';

    el.mark.innerHTML = MARKS[state] || MARKS.loading; // static SVG from marks.js
    el.title.textContent = title;

    const host = v?.host || hostFrom(this._options());
    const name = v?.name;
    el.sub.textContent = name && host ? `${name} on ${host}` : (name || host || '');
    this._label = `${this.getAttribute('label') || 'Agent trust'}: ${title}${name ? `, ${name}` : ''}${host ? `, ${host}` : ''}`;
    this._paintLabel();
    el.summary.setAttribute('aria-busy', String(!v));

    // Live region: one sentence per completed check.
    el.live.textContent = v ? `${title}. ${v.reason}` : `Checking ${host || 'agent'}.`;

    el.reason.textContent = v ? v.reason : 'Fetching and verifying the agent card in your browser.';

    el.facts.replaceChildren();
    const fact = (k, val, mono) => {
      if (!val) return;
      const dt = document.createElement('dt'); dt.textContent = k;
      const dd = document.createElement('dd'); dd.textContent = val;
      if (mono) dd.className = 'mono';
      el.facts.append(dt, dd);
    };
    if (v) {
      fact('Agent', name);
      fact('Host', host);
      fact('Key id', v.kid ? shortKid(v.kid) : '', true);
      fact('Expires', fmtDate(v.expires));
      if (v.readiness?.tls) {
        const t = v.readiness.tls;
        fact('TLS', `${t.version || ''}${t.negotiatedGroup ? `, ${t.negotiatedGroup}` : ''}${Number.isFinite(v.readiness.score) ? `, score ${v.readiness.score}/100` : ''}`);
      }
    }

    el.checks.replaceChildren();
    if (v) {
      for (const r of buildRows(v, { checker: !!this.getAttribute('checker') })) {
        const li = document.createElement('li');
        li.dataset.status = r.status;
        li.dataset.check = r.key;
        const m = document.createElement('span'); m.className = 'rm'; m.innerHTML = ROW_MARKS[r.status];
        const l = document.createElement('span'); l.className = 'lbl'; l.textContent = r.label;
        const s = document.createElement('span'); s.className = 'st'; s.textContent = r.statusText;
        li.append(m, l, s);
        if (r.detail) { const d = document.createElement('span'); d.className = 'dt'; d.textContent = r.detail; li.append(d); }
        el.checks.append(li);
      }
    }

    el.json.hidden = !(v && v.card);
    el.pre.textContent = v?.card ? JSON.stringify(v.card, null, 2) : '';
    el.when.textContent = v ? `Checked ${fmtDate(v.checkedAt, true)} in this browser.` : '';
    el.recheck.hidden = !v;
    this._syncOpen();
  }
}

function hostFrom(o) {
  try { return new URL(o.cardUrl || o.origin).host; } catch { return ''; }
}

function fmtDate(iso, withTime) {
  if (!iso) return '';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return String(iso);
  return withTime ? d.toISOString().replace('T', ' ').replace(/\.\d+Z$/, ' UTC') : d.toISOString().slice(0, 10);
}

/** Register the element once (safe to call repeatedly). */
export function defineBadge(tag = 'pq-agent-badge') {
  if (typeof customElements === 'undefined') return false;
  if (!customElements.get(tag)) customElements.define(tag, tag === 'pq-agent-badge' ? PQAgentBadge : class extends PQAgentBadge {});
  return true;
}
