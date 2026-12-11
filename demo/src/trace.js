// A small ordered log of every discovery and verification decision. The scripted demo,
// the consent guard and the "check any agent" page all write to one; the page renders it.

export class Trace {
  constructor() {
    this.entries = [];
    this.listeners = new Set();
    this.started = Date.now();
  }

  /**
   * Add one step.
   * @param {{actor: string, status: "info"|"ok"|"warn"|"bad", title: string, detail?: string, data?: unknown}} entry
   */
  add(entry) {
    const full = {
      n: this.entries.length + 1,
      ms: Date.now() - this.started,
      actor: entry.actor || "system",
      status: entry.status || "info",
      title: entry.title,
      detail: entry.detail || "",
      data: entry.data,
    };
    this.entries.push(full);
    for (const listener of this.listeners) listener(full, this);
    return full;
  }

  clear() {
    this.entries = [];
    this.started = Date.now();
    for (const listener of this.listeners) listener(null, this);
  }

  subscribe(listener) {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  }

  /** Plain JSON copy, for the get_trust_log site action and for tests. */
  toJSON() {
    return this.entries.map(({ n, actor, status, title, detail }) => ({ n, actor, status, title, detail }));
  }
}

/** The page-wide trust log: one verdict per peer contact decision. */
export class TrustLog {
  constructor() {
    this.items = [];
    this.listeners = new Set();
  }

  record(item) {
    const full = { at: new Date().toISOString(), ...item };
    this.items.push(full);
    for (const listener of this.listeners) listener(full);
    return full;
  }

  subscribe(listener) {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  }

  toJSON() {
    return this.items.map((item) => ({ ...item }));
  }
}
