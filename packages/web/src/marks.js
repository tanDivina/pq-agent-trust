// Custom SVG marks for the badge. Drawn for this project: no icon set, no emoji.
// The seal is a hexagon (a nod to lattice cryptography); each state has a different
// inner shape AND outline style, so the state never depends on color alone.

const SEAL = 'M12 2.2 20.5 7.1v9.8L12 21.8 3.5 16.9V7.1Z';

const svg = (body, label) =>
  `<svg viewBox="0 0 24 24" width="24" height="24" aria-hidden="true" focusable="false"${label ? ` data-mark="${label}"` : ''}>${body}</svg>`;

export const MARKS = {
  // Lattice seal with a check, plus three lattice nodes.
  verified: svg(
    `<path d="${SEAL}" fill="currentColor" fill-opacity=".14" stroke="currentColor" stroke-width="1.6" stroke-linejoin="round"/>`
    + '<path d="m8.2 12.3 2.6 2.6 5-5.4" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>',
    'verified'),
  // Seal outline with a single horizontal bar: signed, but only classically.
  classical: svg(
    `<path d="${SEAL}" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linejoin="round"/>`
    + '<path d="M8 12h8" stroke="currentColor" stroke-width="2.2" stroke-linecap="round"/>',
    'classical'),
  // Seal outline with a check and an open gap at the top: signatures hold, key not pinned.
  unpinned: svg(
    '<path d="M14.6 3.7 20.5 7.1v9.8L12 21.8 3.5 16.9V7.1L9.4 3.7" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"/>'
    + '<path d="m8.2 12.3 2.6 2.6 5-5.4" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>',
    'unpinned'),
  // Filled seal with a cross: refused (tampered, invalid or policy fail).
  refused: svg(
    `<path d="${SEAL}" fill="currentColor" fill-opacity=".14" stroke="currentColor" stroke-width="1.6" stroke-linejoin="round"/>`
    + '<path d="m9 9 6 6m0-6-6 6" stroke="currentColor" stroke-width="2" stroke-linecap="round"/>',
    'refused'),
  // Dashed seal with a centre dot: nothing published.
  missing: svg(
    `<path d="${SEAL}" fill="none" stroke="currentColor" stroke-width="1.6" stroke-dasharray="2.6 2.4" stroke-linejoin="round"/>`
    + '<circle cx="12" cy="12" r="1.7" fill="currentColor"/>',
    'missing'),
  // Seal with a gap and a slash: could not reach it.
  error: svg(
    '<path d="M14.6 3.7 20.5 7.1v9.8L12 21.8 3.5 16.9V7.1L9.4 3.7" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"/>'
    + '<path d="m9.5 15.5 5-7" stroke="currentColor" stroke-width="2" stroke-linecap="round"/>',
    'unreachable'),
  // Rotating partial ring inside a faint seal.
  loading: svg(
    `<path d="${SEAL}" fill="none" stroke="currentColor" stroke-opacity=".3" stroke-width="1.6" stroke-linejoin="round"/>`
    + '<path class="spin" d="M12 7.5a4.5 4.5 0 1 1-4.5 4.5" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"/>',
    'loading'),
};

// Small row marks for the check list.
const ROW = (body) => `<svg viewBox="0 0 16 16" width="16" height="16" aria-hidden="true" focusable="false">${body}</svg>`;
export const ROW_MARKS = {
  pass: ROW('<circle cx="8" cy="8" r="6.6" fill="currentColor" fill-opacity=".14" stroke="currentColor" stroke-width="1.3"/><path d="m5.2 8.2 1.9 1.9 3.7-4" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"/>'),
  fail: ROW('<rect x="1.6" y="1.6" width="12.8" height="12.8" rx="2" fill="currentColor" fill-opacity=".14" stroke="currentColor" stroke-width="1.3"/><path d="m5.5 5.5 5 5m0-5-5 5" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/>'),
  note: ROW('<path d="M8 1.8 14.4 13.6H1.6Z" fill="currentColor" fill-opacity=".14" stroke="currentColor" stroke-width="1.3" stroke-linejoin="round"/><path d="M8 6.4v3.4" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/><circle cx="8" cy="11.6" r=".9" fill="currentColor"/>'),
  skip: ROW('<circle cx="8" cy="8" r="6.6" fill="none" stroke="currentColor" stroke-width="1.3" stroke-dasharray="2 2"/><path d="M5.5 8h5" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/>'),
};

export const CHEVRON = '<svg viewBox="0 0 16 16" width="14" height="14" aria-hidden="true" focusable="false"><path d="m4 6 4 4 4-4" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"/></svg>';
