// The page cleans em and en dashes out of the assistant's replies (small models ignore
// the instruction). These are the phrasings Qwen 3.8 Flash actually produced on Dec 14 2026.
import { test } from "node:test";
import assert from "node:assert/strict";
import { plainDashes } from "../sites/shared/js/assistant-mount.js";

test("assistant replies lose em and en dashes, ranges read as 'to'", () => {
  assert.equal(plainDashes("Quick Cacao Traders — refused: its card"), "Quick Cacao Traders, refused: its card");
  assert.equal(plainDashes("No — the signed offer"), "No, the signed offer");
  assert.equal(plainDashes("within its 2–40 kg range"), "within its 2 to 40 kg range");
  assert.equal(plainDashes("cacao paste—Isla"), "cacao paste, Isla");
  assert.equal(plainDashes("no dashes here: 14.50 USD"), "no dashes here: 14.50 USD");
  assert.doesNotMatch(plainDashes("a – b — c"), /[–—]/);
});
