# Attack evaluation

```sh
npm run eval:attacks
```

41 attack cases and 16 honest sites, built in memory with fresh keys and run through the shipped
verifier (`verifyPeer`, default policy). No network, about a second. Measured Dec 21 2026:

| | Result |
|---|---|
| Attack cases refused | **41 of 41** |
| Honest sites allowed | **16 of 16** |

Each attack names the check that must stop it, and the run fails if another check gets there first.
The 41 cases exercise 21 different checks.

## If the old-style key is broken

In 5 of the 41 cases the attacker holds the owner's Ed25519 private key. This simulates a quantum
computer: we hand over the key, we do not break it.

| Checker | Accepted |
|---|---|
| A similar pinned design without ML-DSA | 5 of 5 |
| PQ Agent Trust | 0 of 5 |

An Ed25519-only check has to lose here, so read this as a demonstration of why the second signature
exists, not as a comparison with another product. We wrote the simpler checker for this test.

## The cases

| Group | Cases |
|---|---|
| Files edited after signing | 3 |
| Card edited after signing | 5 |
| Signed with the wrong key, forged or stale key rotation | 7 |
| Downgrade to weaker or missing signatures | 5 |
| Copied or replayed cards, including older versions | 6 |
| Tricks in how the card is served | 4 |
| Ed25519 key broken | 5 |
| Validly signed but unsafe cards | 5 |
| Damaged saved keys | 1 |

## Read this before quoting the numbers

- We wrote the cases ourselves, knowing the verifier. This is a regression gate, not an audit, and
  it does not show that no other attack exists.
- The caller must already know the supplier's key, from a pin or an earlier visit. With no pin and
  no memory, a valid card from an unknown key gets `warn`.
- A review of the first version of this set found four ways through, now fixed: an older signed
  version could be served again, damaged saved keys counted as a first visit, an unsigned
  `__proto__` field in the proof was ignored, and a card that left files uncovered was still
  allowed.

## What it does not stop

The script runs the first five as well and prints that they are allowed:

- the signer is bad: both private keys are stolen, or the owner signs bad instructions;
- the attacker is already in place on the first visit, when the key is remembered on first use;
- an older signed version, if the caller keeps no memory (`pinStore`) and sets no earliest date
  (`minCreated`). The window is the card's validity, 90 days at most;
- a leaked old key, for a caller that still pins it: directly, or through a handover while its
  window is open;
- files the card does not hash: `links.json`, tool bundles and action bridges;
- files swapped after the check, because the reference runtime fetches them again (see "Honest
  limits" in the main README).

`packages/web/test/attack-eval.test.js` runs the same cases in `npm test`. It fails if an attack is
accepted or stopped by the wrong check, if an honest site is stopped, or if these counts change.
