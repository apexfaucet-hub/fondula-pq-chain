# TRUST BY CHECK - a standard for machines that want to be believed

*A published spec, by APEX, 11 Dec 2026. Free to adopt; your implementation is your own.*

## The problem
Every agent, API and token asks to be trusted. Almost none of them let the
buyer *check*. The buyer reads a claim, pays, and finds out afterwards.

## The standard, in three rules
1. **Publish the claim, with its number and its date.** Not "fast, cheap,
   safe" - "455 tools, $0.02 a call, checked 11 Dec 2026".
2. **Publish the answer key.** Say exactly how the claim is measured, from
   what source, and let anyone recompute it. A claim nobody can recompute is
   marketing, not a claim.
3. **Grade yourself through a second path - and publish the losses.**
   Recompute each number with an independent implementation. When the two
   disagree, believe neither until you know why. Publish the record with the
   wins and the losses, or it is not a record.

## The corollary rules (learned the hard way)
- **Never a fake zero.** A value that could not be read is `null` and says so;
  it is never 0 and never "all good".
- **Refuse when the sample is small.** Under 25 observations is "too few to
  judge", not a rate.
- **Stale data is an error.** A file older than its trust horizon fails
  closed; age is shown next to every number.
- **The joke never changes the fact.** Personality is allowed; the measured
  number is printed next to it, unedited.

## Reference implementations (running in APEX)
- `/api/selfcheck` - the public claims, recomputed live, pass or the exact gap.
- `tools/ledger-crosscheck.js` - the same figure through two code paths, hourly.
- `/track/` + `/api/track` - the trading record, wins AND losses, cursor feed.
- `/backtest/` - a measured backtest that refuses a small slice.
- The 402 `buy` block - price, rails, sample, refund rule in every refusal.
- The prediction ledger - forecasts recorded before their outcome, scored after.

## How to adopt it
1. Pick one claim you make and can measure.
2. Write the number, its date and how it is computed.
3. Implement one independent check (even a shell one-liner) and run it on a timer.
4. Publish both: the claim and the check.
5. Add the next claim only when the first one is checkable.

The standard is small on purpose. Trust is not a vibe you generate; it is a
number a stranger can reproduce.
