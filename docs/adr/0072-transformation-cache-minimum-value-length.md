# ADR-0072: Transform short values without the transformation cache

- **Status:** proposed
- **Date:** 2026-12-03 (expected)
- **Version:** unreleased (post-v3.8.1)
- **PR:** to be assigned when the PR opens
- **Issue(s):** [#1887](https://github.com/corazawaf/coraza/issues/1887)
- **Deciders:** @M4tteoP
- **Category:** Perf

## Context and Problem

The per-phase transformation cache (ADR-0044, ADR-0061, ADR-0071) stores an
entry for every transformation step of every value a rule transforms. It exists
for long values that many rules transform the same way, such as a large form
field. Short values go through it too: on a body with many fields they are
nearly all of a phase's entries. The 10 KB JSON body of
`BenchmarkCRSTransformationCache/JSON_10KB_manyValues`, about 670 values,
makes 49,455 cache inserts per request.

The map is the cost, not the transformations. Timing values of each length on
their own (16 JSON fields of exactly that length, the cache skipped only for
that length), skipping the cache made no difference at 16, 32 and 48 bytes;
from 64 bytes up, some rows were 2–6% slower without it, more often from 768
bytes. What a short value adds is entries. Since ADR-0071, a phase that ends
with more than 8,192 entries drops its map, so every request with many short
values builds a new one; ADR-0071 lists that as its cost.

## Decision Drivers

- Keep the cache for the values it was built for: long values read by many
  rules.
- Fewer entries on bodies with many fields, without more time or bytes on
  real-shaped traffic.
- No new configuration, no change to rule results.

## Considered Options

- No threshold (status quo).
- Skip the cache for values under 16, 64 or 256 bytes.
- No cache at all.
- A directive to set the threshold.

The existing CRS benchmarks could not choose a value: none sends values between
256 B and 1 KB, so any threshold in that range decides the same for all of
them. This ADR adds two sub-benchmarks to `BenchmarkCRSTransformationCache`:
`JSON_10KB_manyValues`, and `RealisticValues`, one request with an 848 B JWT,
a 500 B cookie header, a 455 B bio and a 1.3 KB base64 thumbnail. Measured
with CRS 4.30.0 at PL4 (as `crsWAF` sets it) and Go's regexp, benchstat over 8
interleaved rounds on an M1 Pro. "Allocated" is `B/op`, the bytes allocated
per request in total; "allocations" is `allocs/op`. Cache inserts and the
per-length timings above come from local instrumentation, not part of this
change.

A first run, on `856f68a` (before ADR-0071), of one build with the threshold
set per round, against no threshold:

| | 16 | 64 | 256 | no cache |
|---|---|---|---|---|
| `JSON_10KB_manyValues`, time | ~ | −3.2% | −3.1% | −3.8% |
| `JSON_10KB_manyValues`, allocated | ~ | −2.3% | −2.4% | −2.2% |
| Allocated on the other four shapes | ~ | ~ | +2.5%, +0.8% on two | +5.7%, +1.8% on two |
| Allocations, all five shapes | +0.2 to +4.0% | +0.3 to +10.2% | +0.4 to +10.2% | +0.4 to +10.2% |

The other four shapes are `SmallGET_2params`, `MediumPOST_10params`,
`LargePOST_30params` and `RealisticValues`; time on them is within noise for
every option.

A second run, of four builds, `JSON_10KB_manyValues` (so its percentages differ
a little from the first run's):

| | Cache inserts | Time | Allocated | Allocations |
|---|---:|---:|---:|---:|
| `856f68a`, before ADR-0071 | 49,455 | 228 ms | 35.0 MB | 94.2k |
| `856f68a`, threshold 64 | 21 | 219 ms | 34.4 MB | 103.9k |
| `main`, with ADR-0071 | 49,455 | 228 ms | 43.8 MB | 94.5k |
| `main`, threshold 64 (this change) | 21 | 224 ms | 34.3 MB | 103.8k |

Against `main`, the change allocates 22% fewer bytes and makes 10% more
allocations, with no measurable change in time. On the other four shapes, time
and bytes allocated are within noise and allocations rise by 0.3 to 4.5%.

In Envoy v1.40.0, with a Go Coraza filter built with native RE2 and
libinjection (the filter's cgo build tags `re2_cgo` and `libinjection_cgo`,
not Coraza options), CRS 4.25.0, 2 vCPUs, max requests per second as the
median of 3 rounds, peak memory as the highest RSS over the 3 rounds:

| | GET | JSON 1 KB | JSON 10 KB | Form 10 KB | Peak memory |
|---|---:|---:|---:|---:|---:|
| `856f68a`, before ADR-0071 | 1,913 | 354 | 45 | 87 | 481 MB |
| `856f68a`, threshold 64 | 2,039 | 392 | 49 | 90 | 184 MB |
| `main`, with ADR-0071 | 1,960 | 375 | 40 | 78 | 214 MB |
| `main`, threshold 64 | 2,007 | 381 | 49 | 90 | 183 MB |
| `main`, threshold 256 | 2,003 | 375 | 49 | 87 | 185 MB |

The gain is larger in Envoy, likely because of the native regex engine: with
Go's regexp, regex time dominates and hides the per-value costs. Peak memory
falls most, likely because transactions no longer carry a map of tens of
thousands of entries.

## Decision Outcome

Chosen: **skip the cache for values under 64 bytes**
(`minCachedTransformationInput` in `rule.go`), because it is the smallest
value that takes the gain on many-value bodies, it allocates no more bytes on
any shape measured (256 and no cache do), and it keeps those bodies under
ADR-0071's 8,192-entry limit. Values of 64 bytes or more are cached as before,
with the same key and the same prefix sharing. Transformations are functions
of the input string only, so rule results do not change.

It is a constant, not a directive: the measurements show no traffic for which
another value is better, and a directive would make the cache's behaviour a
tuning question for every user.

## Technical Discussion

No substantive technical discussion recorded yet on the issue or the PR
thread.

## Participants

- @M4tteoP — author

## Consequences

- **Positive:** On bodies with many fields, the cache holds tens of entries
  instead of tens of thousands, so they stay under ADR-0071's limit and keep
  their map. The cache tests use values of 64+ bytes, so they keep exercising
  the cache.
- **Negative / follow-up:** A value under 64 bytes is transformed once per
  rule that reads it, so allocations per request rise (+10% on the many-values
  body, +0.3 to +4.5% on the other shapes), while the bytes allocated and time
  do not. Counts and `ARGS_COMBINED_SIZE` are now always under the threshold,
  so their exclusion in `transformationCacheable` no longer changes behaviour;
  it is kept, as the reason they are not cached. The threshold was chosen on
  CRS; a rule set that transforms short values with long, expensive chains may
  see less gain.

## References

- Issue: https://github.com/corazawaf/coraza/issues/1887
- Related PRs: https://github.com/corazawaf/coraza/pull/1682,
  https://github.com/corazawaf/coraza/pull/1865,
  https://github.com/corazawaf/coraza/pull/1751
- Related issue: https://github.com/corazawaf/coraza/issues/1796 (rules ×
  fields cost on forms; its values are above the threshold)
- Related ADRs: ADR-0044, ADR-0061, ADR-0071
