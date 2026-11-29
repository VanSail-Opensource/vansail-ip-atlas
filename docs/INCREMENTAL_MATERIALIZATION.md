# Private incremental materialization

The compiler can reuse unchanged spatial work after actual normalized records
change. Reuse is optional and cannot qualify a source, replace source validation,
or authorize a public candidate. The existing production qualification, Tier-1
observation, current input, final candidate and resource gates still run.

## Dependency boundaries

The private `spatial-cache-v1` inventory records separate dependencies for each stage.

| Domain | Reused work | Required identity |
| --- | --- | --- |
| Seed | Category streams for one original normalized partition | Complete original partition descriptor, including byte hash and counters |
| Scatter | Four-level spatial redistribution for one input partition | Complete ordered input descriptors and parent prefix |
| Raw split | Subdivision required by the distinct raw records before adding ASN roles or coverage | Scope, ordered physical partition descriptors and collection limits. Each hit verifies the current bytes of every input object. |
| Risk | A fitting leaf's ordered exact-address risk events, or its split decision | Scope, ordered descriptors, fit limits, scoring policy and evaluation clock. Shared public geometry also binds the joined roles. |
| Risk input | A fitting leaf's exact-address events across unrelated spatial edits | Exact evidence, prefix-to-origin observations, their canonical order, scope, exact-layer scoring policy and evaluation clock |
| Risk shape | Exact-risk collection split or a fully validated leaf with no exact observations | Scope, ordered physical descriptors, fit limits and relevant joined role layout. Such proofs contain no scored events and do not depend on clock. |
| Mapping | Validated geographic, coordinate, usage and network rows in separate location and network streams | Scope, ordered physical descriptors, fit limits and mapping policy. Location also binds the joined origin usage types actually consulted and whether unmatched origins emit contextual unknown boundaries. |
| Public | A fitting leaf's public records, or its split decision | Risk dependencies, final global ASN contexts, RPKI completeness, publisher observation time and coverage deadline |
| Public core | A fitting unchanged public leaf when the current RPKI snapshot is unavailable | Same full leaf identity, except the RPKI snapshot's output controls. Verify the complete recorded stream while omitting kind 9 on replay. |
| Untimed public core | A fully collected leaf without evidence or assessed coverage, with no qualified current RPKI snapshot | Exact current physical descriptors, policy, fit, scope, joined usage and local origin risk contexts. The clock may differ. Verify the complete recorded stream and omit kind 9. |
| Geo layout | A fitting geo-heavy leaf's unique geographic boundary counts and remaining raw rows | Exact ordered input descriptors, scope, location policy, raw fit counts and charges. Reuse requires the corresponding validated location values. |
| Compiled | Final public objects and routes for a public partition subtree | Actual complete public-run bytes, scope and actual ASN prefix-provider bytes and index |
| Compiled static kind | Geography, coordinates or network object within an existing bounded compiled leaf | Exact ordered consumed kind frames, current dictionary identity, fact group and exact leaf scope |

All domains additionally bind the executable's actual bytes, compiler limits,
public schema and build mode. No key relies on `Source.Fingerprint` alone.
Changing the compiler, packing limits or implementation therefore creates an
incompatible cache and takes the ordinary cold path.

A geo-heavy leaf may retain a closed projection after its full bounded build
succeeds. It includes every original geographic boundary, even where the value
was unchanged, and the exact deduplicated non-geographic rows before any role or
coverage join. On reuse the compiler rehashes the original parts and the bytes
actually consumed from the projection, checks counts, canonical rows and byte
charges, and charges the omitted votes to the ordinary fit limit. It regenerates
the current usage and coverage joins and evaluates current-clock risk and routing.
Separate source verification and the full source seed walk still run. Absence
of a fitting projection or its location values takes the ordinary path.

An independently unqualified RPKI snapshot must not retain a dated answer. The
public core alias gives the exact emitted stream a second identity for its other
facts, without storing a second copy. It may be read only when current RPKI
qualification is absent. The reader validates and hashes the full stream and
does not emit its RPKI frames. An available snapshot, changed input scope, new
clock, joined usage change or different origin risk contexts cannot use this
fallback to replace fresh materialization.

A separate untimed alias can survive a clock advance. It is created only
after a complete bounded raw collection proves that no evidence or coverage
record reaches the leaf, including joined coverage. Current physical inputs,
joined usage, scope, and the exact origin risk contexts still have to match.
As with the same-clock core, no old RPKI frames are emitted.

Seed streams end at original input-partition boundaries. A changed city does not
shift later category chunks. Every source still completes its full strict
normalized walk before any cached category stream is adopted. That walk rebuilds
usage, relationship, known-ASN, edge, exact-record, path and prefix side indexes
from the current state. Withdrawn sources cannot leave a cached side index.

At the address-family roots, bounded scatter batches preserve the original
source boundaries when they fit within the remaining partition budget. A
withdrawal can therefore reuse groups from surviving sources without changing
their record order or counting them again. Normalized records route directly
to the contiguous terminals they overlap, including every inherited terminal
for broad rows. Both fast paths retain the existing split and verification gates.

During that same walk, the compiler records which IPv4 and IPv6 seed groups
contain exact evidence or prefix-to-origin observations. The ASN risk pass
can process those groups separately. It keeps every record in a mixed group
and accumulates routed risk in canonical address order. The public pass uses
all original groups and still applies the full record, join and geometry limits.


Spatial reuse retains the existing binary traversal, exact-record deduplication,
encoded fit accounting, path population cap, IPv4 `/24` floor and inherited
prefix behavior. Risk entries contain individual address events in their original
order, with exact floating-point risk values and ordered families and origins.
Replay performs the original additions; it does not combine floating-point sums.
Public streams pass the normal selected-payload validation and sorter/conflict
logic. Their consumed encoded bytes are hashed during replay.

A changed evaluation clock does not invalidate network, geographic, coordinate
or usage values on its own. A fitting leaf can replay unchanged mapping streams
while recomputing scoring, coverage and RPKI. Network rows do not consult ASN
usage. A role change invalidates locations only for affected join inputs, with
an explicit dependency on creation of unknown join boundaries when the role
index changes between empty and nonempty. After ordinary bounded collection
and deduplication, a leaf may also match its mapping streams by their exact
ordered input records. Location binds Geo and both direct and generated usage.
Network binds origins, registration names and organizations. Both bind current
policy and exact leaf geometry. Evidence, coverage and RPKI do not enter these
aliases, and their dynamic outputs are still rebuilt. A geographic shortcut
which omits original Geo rows cannot generate this proof. Mapping replay rechecks
current input objects and actual encoded output bytes within the normal resource
envelope.

Relationship and Tier-1 results are recomputed through their existing paths.
The spatial public filter emits only kinds 2 through 7 and 9, whose dependencies
are the spatial inputs and the explicitly bound global contexts. It cannot replay
cached ASN, path, relationship or origin-set output. The final compiled cache can
contain those outputs because its key includes the complete current public run;
ASN prefix pages also bind their separate actual provider content.

Compiled misses hash the raw bytes actually consumed by the strict public-run
reader, before buffering or decompression, and verify the expected digest and
length at clean EOF. Rechecking the owned file before removal is an additional
guard; a changed-then-restored file cannot bind different consumed facts to the
original cache key. Compiled restoration validates every object hash, size,
public profile, reference closure and route scope. Object and route registrations use the
normal compiler paths. Shared objects are deduplicated against the current output
inventory, including verification of any existing destination. Historical byte,
file and scratch counters are never copied. The final router is rebuilt.

If a whole grouped leaf misses, the compiler can reuse a matching kind-2, kind-3
or kind-4 binary object. This does not alter grouped partition fit or the final
router geometry. Existing typed validation and dictionary encoding still run.
A hit verifies the actual object bytes, exact scope and dictionary reference.
The encoder then checks anycast against the current usage rows and binds current
profile cells to the verified network object's actual record ordinals. Only a
fully accepted grouped leaf can retain its individual static kinds.

## Storage and failure behavior

Expiry rebuilds still evaluate scores at the advanced clock. Singleton evidence
uses the same ordered family maximum, and a non-exact IPv4 lookup can share the
current `/24` result only when no finer origin, prefix evidence or coverage
boundary exists. Exact hosts still have separate leave-one-out results. Spatial
quality and profile rows may be prepared one batch ahead of the sorter, which
continues to validate and consume them in the original order.

The `VPRZ` version 2 private run binds each stored Zstandard frame to its
SHA-256. The same digest is recorded in the compiler's owned segment proof.
Readers still verify the exact frame extent, decoded length and Zstandard
checksum. Compact quality and profile bodies retain the original JSON bytes
and logical size accounting. The private run version is not a VIA3 change, and
neither private cache is transported in production checkpoints.

The closed inventory is authenticated, with bounded entries and object metadata.
Every used object is checked against its actual bytes. Imported normalized
objects remain ordinary strict-read inputs; an authenticated cache entry cannot
create a process-local canonical-frame capability. Malformed authenticated
inventories and changed objects fail closed.

The cache's capacity is one quarter of the unchanged total scratch budget. That
capacity includes the previous generation, staging, key and index. The same
aggregate scratch accounting also includes normalized state, spool data, public
runs and candidate output. Optional retention can decline when its bounded
capacity cannot fit; ordinary compilation continues. Cache generation switching
happens only after successful materialization and the final input/resource gates.
A failed build preserves the prior committed generation and does not publish a
partial cache or candidate.

Inline states and states with more than 1,024 original normalized partitions use
the existing coalesced cold path. This avoids multiplying category streams beyond
the existing normalized-object budget. This is a cache eligibility bound, not a
source eligibility rule or an increased resource limit.

## Workspace and benchmark scope

`benchmark-state -prepare` and its timed warm invocation share the same isolated
workspace. They therefore retain the authenticated cache while changing the
required `ceil(normalized_records / 100)` actual Geo.City records. Unchanged
normalized descriptors remain intact; source fingerprints are deliberately
unchanged, so cache correctness requires the actual content identities above.

The encrypted checkpoint transport deliberately excludes both materialization
caches. It transports the existing allowlisted normalized state, history and
receipts. A newly restored job starts cold; no private cache enters public
artifacts or expands the checkpoint allowlist. The local normalized-Geo cold
benchmark explicitly removes both cache directories before every timed build.

Synthetic differential and timing diagnostics do not establish real production
coverage or the hosted 35-minute cold and 8-minute changed-state gates. Those
limits and the full authenticated populations remain unchanged and require
exact-candidate hosted evidence.

The local 400,200-record diagnostic changed exactly 4,002 Geo.City records while
retaining the original source fingerprint. The warm result, fresh changed-state
result and ordinary coalesced fallback produced the same release identifier and
manifest, 602,000 public records, 49 partitions and 1,744,121 output bytes.

| Local diagnostic | Total seconds | Final partition seconds |
| --- | ---: | ---: |
| Baseline preparation | 24.477 | 9.094 |
| Changed state with all reuse layers | 11.047 | 3.739 |
| Fresh changed state | 25.014 | 9.135 |
| Changed state through coalesced fallback | 23.867 | 8.466 |

Mutation took another 0.447 seconds. The warm compiler measured 153,018,368 bytes
peak process RSS and 22,918,270 bytes peak scratch, including both cache
generations. These are one-sample diagnostic measurements on synthetic data,
not hosted production percentiles or capacity certification.
