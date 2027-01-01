# Join of span proofs: specification, version 2

This is the specification of the circuits in [`aggregation/join`](../aggregation/join). Given by reference to a fixed source revision, not in prose: the relation of the [span proof](../aggregation/README.md), the bodies of the library's encodings and the verification of a proof (§6, §12). Experimental. No external audit. The numerical security calculation for the whole construction is outstanding.

## 1. Terms

- **Span proof**: the proof of the [span circuit](../aggregation/README.md) for a nonempty span of consecutive changes of one shard, in three layouts. It is witness input of a wrap and not kept confidential.
- **Circuit**: a recursion circuit built with the library of §12. Its **key** is the commitment to its fixed columns (constants, selectors and wiring of all its tables): 8 field elements. Key and **shape** (table order and heights, row packing, proof parameters) say which circuit a proof is of.
- **Wrap** `W_0, W_1, W_2`: checks one span proof of the layout 2^12, 2^14 or 2^16. **Merge leaf** `M`: checks the history of one shard and makes it one entry of the list of changed shards. **Join** `J`: checks and joins two proofs.
- **Statement**: the 93 field elements a proof stands for (§4); a proof states only their digest. **Carried key** `K`: 8 of them, the same in every proof of one tree; in an accepted object `K = K_J`, the key of `J`. **Weight**: one element that bounds the size of the tree.
- **Segment**: a part of the history that starts from one set of anchors; segment 0 starts at genesis. **Anchor**: the state of a shard at the start of a segment. **Schedule**: the trusted list that names the release of each segment. **Context**: digest of specification ID, genesis digest and segment number (§3).
- **Release**: the five circuits of one specification, pinned by the SHA-256 of their manifest (§6).
- **Final verifier**: the native program that checks a final object (§7, §8). Trusted genesis, schedule and anchors enter there; context and `K_J`, derived from them, also enter proving; child keys are constants of `M` and `J`.

## 2. Bytes: shards, genesis, states, network state

Integers in this section are big-endian. All hashes in this section are SHA-256.

**Shard identifier** (33 bytes): the shard's prefix of `d` bits, `0 ≤ d ≤ 256`, most significant bit first, then one 1 bit, then zero bits. `d` is the **depth**; bit `i` of a shard is bit `7 − (i mod 8)` of byte `i div 8`. A decoder refuses 33 zero bytes, and a last byte other than `00` or `80`.

**Scheme**: the shards of the network, strictly ascending as 33-byte strings; one **slot** each, 1 to 2^16 slots. It must be complete and free of prefixes. `complete(S, level)`: if `S` has one shard, its depth equals `level`; otherwise every shard of `S` is deeper than `level`, and the shards with bit `level` = 0 and those with bit `level` = 1 are both nonempty and complete at `level + 1`. Required: `complete(scheme, 0)`.

**Genesis**: network (u16), partition (u32), entry ID (32 bytes), scheme, round (u64, must be 0), time (u64), root (32 bytes, must be zero). The entry ID is the value `trust_base` of the network's genesis file (`networks/<name>.json`), as the 32 bytes its hex string spells; how the trust base defines it is outside this text. **Genesis digest** = hash of `"aggregator-history-v2" | 00 | network | partition | entry ID | slot count (u64) | 33 bytes per slot | round | time | root`.

**State** (129 bytes): shard (33), then the **suffix** (96): count of changes (u64), round and time of the last input record (u64 each), root (32), leaves (u64), list digest (32, the commitment to the shard's list of changes as the [history checker](../crates/history/README.md) defines it). **Genesis state** of a slot: count 0, the genesis round, time and root, leaves 0, list digest = hash of the nine bytes `02 | 00 × 8`. States are equal if all 129 bytes are. Decoding a suffix refuses nothing; what the fields mean is established by the anchors and the span proofs.

**Network state** (40 bytes) of the states of all slots in scheme order. `leaf(state)` = hash of `03 | state`. `tree(S, level)` = `leaf` of its one state if `S` has one state and its depth is `level`; otherwise hash of `04 | tree(states with bit level = 0, level + 1) | tree(states with bit level = 1, level + 1)`. Result: `slot count (u64) | hash(05 | slot count (u64) | tree(all, 0))`. A state with count 0 must be the genesis state of its slot.

## 3. Field, permutation, hashes

**Field**: KoalaBear, `p = 2^31 − 2^24 + 1 = 2130706433 = 0x7f000001`. Elements are the integers `0 … p − 1`. **Bytes as elements**: three bytes `b0 b1 b2` are the element `b0·2^16 + b1·2^8 + b2`; a byte string whose length is a multiple of 3 becomes its triples in order, whatever fields they cross.

**Permutation** `P` on 16 elements: Poseidon2 as `default_koalabear_poseidon2_16` of Plonky3 0.9.0-rc.2. With `M4` the matrix with rows `(2 3 1 1), (1 2 3 1), (1 1 2 3), (3 1 1 2)`:

- `L(s)`: replace each of the four groups `s[4j … 4j+3]` by `M4` times the group; then with `t[k] = s[k] + s[4+k] + s[8+k] + s[12+k]`, add `t[i mod 4]` to every `s[i]`.
- `P(s)`: `s ← L(s)`. Four times, for `r = 0 … 3`: `s[i] ← (s[i] + A[r][i])^3` for all `i`, then `s ← L(s)`. Twenty times, for `r = 0 … 19`: `s[0] ← (s[0] + B[r])^3`; `σ` ← sum of all 16 elements; `s[i] ← V[i]·s[i] + σ` for all `i`. Four times, for `r = 0 … 3`: `s[i] ← (s[i] + C[r][i])^3`, then `s ← L(s)`.
- `V = (−2, 1, 2, 1/2, 3, 4, −1/2, −3, −4, 1/2^8, 1/8, 1/2^24, −1/2^8, −1/8, −1/16, −1/2^24)`, fractions in the field.
- Round constants `A` (4 × 16), `B` (20), `C` (4 × 16): the library's `KOALABEAR_POSEIDON2_RC_16_EXTERNAL_INITIAL`, `…_INTERNAL`, `…_EXTERNAL_FINAL`, given as `external_initial`, `internal`, `external_final` in `poseidon2.json` of the [vectors](#14-test-vectors-and-the-second-verifier) with known answers. `A[0][0] = 0x7ee56a48`, `B[0] = 0x54dfeb5d`, `C[3][15] = 0x3466c7ca`.

**Sponge** `H` over an input of whole blocks of 8 elements: start with 16 zeros; for each block overwrite `s[0 … 7]` with it, keep `s[8 … 15]`, apply `P`; the digest is `s[0 … 7]` after the last block. No padding and no further block.

| purpose | input | blocks | computed |
|---|---|---|---|
| statement digest | `[1 \| statement(93) \| 0 0]` | 12 | in every circuit and natively |
| list step | `[2 \| digest so far(8) \| listed(76) \| 0 0 0]` | 11 | in `M` and natively |
| context | `[3 \| specification ID(5) \| genesis digest and one zero byte(11) \| segment \| 0 × 6]` | 3 | natively |

The first element is a purpose tag and every input has one fixed length, so no input of one purpose is an input of another. A specification ID is 15 ASCII bytes, one per release (this release: `unicity-join-v2`); other bytes are refused. A segment number is at most 2^24 − 1. The list starts from eight zeros in the place of a digest.

## 4. Statement and weight

| elements | content |
|---|---|
| `[0,11)` | shard; all zero in a part of the list |
| `[11,43)` | start: a state suffix; in a part of the list `(position, digest(8), 0 × 23)` |
| `[43,75)` | end: the same form |
| `75` | kind: 1 = span of changes of one shard, 2 = part of the list of changed shards |
| `[76,84)` | context |
| `[84,92)` | carried key `K` |
| `92` | weight |

The **listed elements** of a span from `start` to `end`, two states of one shard, are the 75 triples of `start(129) | suffix of end(96)` followed by the element 1: elements `[0,76)` of its statement. Shard and state elements are below 2^24; digest, context and key elements are any field elements.

**Weight.** A wrap states weight 1. A merge leaf states its child's weight plus 1. A join states the sum of its children's weights. `M` and `J` require their own weight minus 1 to be a number of 29 bits, so a weight is an integer from 1 to `B = 2^29`. `2B < p`, so the sum of two weights never wraps; `B` is the largest power of two with that property, and a power of two costs one bit decomposition. Consequences, for a proof of weight `w`: every child weighs less than its parent, so the tree has depth at most `w`; it has at most `2w − 1` proofs of wraps, merge leaves and joins and at most `w` span proofs. A history of `w` wraps has weight `w`; a checkpoint of `n` changed shards with `w` wraps in all has weight `w + n`. The weight depends on how a history was cut into spans; all other elements do not.

**Why this `B`.** One final object can rest on about 2^29 wraps per segment: 17 years of one shard wrapping once per second, 24 days of 256 shards doing so, 240 days at one wrap per shard in 10 seconds (computed). A wrap may cover up to 1,006 changes, and a new segment, also under the same release, starts the weight again. At the limit an object rests on fewer than `3B < 2^31` proofs.

## 5. Circuits

Every circuit has one table with 8 public values, the statement digest, and no other table with public values.

**Child check** (in `M` and `J`). The library's verifier circuit checks the child proof. The commitment to the child's fixed columns is an input the prover supplies: the child's key `C`. The circuit requires that only the child's statement table has public values, exactly 8, and that they equal the statement digest it computes itself from the child's 93 elements, which it builds from its own inputs as given below. **Key rule**: with `P_j` the pinned constants of the circuit, the prover supplies one selector per permitted key; each is a bit, exactly one is 1, and `C = Σ selector_j · P_j + selector_K · K`, element by element.

**Wrap `W_i`.** Inputs: the span proof (witness), context and `K` (free). It checks the span proof under the fixed tables of layout `i`: History with 75 public values, Tree with none, Hash table `j` with one public value fixed to `j · 2^24`. Statement: `75 public values | 1 | context | K | 1`. The circuit is built only if the public widths are exactly `[75, 0, 1, …, 1]` and its sample proof passes the native verifier.

**Merge leaf `M`.** Own inputs (101): `context | K | digest in(8) | position | shard | start | end | child weight`. Child statement: `shard | start | end | 1 | context | K | child weight`; permitted keys `W_0, W_1, W_2, K`. Statement: `0 × 11 | (position, digest in, 0 × 23) | (position + 1, list step(digest in, shard | start | end | 1), 0 × 23) | 2 | context | K | child weight + 1`.

**Join `J`.** Own inputs (126): `context | K | shard | kind | left start | middle | right end | left weight | right weight`. Left child statement: `shard | left start | middle | kind | context | K | left weight`. Right child statement: `shard | middle | right end | kind | context | K | right weight`. Permitted keys `W_0, W_1, W_2, M, K`. Statement: `shard | left start | right end | kind | context | K | left weight + right weight`. The same input wires enter both child statements, so both children have the parent's shard, kind, context and carried key, and the right part starts exactly where the left part ends.

**Order of building.** `W_i`, then `M` (constants: keys of `W_i`), then `J` (constants: keys of `W_i` and `M`), then `K_J` = key of `J`. `J` only compares `C` with a `K` it is given, so nothing is defined by a hash of itself. Wraps and merge leaves receive `K_J` when proving.

**Shape** of all five circuits (profile of the release): KoalaBear, quintic extension, Poseidon2 commitments and transcript, rate 1/4, 90 queries, 16 bits of query work and no other work, folding by at most 8, final polynomial 2^5 (the span proof: the same with 2^8). Tables in proof order: constants 2^9, public inputs 2^9, arithmetic 2^16 with 3 operations and 5 Horner steps per row, Poseidon2 2^16, recompose 2^13, statement 2^8. Largest use (measured): arithmetic 56,155 rows and Poseidon2 48,178 rows in the join, recompose 6,634 rows in the wrap 2^16. A circuit that does not fit stops the build; the builder never searches for heights.

## 6. Release

**Manifest.** One text file with exactly these bytes: `{`, then six members in the order `format`, `version`, `specification`, `wraps`, `merge_leaf`, `join`, then `}` and one final line feed. Each member is on its own line, indented by two spaces, as `"name": value`, with a comma after every member but the last. `wraps` is `[`, three strings on their own lines indented by four spaces and separated by commas, and `]` indented by two spaces. Lines end with one line feed; there is no other white space. In strings `"` and `\` are written `\"` and `\\`, the bytes 08, 09, 0a, 0c, 0d as `\b`, `\t`, `\n`, `\f`, `\r`, every other byte below 20 as `\u00` and two lower-case hex digits; every other ASCII byte, also 7f, stands for itself. This matters only for the specification ID. `format` is `"unicity-join-release"`, `version` is `2`. The five strings are lower-case hex of the **verifier description** of `W_0`, `W_1`, `W_2`, `M`, `J`. The **pin** is the SHA-256 of the file. Reference: [`release/unicity-join-v2.json`](../aggregation/join/release/unicity-join-v2.json) (4,048 bytes), pin `abc49706158e9ddacbc6b1d7f461c4053d6a21168f653a855ffff57f7cb89829`.

**Loader.** A verifier holds one **profile** per specification ID it supports: the ID, the proof parameters, the six table heights and the row packing (§5). It loads a release from the manifest bytes, the pin they must have and the profile of one supported ID; none of these comes from an object. In this order: (1) the profile's specification ID is ASCII, which building the circuits requires too; SHA-256 of the bytes equals the pin, before anything is decoded; (2) typed decoding, an unknown or repeated member is refused; (3) format and version; (4) specification equals the profile's; (5) three wraps; (6) the bytes equal the manifest written anew from the five decoded descriptions, which refuses upper-case hex, other spacing or order; (7) every description decodes under the profile's proof parameters and has the profile's six table heights; (8) the five keys are pairwise different. Step (7) needs the library; a verifier of the outer object alone checks header, body length and the place of the key in each description.

**What the loader does not see.** It does not compare row packing (3 operations, 5 Horner steps), the order of the operations, or that `J` and `M` were built with the listed keys as constants. The builder establishes these: the program `release` builds the five circuits from the profile and the three span layouts, stops if a height or the order of tables differs from the profile, and requires the manifest file byte for byte; the pin fixes that result. `release candidate <file>` only writes a candidate file; a person puts it in place and sets the pin.

**Library encodings.** A verifier description and a proof are the library's artifacts of format version 2: 17 header bytes `"P3RCART" | 00 | version (u16) = 2 | kind (1 = verifier, 2 = proof) | suite (u16) = 0x0107 | body length (u32)`, then exactly that many body bytes; integers little-endian. Suite 0x0107 is `KoalaBearD5Poseidon2BinaryFri`. Decoding uses `ArtifactLimits::default()` (16 MiB for a description, 64 MiB for a proof, 128 MiB decoded, 2^20 container entries) and the verifier limits of `recursion/src/verifier/limits.rs`; field elements at or above `p` and unused bytes are refused. The body formats and the verification of a proof are defined by the source of §12, not here. In this release every description has 388 bytes, and its bytes `[246, 278)` are the circuit's key: the eight elements of the commitment to the fixed columns, each as u32 little-endian. `K_J` is the key in the `join` entry: `652e1f98 3129643f 0b6a8656 5d3604ea 2b24fd0c 446b15e1 368459d6 63efa840` (element values in hex).

**Checking a proof.** The proof bytes of an object are verified under the description the role names, against the **expected artifact statement**: the statement digest as eight u32 little-endian, 32 bytes, element count 8.

## 7. Final objects

| object | bytes |
|---|---|
| history of one shard | `"UJH" \| 02 \| role \| end suffix(96) \| weight \| proof length \| proof` |
| network checkpoint | `"UJN" \| 02 \| role \| slot count \| slot count × end suffix(96) \| weight \| proof length \| proof` |

Role is one byte; slot count, weight and proof length are u32 little-endian. History roles: 0 no change, 1 to 3 wrap of layout 2^12, 2^14, 2^16, 4 join. Network roles: 0 no change, 1 merge leaf, 2 join. Decoding is strict, in this order: the three letters and the byte 02; a known role; for a network the slot count equal to the verifier's scheme, compared before a suffix is read or allocated; the suffixes; weight 0 and proof length 0 for role 0, otherwise weight from 1 to 2^29 and a nonempty proof; proof length at most 2^20 and equal to the bytes that follow, nothing after them. The same limits apply when an object is made. An object carries no start state, shard, key or context: the verifier supplies them. The weight it takes from the object. Length: 109 bytes plus the proof for a history, at most 1,048,685; 17 bytes plus 96 per slot plus the proof for a network, at most 7,340,049. A proof has about 0.52 MB (measured).

## 8. Final verifier

**Trusted inputs**, from the verifier's distribution: the genesis (§2); the **schedule**; the manifest of every release the schedule names. The schedule is a list of steps `(segment, specification ID, pin, closing)`. It has 1 to 2^24 steps, numbered 0, 1, 2, … without a gap. `closing` is absent or a 40-byte network state. One release may serve several consecutive segments. Before any proof is read, every step's release is looked up by its pin among the loaded releases, and the specification ID it was loaded under must be the one the step names. **Anchors** are a segment number and one state per slot; for segment 0 they are the genesis states.

**History of a shard** in a segment with anchors and release given. (1) Context = `H` of the release's specification ID, the genesis digest and the segment number. (2) The requested shard must be a slot of the scheme; start = its anchor. (3) Decode the object; end = that shard with the object's suffix. (4) Role 0: accept exactly if end = start. (5) Otherwise require `end.count > start.count`, weight 1 for a wrap and at least 2 for a join. (6) Statement = `listed(start, end) | context | K_J | weight`; check the proof under `W_i` or `J` as the role says. Result: the end state.

**Network checkpoint.** (1) as above. (2) Decode. (3) For every slot in scheme order: end = slot's shard with its suffix. If end = anchor the slot is idle. Otherwise require `end.count > anchor.count`, set digest ← list step(digest, listed(anchor, end)) and count the slot. (4) With `n` changed slots the role must be 0 for `n = 0`, merge leaf for `n = 1`, join for `n ≥ 2`. (5) For `n > 0` require weight ≥ `2n`; statement = `0 × 11 | (0, 0 × 8, 0 × 23) | (n, digest, 0 × 23) | 2 | context | K_J | weight`; check the proof under `M` or `J`. (6) Compute the network state of all end states (§2). Result: end states and network state, made only by a successful check and not changeable afterwards.

**Several segments.** A network checkpoint in the last segment of the schedule: the caller gives one network object per step. Each but the last is the **closing checkpoint** of its segment, checked under its step's release from the anchors reached so far; its end states with the next segment number are the next anchors. The last object is checked the same way and is the result. Where a step has `closing`, the network state computed from its object must equal it, also for the last step. Segment 2^24 − 1 has no successor: its checkpoint gives no anchors. A history in the last segment: the closing checkpoints of all earlier segments, then the history object; a `closing` of the last step is not used. For a shard at exactly that closing, the verified network checkpoint has its state. `check_span` takes a start state from its caller and reads the end from the object. It is a final check only if the caller authenticated the start and established that its shard is a slot of the scheme.

**Who closes a segment.** The publisher of the schedule. Without `closing` the verifier takes the checkpoint it is given: every result is still a state reached from genesis, and the later proofs fit only the anchors of the shards they list, while the verifier compares idle slots itself; but two verifiers can be given different cuts. A published schedule therefore pins the closing state of every closed segment. **Verified prefix.** A verifier that checked a prefix itself may keep its anchors under this identity: genesis digest, the complete steps of the prefix, and the closing network state it verified for the last of them. Anchors from someone else are a trusted checkpoint and must be called that.

## 9. Why an accepted object is right

Premises. (a) Key and shape determine the circuit: binding of the commitment to the fixed columns; the builder fixes one shape for all circuits and the loader checks proof parameters and heights (§6). (b) **One layer.** If the native verifier accepts a proof under a circuit for a digest, values satisfying that circuit exist (soundness of the proof system at the profile's parameters, with the library of §12). (c) **Checked child.** The library's verifier circuit is satisfied only if the corresponding canonical child proof would be accepted by the native verifier for the same statement digest under the selected key. This is about validity of that proof, not about one serialized form of it. (d) The sponge `H` is collision resistant. (e) Statement elements are base-field values: each is hashed, and the Poseidon2 table reads base values only. (f) **Composition.** (b) and (c) may be applied from the top proof down through the tree, the error of one layer counted once per proof. This is a premise about the proof system and not a consequence of the construction. The construction supplies the bound under which it is used: by the weight rule the tree below an accepted object of weight `w` has depth at most `w` and at most `3w − 1 < 2^31` proofs (§4). Both bounds are for the tree of one proof; a chain of segments or a set of objects has one such tree for each proof.

Proof-bearing objects. The final verifier builds the statement itself, with `K_J`, its own context, its own start, the kind of the request and the object's weight from 1 to `B`, and checks the proof under a pinned key: `W_i` or `J` for a history, `M` or `J` for a network. Step. A proof under `K_J` that carries `K_J` is a run of `J` with `K = K_J`: by the key rule each child was checked under `W_i`, `M` or `K_J`, and by construction of the child statements each child carries `K_J`, the same context, kind and shard. A child under a pinned key is a known circuit; a child under `K_J` carrying `K_J` is again such a run. `M` under its pinned key with `K = K_J` has a child under `W_i` or `K_J` with kind 1. `W_i` implies a span proof accepted for its 75 elements. Kind 1 is stated only by wraps and kind 2 only by merge leaves, and a join keeps the kind, so the leaves of a kind 1 tree are wraps and those of a kind 2 tree merge leaves. Weight. A wrap states 1. The weight of a merge leaf or join is in `[1, B]` by its own range check, and so is every child's, because the child is one of these circuits; with `2B < p` the sums are sums of integers, and each child weighs at least 1 less than its parent. So the descent ends after at most `w` steps.

Releases and segments are kept apart by three things: the schedule selects the release, so its keys and `K_J`; the final verifier rebuilds the context from specification ID, genesis digest and segment number, and `M` and `J` pass one context to their children and their own statement; the key rule admits only the keys of that release. Two releases with unchanged circuits can have equal keys; their proofs still differ in the context. A span proof alone has no context and may be wrapped in any segment in which its start state is reached.

No change and progress. A role-0 object has no proof. It is accepted by equality of the end state, or of all end states, with the authenticated anchors: zero changes. It carries no evidence of a particular release. In a kind 1 tree every span proof covers at least one change and a state contains the number of changes, so the count grows at every wrap and, by the equal middle state, at every join; the final verifier requires `end.count > start.count`.

List. In a kind 2 tree of weight `w` there are `m` merge leaves and `m − 1` joins in the order of the list. Each merge leaf weighs at least 2, so `m ≤ 2^28`. A merge leaf adds 1 to the position in the field and one list step to the digest; a join requires position and digest to be equal at the seam. The list runs from `(0, zeros)`, so its positions are the integers `0 … m − 1` and it ends at `(m, D′)` with `m < p`. The final verifier requires `(n, D)` with `n ≤ 2^16` the number of changed slots it found itself and `D` computed from them in scheme order with their anchors as start states. So `m = n`, and by (d) the `n` entries are the verifier's, one by one.

## 10. Bounds

Checked when a value is made and when it is read: 1 to 2^16 slots, on the scheme before anchor states are allocated and on the object before its suffixes are (a `genesis` value given by the caller already holds its scheme); proof at most 2^20 bytes; 1 to 2^24 steps, segment at most 2^24 − 1; specification ID 15 ASCII bytes; weight 0 without a proof, otherwise 1 to 2^29; layouts as a three-case type; a statement as a fixed array of 93 elements; list positions at most 2^16, also in the prover, with checked arithmetic and conversions. A change that fits no span layout cannot be proven.

## 11. Transition to a new release

Any change of a circuit, a span layout, the shape or the specification is a new release with a new specification ID. The old release is closed by one network checkpoint, checked under the old release from the old anchors. The new segment has the next number and starts from exactly the end states of that checkpoint; idle slots keep their anchor. Closing checkpoints are not proven again inside later proofs: a verifier that starts from genesis needs the schedule, every manifest and every closing checkpoint, or a verified prefix (§8); old verifiers with their library revision and lockfile, closing checkpoints, the material of the history and the provers' saved peaks are kept. Old proofs do not enter a new tree: with other keys the key rule refuses them, with equal keys the context, with another shape they do not fit the inputs. The prover resumes each shard from its state and saved peaks (`Chain::resume`). Changing state bytes, the SHA-256 list or the time rules is a separate migration.

## 12. What is relied on in the library

Plonky3-recursion, not audited, on Plonky3 0.9.0-rc.2. The circuits are built with the branch [`unicity/join-v2`](https://github.com/ristik/Plonky3-recursion/tree/unicity/join-v2) of a fork, at the revision pinned in [`Cargo.toml`](../aggregation/join/Cargo.toml). It is commit `3a69ba61f713c8400b14eb3d8f0e52caa13512c7` with these changes, one commit each:

- The operands `a` and `c` of the arithmetic table, where they name the output that their own row creates, read that value, and the reads are counted ([pull request 496](https://github.com/Plonky3/Plonky3-recursion/pull/496)). This includes the bit checks. The fixed columns, and so the keys, depend on it: a release must be built with it.
- An exclusive group counts as an interaction when the verifier circuit decides whether a table has lookups. The Hash table of the span proof is such a table.
- Where several constants and public inputs share one value, one row carries the reads from outside and those of the other rows, and each other row reads once. Values with one row are unchanged, and the five circuits do not change with it.
- A work value must be zero where no work is required, as in the native verifier. The prover's replay on the host checks this for the values of lookups, opening point and batching, which are not inputs of the circuit, and for folding. The circuit checks it for the folding values it represents. Query work is required here, 16 bits, and is checked as before. The change is in code that other circuits of the library use too.
- When the batch verifier's circuit is built, lookup weights against table heights, the widths of looked up tuples and the FRI folding schedule are compared with what the native verifier requires. This adds no constraints.
- Preprocessing stops on an operand `a` or `c` that is in use and has no class. The rules for `b` and for outputs are separate and unchanged.
- The targets of a child's commitment to its fixed columns can be read inside the checking circuit. The join compares them with the selected key; the library adds no rule for that.

The branch has no test hooks. The revision is the reference for the encodings and the verifier of §6. It is not part of the manifest, which fixes the circuits. Revision and [`Cargo.lock`](../aggregation/Cargo.lock) are kept with the release.

A regression test goes over the fixed columns of the arithmetic table in all five circuits, after checking that their commitment is the key. No operand of a row rule is without a lookup if its value occurs elsewhere, none in a bit check is without one, and every public input is read. It checks no other rule of a table.

## 13. Meaning and limits

An accepted history says: the end state follows from the shard's anchor by a sequence of nonempty changes that satisfy the relation of the span proof, however the sequence was cut into spans. An accepted network checkpoint says this for every changed slot, says that every other slot is at its anchor, and gives the network state of all slots; over several segments, from genesis. For `n` changed slots it adds `n` merge leaves and `max(0, n − 1)` joins.

Not established: that the changes were certified, completeness against an export, empty rounds, freshness, that the end states of different shards belong to one moment, splits, validator conduct. The network state is computed by the final verifier, not in a proof. Proofs of the five circuits are tied to one genesis, specification and segment; a span proof alone is not. The error calculation for one proof tree and for all proofs of an application is outstanding. A second verifier of the proofs needs the source named in §6 and §12 or an equal implementation; the vectors hold every proof with its statement.

## 14. Test vectors and the second verifier

[`aggregation/join/testdata/vectors`](../aggregation/join/testdata/vectors). Every object in it passes the final checks, and the other values are computed by the functions the verifier uses. `SHA256SUMS` lists all files. Bytes are lower-case hex; a list of field elements is one string of decimal numbers separated by spaces; a value that is absent is `null`.

- `poseidon2.json`: `modulus`, the round constants (§3), known answers `permutation` (`input`, `output`) and `sponge` (`input`, `digest`).
- `manifest-<specification ID>.json`: the manifests of the two specification IDs a verifier of the vectors supports, with one shape. `unicity-join-t2` is a test release with other keys, not for use.
- `<case>.json`. Trusted inputs: `genesis` (`network`, `partition`, `entry_id`, `shards`, `round`, `time`, `root`; recorded with them: `bytes`, the hashed bytes, and `digest`); `schedule` (steps with `segment`, `specification`, `pin`, `closing`, and `manifest`, the file of the release with that pin, `null` if there is none); for a history the requested shard, `history.shard`. The object files are named by `segments[i].object` and `history.object`.
- `segments`: one entry per network object, in order: `segment`, `specification`, `pin`; `join_key` (`K_J`); `context_input` (24 elements), `context`; `object_bytes`, `object_sha256`; `role`, `slots`, `weight` as in the object; `anchors` and `ends` (states in scheme order); `changed`, per changed slot: `slot` (index in scheme order), `position` (from 0), `listed` (76 elements), `input` (the 88 elements of the list step), `digest` (after this entry); `proof`, `null` for role 0: `circuit` (the manifest member: `wraps[0]`, `wraps[1]`, `wraps[2]`, `merge_leaf`, `join`), `statement` (93 elements), `input` (the 96 elements hashed), `digest`, `artifact_statement`, `proof_bytes`, `proof_sha256`; `tree_leaves` (`leaf` of every slot), `tree_root` (`tree(all, 0)`), `network_state`.
- `history`: `null`, or for the history object in the last segment the fields of a `segments` entry without `slots`, `anchors`, `ends`, `changed`, the tree and `network_state`, and with `shard`, `start`, `end`.
- `result`: `accepted`, `segment` (of the last step), and `ends` with `network_state`, or `end` for a history.
- `refused.json`: what must be refused whatever the proofs are, with the `reason` of the reference verifier. An entry with `object` changes one object of its `case`, the history object if the case has one and otherwise the last network object: `edits` (`[offset, bytes]`, in order), then `truncate` (new length), then `append`. An entry with `schedule` gives another schedule for its `case` and uses the first `objects` network objects of the case and no history.

Cases: `history-none`, `history-wrap-small`, `-medium`, `-large`, `history-join` (weight 3); `network-none`, `network-merge-leaf`, `network-join-idle` (three of four shards changed); `chain-one-release` (two segments, the last closing state pinned), `chain-three-segments` (two releases, a pinned closing state, a last segment without a change), `chain-history` (a shard history after a closing checkpoint).

[`verify_outer.py`](../aggregation/join/model/verify_outer.py) computes the outer values a second time: framing, states, genesis, schedule, context, lists, network state and the expected artifact statement, with its own Poseidon2. Of a verifier description it checks header, lengths and the place of the key. The bodies of descriptions and proofs, and the verification of the proofs, are left to the Rust verifier. It was written from this text and the vector files without the Rust code. It reproduces every recorded value and refuses every entry of `refused.json`.
