# Consistency-proof circuit: design

The target is the production `aggregator_rsmt_v1` format, RSMT v6a and Plonky3. A benchmark proves both tables with the two buses. The production wrapper, deployment revision and performance of a complete server integration remain open.

**Reading the numbers.** **D** marks derived results, specifications, indices, versions and chosen constants throughout, including all unmarked equations, identifiers and method descriptions. **M** marks measurements, with commands and machines in section 16. **E** marks estimates, including calculations on rounded traffic assumptions. A label applies to the whole paragraph, list or table unless a more specific label overrides it. kB, MB and GB are decimal. A committed cell is a base-field element before low-degree extension (LDE). One quintic column costs five cells.

## 1. Summary

For given old and new roots, an old-root absence flag, a reference time and a signed count, prove existence of a batch and postorder stream accepted by the production verifier. Use one batch proof, four SHA rounds per row, feed-forward inside Hash and a single structural table. There is no preprocessing commitment. The verifier derives common data from the profile.

|part D|main|preprocessed|lookup in base cells|quotient in base cells|query width|opening powers|
|---|---:|---:|---:|---:|---:|---:|
|Hash, per instance|496|0|10|10|516|1,022|
|Tree|213|0|55|10|278|546|

**E** At 250 leaves into 1 M, sharing yields 11,846 compressions. Each uses 17.565 Hash rows, 8,712 main or 9,064 committed cells on average before padding. The full mixed-height shape costs 137.54 million padded cells. With equal heights a single Hash instance costs 208.14 million including Tree. Four instances at log height 16 reduce the total to 153.49 million.

**M** At rate 1/4 on the Mac M5 Pro, that mixed-height batch proved in 0.572 s, verified in 2.57 ms and occupied 537 kB on the wire. Padding both tables to the same height gave 0.963 s, 2.64 ms and 539 kB. **D** The library's single-height calculation yields 105.61 bits for the latter. Treat the mixed-height numbers as performance results until the corresponding budget is supported (section 5).

**E** For the **equal-height profile** at 1/4, minimize cells using four Hash instances for 250 / 1 M and three in the other primary cases. The following figures are planning estimates, including preparation. Use section 13.7 to trade proof bytes against cells. Times are seconds / new leaves per second.

|new / old|Hash instances|common log|Mac plan|Ryzen plan|proof MB|
|---|---:|---:|---|---|---:|
|250 / 1 M|4|16|0.77 / 323|4.01 / 62|1.112|
|250 / 100 M|3|17|1.10 / 226|5.93 / 42|0.927|
|1,000 / 1 M|3|18|3.60 / 278|12.31 / 81|0.954|
|1,000 / 100 M|3|19|7.15 / 140|24.33 / 41|0.975|

**E** Primary forecast for 250 into 1 M with **unequal heights**. Each time cell gives seconds per proof / new leaves per second. The Ryzen comparison applies the original 15% allowance to measured Hash proving times. The planning columns include trace generation and use the measured Mac batch overhead as a proxy on Ryzen. Section 13 states the assumptions and gives all six workloads.

|rate|queries|Mac plan|Ryzen prove only, +15%|Ryzen plan|proof MB|
|---|---:|---|---|---|---:|
|1/2|184|0.49 / 506|1.21 / 207|2.42 / 103|0.987|
|1/4|90|0.64 / 388|2.09 / 120|3.71 / 67|0.544|
|1/8|60|0.94 / 266|3.50 / 71|5.53 / 45|0.397|
|1/16|45|1.61 / 156|6.34 / 39|9.68 / 26|0.323|

**E** Start with 250 leaves for latency. For the mixed-height option, 1,000 leaves with two Hash instances gives the best modeled sustained rate among the primary cases. At rate 1/4 the Mac estimates are 520 and 350 leaves/s for trees of 1 M and 100 M respectively. The Ryzen 5 3600 measurements do not support a forecast of 250 leaves/s on that machine. A faster production server needs its own batch run. No hard one-second requirement applies. At 250 leaves even the smallest listed proof is larger than the native envelope.

## 2. Statement

### 2.1 Relation

Public values: `old_root` (32 bytes), `old_absent` (flag), `new_root` (32 bytes), `tau` (reference time), `n` (number of new leaves).

Witness: a batch `B = ((k_1, x_1), …, (k_n, x_n))` of 32-byte keys and 32-byte transaction hashes, and an opcode stream `π` over `S`, `L`, `N(d)`, `O`, `O_L` in post-order.

The proof shows that `rsmt-verify` accepts `verify_consistency(π, old, Some(new_root), B, tau)`, where `old` is `None` if `old_absent = 1` and `Some(old_root)` otherwise. The Go mirror in the root chain implements the same function.

Hash inputs are the production ones:

| hash | message | blocks |
|---|---|---|
| leaf value | `82 58 20 ‖ x[32] ‖ 1a ‖ tau[4]`, 40 bytes | 1 |
| leaf | `00 ‖ key[32] ‖ value[32]`, 65 bytes | 2 |
| node | `01 ‖ depth[1] ‖ region[32] ‖ left[32] ‖ right[32]`, 98 bytes | 2 |

### 2.2 Restrictions (the profile)

A witness belongs to the compression profile when all of the following hold. Use native verification for inputs outside it.

- Transaction hashes are exactly 32 bytes and values of `O_L` are exactly 32 bytes. The byte format allows other lengths; production never produces them. Six of the twelve reference fixtures declare transaction hashes shorter than 32 bytes and are outside the profile; of the other six, three have an empty batch and three exercise the circuit.
- `2^16 ≤ tau < 2^32`, so that the shortest CBOR form of `tau` is `1a` plus four bytes. Real reference times are Unix seconds and stay in this range until the year 2106. Other lengths change the padding position and the length field of the value hash; they would be a second variant of two constant tuples (section 7.3) and are outside this profile.
- `1 ≤ n ≤ 2^20` (the decoder's limit). The empty batch is handled outside the circuit, as in the reference verifier: no proof, old root equals new root.
- A feasible whole-family assignment and a permitted shape exist under section 11 for the selected profile.

### 2.3 What the verifier wrapper does outside the proof

1. Read the authenticated round context, including the signed batch count, roots and reference time. Require equality with the claimed values before converting anything to field elements. Decode an optional old root using an explicit Boolean absence flag. Absence requires zero bytes. A present all-zero digest remains present.
2. At n=0 handle the native empty case only. Require an empty stream and equal optional roots, including their presence flags. No STARK is needed.
3. Otherwise require a present 32-byte new root and a 32-byte encoding for the old root. Check the original integer bounds 1…2^20 and 2^16…2^32−1 for n and tau. A prover with input outside the compression profile can use the native envelope under its normal rules. Never reinterpret a failed STARK as a successful native verification.
4. Construct the exact public vector in section 9. Choose the permitted profile from the protocol version, validate the shape (section 11), derive common data and run verification. Require a canonical proof encoding and exact input consumption.

**Native inputs.** The prover reads a big-endian u32 count, then n pairs of key[32] and u16-length-prefixed transaction hash. The rest is the stream, consumed to EOF. Tags in hex are 00 for S plus digest[32], 01 for L, 02 for N plus depth[u8], 03 for O plus depth[u8], region[32], left[32], right[32], and 04 for O_L plus key[32] and a u16-length-prefixed stored value. Both lengths are big-endian and must be 32 in this profile. Parse with checked lengths and reject unknown tags. This serializer constructs a native witness from the extracted rows. The statement covers the existence of this native witness. It exposes no commitment to a separately supplied envelope.

The batch is private input. This is a non-hiding proof. Query openings can reveal trace rows. The claim excludes data availability, transaction validity and binding to an externally supplied list beyond the authenticated public values.

## 3. Hash arithmetization: comparison

### 3.1 Candidates

Normalize by compression for storage, and sum widths over all tables for query bytes. Write m/u/v/z for main, preprocessed, lookup and quotient base columns. In a non-hiding two-adic proof, degree d needs c=nextpow2(max(2,d)−1) chunks and blowup at least c. With f positive fraction columns, v=5(f+1), otherwise v=0. z=5c. Width W=m+u+v+z. With shifted-main and shifted-preprocessed flags a,b, the number of opening powers is P=(1+a)m+(1+b)u+2v+z. Every additional instance contributes its full W to each query.

|candidate|cost per compression|width and degree|decision|
|---|---|---|---|
|Stock one-row `p3-sha256-air`|7,728 main cells|7,728/0/0/10 standalone, d=3, W=P=7,738|At 90 queries the rows alone cost 2,785,680 bytes. A live mask and one lookup add 11 to W and 21 to P.|
|Four-slot bit rows with internal feed-forward|E 8,712 main, 9,064 committed at the first primary size|496/0/10/10, d=3|Chosen. Supports all three family lengths without preprocessed masks.|
|Fixed tiling and external feed-forward|D 8,095 to 9,099 committed for the candidates in section 3.4, before padding and the fixed byte table|d=3, several matrices|Useful at some heights. Wider queries and a separate byte interface.|
|Sparse byte windows|D 12,917 at d=3 or 9,807 at d=5 before fixed tables|6,656/1/6,250/10 or 6,656/1/3,130/20|Lookup-heavy.|
|Pairs of bits per cell|D 5,286 plus byte table|496/42/15/40 for the eight-slot core, d=9|Needs 8× LDE, which costs more than the ordinary cubic layout at 4×.|
|Binary field|D 23,712 bits = 2,964 bytes|d=2, multilinear PCS|Experimental, section 3.3.|

**D** Hash has 4·(96+12)+24+16+19+5=496 main columns. The state chains and schedule alone have 68·64+64·32=6,400 independent storage positions in a layout that writes every bit explicitly. This bound applies only to that representation. The published one-row source adds 16 state limbs, 48·6 schedule helpers, 64·12 round helpers and 256 output bits. A full single-table proof with all these columns differs from a raw trace comparison.

**D** One sparse construction cuts the bytes of a,e,W at rotation and shift residues. Dense bytes plus spread pieces take 4·(68·10+64·6)=4,256 fields and 800 queries. Parity, majority and the two ANDs of choice take 4·(5·64+2·48)=1,664 fields and queries. Add 704 carries and 32 output bytes. Packing same-bus fractions in pairs gives 400+832+16+1 fractions. Groups of four give 200+416+8+1. A tagged parity/high-bit table over eight base-four digits needs 2^17 rows, rising to 2^21 or 2^25 at ten or twelve digits. Direct three-operand byte operations require up to 2^24 combinations each. Nibbles reduce the rows but require 8·(4·64+2·48)=2,816 queries for XOR3/Ch/Maj, already 7,040 fraction cells at degree three.

**D** With paired bits x=0…3 enforce quartic membership, high=x(x−1)(7−2x)/6 and low=x−2 high. Composed bit functions reach degree nine. At eight slots, 68·593/8+245=5,285.5 cells. The 8× expansion exceeds 4·8,295 for the ordinary eight-slot core and external finish.

### 3.2 Measurements behind the choice

Mac M5 Pro, 18 threads, BabyBear, arity-8 folding. **M**

| table | commitment hash | rows | compressions | rate / queries | proving time | proof | peak memory |
|---|---|---:|---:|---|---:|---:|---:|
| one row (`p3-sha256-air`), quartic | Keccak-256 | 2^14 | 16,384 | 1/2 / 100 | 0.259 s | 3,349 kB | 1.1 GB |
| one row, quartic | Keccak-256 | 2^14 | 16,384 | 1/4 / 64 | 0.363 s | 2,207 kB | 2.1 GB |
| one row, quartic | Keccak-256 | 2^14 | 16,384 | 1/8 / 40 | 0.613 s | 1,437 kB | 4.1 GB |
| `Hash`, quintic | Keccak-256 | 2^18 | 14,926 | 1/4 / 90 | 0.352 s | 407 kB | 2.4 GB |
| `Hash`, quintic | SHA-256 | 2^18 | 14,926 | 1/2 / 184 | 0.225 s | 690 kB | 1.2 GB |
| `Hash`, quintic | SHA-256 | 2^18 | 14,926 | 1/4 / 90 | 0.319 s | 384 kB | 2.4 GB |
| `Hash`, quintic | SHA-256 | 2^18 | 14,926 | 1/8 / 60 | 0.520 s | 285 kB | 4.8 GB |
| `Hash`, quintic | SHA-256 | 2^17 | 7,462 | 1/16 / 45 | 0.457 s | 215 kB | 4.8 GB |
| `Hash`, quintic | SHA-256 | 2^19 | 29,850 | 1/4 / 90 | 0.645 s | 406 kB | 4.8 GB |

The one-row runs used the quartic extension and different query counts. Compare those rows as measured baselines only. At q=45 the standalone query payload alone is 4·45·7,738=1,392,840 bytes before authentication and OOD values. The narrow table reduces wire size substantially at comparable throughputs.

Commitment hash. In one session the prototype took 0.372 and 0.381 s with Keccak-256 and 0.336 and 0.332 s with SHA-256 (2^18 rows, rate 1/4, **M**): SHA-256 commitments are 10 % faster on this machine, which has SHA-256 instructions. The proofs are 6 % smaller, but only because the Keccak configuration of the library keeps a digest as four 64-bit words, which the serialisation writes in about 38 bytes instead of 32. All figures from here on are for SHA-256 commitments.

Proving time is linear in the number of rows and in the blowup: 0.86, 1.22, 1.98 and 3.5 µs per row at rates 1/2, 1/4, 1/8 and 1/16 (**M**), that is about 0.48 µs per row plus 0.19 µs per row for each unit of blowup, the inverse of the rate (**D**). The quartic extension is 5 % faster and its proof 4 % smaller (0.302 s, 371 kB **M**), but it does not reach the security target (section 5.2). KoalaBear with its quintic extension is equal to BabyBear (0.322 s, 384 kB **M**).

### 3.3 Binary-field stack

`prove_hash_binary` of Plonky3 v0.8.0 (multilinear proof system, Boolean trace, 23,712 bit columns, quadratic). **M**, Mac, 18 threads, about 97 bits by its own report:

| compressions | proving time | proof | verification | peak memory |
|---:|---:|---:|---:|---:|
| 2^12 | 0.112 s | 962 kB | 37 ms | |
| 2^14 | 0.192 s | 1,047 kB | 38 ms | 1.0 GB |
| 2^16 | 0.557 s | 1,168 kB | 39 ms | 3.1 GB |

**D** The largest measured binary case gives about 118,000 compressions/s. The four-slot prototype yields about 47,000 at 1/4 and 66,000 at 1/2. These are hash-only runs at different settings. The binary path needs a characteristic-two multiset argument, bit-oriented counters and comparisons, its own transcript and a different recursion verifier. The 0.9.0-rc.2 packages include a directional product bus with ProductGKR. No complete binary Tree measurement at the target security level establishes a sufficient advantage to replace the prime-field implementation.

### 3.4 Choosing the layout

**D** Compare an alternative that concatenates 68 slots per retained compression. At r slots let a=r/gcd(4,r). Its core m=108r+2(16−r)+2max(7−r,0) includes queues for two schedule inputs. It uses 4r+5a preprocessed columns for constants, masks and edge tags, 5(a+1) permutation cells and 10 quotient cells. An external finish table costs 128/2/105/10=245, a byte table costs 256·17 cells. Both have only local main reads. The core has a shifted main read. With P₂ denoting a power-of-two ceiling, the hash total is Wcore·P₂(ceil(68N/r))+245·P₂(N)+4,352. This form sends six edge tuples per block to the finish table and a 112-field block tuple to the caller. It also requires midstate and byte handling in the caller.

**E** Same N after sharing on both sides. Hash costs in millions include main, masks, permutation and quotient. Exclude all structural callers from both. The two right columns give combined Hash-only W, including all instances and helper tables. The last two rows compare a narrow external variant for scale.

|new / old|external r|external cells M|internal cells M|external W|internal W|
|---|---:|---:|---:|---:|---:|
|250 / 1 M|14|112.61|135.27|1,919|516|
|250 / 100 M|10|164.93|169.08|1,459|1,032|
|1,000 / 1 M|12|382.28|405.80|1,659|1,032|
|1,000 / 100 M|10|643.63|608.70|1,459|1,032|
|10,000 / 1 M|5|2,858.95|2,705.33|913|1,032|
|10,000 / 100 M|5|5,589.44|4,869.59|913|1,032|

**E** The best external cell counts among r=4…16 at the primary sizes use 13, 10, 11 and 9 slots, giving 109.33, 164.93, 374.41 and 606.93 M cells respectively. The first is a meaningful saving, but the r=13 hash tables alone have W=1,869 and cost over 672 kB in sampled rows at 90 queries. The measured complete four-slot proof is smaller. **D** Four structural tables of 104, 410, 168 and 180 main columns would total 862 before auxiliary tables. The single Tree uses 213 by reading the right child from the preceding row and sharing record cells. Saving 649 main columns alone avoids 233,640 query bytes at 90 queries.

**D** Four rounds fit the four-word history of each chain in the preceding row. Two slots would require at least 128 additional history bits for two missing a,e pairs if using the same direct reads. At eight or sixteen slots, state-only rows waste four or twelve slots each. At four slots the 16 round rows are compulsory. The chosen design adds one F per compression and one Iv or Ic per input that cannot continue from the preceding F. Eliminating a 16-cell input-state copy saves at most 3.1% of Hash width and needs another authenticated data path. Replacing the sixteen flags by four digits requires separate constant selection and successor checks. The current delay line already combines the third addend in transit, using 24 cells instead of 30. Changing the carry encoding or removing a child copy in Tree gives little end-to-end benefit compared with eliminating a height doubling. Keep the existing columns.

## 4. Fewer compressions

### 4.1 Counts

With `S`, `O`, `V` the numbers of `S`, `O` and `O_L` opcodes, `L` the number of new leaves and `K = S + O + V`: junctions `J = L + K − 1`, old-side node hashes `B = max(K − 1, 0)`, compressions without sharing `C = L + 2(J + B + O + L + V)` (**D**).

### 4.2 Shared first block of the two hashes of a junction

A junction with both children present before the round is hashed twice: `H(01 ‖ d ‖ p ‖ l0 ‖ r0)` for the old state and `H(01 ‖ d ‖ p ‖ l1 ‖ r1)` for the new one. The first block is `01 ‖ d ‖ p ‖` the first 30 bytes of `l`. If the left child is unchanged (`l0 = l1`) both first blocks are the same 64 bytes, and one compression serves both hashes. An unchanged right child alone cannot justify reusing the first block. Reusing an entire second compression would require both the same input state and the same remaining bytes. This design retains both second occurrences.

In `Tree` the junction row sets a flag `share`, constrained by `share · (l0 − l1) = 0` for the 15 limbs of the left digest that lie in the first block. In `Hash` the second block of the old-side hash starts from a copy of the state that the new-side second block started from (row kind `I` with copy, section 6). No bus multiplicity is involved: every tuple is still sent once and received once, so the occurrence-counting problem of deduplicated lookups does not arise. Soundness: with `share = 1` the two first blocks are equal as byte strings, so by determinism of SHA-256 the state after them is the same. Completeness: the flag is optional and may always be 0.

With `X` the number of junctions whose left child is an `S` (**E**: `X = S/2` by symmetry), the number of compression occurrences is `N = C − X`. **E** The table applies that policy.

| new leaves / old tree | S / O / V | J / B | C | X | N | saved |
|---|---|---|---:|---:|---:|---:|
| 250 / 1 M | 2,600 / 70 / 180 | 3,099 / 2,849 | 13,146 | 1,300 | 11,846 | 9.9 % |
| 250 / 100 M | 4,260 / 70 / 180 | 4,759 / 4,509 | 19,786 | 2,130 | 17,656 | 10.8 % |
| 1,000 / 1 M | 8,400 / 280 / 720 | 10,399 / 9,399 | 44,596 | 4,200 | 40,396 | 9.4 % |
| 1,000 / 100 M | 15,050 / 280 / 720 | 17,049 / 16,049 | 71,196 | 7,525 | 63,671 | 10.6 % |
| 10,000 / 1 M | 51,200 / 2,700 / 7,200 | 71,099 / 61,099 | 314,196 | 25,600 | 288,596 | 8.1 % |
| 10,000 / 100 M | 117,300 / 2,800 / 7,200 | 137,299 / 127,299 | 579,196 | 58,650 | 520,546 | 10.1 % |

**D** For an arbitrary accepted stream use X=Σshare and N=C−X. The S-left policy estimates X without assuming every legal proof is generator-minimal. T13 tests only the first 30 bytes of the left child. The two remaining bytes travel separately in each second block. A prover may choose any eligible subset that fits its shape.

### 4.3 Constant parts of second blocks

In the second block of a node hash, words 9 to 14 are zero and word 15 is the length; in the second block of a leaf hash only one byte is free. In a table with uniform columns a constant bit still occupies a cell, so nothing is saved unless these blocks get their own, narrower table. **D** Let Dn=J+B+O. Counting only the tag, fixed padding and length bits, common value suffix and IV gives 8(Dn−X)+240Dn+512(L+V)+256L+256(Dn−X+2L+V) bit cells. **E** This is 3.37–3.57% of 7,728N across the six shapes. Even eliminating the 48 expansions of each leaf tail at 36 cells each would save at most about 1.34% of that baseline. Each extra table adds its full width to every query. Rejected.

### 4.4 Specialised tables per hash kind

Rejected for the same reason. `Hash` does not know hash kinds at all: the requester supplies domain byte, padding and length as constants in its tuples (section 7).

### 4.5 Equal suffix of the value hash

All value hashes end with the same bytes (`1a ‖ tau ‖ 80 ‖ 0… ‖ length`), but the message is a single block and the transaction hash precedes the suffix, so there is no common state to reuse.

### 4.6 Rows per workload

**D** A one-block message occupies 18 rows of `Hash`, a two-block message 35, a junction pair with shared first block 53 (section 6.1). Rows of `Hash` = `18·L + 35·(J + B + O + L + V) − 17·X` because a shared 53-row family replaces two 35-row families. **E** The resulting workload sizes are below.

| new leaves / old tree | `Hash` rows | rows per new leaf | `Tree` rows (`2J + 1`) |
|---|---:|---:|---:|
| 250 / 1 M | 208,080 | 832 | 6,199 |
| 250 / 100 M | 310,170 | 1,241 | 9,519 |
| 1,000 / 1 M | 709,530 | 710 | 20,799 |
| 1,000 / 100 M | 1,118,505 | 1,119 | 34,099 |
| 10,000 / 1 M | 5,068,230 | 507 | 142,199 |
| 10,000 / 100 M | 9,143,880 | 914 | 274,599 |

**E** The first row uses 208,080/11,846=17.565 rows per compression, or 8,712.4 main and 9,063.8 committed Hash cells. Including the unpadded Tree gives 9,209.2 cells per compression. Section 13 adds padding.

## 5. Proof system and security

### 5.1 Configuration

**D** Use the non-hiding two-adic `p3-batch-stark` system with `TwoAdicFriPcs` and `p3-lookup` LogUp. The application hash is always standard padded SHA-256. The benchmark profile uses the following components.

- BabyBear p=2^31−2^27+1=2,013,265,921, two-adicity 27, `BinomialExtensionField<BabyBear,5>`, floor(log₂(p^5))=154 bits.
- `Radix2DitParallel`, binary `MerkleTreeMmcs`, cap height zero. Serialize field rows with `SerializingHasher<Sha256>`. Combine two 32-byte digests with `Sha256Compress`, one compression from the SHA-256 IV on the concatenated 64 bytes, big-endian output, without padding. Use `ExtensionMmcs` over the same base implementation. Use `SerializingChallenger32<BabyBear,HashChallenger<u8,Sha256,32>>` for Fiat–Shamir.
- Degree 3, two quotient chunks per instance, no preprocessed or periodic columns, current and next main opened, current and next permutation opened. No hiding codewords or lookup budget overrides.
- Maximum log folding arity 3, log final polynomial length 8, arity schedule derived from the sorted distinct LDE heights. Query grind 16 bits, opening-batch grind 12 bits. Zero lookup, per-fold and OOD grinding. Apply each credit only at its challenge.

### 5.2 Parameter sets and shape

**D** Let k be the number of Hash instances, T the padded Tree height, Hᵢ the padded Hash heights and h=log₂ max(T,Hᵢ). Use one Tree followed by the k Hash instances. For each AIR construct the actual symbolic layout after lookup packing. Assert all widths and the maximum constraint degree before accepting the configuration.

|AIR M, v0.8.0|base pins|extension pins|fractions|count weight|public values|degree|chunks|
|---|---:|---:|---:|---:|---:|---:|---:|
|Tree|312|13|10|19|37|3|2|
|Hash|635|4|1|1|1|3|2|

**D** In `p3_batch_stark::num_batched_openings` pass (m,true,0,false,2,f,5,OpeningShape::new()). This gives 2m+10(f+1)+10 per instance. Sum over the batch. The calculator inputs for an equal-height report, or a reference calculation at maximum height, are as follows.

- `StarkAirParams` uses 325+639k constraints, maximum degree 3, two chunks per instance and max_combo=2. Counts include the fraction pins and accumulator constraints. Recompute if emitting a different number of equivalent scalar constraints.
- `InstanceShape` uses h, 154 modulus bits, 128 collision bits and 546+1,022k batched powers. These are 1,568, 2,590, 3,612 or 4,634 powers. The powers include all quotient and expanded permutation coordinates.
- `LogUpAir` uses 19+k per-row denominators at the maximum height, message width 53 and zero once-per-proof interactions where the API has that field. Use the resulting `logup::security_term` explicitly in the extras of both reports. Do not replace denominator counts by fraction counts.
- Set `FriRegime` and `GrindingSites` as above. Call `proven_security_report` and `conjectured_security_report`. Record the winning list parameter, the unique-decoding report, every component and the overall bits. The library uses the better of unique decoding and Johnson list decoding under its round-by-round model.

**D** Single-height reference outputs at the stated h and k. The rate columns are the library's proven-model bits at query counts 184, 90, 60 and 45 respectively. The final two columns give unique-decoding alone and random-words conjecture at 1/4. The calculator code used for this table is the same in v0.8.0 and 0.9.0-rc.2 for these modules. Separate accounting is required for mixed heights.

|h / k|1/2|1/4|1/8|1/16|unique 1/4|conjectured 1/4|
|---|---:|---:|---:|---:|---:|---:|
|16 / 4|107.51|105.75|105.73|105.69|77.03|127.70|
|17 / 2|107.40|105.69|105.67|105.61|77.03|126.83|
|17 / 3|107.40|105.69|105.67|105.61|77.03|126.76|
|18 / 3|107.27|105.61|105.59|105.52|77.03|125.76|
|19 / 3|107.11|105.52|105.49|105.40|77.03|124.76|
|18 / 1|107.27|105.61|105.59|105.52|77.03|125.90|
|18 / 2|107.27|105.61|105.59|105.52|77.03|125.83|
|19 / 2|107.11|105.52|105.49|105.40|77.03|124.83|
|20 / 2|106.92|105.41|105.38|105.27|77.03|123.83|
|22 / 2|106.46|105.12|105.07|104.93|77.03|121.83|
|23 / 2|106.18|104.94|104.87|104.71|77.03|120.83|
|23 / 4|106.18|104.94|104.87|104.71|77.03|120.70|
|24 / 4|105.87|104.72|104.66|outside profile|77.03|119.70|

**D** Default 1/4 with 90 queries. Select 1/2 with 184 for low latency or memory, 1/8 with 60 for a smaller proof, and 1/16 with 45 only when memory allows. The original quartic comparison at log height 18 and 90 queries gave about 90 bits with 4,096 opening powers, 4,096 constraints, 32 interactions and maximum width 64. Keep the quintic field.

### 5.3 Scope of the budget

**D** Record the following components for the exact accepted shape.

|component|accounting|
|---|---|
|AIR composition and DEEP|Use the actual constraint count, degree, two-point opening pattern, chunk count and selected list regime.|
|LogUp|Dₗ=19T+ΣHᵢ denominator slots. Fingerprint and zero-denominator allowance ≤55Dₗ/2^154. The maximum-height input above bounds Dₗ by (19+k)2^h.|
|Multiplicity arithmetic|Exact by section 10.5. This is separate from fingerprint error.|
|FRI and batching|Use the actual opening powers and supported fold schedule, with the grinds of 5.1.|
|Merkle and transcript|128-bit collision assumption in the model. Include the protocol encoding and Fiat–Shamir assumptions of the pinned implementation.|

**D** Height profile. The inspected `security/src/fri.rs` at `0d803737` documents a restriction to words of equal height. For an arity a fold that introduces a shorter word, the new word carries the a-th power of the challenge. The ordinary estimate prices degree a−1. For example, trace logs 18 and 13 fold through 15,13,10,8. The 15→13 step also introduces Tree. Replacing both heights by 18 in the ordinary calculator does not describe that operation.

For a release using the unextended calculator, select **equal heights** and check the actual profile. This is implementable with the original constraints by adding prefix padding to Tree and suffix padding to Hash. The performance option uses different heights. Enable it for deployment only with a reviewed bound that covers the unequal inputs. Reconstruct the schedule from all heights, include the short final fold and the injection of each shorter word, require one admissible list parameter for all inputs and account for composition, DEEP, batching and lookup terms under the same decoding assumptions. Apply the same profile check in the verifier and the prover. A calculation for the largest input alone is only a comparison figure.

**D** Require at least 100 bits in the applicable proven-model calculation at the accepted shape. If a configuration cannot be priced on that basis, use a supported profile or the native envelope. Retain the application's authenticated-prior-tree and SHA-256 binding assumptions separately. A calculator output is conditional on its underlying model and implementation.

#### Integration and release checks

The security calculation applies to a circuit revision, its pinned dependencies and the set of proof profiles the verifier accepts. One reviewed report can cover multiple integrations of that configuration.

1. **Circuit release.** Run the [revision-1 budget test](../crates/verifier/src/setup.rs) from the workspace root. Check that the calculator inputs in §5.2 still match the implemented AIRs and lookups. Record the circuit commit, dependency lock, covered profiles, test output and review decision with the release.
2. **Integrator.** Before first deployment and on upgrades, confirm that the build and every profile your application accepts are covered by the reviewed report. You can reuse the report for the same configuration or a subset of its profiles. If you maintain a modified configuration, obtain a calculation and review covering the changes before enabling it.
3. **Runtime.** Supply the authenticated statement and permitted rate to the verifier for each proof. The verifier checks the proof against the selected profile. Neither verification nor C startup runs the calculator. Changes in leaf count, workload or machine require no new calculation while the accepted profiles remain covered.

To reproduce the release check, run

```sh
cargo test --locked -p verifier --lib setup::tests::admitted_shapes_meet_budget -- --exact --nocapture
```

Confirm that the named test ran and passed. It checks all 168 equal-height combinations of rates 1/2, 1/4 and 1/8, common log heights 9 through 22 and one through four Hash instances. The C interface uses the 56 quarter-rate combinations. The test asserts at least 100 proven-model bits for each combination and prints the minimum. With Plonky3 pinned at `0d803737`, the observed minimum was 105.07 bits. The [workspace CI](../.github/workflows/ci.yml) also runs this test.

Recheck the model inputs and rerun the calculation when changing the AIR or lookup layout, field, commitment or transcript, proof parameters, allowed heights or proof-system dependencies. The test contains explicit model inputs, so changing the implementation can require updating the test. **Unequal heights remain outside this report.** Enabling `mixed-height` or rerunning the equal-height test cannot qualify them for deployment. They require the separate review described above.

### 5.4 Transcript

**D** Fix the input to the serializing challenger before constructing the batch transcript. For this specification use ASCII `aggregator_rsmt_v1/consistency/air-v2`, one zero byte, then big-endian u32 fields in this order. A different protocol or dependency encoding requires a new profile and vectors.

1. Profile revision, field modulus, extension degree, log blowup, queries, query grind, batch grind, maximum log arity, log final length, cap log, and number of AIRs. Revision 1 selects the equal-height configuration above. Reserve revision 2 for the reviewed mixed-height profile.
2. In batch order, per AIR, kind (0 Tree, 1 Hash), log height, main width, preprocessed width, number of public inputs, permutation extension width, quotient chunks and base (zero for Tree).
3. For each AIR in order, number of bus groups before packing. For each group encode the bus id (0 local TREE, 1 global HASH), group kind (0 local, 1 ordinary, 2 exclusive), tuple width, branch/tuple count and absolute bound per branch in declaration order. Tree has one local group followed by seventeen ordinary groups. Hash has one exclusive group. The revision fixes the actual expressions, directions, tuple order, public encoding and all other constants. Hashing a shape alone does not specify those expressions, so the revision number must change whenever any of them changes. The verifier builds the tables and their lookups from its own code and reads none of it from the proof.

In v0.8.0 `BatchShape::domain_separator` seeds the library protocol, pattern and per-instance widths. The transcript observes degree bits, the common main commitment and public values before the lookup pair. The pattern includes public lengths and lookup presence/terminal count. The full declarations come from the trusted AIR definitions. Both parties derive the lookup layout from those definitions. Then follow permutation commitment and terminal values, composition challenge, quotient commitment, OOD challenge and evaluations, and the PCS opening protocol. Use the pinned transcript implementation throughout.

**E** Recursion cost is dominated by row and Merkle hashing. For 90 queries, about 50 blocks of opened input data per query plus authentication of three input trees and the FRI commitments already require order 10^4 SHA compressions, before transcript work. The native profile prioritizes SHA hardware. A future Poseidon2 commitment and challenger profile needs independent parameters, domain separation, vectors and measurements. The production tree and value hashes remain SHA-256.

## 6. Table `Hash`

### 6.1 Layout

SHA-256 with state `(a,…,h)` is written as two chains. `A[0..3] = (H3, H2, H1, H0)` and `E[0..3] = (H7, H6, H5, H4)` are the input state; round `t` (0 to 63) writes `A[t+4]` and `E[t+4]`:

```
E[t+4] = A[t] + E[t] + Σ1(E[t+3]) + Ch(E[t+3], E[t+2], E[t+1]) + K[t] + W[t]
A[t+4] = E[t+4] − A[t] + Σ0(A[t+3]) + Maj(A[t+3], A[t+2], A[t+1])        (mod 2^32)
W[t]   = σ1(W[t−2]) + W[t−7] + σ0(W[t−15]) + W[t−16]                      (t ≥ 16)
out    = (H0 + A[67], H1 + A[66], H2 + A[65], H3 + A[64], H4 + E[67], …, H7 + E[64])
```

**D** For the SHA-256 constants use the standard [FIPS 180-4](https://csrc.nist.gov/pubs/fips/180-4/upd1/final) definition. In increasing word order the IV is `6a09e667 bb67ae85 3c6ef372 a54ff53a 510e527f 9b05688c 1f83d9ab 5be0cd19` (hex). K[t] is the standard 32-bit round word, the first 32 fractional bits of the cube root of prime number t+1 for zero-based t. Use the exact integer constant array `p3_sha256_air::SHA256_K` or the FIPS table. Do not generate constants with floating point. Parse each input word big-endian.

A row has four **slots**. Slot `k` of a row holds one `A` word, one `E` word and one `W` word, each as 32 bits, least significant bit first. Row kinds:

| kind | content of the four slots |
|---|---|
| `Iv` | `A`, `E` = the SHA-256 initial value (`A[k]`, `E[k]` for `k = 0..3`) |
| `Ic` | `A`, `E` = copy of the input state of the preceding compression |
| `R0` … `R15` | row `Rr`, slot `k`: `A[4+4r+k]`, `E[4+4r+k]`, `W[4r+k]` (rounds `4r … 4r+3`) |
| `F` | `A`, `E` = feed-forward result: slot `k` holds `H'[3−k]` and `H'[7−k]` |
| `P` | padding, all flags zero |

Every round reads the four previous slots of both chains; with four slots per row these are always in the current or the previous row. An `Iv`, `Ic` or `F` row therefore serves directly as "the previous four slots" of the `R0` row that follows it.

A **family** is the row sequence of one message and everything that shares its first block:

```
one block (leaf value):          Iv R0..R15 F                               18 rows
two blocks (leaf, node):         Iv R0..R15 F R0..R15 F                     35 rows
two hashes sharing block one:    Iv R0..R15 F R0..R15 F Ic R0..R15 F        53 rows
```

The second compression reads the `F` row of the first as its input state. The third (`pc = 2`) reads an `Ic` row that repeats the input state of the second, which is the output of the first.

### 6.2 Columns (496)

| name | count | meaning |
|---|---:|---|
| `s[r]`, r = 0..15 | 16 | 1 on round row `Rr` |
| `fIv`, `fIc`, `fF` | 3 | row kind flags |
| `a[k][b]`, `e[k][b]`, `w[k][b]` | 3 × 128 | bits, k = 0..3, b = 0..31 (bit b has weight 2^b) |
| `ye[k][l]`, `ve[k][l]` | 16 | carry of the `E` equation of slot k, half l (0 low, 1 high): `qe = 2·ye + ve`, range 0..5 |
| `ya[k][l]`, `va[k][l]` | 16 | carry of the `A` equation: `qa = 2·ya + va − 1`, range −1..2 |
| `yw[k][l]`, `vw[k][l]` | 16 | carry of the schedule equation: `qw = 2·yw + vw`, range 0..3 |
| `d1[k][l]`, `d2[k][l]`, `d3[k][l]` | 24 | delay line of the schedule, unreduced 16-bit half sums |
| `hin[k][x][l]` | 16 | input state of the current compression, x = 0 for `A[k]`, 1 for `E[k]`, as 16-bit halves |
| `mid` | 1 | family counter |
| `pc1`, `pc2` | 2 | position of the compression in its family: 0 (both zero), 1 or 2 |
| `pa` | 1 | on `R0`/`R2`: the message piece is sent in aligned packing (otherwise shifted) |
| `out` | 1 | on `F`: the result is a digest sent on the bus |

Order of the columns in the prototype: `s`, `fIv`, `fIc`, `fF`, `a`, `e`, `w` (slot, then bit), the carries (slot, then equation E, A, schedule, then half, then `y`, `v`), `d1`, `d2`, `d3` (slot, then half), `hin` (slot, then `A`, `E`, then half), `mid`, `pc1`, `pc2`, `pa`, `out`.

Notation: `lo(X)` and `hi(X)` are the sums of bits 0..15 and 16..31 of a word with weights `2^0 … 2^15`; `X@j` for a slot `k` of the next row is the word `j` slots earlier: slot `k − j` of the next row if `k ≥ j`, else slot `4 + k − j` of the current row. Bit functions, all as polynomials of the bit cells: `x ⊕ y = x + y − 2xy`; `Σ0 = ROTR2 ⊕ ROTR13 ⊕ ROTR22`, `Σ1 = ROTR6 ⊕ ROTR11 ⊕ ROTR25`, `σ0 = ROTR7 ⊕ ROTR18 ⊕ SHR3`, `σ1 = ROTR17 ⊕ ROTR19 ⊕ SHR10`, each built as `(x ⊕ y) ⊕ z`, degree 3, where bit b of `ROTRn(X)` is bit `(b + n) mod 32` of `X` and bit b of `SHRn(X)` is bit `b + n` of `X` or zero; `Ch(e, f, g) = g + e(f − g)`; `Maj(a, b, c) = ab + c(a + b − 2ab)`. `en = Σ_r s[r]` (round row), `ens = Σ_{r≥4} s[r]` (row with computed schedule words).

### 6.3 Constraints on every row

| id | constraint | degree |
|---|---|---:|
| H1 | all `a`, `e`, `w` cells, all flags `s[r]`, `fIv`, `fIc`, `fF`, `pc1`, `pc2`, `pa`, `out` are Boolean | 2 |
| H2 | `tot · (tot − 1) = 0` with `tot = en + fIv + fIc + fF` (at most one kind) | 2 |
| H3 | `ye(ye − 1)(ye − 2) = 0`; `ya`, `yw` Boolean (always) | 3 |
| H4 | `en · ve(ve − 1) = 0`, `en · va(va − 1) = 0`, `ens · vw(vw − 1) = 0` | 3 |
| H5 | `pa · (1 − s[0] − s[2]) = 0`; `out · (1 − fF) = 0`; `pc1 · pc2 = 0` | 2 |
| H6 | `fIv · (lo(a[k]) − lo(IV[3−k])) = 0`, same for `hi`, and for `e[k]` with `IV[7−k]` | 2 |
| H7 | `fIc · (lo(a[k]) − hin[k][0][0]) = 0`, same for `hi` and for `e` | 2 |

H4 is the selector mechanism. Here and below a free v means free of its Boolean range condition only. On a row where an addition must hold, its `v` cell is Boolean and the carry is in range. On every other row `v` is unconstrained and takes whatever field value satisfies the addition equation, so the equations H12 to H14 can be imposed on all row pairs without multiplying a cubic by a selector.

First row: `s[r] = 0` for all r, `fF = 0`, `fIc = 0`, `mid = base + fIv`, where `base` is a public value of the instance (H8). Last row: `en + fIv + fIc = 0` (H9).

### 6.4 Constraints on consecutive rows (`cur`, `next`)

**D** Apply H10 through H14 exactly once per non-final source row using `when_transition()`. No transition runs from last to first. This differs from the cyclic two-row reads in the lookup argument. Use the same noncyclic convention for T16 through T21. The two-adic transition selector has polynomial degree one. A single factor on a cubic still fits the two-chunk bound.

Row-kind automaton (H10):

| constraint | meaning |
|---|---|
| `next.s[r+1] = cur.s[r]` for r = 0..14; `next.fF = cur.s[15]` | round rows advance, `F` follows `R15` |
| `(cur.fIv + cur.fIc)(1 − next.s[0]) = 0` | an `I` row is followed by `R0` |
| `next.s[0] · (1 − cur.fIv − cur.fIc − cur.fF) = 0` | `R0` only after `I` or `F` |
| `next.fIv · (cur.en + cur.fIv + cur.fIc) = 0` | `Iv` only after `F` or `P` |
| `next.fIc · (1 − cur.fF) = 0`, `next.fIc · (1 − cur.pc1) = 0` | `Ic` only after the `F` row of a second block |
| `next.s[0] · cur.fF · (cur.pc1 + cur.pc2) = 0` | chaining only after a first block |
| `(next.en − next.s[0] + next.fF)(next.pc1 − cur.pc1) = 0`, same for `pc2` | position constant inside a compression |
| `next.s[0] · cur.fF · (1 − next.pc1 + next.pc2) = 0` | chained block has position 1 |
| `next.s[0] · cur.fIc · (1 − next.pc2 + next.pc1) = 0` | block after a copy has position 2 |
| `next.s[0] · cur.fIv · (next.pc1 + next.pc2) = 0` | block after `Iv` has position 0 |
| `next.mid = cur.mid + next.fIv` | the counter steps at every `Iv` row |

The allowed successors follow: `Iv → R0`, `Ic → R0`, `Rr → Rr+1`, `R15 → F`; after `F` of position 0: `R0` (chain), `Iv`, `P`; after `F` of position 1: `Ic`, `Iv`, `P`; after `F` of position 2: `Iv`, `P`; after `P`: `P`, `Iv`. Degrees are at most 3.

Input state (H11), with `carry = next.en − next.s[0] + next.fF + next.fIc`:

- `next.s[0] · (next.hin[k][0][l] − half_l(cur.a[k])) = 0`, same for `e`: at `R0` the carried state is read from the bits of the preceding `I` or `F` row.
- `carry · (next.hin − cur.hin) = 0` for all 16 cells: unchanged through the compression and into a following `Ic` row.
- Feed-forward at `F`, with carry bits `c[k][x][l] = next.w[0][4k + 2x + l]` (16 otherwise unused bit cells of the `F` row):
  `next.fF · (lo(next.a[k]) − next.hin[k][0][0] − lo(cur.a[k]) + 2^16 · c[k][0][0]) = 0`,
  `next.fF · (hi(next.a[k]) − next.hin[k][0][1] − hi(cur.a[k]) − c[k][0][0] + 2^16 · c[k][0][1]) = 0`, same for `e` with `x = 1`.

Rounds, for each slot k of the next row, on every row pair (H12, H13), with `K_l = Σ_r next.s[r] · half_l(K[4r+k])` and all carries taken from the next row:

```
H12 (new E):
  lo(A@4) + lo(E@4) + lo(Σ1(E@1)) + lo(Ch(E@1,E@2,E@3)) + K_0 + lo(next.w[k]) − lo(next.e[k]) − 2^16·qe_0 = 0
  hi(A@4) + hi(E@4) + hi(Σ1(E@1)) + hi(Ch(E@1,E@2,E@3)) + K_1 + hi(next.w[k]) + qe_0 − hi(next.e[k]) − 2^16·qe_1 = 0
H13 (new A):
  lo(next.e[k]) − lo(A@4) + lo(Σ0(A@1)) + lo(Maj(A@1,A@2,A@3)) − lo(next.a[k]) − 2^16·qa_0 = 0
  hi(next.e[k]) − hi(A@4) + hi(Σ0(A@1)) + hi(Maj(A@1,A@2,A@3)) + qa_0 − hi(next.a[k]) − 2^16·qa_1 = 0
```

Schedule (H14), on every row pair. The delay line carries `W[t−16] + σ0(W[t−15]) + W[t−7]` forward over three rows as unreduced half sums; `X` below is `cur.w[k+1]` for k < 3 and `next.w[0]` for k = 3:

```
next.d3[k] = half(cur.w[k]) + half(σ0(X))                                   (both halves)
next.d2[k] = cur.d3[k] + half(next.w[k+1])   for k < 3;   next.d2[3] = cur.d3[3]
next.d1[k] = cur.d2[k]                       for k < 3;   next.d1[3] = cur.d2[3] + half(next.w[0])
lo(σ1(W@2)) + cur.d1[k][0] − lo(next.w[k]) − 2^16·qw_0 = 0
hi(σ1(W@2)) + cur.d1[k][1] + qw_0 − hi(next.w[k]) − 2^16·qw_1 = 0
```

where `W@2` is `next.w[k−2]` for k ≥ 2 and `cur.w[k+2]` for k < 2. Check for `W[16]` (row `R4`, slot 0): `d3` is formed on entering `R1` as `W[0] + σ0(W[1])`, `d2` on entering `R2` adds `W[9]`, `d1` on entering `R3` copies it, and the last line on entering `R4` adds `σ1(W[14])`.

For slot 3 the same chain takes W[t−16] from slot 3, its σ0 argument from the following row's slot 0, and W[t−7] from slot 0 on entering the row immediately before the target. Thus all three delay stages for R4 through R15 are overwritten by the current compression. Neither padding nor the last family supplies an operand for an enabled schedule equation.

H12 through H14 have maximum degree 3. **M** The implementation emits 635 base constraints before the lookup argument.

### 6.5 Why the additions are exact

On an enabled position every term is an integer: bits are Boolean, halves are below 2^16, `K` halves are constants, delay cells are sums of at most three halves, carries are in their small ranges. The left sides are bounded by 8 · 2^16 in absolute value, far below `p`, so each field equation is an equation of integers. The low equation fixes the low 16 bits and its carry, the high equation the high 16 bits; dropping the high carry is reduction modulo 2^32. The carry ranges are complete: the six-term sum has carry at most 5 in both halves (`6 · 65535 + 5 < 6 · 65536`), the signed sum of H13 has carry −1 to 2, the schedule sum at most 3.

### 6.6 Lemma H (what the table computes)

Let the constraints hold. Then the non-padding rows split into families, each starting at an `Iv` row and having its own value of `mid` (the counter steps exactly there). In a family:

1. The first compression has input state IV (H6, H11). For every compression, rows `R0..R3` hold 16 free message words, rows `R4..R15` hold the schedule words (H14 with `ens = 1`), and the slots of `R0..R15` hold `A[4..67]`, `E[4..67]` of SHA-256 for that input state and message (H12, H13 with `en = 1`; the previous four slots of `R0` are the bits of the row before it, whose halves equal `hin`).
2. The `F` row holds the output state as bits (H11).
3. A compression of position 1 has as input state the output of the position-0 compression before it. A compression of position 2 has the same input state as the position-1 compression before it (H7 and the carry rule across `F → Ic`).
4. No other shapes exist (H10): a family is one, two or three compressions in the three forms of section 6.1.

**M** The original prototype checks these constraints against real SHA-256 traces and rejects 14 single-cell modifications (section 14).

### 6.7 Filling the rows

- `Iv`, `Ic`: state bits as defined, `w` bits zero. `F`: state bits are the output, bits 0 to 15 of `w[0]` are the feed-forward carries, the other `w` bits zero. `P`: set a, e, w, kind flags, pc1, pc2, pa and out to zero. Retain the counter and fill delays and residuals as below.
- `R0` to `R3`: `w` holds the 16 message words of the block, most significant byte first, word `4r + k` in slot k of row `Rr`. `R4` to `R15`: the schedule words.
- `hin`: the input state on all rows from `R0` to `F` of a compression and on a following `Ic` row; zero elsewhere.
- Delay cells: by their defining equations on every row except the first row of the table, where they are zero.
- Carries: on an enabled position `y` and `v` are the digits of the carry. On every other position `y = 0` and `v` is the field element that satisfies the equation of H12, H13 or H14 for the actual neighbouring cells; for zero operands and zero incoming delay this gives `va = 1` and zero for the others. Explicitly take q_low=residual_low/65536 and q_high=(residual_high+q_low)/65536 in the field, before subtracting the carry term. Put v=q+1 for A and v=q otherwise. Delay values continue through padding. The first row of the table has no incoming equations. Set its y and v cells to zero.
- `mid`: `base` before the first `Iv` row, then one more at each `Iv` row. `pc1`, `pc2`: the position on all rows of a compression, zero elsewhere. `pa` on `R0` and `R2`, `out` on `F`: as the requester needs.

## 7. Bus `HASH`

### 7.1 Tuples

All tuples have 19 fields: `(mid, idx, x_0, …, x_16)`. A message block is handed over in two **pieces**, each covering two rows (eight words, 32 bytes `B_0 … B_31` in message order; `B_{4q+j}` is byte j of word q of the first row, most significant byte first, and `B_{16+4q+j}` the same of the second row).

| piece form | fields `x_0 … x_16` | used for |
|---|---|---|
| aligned | `x_i = 256·B_{2i} + B_{2i+1}` for i = 0..15, `x_16 = 0` | node hashes (fields start at even byte offsets) |
| shifted | `x_0 = B_0`, `x_i = 256·B_{2i−1} + B_{2i}` for i = 1..15, `x_16 = B_31` | leaf and value hashes (fields start at odd byte offsets) |
| digest | `x_{2i} = hi(H'_i)`, `x_{2i+1} = lo(H'_i)` for i = 0..7, `x_16 = 0` | output |

With `pc = pc1 + 2·pc2`, `Hash` receives (count −1), as one group of three mutually exclusive branches in a single fraction column:

| branch flag | row | `idx` | fields |
|---|---|---|---|
| `pa` | `R0`, `R2` | `3·pc + s[2]` | aligned piece of the current and next row |
| `s[0] + s[2] − pa` | `R0`, `R2` | `9 + 3·pc + s[2]` | shifted piece of the current and next row |
| `out` | `F` | `3·pc + 2` | digest from the `a`, `e` bits of the row (`H'_i` is `a` of slot `3 − i` for i < 4 and `e` of slot `7 − i` otherwise) |

All fields are linear in bit cells; with a linear flag the fraction constraint has degree 3. Every block supplies exactly two pieces (the second flag is the complement of `pa` on `R0` and `R2`), a digest is sent where `out = 1`. The last row cannot be a round row (H9). Both piece flags are zero there. A final F can still receive a digest. Its tuple uses only the current row.

### 7.2 Requests

A requester sends (count +1) all tuples of a hash with one `mid`:

| hash | tuples (`idx`) |
|---|---|
| node hash | aligned pieces 0, 1 (first block), 3, 4 (second block), digest 5 |
| second node hash sharing the first block of the hash above | aligned pieces 6, 7, digest 8, same `mid` |
| leaf hash | shifted pieces 9, 10, 12, 13, digest 5 |
| value hash | shifted pieces 9, 10, digest 2 |

### 7.3 Contents of the request tuples

`r_0 … r_15`, `l_0 … l_15`, `g_0 … g_15` are big-endian 16-bit limbs of region, left and right digest; `K_i`, `V_i` those of key and stored value; bytes are written `k30`, `v31` and so on.

Node hash, `hdr = 256 + d`:

```
idx 0 (or shared): (hdr, r_0 … r_14, 0)
idx 1:             (r_15, l_0 … l_14, 0)
idx 3 (or 6):      (l_15, g_0 … g_14, 0)
idx 4 (or 7):      (g_15, 0x8000, 0 × 13, 0x0310, 0)
idx 5 (or 8):      digest limbs, 0
```

Leaf hash:

```
idx 9:   (0x00, K_0 … K_14, k30)
idx 10:  (k31, V_0 … V_14, v30)
idx 12:  (v31, 0x8000, 0 × 15)
idx 13:  (0 × 15, 0x0002, 0x08)
idx 5:   digest limbs, 0
```

Value hash, with `t_i` the limb `256·x[2i] + x[2i+1]` of the transaction hash and `τ0 … τ3` the bytes of `tau`, most significant first:

```
idx 9:   (0x82, 0x5820, t_0 … t_13, x[28])
idx 10:  (x[29], t_15, 0x1a00 + τ0, 256·τ1 + τ2, 256·τ3 + 0x80, 0 × 10, 0x0001, 0x40)
idx 2:   digest limbs, 0
```

Domain bytes, padding byte and length are constants of the requester's tuples, so `Hash` needs no knowledge of formats. A cell that the requester uses alone as a byte field (`k30`, `k31`, `v30`, `v31`, `x[28]`, `x[29]`) or as a limb field is forced to the value that `Hash` derives from bits, hence into its range; no range check is needed in the requester.

### 7.4 Lemma B1 (bus binding)

If the bus balances, then for every request with identifier `m` the family `m` of `Hash` exists, its message words are those of the request, and the digest fields of the request are SHA-256 of the padded message described by the request's pieces. For a shared request the second digest is SHA-256 of the first block of the request followed by its own second block.

Proof. In `Hash` every tuple has count −1. A family has its own `mid`: the counter steps at each `Iv` row and the instances use disjoint ranges. Inside a family, block `pc` supplies exactly one tuple with `idx` in `{3·pc, 9 + 3·pc}` (its first half, aligned or shifted), one with `idx` in `{3·pc + 1, 10 + 3·pc}` (its second half), and its `F` row at most one tuple with `idx = 3·pc + 2`. So the tuples of `Hash` are pairwise different, and by section 10.5 the tuples sent by `Tree` are exactly these.

1. Every request of section 7.2 except the shared second hash contains the first half of a first block (`idx` 0 or 9). A family supplies only one such tuple, so at most one such request uses a given `mid`. The shared second hash uses the `mid` of the new-side request of its own row (T13). Hence all tuples with one `mid` belong to one request, or to one node request and its shared second hash.
2. All tuples of the request are matched inside the family with its `mid`: the pieces with `idx` 0 and 1 (or 9 and 10) are the two halves of block 0, those with 3 and 4 (or 12 and 13) of block 1, those with 6 and 7 of block 2. They fix all 16 words of each block. The digest tuple is matched by the `F` row of the last block of the request.
3. By Lemma H the bits of that `F` row are the SHA-256 chaining value after these blocks, where block 2 continues from the state after block 0. The blocks of a request are the padded message: domain byte, fields, the byte `0x80`, zeros and the bit length are fields or constants of its tuples. So the chaining value is the SHA-256 digest of the message.

`Hash` cannot contain a block that no request asked for, because both halves of every block must be matched. A digest tuple of an intermediate state (`out = 1` after block 0 of a longer family) has `idx = 2` and can only be matched by a value-hash request; by item 1 that request is then the only one of the family, and the later blocks stay unmatched.

Implementation note. Write the weighted bit sums in lookup tuples with explicit constant weights. Nested doublings can cause the symbolic evaluator to traverse an expanding expression tree.

## 8. Table `Tree`

### 8.1 Layout

One row per opcode in stream order, padding rows first, so that the root of the proof is the last row of the table. Each row carries the **record** that the reference verifier pushes on its stack: old state (present flag and digest), new digest, and advice (depth and region; absent for `S`). For an `N` row the right child is the previous row and the left child arrives over the bus `TREE`.

Digests and regions are 16 big-endian 16-bit limbs. Depth `d` of `N` and `O` is `16·j + i` with one-hot `j` (limb index) and `i` (bit index inside the limb, most significant first).

Compared with the earlier prototype for the simplified format, which had separate tables for the stream, the batch, leaves, junctions and openings and two auxiliary tables for ranges and powers of two: one table remains. The batch needs no table because the key order follows from the region rules (section 10.4). Range and power-of-two tables are replaced by the one-hot depth and 48 bit cells per row: the region and depth checks work on the bits of the single limb that contains bit `d`. Fields at odd byte offsets (key and value in the leaf hash, the transaction hash in the value hash) need no byte decomposition in this table, because `Hash` delivers pieces in shifted packing (section 7.1); only the two bytes of the last key limb and of the last value limb are separate cells.

### 8.2 Columns (213)

| name | count | meaning |
|---|---:|---|
| `kN`, `kS`, `kO`, `kV`, `kL` | 5 | opcode `N`, `S`, `O`, `O_L`, `L`; all zero on padding. `real` is their sum, `adv = real − kS` |
| `idx`, `ss` | 2 | position in the stream; position where the subtree of this node starts |
| `cnt` | 1 | number of `L` rows so far |
| `lc` | 1 | this node is a left child |
| `ho`, `h0[16]`, `h1[16]` | 33 | old state present; old digest; new digest |
| `reg[16]` | 16 | region (for leaves: the key) |
| `lss`, `lho`, `lh0[16]`, `lh1[16]`, `ladv`, `ldep`, `lreg[16]` | 52 | record of the left child (`N`) |
| `rho`, `radv`, `rh1[16]` | 18 | copies from the right child (`N`); `rh1` is the right digest of `O` |
| `oj[16]`, `oi[16]` | 32 | one-hot limb index and bit index of `d` (`N`, `O`) |
| `lb[16]`, `rb[16]` | 32 | bits, most significant first, of limb `j` of the left and right child's region (`N`); of the own region (`O`, in `lb`) |
| `ldb[8]`, `rdb[8]` | 16 | bits of `child depth − d − 1` |
| `midn`, `mido` | 2 | identifiers of the hash requests |
| `ob`, `share` | 2 | both children had an old state; first block shared |
| `kb` | 1 | low byte of `reg[15]` (leaf rows) |

**D** Use this physical order to match the row generator. Scalars first, `kN,kS,kO,kV,kL,idx,ss,cnt,lc,ho,lss,lho,ladv,ldep,rho,radv,midn,mido,ob,share,kb`. Then `h0,h1,reg,lh0,lh1,lreg,rh1,oj,oi,lb,rb,ldb,rdb` with increasing indices. The first eleven arrays have sixteen entries each and the last two have eight, giving 21+176+16=213. Bit index zero in lb or rb is the MSB. Bit index zero in ldb or rdb has weight one.

Derived expressions: `DEP = Σ_j 16j·oj[j] + Σ_i i·oi[i] + 256·(kL + kV)`; `lt[k] = Σ_{j>k} oj[j]`, `gt[k] = Σ_{j<k} oj[j]`; `m[b] = Σ_{i>b} oi[i]` (bit b lies before bit i); `w_b = 2^{15−b}`; `sel(y) = Σ_k oj[k]·y[k]` (limb `j` of a 16-limb value).

Cells of the left-child record are reused on rows that have no left child:

| row | reuse |
|---|---|
| `O` | `lh1` = left digest, `rh1` = right digest |
| `O_L`, `L` | `lh0[0..14]` = `V_0 … V_14`, `lh0[15]` = `v30`, `lss` = `v31` (stored value) |
| `L` | `lh1[0..13]` = `t_0 … t_13`, `lh1[14]` = `x[28]`, `lh1[15]` = `x[29]`, `ldep` = `t_15` (transaction hash) |

An N row copies its entire left record, even if a field is ignored by the prefix check. On L and O_L, recover k30=(reg[15]−kb)·256⁻¹ in the field and k31=kb. A value digest uses the 15 full limbs and 256·lh0[15]+lss. On L, ldep holds t_15. The T11 and T21 depth equations are then inactive. T2 clears all four child flags outside N. Enforce ob=lho·rho unconditionally, so that T8, T20 and all old-side requests are inactive off N. No extra zeroing of the reused cells is required.

### 8.3 Constraints on every row

| id | constraint | degree |
|---|---|---:|
| T1 | kind flags, `lc`, `ho`, `lho`, `rho`, `ladv`, `radv`, `ob`, `share`, all `oj`, `oi`, `lb`, `rb`, `ldb`, `rdb` are Boolean; `real(real − 1) = 0` | 2 |
| T2 | `(1 − real)·lc = 0`; `(1 − kN)·y = 0` for `y` in `lho`, `rho`, `ladv`, `radv` | 2 |
| T3 | `Σ oj = kN + kO`, `Σ oi = kN + kO` | 1 |
| T4 | terminals start at themselves: `(real − kN)(ss − idx) = 0`; junction: `kN·(ss − lss) = 0` | 2 |
| T5 | `(1 − ho)·h0[k] = 0` (an absent old state is the zero digest) | 2 |
| T6 | `S`, `O`, `O_L`: `(kS + kO + kV)(1 − ho) = 0` and `(kS + kO + kV)(h0[k] − h1[k]) = 0`; `L`: `kL·ho = 0` | 2 |
| T7 | `N`: `ob = lho·rho`; `kN·(ho − lho − rho + ob) = 0` | 2 |
| T8 | `N`, old digest passed through from the left: `(lho − ob)(h0[k] − lh0[k]) = 0` | 2 |
| T9 | region is zero after limb `j`: `gt[k]·reg[k] = 0` | 2 |
| T10 | `O`, region well formed: `kO·(sel(reg) − Σ_b w_b·lb[b]) = 0` and `kO·Σ_b (1 − m[b])·w_b·lb[b] = 0` | 3 |
| T11 | `N`, left child advised: (a) `ladv·lt[k]·(lreg[k] − reg[k]) = 0`; (b) `ladv·(sel(lreg) − Σ_b w_b·lb[b]) = 0`; (c) `ladv·(sel(reg) − Σ_b m[b]·w_b·lb[b]) = 0`; (d) `ladv·Σ_b oi[b]·lb[b] = 0`; (e) `ladv·(ldep − DEP − 1 − Σ_t 2^t·ldb[t]) = 0` | 3 |
| T12 | `N`: `kN(1 − ladv)(1 − radv) = 0`; `kN(1 − ob)(1 − ladv) = 0`; `kN(1 − ob)(1 − radv) = 0` | 3 |
| T13 | sharing: `share·(1 − ob) = 0`; `share·(mido − midn) = 0`; `share·(lh0[k] − lh1[k]) = 0` for k = 0..14 | 2 |

In T10 and T11 the sums with positive weights over Boolean cells are zero only if every term is zero.

First row: `kN = 0`, `idx = 0`, `cnt = kL` (T14). Last row: `real = 1`, `lc = 0`, `ss = 0`, `cnt = n`, `ho = 1 − old_absent`, `h0[k] = old_root[k]`, `h1[k] = new_root[k]` (T15).

### 8.4 Constraints on consecutive rows (`cur`, `next`)

| id | constraint | degree |
|---|---|---:|
| T16 | padding first: `cur.real·(1 − next.real) = 0` | 2 |
| T17 | `next.idx = cur.real·(cur.idx + 1)`; `next.cnt = cur.cnt + next.kL` | 2 |
| T18 | `cur.real·(cur.lc + next.kN − 1) = 0` (a node is a left child unless the next row is a junction); `next.kN·(1 − cur.real) = 0` | 2 |
| T19 | right-child copies: `next.kN·(next.rho − cur.ho) = 0`; `next.kN·(next.radv − cur.adv) = 0`; `next.kN·(next.rh1[k] − cur.h1[k]) = 0` | 2 |
| T20 | old digest passed through from the right: `(next.rho − next.ob)(next.h0[k] − cur.h0[k]) = 0` | 2 |
| T21 | right child advised: (a) `next.radv·next.lt[k]·(cur.reg[k] − next.reg[k]) = 0`; (b) `next.radv·(Σ_k next.oj[k]·cur.reg[k] − Σ_b w_b·next.rb[b]) = 0`; (c) `next.radv·(sel(next.reg) − Σ_b next.m[b]·w_b·next.rb[b]) = 0`; (d) `next.radv·(Σ_b next.oi[b]·next.rb[b] − 1) = 0`; (e) `next.radv·(cur.DEP − next.DEP − 1 − Σ_t 2^t·next.rdb[t]) = 0` | 3 |

T11 and T21 are the region rule for the two sides: (a) limbs before `j` are equal, (b) the bit cells are the bits of limb `j` of the child's region, (c) the junction's limb `j` is the first `i` of these bits followed by zeros, (d) bit `i` is 0 on the left and 1 on the right, (e) the child is deeper. T9 with item (c) of T11 or T21 makes the junction's region zero after bit `d`; T12 guarantees that at least one of the two applies. All items are switched by the advice flag of the child, so an opaque child puts no condition on any cell.

### 8.5 Bus `TREE` (inside the table)

Tuple, 53 fields: `(idx, ss, ho, h0[16], h1[16], adv, DEP, reg[16])`.

- Every row sends its own record with count `lc`.
- Every row pair receives `(cur.ss − 1, next.lss, next.lho, next.lh0, next.lh1, next.ladv, next.ldep, next.lreg)` with signed count `−next.kN`. The left child of a junction ends just before the subtree of its right child starts, and the junction's left-child cells must equal that node's record. The first row is not a junction (T14), so the pair (last row, first row) contributes nothing.

### 8.6 Requests on bus `HASH`

Counts are flags of the row; tuple contents as in section 7.3.

| request | count | `mid` | fields from |
|---|---|---|---|
| node hash, new side (`N`, `O`): pieces 0, 1, 3, 4 | `kN + kO` | `midn` | `hdr = 256 + DEP`, `reg`, `lh1`, `rh1` |
| leaf hash (`L`, `O_L`): pieces 9, 10, 12, 13 | `kL + kV` | `midn` | `reg`, `k30 = (reg[15] − kb)/256`, `k31 = kb`, stored value cells |
| digest 5 of either | `real − kS` | `midn` | `h1` |
| node hash, old side, first block: pieces 0, 1 | `ob − share` | `mido` | `hdr`, `reg`, `lh0` |
| old side, second block: pieces `3 + 3·share`, `4 + 3·share` | `ob` | `mido` | `lh0[15]`, old digest of the right child, constants |
| old side, digest `5 + 3·share` | `ob` | `mido` | `h0` |
| value hash (`L`): pieces 9, 10 | `kL` | `mido` | transaction hash cells, `tau` from the public values |
| value hash, digest 2 | `kL` | `mido` | `V_0 … V_14`, `256·v30 + v31` |

**D** Declare the global tuples in this order for the physical layout. Use the four new-node pieces, the four leaf pieces, digest 5, the two old first pieces, the old digest, the two value pieces, the value digest, then the two old second pieces. The last two use mid=next.mido and i=3+3·next.share. At i use (next.lh0[15],cur.h0[0…14],0), and at i+1 use (cur.h0[15],0x8000,thirteen zeros,0x0310,0). Both counts are next.ob.

The old digest of the right child is read from the previous row. The two tuples of the old-side second block are therefore attached to the row pair (right child, junction) with count `next.ob`, like the receive side of `TREE`; all other HASH request tuples are row-local. The wrap pair contributes no old second-block requests because `ob` is zero on a row that is not a junction (T2, T7). There are 17 `HASH` tuples and 2 `TREE` tuples per row, all with linear fields: 10 fraction columns at degree 3 plus the running sum, 11 extension columns (55 cells).

### 8.7 Mapping to the lookup interface of Plonky3 v0.8.0

- `Tree`: one `push_interaction("HASH", fields, count)` for each of the 17 tuples of section 8.6, with the count expression of the table and the declared bound 1 (`Count::bounded(count, 1)`). One `push_local_interaction` with the two tuples of bus `TREE`: the record with count `lc`, the left-child cells with count `−next.kN`, both with bound 1.
- `Hash`: one `push_exclusive_interaction("HASH", …)` with the three branches of section 7.1, each with the constant count −1 and absolute weight 1. Supply each branch as (flag,count,fields). The branch flag gates the count exactly once.
- Counts are never declared with `Count::provided`: the argument of section 7.4 needs equality of multisets, and the bound of section 10.5 covers both sides.
- The batch prover packs the tuples of one bus into fraction columns up to the free degree, which is 3 for two quotient chunks; no manual packing is needed. A table has one accumulator column for all its buses and one terminal value in the proof; the verifier checks that the terminals of all tables add up to zero. A single pair α,β serves the whole batch. A local lookup gets a unique bus index and globals share an index by name. With zero-based index j the offset is α+(j+1)β^W for W=53. Use the library payload combiner. TREE must balance within Tree.
- Tuples that read the next row are evaluated on every row, including the last one, where the next row is the first row of the table; T14, T2, T7 and H9 force the counts of tuples that actually read across that boundary to zero. A local digest can remain active.
- All tuples of a bus have the same number of fields (19 and 53); the library asserts this.

## 9. Public values

`Tree` has 37 values. Use 16 unsigned big-endian limbs per root, limb i equal to 256·root[2i]+root[2i+1]. Split tau into its four big-endian bytes. The exact vector is `old_root[16]`, `old_absent`, `new_root[16]`, `τ0`, `256·τ1 + τ2`, `τ3`, `n`. They enter only T15 and the value-hash tuples. T5 with T15 makes `old_root` zero when `old_absent = 1`, so the wrapper's check of that is a second line of defence only.

`Hash`, per instance: `base`, the counter before the first family. For zero-based Hash instance j, the verifier sets `base = 2^24 · j`. The first family uses base+1. The input vectors have lengths 37 and 1, in batch order Tree then ascending j.

## 10. Soundness

### 10.1 Extraction

From a satisfying assignment (which the STARK guarantees up to the error of section 5.3) read the real rows of `Tree` in order as an opcode stream: `S` with digest `h1`; `O` with `(DEP, reg, lh1, rh1)`; `O_L` with key `reg` and value `(V_0 … V_14, v30, v31)`; `L`; `N(DEP)`. The batch is the sequence of `L` rows with key `reg` and transaction hash from the reused cells. We show that the reference verifier accepts this stream and batch for the public values. The steps are Lemma B1 (hashes), Lemma B2 (topology), the rule table and Lemma B3 (key order).

### 10.2 Lemma B2 (topology)

Let rows `0 … m−1` be the real rows (`idx` equals the position by T14, T16, T17). For every row `i`: `0 ≤ ss_i ≤ i`, the rows `ss_i … i` are a complete post-order subtree with root `i`, and the record cells of an `N` row for its children equal the records of the roots of its two subtrees.

Proof by induction on `i`. A terminal has `ss = idx` (T4). For a junction at `i` the previous row exists and is real (T14, T18); it is the right child, with subtree `ss_{i−1} … i−1` by induction, and its record is read through T19 to T21. The receive tuple of the pair `(i−1, i)` must be matched by a send. Sends have distinct `idx`, so the match is the row `j = ss_{i−1} − 1`; since `idx` values are integers below the table height, this needs `ss_{i−1} ≥ 1` and gives `j < i − 1`. Row `j` has `lc = 1`, so it is not the right child of row `j+1` (T18), and by induction its subtree is `ss_j … j`. T4 sets `ss_i = lss = ss_j`. The three parts are adjacent and disjoint.

Since the table height is below p−1, the field value −1 cannot be a real row index. This justifies the endpoint subtraction even when the previous subtree starts at zero. Every nonroot row is a child exactly once: as a right child exactly if the next row is a junction, otherwise (`lc = 1`) as a left child of exactly one junction, because each sent tuple is received exactly once. The last row has `lc = 0` and `ss = 0` (T15): it is the root and its subtree is the whole stream. This is the stack discipline of the verifier: two pops per `N`, never from an empty stack, exactly one element at the end.

### 10.3 Rules of the reference verifier

| rule in `consistency.rs` | enforced by |
|---|---|
| empty batch: no proof, roots equal | outside the circuit (section 2.3) |
| batch keys strictly increasing | implied, Lemma B3; the batch is existential |
| `S`: push `(h, h, no advice)` | T6; `adv = 0` on `S` rows by definition |
| `O`: `region_well_formed(region, d)` | T3 (d is a byte), T9, T10 |
| `O`: `h = hash_node(left, right, d, region)`, push `(h, h, (d, region))` | node request with count `kO`, Lemma B1; T6 |
| `O_L`: `h = hash_leaf(key, value)`, push `(h, h, (256, key))` | leaf request, Lemma B1; T6; `DEP = 256` |
| `L`: next batch entry, `leaf_value(x, tau)` | T14, T17 and T15 fix all prefix counts. Extract the corresponding L entry. Use the value request with public `tau` and Lemma B1. |
| `L`: `h1 = hash_leaf(k, value)`, push `(None, h1, (256, k))` | leaf request whose value cells are the digest fields of the value request; T5, T6 |
| `N(d)`: two operands, right popped first | Lemma B2 |
| advised child: `δ > d` | T11 (e), T21 (e) |
| advised child: bit `d` of its region equals the side | T11 (b, d), T21 (b, d) |
| advised child: candidate `prefix_region(ρ, d)`; all candidates equal | T11 (a, b, c), T21 (a, b, c) against the single `reg`; T9 |
| at least one child advised | T12 |
| a child without old state requires both children advised | T12 with T7 |
| old state: none, left only, right only, both | T5, T7, T8, T20, old-side request with count `ob` |
| both new children present | S, O, O_L and L all construct a present new digest. Each N preserves this by induction on B2. |
| new digest `hash_node(l1, r1, d, p)`, push `(h0, h1, (d, p))` | new-side request with count `kN`; `DEP`, `reg` |
| end: all batch entries consumed | T14, T17, T15 (`cnt = n`). Each increment is 0 or 1. Since T<p the count cannot wrap, so no L can overrun the batch. |
| end: one stack element | Lemma B2 |
| end: old and new root | T15, T5 |
| depths 0 to 255, leaves 256 | T3 and the one-hot encoding; `DEP = 256` on leaf rows |
| value hash is canonical CBOR | constants of the tuples, wrapper check of `tau` (section 2.2) |

All semantic digest and region limbs are 16-bit values. The hash interface ranges message fields and results from bits. Opaque S supplies a digest which is a child input of an N or fixed by the public root. Passed-through old digests copy already ranged values. T9, T11 and T21 define each N prefix. An S region has no semantic meaning. The claim excludes unused cells and padding. The key of a leaf is exactly the 32 bytes that are hashed: `reg[0..14]` are fields of piece 9, and `reg[15] = 256·k30 + kb` with both bytes fields of pieces 9 and 10.

### 10.4 Lemma B3 (key order)

At every junction, each advised child's region agrees with the junction's region on the first `d` bits and has bit `d` equal to its side. By induction every `L` leaf below an advised node has a key that extends the node's region up to its depth (all nodes on the path from an `L` leaf to the root are `N` rows and are advised). So below a junction all new keys of the left subtree are smaller than all new keys of the right subtree, and post-order lists them in strictly increasing order. The verifier's check on the batch therefore holds for the extracted batch, and no sorting argument is needed.

### 10.5 Bus counting

Both buses use counts that are 0, 1 or −1 per tuple. In `Tree` the count expressions are single flags, `kN + kO`, `kL + kV` and `real − kS`, which are 0 or 1 because T1 makes the row kinds exclusive, and `ob − share`, which is 0 or 1 by T13. In `Hash` the three branch flags are exclusive (H2, H5). These constraints are what enforces the bound 1 that is declared to the library for every count.

**D** For 19 declared unit weights on Tree and one exclusive weight per Hash row the maximum is 19·2^22+4·2^24=146,800,640<2^28<p. The prover and verifier call `check_multiplicity_height_bound` on the declarations and actual heights. This makes integer count comparisons exact once the lookup identities hold as multisets. The random fingerprint error is charged separately in section 5.3.

### 10.6 Completeness

Start with any reference-accepted witness in the profile. Decode each opcode, assign its zero-based index and keep the interval start and pushed record during the stack pass. A terminal starts at itself. At N use the right and left popped records, copy the left record in full, fill the right copies, take the left start, set ob and select the optional share. For O and N set both one-hot vectors from the depth byte. For each required advised side fill the selected limb bits and the eight low-first bits of child depth minus parent depth minus one. For O fill lb from its own selected region limb. Every check holds from the corresponding reference rule.

Fill the real-row cnt as an inclusive prefix count, set lc iff there is a following real opcode and it is not N, and prefix zero padding. Fill leaf storage and transaction fields exactly as in 8.2. The preceding row's old digest supplies the old-side right input even if that preceding row also makes its own requests. Fill every unobserved scalar and vector entry with zero where no copy or recurrence prescribes it.

Choose a feasible whole-family packing as in section 11. Allocate mids by instance and local family order and write them back into Tree. Use ordinary padded SHA, the block flags in section 7 and the carry filling procedure in section 6.7. On shared calls both first blocks are identical, hence the input to the repeated second block is the same. Every tuple then has its prescribed counterpart, including repeated data at different mids.

A first transition has no old terminals, all ho=0 and old_absent=1. In particular a singleton is one real L, a value family and a leaf family. The Tree padding precedes L and the Hash tail can be padding or end on F. This constructs a witness without any assumption that preserved subtrees were opened minimally.

### 10.7 Check by an executable model

Sections 7 to 10 exist as an executable model: the production hash rules, a port of the reference verifier, the envelope decoder, a proof generator, the witness generator for `Tree`, the constraints T1 to T21 evaluated modulo `p`, both buses as multisets with the exact tuples of sections 7.3, 8.5 and 8.6, and a stand-in for `Hash` that accepts a set of requests exactly if a table satisfying Lemma H could answer it (one family per identifier, both halves of every block, digests recomputed by single compressions, the third block continuing from the state after the first). Results (**M**, commands in section 16):

| test | result |
|---|---|
| reference fixtures | the ported verifier accepts all twelve; the three that have a non-empty batch and lie inside the profile satisfy the model, with and without sharing |
| 200 random rounds, each as the canonical proof and fully opened, each with and without sharing | all accepted; 3,582 opcodes, 165 shared junctions, 8,538 compressions in 4,743 families |
| formulas of sections 4.1, 4.6 and 13.2 | compressions, `Hash` rows, `Tree` rows and envelope bytes agree exactly, from one new leaf in an empty tree (3 compressions, 53 rows, 71 bytes) to 30 new leaves in a tree of 1,000 |
| 9,898 changed proofs (22 kinds of change: opcodes, depths, regions, digests, order, batch, `tau`, roots) | 9,655 rejected and 243 accepted by both the reference verifier and the model; no difference |
| 20,795 changes with the roots recomputed, so that only the rules decide; the witness generator takes the region of a junction from its left child in one half of the runs and from its right child in the other | 6,479 rejected and 14,316 accepted by both; no difference. None of the 2,401 violations of the key order passed the rules for regions and junctions, as Lemma B3 says |
| 27,607 changes of a single cell of a valid witness | 22,329 rejected; the 5,278 accepted ones are in cells that no constraint reads on that kind of row; every change of a public value is rejected |
| 2,463 forged witnesses of 14 kinds (below) | all rejected, each by the constraint it was built against |

For every rejection the first failing part of the model was recorded against the reason given by the reference verifier. The pairs are those of the table in section 10.3: side bit against T11 (d) and T21 (d), depth of a left child against T11 (e), a missing operand against T18 and T12, stack and batch at the end against T15, an opaque child of a new junction against T12, the region of `O` against T9 and T10.

Cells that no constraint reads, and that the prover sets to zero: on padding rows `ss`, `ho` and all digest, region, value and bit cells; on `S` rows `reg`, `kb`, the left-child cells, `rh1` and the bit cells; on `O` rows `lh0`, `lreg`, `lss`, `ldep`, `kb`, `rb`, `ldb`, `rdb`; on `O_L` rows `lh1`, `lreg`, `ldep`, `rh1` and the bit cells; on `L` rows `lreg`, `rh1` and the bit cells; on `N` rows `kb` and the bit cells of a child without advice. `midn` and `mido` are labels: where a request uses them, any value is accepted that is unique among the requests and lies in the counter range of a `Hash` instance.

**Forged witnesses.** The tests above start from an honest witness generator, so they do not show what stops a prover who fills the cells differently. For 14 constraints the model builds such witnesses: all other constraints and both buses hold, the hashes are recomputed up to the roots, and the witness does not correspond to an accepted proof (the reference verifier rejects the stream that section 10.1 extracts, for the roots of the witness). Every witness is rejected by exactly the constraint named, and is accepted when that constraint is left out:

| constraint | forged witness | witnesses | accepted without the constraint |
|---|---|---:|---:|
| T6, `h0 = h1` | an `S` whose new digest differs from its old digest | 110 | 110 |
| T6, `L` has no old state | a new leaf that replaces an old digest | 200 | 200 |
| T7, `ho` of a junction | a junction of two new children with an old digest | 56 | 56 |
| T8 | old digest of a junction that differs from that of its only old child, on the left | 162 | 162 |
| T20 | the same on the right | 136 | 136 |
| T19, `rh1` | another new digest for the right child | 200 | 200 |
| T19, `rho` | the old state of the right child dropped | 161 | 119 (the others are stopped by T12 one level higher) |
| T13, equal left digests | first block shared although the left child changed | 167 | 167 |
| T12, one child advised | a junction over two opaque children whose region has a bit after its depth | 102 | 102 |
| T11 (b) | wrong side bit of a left child, bit cells different from the limb | 304 | 304 |
| T21 (b) | the same for a right child | 353 | 353 |
| T1, `lb` Boolean | wrong side bit of a left child, the limb value kept by a neighbouring cell outside {0, 1} | 239 | 239 |
| T1, `rb` Boolean | the same for a right child | 257 | 257 |
| T1, `ldb` Boolean | a left child that is not deeper than its junction, the difference as one field element | 16 | 15 |

**Each constraint left out in turn.** Each of the 74 parts of T1 to T21 was left out and the tests were repeated.

- For 15 parts the differential tests then find a proof on which the model and the reference verifier disagree: T9, T10 (zero bits), T11 (a), (c), (d), (e), T12 (new junction, both sides), T15 (`cnt`, `ho`, `h0`, `h1`), T21 (a), (c), (d).
- For 13 parts a cell that was bound becomes free: T2 (`lho`, `rho`, `radv`), T3 (both sums), T5, T10 (decomposition), T14 (`idx`), T17 (both), T19 (`radv`), T21 (b), (e).
- For 13 parts a forged witness of the table above is accepted.
- The other 33 parts were examined separately, with witnesses of other shapes and an exhaustive search over all row sequences of up to 8 rows. **Eight of them are essential**: without any one of them a false statement is accepted. The table lists them; each witness is rejected by exactly the named part and accepted without it (20 random instances each, **M**).

| part | forged witness | what is forged |
|---|---|---|
| T1 `kO` Boolean | root junction of depth 0 over (new part, `S`) with `kN = 1, kO = −1, kS = 1`: the count of its new-side hash is 0 | any new root |
| T1 `kV` Boolean | padding row with `kO = 1, kV = −1` and the identifier of a new leaf: it cancels the leaf-hash pieces and requests a 98-byte message instead | digest of a new leaf |
| T1 `oj` Boolean | `O` with `oj = (1, −1, 0, 3, −2, 0, …)`: sum 1, weighted sum as before, but a prefix sum is 0 behind the depth | region with bits after its depth |
| T1 `oi` Boolean | `O` with `oi[11] = 3, oi[12] = −2` | the same inside the limb |
| T2 `lc` | padding row with `lc = 1, idx = 0, ss = 1` and free digests, taken as the left child of a junction | an opaque old node gets any new digest |
| T13 `share` only with `ob` | new junction (old left child, new right child) with `share = 1, ob = 0`: the count −1 cancels its own first block and the block of the value hash of the new leaf takes its place | new digest of the junction |
| T13 `mido = midn` | the shared old-side hash continues from the first block of another junction | old digest, so the old root |
| T14 `cnt` | constant offset on the counter | `n` |

  Of the other 25 parts, 19 are implied by the remaining constraints and both buses (T15 `real` only together with the wrapper check `n ≥ 1`, so both are kept) and 6 are harmless: rows other than the honest ones are accepted, but the statement stays true. The harmless ones are T1 `kS`, `ho` and `rdb`, T2 `ladv`, and both parts of T4. All parts are kept. About half of the 19 verdicts are arguments by hand.

T21 (e) is implied as well: a right child that is not deeper than the junction has bit `d` of its region equal to zero, because its region is well formed (T9, T10 for `O`; T9 and item (c) for `N`), and T21 (d) demands a one. The constraint binds only its own bit cells `rdb`. It is kept, together with these 8 columns, so that every rule of the reference verifier has its own constraint. The argument just given uses the region of the child and therefore needs the topology of section 10.2. If the columns `idx` and `ss` were ever removed, the topology would rest on the depth order along every edge, and T21 (e) would become essential, as would T14 (`kN`), T18 (both parts) and T2 (`lc`).

Limits. The model tests an honest witness generator, changes of its output and the 14 kinds of forged witnesses, not all assignments. `Hash` is represented by Lemma H; its constraints are checked separately by the prototype (section 14). Degrees, the packing of lookups and the wrap-around row as the library handles them are outside the model. It is a test of the specification, not a proof; the proof is sections 10.1 to 10.5.

## 11. Shape, heights and what the verifier knows

**D** Use one Tree and 1≤k≤4 Hash instances. All heights are powers of two. Allow log₂ T from 9 to 22 and log₂ Hᵢ from 9 to 24, subject to log₂ height + log₂ blowup ≤27. In the equal-height profile the common log height is at most 22. In the mixed profile rate 1/16 limits a Hash instance to log height 23. With final length 2^8 the FRI input must be strictly higher than the final LDE height, so log height 9 is the minimum. Empty space in Tree is a prefix and space in Hash is a suffix. The automaton also permits P rows between whole families.

The wrapper accepts a bounded profile identifier and ordered height vector, then checks them against the application version and security policy before constructing domains or allocating matrices. Reject unexpected AIR counts, public vector lengths, width or opening layouts, noncanonical field encodings, mismatched proof degree bits or trailing data. In this non-hiding profile degree bits equal the trace logs. Rebuild `ProverData::from_airs_and_degrees` or its pinned equivalent with trusted AIRs and those logs. Cache only by full profile and shape. The prover cannot supply replacement common data.

Recreate the transcript prefix in section 5.4. Use the typed batch verifier with the derived public vectors, check the multiplicity-height bound and require the complete expected proof shape and successful verification. The physical heights and instance order are public. The application need not declare the opcode histogram or X. Tree fixes the n count, and tuple balance matches the families actually used.

**D** For instance j the counter interval is (j·2^24,(j+1)·2^24). A family requires at least 18 rows. H8 and H10 start at base plus fIv and increment only at Iv. Hence no counter reaches the next interval and no field wrap is possible.

### 11.1 Packing without changing the relation

**D** Given actual family counts a=L, b=J+B+O+L+V−2X and c=X, use lengths 18,35,53 respectively. Total rows R=18a+35b+53c. Enumerate permitted height vectors in nonincreasing order, keep those with ΣHᵢ≥R and T≥2J+1. For a selected profile choose integer allocations aᵢ,bᵢ,cᵢ≥0 with the exact three totals and

`18aᵢ + 35bᵢ + 53cᵢ ≤ Hᵢ`.

Pack actual families in the assigned bins. An implementation can start by taking families in stream order and using the first bin with space. For each L allocate the value family as mido and the leaf family as midn. An O or O_L uses midn alone. For N allocate the new side first and then, if ob=1, use its id again on share or a fresh mido otherwise. S has no family. To make the search complete, solve the small integer allocation when a heuristic misses, or try another allowed shape. For optional sharing, enumerate feasible X from the number of eligible joins down to zero as necessary. A sufficient condition for simple sequential packing is ΣHᵢ≥R+52(k−1), since every bin closed early has at most 52 unused rows. Renumber both Tree request ids after packing. A shared pair always stays together.

**D** Given memory limits and a proof-byte cap, minimize 516ΣHᵢ+278T over feasible shapes, breaking ties in favor of fewer instances. A further Hash instance adds 4q·516+20·1,022 field bytes, or 206,200 at q=90, plus any changes to FRI and authentication. The verifier checks the limits. Optimality is a prover concern. Multiple instances in one batch share a transcript and memory for all committed matrices. Their advantage comes from reducing the sum of heights.

**D** The [local measurement implementation](../crates/prover/src/mixed.rs) fixes T at the smallest allowed height, keeps sharing enabled and tries whole-family first fit in this cost order. The caller can cap k at 1, 2, 3 or 4. The measurement uses transcript tag 255 in the revision field of §5.4 and binds each actual log height in batch order. It constructs uncached setup data, checks the degree vector and verifies the batch locally. It returns timings and a serialized body length only. Revision 2 remains reserved pending the review in §5.3. See [measurements](measurements.md#unequal-height-benchmarks).

**D** The maximum mixed shape has 2^26 Hash rows at rates through 1/8, or 2^25 at 1/16. Even genesis requires 88L−35 rows. The resulting necessary limits are 762,601 or 381,300 inserted leaves respectively, before indivisible-family losses. The decoder's count bound alone does not ensure the chosen shape fits. Use the native envelope if no admitted shape fits.

## 12. Splitting and precomputation

**D** Keep a single proof per authenticated round. Parallelize trace filling by whole families, then use parallel FFT and commitment work. If Hash is distributed, assign disjoint instances to workers and combine them within one batch protocol. Coordinate common commitments, challenges, permutation commitments and terminal values, composition, quotient, OOD answers and FRI in transcript order. Independent transcripts cannot balance private lookup terminal sums across machines.

Independent subtree proofs are a separate future profile. Cut only at disjoint subtree roots. Each child exposes its interval, old option, new digest, advice, new-leaf count and the common time and round context. The top consumes each boundary once in order, checks adjacency, confinement, prefix and side across each cut, derives both roots and sums counts. Permit zero inserted leaves in an internal child. Bind every boundary record to the corresponding child proof. Charge the error budget across all parts including the top. **E** Three independent proofs near 0.54 MB each already use about 1.62 MB before interface changes. Defer until aggregation is available. If smaller rounds are desired, schedule them before signing, each with its own authenticated inputs.

**D** With the old tree and sorted keys, prepare the insertion plan, old-side work, O and O_L hashes and any first blocks whose inputs are available before tau. New values and dependent digests wait for tau. All main matrices participate in one commitment, so the complete commitment waits too. Default to preparing the plan and siblings and filling the trace once.

## 13. Forecast

### 13.1 Basis

**M**, Mac M5 Pro (18 cores, 24 GB), 18 threads, `Hash` alone, BabyBear quintic, SHA-256 commitments, arity 8, final polynomial 2^8, grinding 16 and 12 bits; means of two runs:

| rows | rate / queries | proving time | proof | verification | peak memory |
|---:|---|---:|---:|---:|---:|
| 2^16 | 1/4 / 90 | 0.092 s | 345 kB | 1.4 ms | 0.6 GB |
| 2^17 | 1/4 / 90 | 0.167 s | 361 kB | 1.4 ms | 1.2 GB |
| 2^18 | 1/4 / 90 | 0.319 s | 384 kB | 1.6 ms | 2.4 GB |
| 2^19 | 1/4 / 90 | 0.645 s | 406 kB | 1.6 ms | 4.8 GB |
| 2^20 | 1/4 / 90 | 1.43 and 1.65 s | 425 kB | 1.6 ms | 9.7 GB |
| 2^18 | 1/2 / 184 | 0.225 s | 690 kB | 2.5 ms | 1.2 GB |
| 2^19 | 1/2 / 184 | 0.449 s | 733 kB | 2.7 ms | 2.5 GB |
| 2^20 | 1/2 / 184 | 0.926 s | 774 kB | 2.9 ms | 4.9 GB |
| 2^17 | 1/8 / 60 | 0.258 s | 265 kB | 1.3 ms | 2.4 GB |
| 2^18 | 1/8 / 60 | 0.520 s | 285 kB | 1.3 ms | 4.8 GB |
| 2^17 | 1/16 / 45 | 0.457 s | 215 kB | 1.2 ms | 4.8 GB |
| 2^16 | 1/32 / 36 | 0.40 and 0.56 s | 179 kB | 1.0 ms | 4.8 GB |

The run of 2^20 rows at rate 1/4 needs 9.7 GB on a machine whose other programs occupied more than half of its 24 GB: the first of three runs took 3.8 s while the system paged other programs out, the next two 1.43 and 1.65 s, which is 11 to 28 % above linear scaling from 2^19 (1.29 s). Thread scaling at 2^18, rate 1/4: 3.42 s with 1 thread, 0.70 s with 6, 0.41 s with 12, 0.32 s with 18 (**M**).

From these (**D**): 1.22 µs per `Hash` row at rate 1/4, 0.86 µs at rate 1/2, 1.98 µs at rate 1/8, 3.5 µs at rate 1/16; 9.2 kB of peak memory per row at rate 1/4, proportional to the blowup.

Where the bytes of the measured 384 kB go (2^18 rows, rate 1/4, **M**): opened rows 183 kB (90 queries of 506 elements at 4.01 bytes), Merkle paths of the two trace commitments 72 kB, FRI layers 104 kB (sibling values 40 kB, paths 64 kB), out-of-domain values 20 kB, final polynomial 5 kB.

### 13.2 Measured Ryzen baseline and combined Mac benchmark

**D** The envelope size checked in section 10.7 is 4+67L+33S+98O+67V+2J, independent of the proving host.

**M** Ryzen 5 3600, six cores, twelve threads, 62 GB, AVX2 and SHA instructions. Means of two runs of the same stand-alone v0.8.0 Hash benchmark. RSS is in MiB as recorded. Rate 1/32 is a historical measurement only.

|rate|log rows|trace s|prove s|verify ms|proof kB|RSS MiB|
|---|---:|---:|---:|---:|---:|---:|
| 1/2 | 18 | 0.4060 | 1.0490 | 4.95 | 689.8 | 1172.5 |
| 1/2 | 19 | 0.7890 | 2.1970 | 5.20 | 730.2 | 2338.0 |
| 1/2 | 20 | 1.5860 | 4.4285 | 5.40 | 776.9 | 4648.0 |
| 1/4 | 16 | 0.1075 | 0.4615 | 3.10 | 344.3 | 580.0 |
| 1/4 | 17 | 0.2010 | 0.8750 | 3.15 | 360.0 | 1153.5 |
| 1/4 | 18 | 0.4015 | 1.8180 | 3.30 | 388.1 | 2300.0 |
| 1/4 | 19 | 0.8155 | 3.6055 | 3.45 | 404.0 | 4573.5 |
| 1/8 | 17 | 0.1970 | 1.5545 | 2.70 | 264.0 | 2286.5 |
| 1/8 | 18 | 0.3945 | 3.0455 | 2.70 | 284.5 | 4536.5 |
| 1/16 | 17 | 0.2060 | 2.7585 | 2.30 | 215.4 | 4518.0 |
| 1/32 | 16 | 0.0985 | 2.5865 | 2.15 | 178.5 | 4509.0 |

**D** At 2^18 rows the ratios of Ryzen to Mac proving time are 1.049/0.225=4.66 at 1/2, 1.818/0.319=5.70 at 1/4, and 3.0455/0.520=5.86 at 1/8. Use the measured Ryzen times at each available height. The trace pass adds 0.4015 s at 1/4 and 2^18 on Ryzen.

**M** Combined batch on the Mac, v0.8.0, same commitment primitives as above. These runs include Hash, Tree, both lookups and all proof openings. The inputs have deterministic keys and exactly the workload histograms, without a database. Timing starts with prepared Tree rows and message bytes in memory. The columns separate Hash trace generation, common-data construction, batch proving and warm verification. Sizes are serialized proof bytes. Peak RSS includes the benchmark process. The shape columns list log₂ heights with a plus sign separating instances.

|new / old|Hash|Tree|rate|trace / setup / prove / verify ms|bytes|RSS GB|
|---|---|---:|---|---|---:|---:|
|250 / 1 M|18|13|1/2|50.8 / 2.0 / 421.0 / 3.73|979,789|1.85|
|250 / 1 M|18|13|1/4|70.6 / 2.2 / 572.3 / 2.57|536,504|3.10|
|250 / 1 M|18|18|1/4|49.4 / 1.9 / 962.6 / 2.64|538,888|4.69|
|250 / 1 M|18|13|1/8|51.2 / 2.2 / 866.4 / 2.31|395,818|5.62|
|250 / 100 M|19|14|1/4|97.2 / 1.9 / 1,130 / 2.84|566,168|6.19|
|250 / 100 M|18+16|14|1/4|62.5 / 3.1 / 707.4 / 3.89|755,637|3.86|
|250 / 100 M|18+16|14|1/2|64.9 / 3.9 / 527.9 / 5.78|1,397,312|2.29|
|1,000 / 1 M|19+18|15|1/4|154.8 / 3.5 / 1,702 / 4.47|793,551|9.08|
|1,000 / 1 M|19+18|15|1/2|150.0 / 3.5 / 1,227 / 6.49|1,467,713|5.39|
|1,000 / 100 M|20+17|16|1/2|227.0 / 3.5 / 1,817 / 6.51|1,500,545|8.25|

**M** These are individual observations. A second series on 0.9.0-rc.2 using a padded two-digest hash in the MMCS took 558 ms twice on the first mixed 1/4 case. At 1,000 / 1 M and 1/4 it took 2.995 s and 1.632 s. Allow for memory pressure. Do not mix the two commitment encodings in a protocol.

### 13.3 Geometry and cost model

**D** Write H=ΣHᵢ. With T Tree rows, padded main cells are 496H+213T and all committed cells C=516H+278T, before LDE. A resident-data floor when the prover retains the borrowed main matrices and the committed LDEs is 4·(496H+213T+blowup·C) bytes, excluding Merkle nodes, temporaries and the application.

**E** Geometry of the preferred performance shapes from 13.4. The first four cost columns after the label are unpadded per retained compression. Fill is R/H. Savings refer to padded Hash rows versus one instance. The last two columns include Tree and padding.

|new / old|Hash rows|Hash main|Hash all|round all|fill|saved|all M|main M|
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 250 / 1 M | 17.565 | 8,712.4 | 9,063.8 | 9,209.2 | 79.4% | 0.0% | 137.54 | 131.77 |
| 250 / 100 M | 17.567 | 8,713.4 | 9,064.8 | 9,214.7 | 94.7% | 37.5% | 173.64 | 166.02 |
| 1,000 / 1 M | 17.564 | 8,711.9 | 9,063.2 | 9,206.3 | 90.2% | 25.0% | 414.91 | 397.05 |
| 1,000 / 100 M | 17.567 | 8,713.2 | 9,064.5 | 9,213.4 | 94.8% | 43.8% | 626.92 | 599.06 |
| 10,000 / 1 M | 17.562 | 8,710.6 | 9,061.8 | 9,198.8 | 96.7% | 37.5% | 2778.20 | 2656.31 |
| 10,000 / 100 M | 17.566 | 8,712.7 | 9,064.0 | 9,210.7 | 96.9% | 43.8% | 5015.34 | 4792.52 |

**E** Timing model. Use seconds for times and L for new leaves. Start with a prepared insertion plan. Database reads, queueing, network and consensus are outside these times. Sustained rate assumes serial rounds and is L/time calculated before rounding. For rates 1/2, 1/4, 1/8, 1/16 respectively use these inputs.

- Mac batch proving per padded Hash row is 1.61, 2.18, 3.31, 5.85 µs. The first three divide the combined primary measurements by 2^18. The last scales the standalone cost by about 1.67. Add 0.20 µs per row for Hash generation and 0.010+0.00004L seconds for plan materialization, Tree preparation, setup and serialization.
- Ryzen baseline P is the sum of stand-alone proving means at each chosen Hash height in 13.2. G is the corresponding sum of trace means. Outside the measured range multiply the closest same-rate mean by the row-count ratio. The comparison column uses 1.15P, the earlier prove-only allowance on the measured data. It omits even G.
- Ryzen planning time is G+fP+0.020+0.00012L. The batch multipliers f=1.87,1.79,1.67,1.67 proxy the first three Mac ratios 421/225,572/319,866/520 and reuse the last ratio at 1/16. This includes the cost difference between the two prototype implementations. The Ryzen batch overhead remains unmeasured. Replace f and the preparation allowances after integrated server measurements.
- For the listed unequal shapes use a memory plan of 7.4,12.3,22.5,43.0 kB per padded Hash row based on integrated RSS, with the last extrapolated. Recalculate for equal heights and unusual Tree ratios. Expect at least ±35% time uncertainty and more for paging or extrapolated heights. Verification is additional work.

### 13.4 Workloads

**E** These tables price the mixed-height performance option subject to section 5.3. Time cells give seconds per proof / sustained new leaves per second. The comparison column isolates what changes when only the old Ryzen input is replaced. Use the plan columns for sizing. For rows above the machine's memory, times indicate arithmetic work at the assumed rate on a machine with enough RAM. The Mac has 24 GB and the measured Ryzen has 62 GB.

**E** Rate 1/4, 90 queries. The one-instance alternatives trade time and memory for fewer proof bytes.

|new / old|Hash logs|Tree log|GB|Mac plan|Ryzen prove +15%|Ryzen plan|proof MB|envelope MB|
|---|---|---:|---:|---|---|---|---:|---:|
| 250 / 1 M | 18 | 13 | 3.2 | 0.64 / 388 | 2.09 / 120 | 3.71 / 67 | 0.544 | 0.128 |
| 250 / 100 M | 19 | 14 | 6.4 | 1.27 / 197 | 4.15 / 60 | 7.32 / 34 | 0.568 | 0.186 |
| 250 / 100 M | 18+16 | 14 | 4.0 | 0.80 / 313 | 2.62 / 95 | 4.64 / 54 | 0.758 | 0.186 |
| 1,000 / 1 M | 20 | 15 | 12.9 | 2.55 / 393 | 8.29 / 121 | 14.68 / 68 | 0.598 | 0.441 |
| 1,000 / 1 M | 19+18 | 15 | 9.7 | 1.92 / 520 | 6.24 / 160 | 11.07 / 90 | 0.795 | 0.441 |
| 1,000 / 100 M | 21 | 16 | 25.8 | 5.04 / 198 | 16.59 / 60 | 29.22 / 34 | 0.621 | 0.673 |
| 1,000 / 100 M | 20+17 | 16 | 14.5 | 2.86 / 350 | 9.30 / 108 | 16.45 / 61 | 0.812 | 0.673 |
| 10,000 / 1 M | 22+20 | 18 | 64.5 | 12.89 / 776 | 41.46 / 241 | 73.91 / 135 | 0.872 | 3.249 |
| 10,000 / 100 M | 23+20 | 19 | 116.1 | 22.87 / 437 | 74.63 / 134 | 132.07 / 76 | 0.899 | 5.572 |

**E** Rate 1/2, 184 queries, for time or memory.

|new / old|Hash logs|Tree log|GB|Mac plan|Ryzen prove +15%|Ryzen plan|proof MB|envelope MB|
|---|---|---:|---:|---|---|---|---:|---:|
| 250 / 1 M | 18 | 13 | 1.9 | 0.49 / 506 | 1.21 / 207 | 2.42 / 103 | 0.987 | 0.128 |
| 250 / 100 M | 18+16 | 14 | 2.4 | 0.61 / 408 | 1.51 / 166 | 3.01 / 83 | 1.404 | 0.186 |
| 1,000 / 1 M | 19+18 | 15 | 5.8 | 1.47 / 679 | 3.73 / 268 | 7.41 / 135 | 1.467 | 0.441 |
| 1,000 / 100 M | 20+17 | 16 | 8.7 | 2.19 / 458 | 5.70 / 176 | 11.19 / 89 | 1.503 | 0.673 |
| 10,000 / 1 M | 22+20 | 18 | 38.8 | 9.90 / 1010 | 25.46 / 393 | 50.56 / 198 | 1.613 | 3.249 |
| 10,000 / 100 M | 23+20 | 19 | 69.8 | 17.49 / 572 | 45.83 / 218 | 90.03 / 111 | 1.668 | 5.572 |

**E** The Mac cannot hold the 25.8 GB one-instance case or either 10,000 case. The 14.5 GB case needs a quiet machine. The Ryzen plan exceeds RAM for both 10,000 workloads at 1/4 and the larger one at 1/2. Keep the scaling rows for capacity estimates only. At rate 1/4, warm batch verification on the Mac was about 2.6–4.5 ms in the measurements. Plan about 5–12 ms on Ryzen pending a real batch run. Include parsing, setup and public checks separately.

### 13.5 Wire model and break-even

**D** A production envelope inside the profile has 4+67L+33S+98O+67V+2J bytes. This counts L opcodes as well as batch entries. For q queries, the nominal field payload of the batch is

`4q(278+516k) + 20(546+1,022k)` bytes.

**D** For log LDE height h and independent query indices, expected missing sibling bytes per binary tree are

`A(h)=32·Σ(i=1..h) 2^i [(1−2^−i)^q−(1−2·2^−i)^q]`.

Each term counts a sibling with no query whose parent does have a query. Add 3A(hmax) for the main, permutation and quotient commitments. For each FRI step let a be the smaller of 3 and the distance in log height to the next lower input or final height 8+log₂(blowup). Update h←h−a. Add A(h)+20q(2^a−1)+32 and finish with 20·256 bytes. **E** Add 5 kB for remaining framing, commitments and terminal values. Actual path deduplication and serialization vary. At 250 / 1 M and 1/4 this gives 0.544 MB compared with 0.537 MB measured. At 250 / 100 M with two instances it gives 0.758 MB compared with 0.756 MB measured.

**E** Approximate first crossings using one Hash instance, choosing the smallest covering power of two for each table and scanning L in increments of five. Real crossings vary at height changes. A second instance usually moves them upward.

|rate|new into 1 M|new into 100 M|
|---|---:|---:|
|1/2|2,935|1,760|
|1/4|1,415|880|
|1/8|990|630|
|1/16|785|500|

**D** To reproduce the traffic interpolation for uniformly random keys, at depth d=0…255 set p=2^−d, G(t)=(1−p/2)^t−(1−p)^t and U(t)=1−(1−p)^t−2G(t). For m old leaves, sum 2U(m)G(L)/p for S, 2G(L)·m(p/2)(1−p)^(m−1)/p for V, and 2G(L)G(m)/p for O+V. These separate occupied halves, both occupied and a singleton. Round each count, use floor(S/2) for X and apply sections 4 and 11. Use stable log1p/expm1 evaluation for tiny p. **E** The quoted 1.39 MB comparator at 10,000 leaves is stricter than the full inferred envelopes. Both 1/4 two-instance proofs fit it. Both 1/2 proofs exceed it.

### 13.6 Best batch size

**E** Prefer 250 for latency. Among 250 and 1,000, prefer 1,000 with two Hash instances for sustained throughput on both machines if the mixed profile is available. The Mac plan at 1/4 rises from 388 to 520 leaves/s into 1 M and from 313 to 350 into 100 M. The corresponding Ryzen plan rises from 67 to 90 and from 54 to 61. At 1/2 the 1,000-leaf estimates are 679 and 458 on the Mac, 135 and 89 on Ryzen. Small differences are within forecast uncertainty. At 10,000 only the smaller 1/2 Ryzen case fits the memory plan and could reach about 198 leaves/s at much higher latency.

**E** For a planning target of 250 leaves/s, 250 leaves allow 1 s and 1,000 allow 4 s. At rate 1/4 the faster server would need approximately 3.71× and 4.64× the modeled Ryzen throughput for the two 250-leaf cases, or 2.77× and 4.11× for 1,000. Measure before committing to a throughput figure. No one-second target applies to the scaling rows. Compare actual serialized sizes when bandwidth decides whether to send a proof.

### 13.7 Common heights without a full-size Tree

**D** For each k from 1 to 4 choose the smallest common height H₀≥max(512,2J+1,ceil(R/k)) that is a power of two and admits whole families. Use k Hash instances and one Tree of that height. Minimize (516k+278)H₀ subject to a proof-size cap. At fixed total Hash rows this policy can reduce the Tree height by a factor of k. With three instances it can also reduce the total Hash rows. Each added instance still costs its full opening width.

**M** Additional Mac runs at 1/4 with equal heights, the same v0.8.0 harness as section 13.2 and whole families. The 1,000 / 1 M run showed substantial timing variation. Both observations are included.

|new / old|k|log H₀|prove ms|verify ms|bytes|RSS GB|
|---|---:|---:|---:|---:|---:|---:|
|250 / 1 M|2|17|743.7|3.87|717,115|3.71|
|250 / 1 M|4|16|701.9|6.77|1,112,149|3.23|
|250 / 100 M|3|17|1,006|5.81|923,288|5.07|
|1,000 / 1 M|3|18|5,154|6.15|954,498|9.01|
|1,000 / 1 M|3|18|3,391|6.39|950,402|9.65|

**E** Forecast for this profile. Use 24 bytes per committed cell for planning peak memory. On the Mac use the measured proving time above or in 13.2 plus the Hash trace allowance and preparation terms in 13.3. Use 3.391 s for 1,000 / 1 M and double that prove time for 1,000 / 100 M. With the slower observation the smaller case takes about 5.36 s including preparation. The larger case approaches all installed Mac RAM. Treat its time as a scaling estimate only. For Ryzen use the same formula as in 13.3 with f replaced by the corresponding small Mac ratio of combined proving to k stand-alone proofs at the same height. For k=1,2,3,4 those ratios are 3.02,2.23,2.01,1.91. Carry k=3's measured small-shape ratio to the larger server cases to avoid transferring Mac memory pressure. No combined server timing has been measured.

|new / old|log H₀|k|all M|plan GB|Mac s / leaves per s|Ryzen s / leaves per s|proof MB|
|---|---:|---:|---:|---:|---|---|---:|
| 250 / 1 M | 18 | 1 | 208.14 | 5.0 | 1.04 / 241 | 5.94 / 42 | 0.542 |
| 250 / 1 M | 17 | 2 | 171.7 | 4.1 | 0.82 / 306 | 4.35 / 57 | 0.721 |
| 250 / 1 M | 16 | 4 | 153.49 | 3.7 | 0.77 / 323 | 4.01 / 62 | 1.112 |
| 250 / 100 M | 17 | 3 | 239.34 | 5.7 | 1.10 / 226 | 5.93 / 42 | 0.927 |
| 1,000 / 1 M | 18 | 3 | 478.67 | 11.5 | 3.60 / 278 | 12.31 / 81 | 0.954 |
| 1,000 / 100 M | 19 | 3 | 957.35 | 23.0 | 7.15 / 140 | 24.33 / 41 | 0.975 |

**E** At 250 / 1 M, k=4 saves 26.26% of cells over k=1. Use k=2 for a smaller proof with little additional latency. Under equal heights the 250-leaf cases give the better observed Mac-based planning rates. On Ryzen, 1,000 is projected to lead for 1 M old leaves. The 100 M projections are effectively tied, so prefer 250 for latency. Use actual counts and peak memory when choosing a shape.

## 14. Negative tests

Each test changes one thing in an otherwise valid trace or proof and must be rejected. The first group is implemented in the prototype (all rejected, **M**).

`Hash`, implemented: a state bit in a round row; a message bit in `R1`; a schedule bit in `R7`; a carried input-state limb; a digest bit in an `F` row; a feed-forward carry bit; a delay cell; a row-kind flag; a bit of an `Ic` row; a bit of an `Iv` row; the family counter; `pc1` cleared on a second block; the piece flag on a wrong row; a carry moved from `v` to `y` so that the sum still holds but `v` is not Boolean.

`Hash`, to add: `R0` after `P`; `Ic` after a first block; a third chained block; `Iv` in the middle of a compression; a table ending inside a compression; `out` on a round row; a `v` cell that is not Boolean on rows `R4..R15` for the schedule; equal `base` in two instances.

`Hash`, required in addition. Each of the 57 parts of H1 to H14 was left out once in a separate transcription of section 6 (**M**). For 38 of them a table then exists that answers legal requests with a wrong digest; 11 are caught only by the bus, 7 are implied and 1 is harmless. The following tables violate a single part and must be among the negative vectors:

- bit cells of `a`, `e` and `w` outside {0, 1} with an unchanged half word (H1);
- a first row of kind `R0` (H8);
- `pc1` or `pc2` changing inside a compression, which exchanges the halves of two blocks (H10);
- a value request answered by a block after `Ic` with position 0, and a second block chained at position 0 (H10);
- `F` or a round row after a padding row in the middle of a compression (H10);
- a repeated family number inside one table (H10);
- a wrong `hin` at `R0`, and `hin` changing between `R0` and `F` (H11);
- each of `d1`, `d2`, `d3` changed with the schedule recomputed after it (H14).

`Tree`, required in addition: the eight forged witnesses of the second table in section 10.7, and the fourteen of the first.

Bus `HASH`: a piece with one field changed; pieces of two messages exchanged; aligned piece answered by a shifted one; a missing piece; a digest taken from another family; a value request matched to the first block of a two-block family; `share` with different left digests; `share` with `mido ≠ midn`; an old-side request without `ob`; a family without requester.

`Tree`: junction as first row; junction whose left child index is wrong by one; a node consumed twice; a node never consumed; root with `ss ≠ 0`; two roots (padding between real rows); `O` with a bit set after `d`; depth 256 on `O`; child with equal depth; wrong side bit; prefix mismatch in the limb before `j`, in limb `j`, in the bit before `i`; region with a bit after `d`; junction with two `S` children; junction with one `S` child and one child without old state; each of the four old-state cases with the wrong digest; `L` with an old state; `S` with `h0 ≠ h1`; wrong leaf count; wrong `tau` byte; old root absent but an `S` in the stream; old root present but only `L` and `N`; non-zero old digest with absent flag; key limb 15 with a wrong low byte; keys of two new leaves exchanged.

Differential test: for random trees and batches, mutate the envelope (opcode, depth, region, digest, order) and compare acceptance by the reference verifier with satisfiability of the constraints. The executable model does this for `Tree` and the buses (section 10.7); its changed proofs and forged witnesses can be exported as negative test vectors for the implementation.

## 15. Implementation plan

1. **Pin and profile.** Retain v0.8.0 (`a21e3ed4`) for reproducing measurements. Review `0d803737b681774186cd283b1fd2d8e493655c82` or a subsequent release containing the changes listed below. Accept when the full dependency lock, concrete field and hash types, symbolic widths, profile registry and applicable budget agree on both sides.
2. **Native conversion.** Implement the canonical reader, writer, wrapper checks and public vectors of sections 2 and 9. Accept when the in-profile production fixtures round-trip and agree with the reference implementation, with the empty case handled separately.
3. **Hash.** Implement the column order and all constraints of section 6 with per-instance base. Require agreement with independent padded SHA-256, degree three, 496 main columns and the section 14 acceptance suite, including the tables that violate one part of H1 to H14.
4. **HASH and TREE.** Implement the two layouts in sections 7 and 8. Accept when the exact messages, masks, powers, packed fraction counts and prefix sums agree with the model, including two instances. Check the original section 14 requirements.
5. **Tree.** Implement the postorder pass, one-hot depth vectors, row reuse, boundary values and two-row reads. Require row-for-row agreement with section 10.7 on the same ids and padding convention. Accept when all forged witnesses of section 10.7 are rejected, each by the constraint it was built against.
6. **Integration.** Derive common data from the AIR definitions, prove and verify both matrices and compare the extracted batch, proof and roots with the native result. Accept when fixtures, singleton genesis, a first nontrivial transition and the benchmark shapes agree. Retain the section 14 validation gates.
7. **Wire and verifier.** Pin the proof codec and prefix, profile revision and shape limits. Require cross-implementation vectors for the complete transcript, exact canonical input consumption and bounded allocation. Never select an unpriced mixed shape for a deployment requiring a proven-model report.
8. **Prover engineering.** Parallelize the family fill and calibrate the planner with warm and cold timings, peak memory, actual wire bytes and sustained rates. Replace section 13.4 assumptions with measured integrated results at 250 and 1,000 leaves on each deployment machine.
9. **Release review.** Reconcile sections 5–11 with the selected source and record approval of the parameter model, dependency revision and production integration.

**D** Dependency checklist relative to v0.8.0. Use the complete reviewed revision, including its transitive dependencies. The following identifiers locate the relevant changes in Plonky3 history. For the measured release, the primary source modules are [batch STARK](https://docs.rs/crate/p3-batch-stark/0.8.0/source/src/), [lookup](https://docs.rs/crate/p3-lookup/0.8.0/source/src/), [FRI](https://docs.rs/crate/p3-fri/0.8.0/source/src/) and [security](https://docs.rs/crate/p3-security/0.8.0/source/src/).

|area|changes to include or confirm|
|---|---|
|Lookup and verification plans|`24c27941` weight accounting, `a7404214` helper shape checks, `36e331bd` bus widths, lookup declarations and short FRI rounds|
|Calculation and opening layout|`5e455a5a` strict list parameter bound, `94006a2e` transition degree accounting, `2635a486` lookup tuple, grinding and verifier width checks|
|Domain and shape handling|`20150a15` FRI openings and selector handling, `2aa7885e` mixed widths and lookup count support, `89a88782` height and empty-batch handling, `0d803737` declared next-row reads|

The 0.9.0-rc.2 package (`fe5e46d7`) precedes several listed changes. At `0d803737` the equal-height caveat in `security/src/fri.rs` still applies. Track the upstream calculation separately from the version string. Regenerate the symbolic layout, calculator inputs and interoperability vectors on any change.

## 16. Measurements: commands and environment

Mac M5 Pro (18 cores, 24 GB), macOS, rustc 1.101.0, Plonky3 tag v0.8.0 (commit a21e3ed4), release build with `RUSTFLAGS=-Ctarget-cpu=native`, one measurement at a time, peak memory from `getrusage`. Proof size is the `postcard` serialisation. The experiment crate `shabench` has three binaries:

```
cargo run --release --bin hrow -- --sha256 --log-n 18 --log-blowup 2 --queries 90 --query-pow 16 --batch-pow 12 \
    --max-log-arity 3 --log-final-poly-len 8 --breakdown
                                                      # Hash prototype; without --sha256: Keccak-256 commitments;
                                                      # --field baby4|koala5, --cap-height N; --breakdown: proof bytes by part
sh measure_sha.sh 2                                   # the series of section 13.1, two runs each
cargo run --release --bin hrow -- --log-n 9 --check   # constraint check on a small trace
cargo run --release --bin hrow -- --log-n 9 --tamper  # the 14 negative tests
cargo run --release --bin p3sha -- --log-n 14 --log-blowup 2 --queries 64 --query-pow 0 --max-log-arity 3
                                                      # one-row table of p3-sha256-air
cargo run --release --bin secparams                   # original fixed-shape calculator baseline
RAYON_NUM_THREADS=6 cargo run --release --bin hrow -- …   # thread scaling
python3 forecast.py                                   # original stand-alone extrapolation only
```

Binary-field stack: `cargo run --release -p p3-examples --example prove_hash_binary --features parallel -- --objective sha-256-compressions --log-trace-length 14 --security-bits 96` in the Plonky3 checkout. STIR comparison: `prove_prime_field_31 --objective poseidon-2-permutations --log-trace-length 17 --pcs fri|stir`.

**M** The original stand-alone prototype approximates the 250-leaf family mix with random message words and proves Hash alone under `p3-uni-stark`. It uses base zero. Its five bus columns are present and constrained. The batch benchmark below implements both lookups and Tree.

**M** Ryzen series of section 13.2, 31 December 2026. Ryzen 5 3600, six cores, twelve threads, 62 GB, AVX2, SHA instructions, rustc 1.99.1, release, target-cpu=native. The same `sh measure_sha.sh 2` series ran on a shared server with initial load about one. Proof kB are recorded as reported by the harness. Times refer to the stand-alone binary.

**M** Integrated experiment on the same Mac as 13.1 with 18 Rayon workers. The batch harness compiles the scalar formulas T1–T21 into an expression sequence for the Rust AIR. The same sequence emits the local and global tuples. The Hash code is the four-slot prover with a public base, constant bit weights in packing and an exclusive receive. Both models run with a stock library transcript for measurement. This excludes the proposed wrapper prefix, decoding, native envelope construction, input loading and application I/O. Production protocol integration remains a separate step.

**D** To reproduce the workload without a large database, split a sorted range of L insertion indices into balanced binary subranges until each contains one index. At index i attach floor((i+1)S/L)−floor(iS/L) successive S siblings, alternating side by global sibling ordinal. Below that chain insert L on the left with an opened sibling on the right, O for the first O indices and O_L otherwise. Use increasing depths, canonical prefixes, full keys and deterministic 32-byte contents. Set tau=1,800,000,000. Compute the old and new roots and check the stream in the scalar model. Assign families in stream order, value before leaf, new before old, filling the first eligible Hash instance and renumbering Tree ids accordingly. Supply the actual message blocks, including the shared third blocks. Run `prove_batch` and `verify_batch`, and serialize the proof with postcard. For equal heights extend Tree with zero prefix rows. Keep the assigned family ids and matching Tree requests. In the single-instance comparison at 250 / 1 M only the amount of Tree padding changes.

```
python3 round/schema.py > round/tape.rs
sh round/v080/build.sh
sh round/v080/measure.sh
sh round/v080/equal_series.sh
python3 round/input.py 1000 8400 280 720 18 18 18
python3 round/v080/equal.py
RAYON_NUM_THREADS=18 python3 bitbench.py layout080 2
# One equal-height run with the same release build and flags
python3 round/input.py 250 2600 70 180 18
python3 round/v080/equal.py
RAYON_NUM_THREADS=18 python3 bitbench.py layout080 2
# Candidate comparison with a different MMCS pair function
cargo build --offline --release --bin round
sh round/measure.sh
cargo run --offline --release --bin shape_budget
python3 round/costs.py
python3 round/thresholds.py
python3 round/equal_plan.py
```

The scripts above belong to the benchmark harness. The verifier is independent of them. For the candidate and calculator builds set `RUSTFLAGS="-C target-cpu=native"` and use the pinned package cache. The shape calculator evaluates the equal-height reference cases of section 5.2. Reproduce the results from the formulas and input recipe if the harness is not distributed with the specification.

Executable model of `Tree` and the buses (section 10.7; Python 3.14, standard library only, one thread):

```
python3 run_tests.py 5 200 8 80          # seed, random rounds, rounds for cell mutations, mutations per round (2 minutes)
python3 run_tests.py necessity 1         # leaves out one constraint at a time (about 100 minutes; constraint names
                                         # may be appended, to run parts in parallel)
python3 dump_vectors.py > vectors.json   # rows, bus tuples and counts for three fixtures and one random round
```

Both test runs are reproducible from their seeds. Their outputs (`main-run.txt`, `necessity-result.txt`) and the measurement logs of the prototype (`measure_sha*.log`) are kept next to the sources.

## 17. Risks

1. The integrated measurements use synthetic, valid inputs and a benchmark transcription of the Tree expressions. A handwritten implementation may change evaluated expressions, fraction packing, memory traffic and timings.
2. The single-height calculation has a defined scope. Optimized mixed heights need a corresponding composition and FRI budget. Equal-height Tree padding has a measurable cost.
3. The server measurements cover the stand-alone Hash prover. The combined Ryzen multiplier and preparation times are estimates. Memory pressure makes large-instance predictions particularly uncertain.
4. Small rounds can cost more on the wire than the original envelope. A proof can still be useful when the application requires bounded verification or aggregation.
5. The deployment needs a reviewed native verifier and a stable serializing challenger, Merkle codec and proof format. A recursive profile will require a separate calculation.

## 18. Open questions, with recommended defaults

1. **Security target and height support.** Require at least 100 bits in the applicable proven-model calculation. Use equal heights with the current calculator. Qualify mixed-height proving separately. Default to quintic BabyBear, 1/4 and 90 queries.
2. **Commitment choice.** Keep SHA-256 for the RSMT, inclusion proofs and current STARK. The [SP1 experiment](measurements.md#sp1-aggregation) measures the verifier with SHA-256 precompiles. Compare any alternative internal STARK commitment on total native and recursive proving time. Keep that experiment separate from the deployed tree.
3. **Transmission policy.** When protocol rules permit either representation, send the smaller valid encoding. Use the actual serialized size, since proof bytes change at height boundaries.
4. **Other tau lengths.** Use the native envelope outside [2^16,2^32). A future profile can support canonical alternative suffixes with different constant tuples.
5. **Non-32-byte values and transaction hashes.** Keep them outside this compression profile and follow the existing native format rules.
6. **Verifier integration.** Prefer the Rust verifier behind a narrow, versioned interface. If the root chain needs a Go port, require identical transcripts, encodings and acceptance vectors. The [single-shard SP1 benchmark](../benchmarks/sp1/README.md) reuses the verifier with an embedded, build-checked layout. An integration must authenticate its own key, headers, roots and accepted profiles.
7. **Field.** Retain BabyBear. The measured KoalaBear variant offers no clear timing advantage and has a lower two-adicity.
8. **Splitting.** Keep one proof per signed round. Use disjoint whole-family instances within it. Defer independent segments until the boundary protocol and aggregation are implemented.
9. **Release.** Pin the reviewed revision selected under section 15. Do not select by version number alone.
10. **Batch policy.** Start at 250 leaves and evaluate 1,000 for throughput. Enforce the decoder limit, exact family capacity, allowed height policy and memory budget independently.
