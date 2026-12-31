# Complete circuit measurements

The first three timing tables use revision 1 at commit `4f0f07e`, with equal heights, the pinned Plonky3 revision and native CPU instructions. Each workload ran twice in separate processes. The generator follows [design §16](design.md#16-measurements-commands-and-environment) and creates a balanced stream for the specified old-tree size. Each proof verified.

Times are milliseconds. Peak GB is peak resident memory in decimal gigabytes. Check + rows includes the native check and witness preparation. Fill covers the trace matrices. Prove measures the batch prover. Verify includes proof decoding and a fresh setup in this series. The current benchmark reports the prover's own verification separately as `self_verify_ms`, using the setup already prepared for proving. Serialization and workload generation are outside the timed phases.

## Commands

From the workspace root, build the release binary and run the complete series for each rate. The default rate is 1/4. The optional pair of arguments selects one workload, with the old-tree size in millions.

```sh
RUSTFLAGS="-Ctarget-cpu=native" cargo build --locked --release --bin bench
RAYON_NUM_THREADS=18 target/release/bench --rate 1/4
RAYON_NUM_THREADS=12 target/release/bench --rate 1/4
RAYON_NUM_THREADS=12 target/release/bench --rate 1/2
target/release/bench --rate 1/8 250 1
```

The first series used the Mac, and the next two used the Ryzen. The last command illustrates the third supported rate. Peak memory comes from the system time utility, with Linux procfs or the macOS Python resource counter as a fallback.

## Shapes

| New / old | log₂ height | Hash instances | Committed cells |
|---|---:|---:|---:|
| 250 / 1 M | 16 | 4 | 153,485,312 |
| 250 / 100 M | 17 | 3 | 239,337,472 |
| 1,000 / 1 M | 18 | 3 | 478,674,944 |
| 1,000 / 100 M | 19 | 3 | 957,349,888 |

## Mac M5 Pro, 18 threads, rate 1/4, native build

| New / old | log₂ height / Hash count | Run | Check + rows | Fill | Prove | Verify, first call | Proof bytes | Peak GB |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 250 / 1 M | 16 / 4 | 1 | 50.674 | 78.564 | 574.742 | 47.258 | 1111786 | 3.179 |
| 250 / 1 M | 16 / 4 | 2 | 44.088 | 75.838 | 605.963 | 54.389 | 1111786 | 3.175 |
| 250 / 100 M | 17 / 3 | 1 | 26.583 | 121.460 | 793.538 | 38.081 | 926061 | 4.972 |
| 250 / 100 M | 17 / 3 | 2 | 31.883 | 118.975 | 842.134 | 77.718 | 926061 | 4.974 |
| 1000 / 1 M | 18 / 3 | 1 | 33.150 | 224.088 | 1689.831 | 38.828 | 953015 | 9.917 |
| 1000 / 1 M | 18 / 3 | 2 | 32.198 | 223.272 | 1649.269 | 41.504 | 953015 | 9.922 |
| 1000 / 100 M | 19 / 3 | 1 | 32.524 | 433.384 | 14584.335 | 39.205 | 976071 | 13.010 |
| 1000 / 100 M | 19 / 3 | 2 | 37.526 | 428.106 | 8889.235 | 41.660 | 976071 | 17.248 |

## Ryzen 5 3600, 12 threads, rate 1/4, native build

| New / old | log₂ height / Hash count | Run | Check + rows | Fill | Prove | Verify, first call | Proof bytes | Peak GB |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 250 / 1 M | 16 / 4 | 1 | 88.662 | 255.055 | 2547.792 | 99.775 | 1111786 | 3.146 |
| 250 / 1 M | 16 / 4 | 2 | 80.966 | 261.932 | 2556.745 | 109.838 | 1111786 | 3.144 |
| 250 / 100 M | 17 / 3 | 1 | 69.045 | 447.646 | 3957.081 | 77.552 | 926061 | 4.931 |
| 250 / 100 M | 17 / 3 | 2 | 68.586 | 460.977 | 3949.963 | 82.512 | 926061 | 4.932 |
| 1000 / 1 M | 18 / 3 | 1 | 85.113 | 897.697 | 8370.749 | 76.670 | 953015 | 9.855 |
| 1000 / 1 M | 18 / 3 | 2 | 80.526 | 911.385 | 7877.857 | 76.126 | 953015 | 9.853 |
| 1000 / 100 M | 19 / 3 | 1 | 98.450 | 1958.827 | 17354.328 | 76.839 | 976071 | 19.690 |
| 1000 / 100 M | 19 / 3 | 2 | 97.069 | 2057.703 | 16712.904 | 80.688 | 976071 | 19.700 |

## Ryzen 5 3600, 12 threads, rate 1/2, native build

| New / old | log₂ height / Hash count | Run | Check + rows | Fill | Prove | Verify, first call | Proof bytes | Peak GB |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 250 / 1 M | 16 / 4 | 1 | 89.539 | 302.683 | 2149.772 | 103.364 | 2097882 | 1.877 |
| 250 / 1 M | 16 / 4 | 2 | 81.355 | 253.176 | 1941.150 | 102.836 | 2097882 | 1.876 |
| 250 / 100 M | 17 / 3 | 1 | 68.970 | 476.770 | 2968.640 | 79.329 | 1741671 | 2.927 |
| 250 / 100 M | 17 / 3 | 2 | 69.804 | 454.940 | 3026.807 | 79.197 | 1741671 | 2.932 |
| 1000 / 1 M | 18 / 3 | 1 | 80.133 | 866.816 | 5684.434 | 87.769 | 1784584 | 5.871 |
| 1000 / 1 M | 18 / 3 | 2 | 83.403 | 886.503 | 5733.242 | 79.743 | 1784584 | 5.861 |
| 1000 / 100 M | 19 / 3 | 1 | 98.917 | 1983.088 | 11513.210 | 80.080 | 1826376 | 11.705 |
| 1000 / 100 M | 19 / 3 | 2 | 97.703 | 1978.842 | 11481.294 | 79.426 | 1826376 | 11.709 |

## Recorded aggregator batches

The memory backend of ristik/aggregator-go at `e7a77c9` produced eight consecutive committed rounds for each batch size. A local Go test overlay used the backend's snapshot, consistency proof and reference verification helpers. Each series started with an empty tree and a seeded generator for 32-byte keys and transaction hashes. Reference time was 1,800,000,000 plus the round number. Each round was verified and committed before the next snapshot. No public network was involved.

On the M5 Pro, `prove-file` from this repository at `ac7f2d3` proved and self-verified all 16 envelopes at rate 1/4 using 18 workers. Selected rounds below show the actual old-leaf counts. The envelope is the plain proof. The STARK byte count includes the revision-1 header.

| Leaves | Round | Old leaves | Envelope bytes | log₂ height / Hash count | Check + rows ms | Fill ms | Prove ms | Self-verify ms | STARK bytes |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 250 | 2 | 250 | 28,683 | 14 / 3 | 27.148 | 18.496 | 126.329 | 11.256 | 861,779 |
| 250 | 8 | 1,750 | 48,663 | 15 / 3 | 26.415 | 33.459 | 229.003 | 10.953 | 883,805 |
| 1,000 | 1 | 0 | 69,002 | 15 / 3 | 42.160 | 39.860 | 218.473 | 10.587 | 887,261 |
| 1,000 | 8 | 7,000 | 193,926 | 17 / 3 | 28.466 | 117.804 | 813.890 | 10.872 | 924,845 |

```sh
RUSTFLAGS="-Ctarget-cpu=native" cargo build --locked --release --bin prove-file
RAYON_NUM_THREADS=18 target/release/prove-file record.json --rate 1/4
```

The JSON record has hexadecimal strings `envelope`, `old` and `new`, plus integer `tau` and `n`. For an absent old root use null or an empty string. The caller supplies the authenticated statement. The [stored vector](../testdata/integration.json) is also a valid input.

## Ryzen 5 3600, one thread, quarter-rate C interface

These are separate runs of the [ABI exercise](../crates/verifier-c/examples/exercise.rs) at `64aa57c` with Rust 1.99.1. Each process called `rsmt_warm_v1` once for all 56 setups and the known answers. It then proved the three workloads in order, 250 / 1 M, 250 / 100 M and 1,000 / 1 M. Cached times cover 50 calls to `rsmt_verify_v1` per shape, including decoding and public inputs. Prove time covers the batch prover only. The native build is a measurement variant. The release archive uses the baseline.

```sh
cargo +stable build --release --locked --offline -p verifier-c --example exercise
RAYON_NUM_THREADS=1 target/release/examples/exercise
RUSTFLAGS="-Ctarget-cpu=native" cargo +stable build --release --locked --offline -p verifier-c --example exercise
RAYON_NUM_THREADS=1 target/release/examples/exercise
```

| Build | Warm ms | Height / Hash count | Proof bytes | Prove ms | Cached verify ms, min / median / max |
|---|---:|---:|---:|---:|---:|
| Baseline | 2,815.807 | 2^16 / 4 | 1,111,786 | 37,386.224 | 28.187 / 28.425 / 34.684 |
| Baseline | 2,815.807 | 2^17 / 3 | 926,061 | 59,830.077 | 22.053 / 22.370 / 28.399 |
| Baseline | 2,815.807 | 2^18 / 3 | 953,015 | 123,777.400 | 22.126 / 22.696 / 28.791 |
| Native | 2,742.245 | 2^16 / 4 | 1,111,786 | 10,624.416 | 27.008 / 27.554 / 31.937 |
| Native | 2,742.245 | 2^17 / 3 | 926,061 | 17,035.511 | 20.910 / 21.310 / 28.423 |
| Native | 2,742.245 | 2^18 / 3 | 953,015 | 34,563.110 | 21.159 / 21.568 / 24.332 |

At 250 / 1 M, the native build reduced proving time from 37.39 to 10.62 seconds. Median verification fell from 28.43 to 27.55 ms. Peak RSS for the complete process was 9.85 GB for baseline and 9.84 GB for native.

## Unequal-height benchmarks

On the M5 Pro, preparing and proving 250 inserts at rate 1/4 took **461 ms** into 1 M old leaves and **665 ms** into 100 M with unequal heights. These times were 33% and 36% lower than the original revision-1 runs below. Of that improvement, faster trace filling alone brought the revision-1 totals down by 6% and 9%. The batch prover by itself took slightly longer on the revised equal-height runs. Only the mixed runs reduced the number of committed cells.

The faster fill applies to ordinary revision-1 proofs. It leaves the zero Tree prefix in the destination matrix, maps request IDs while copying each row, and fills the matrices concurrently. Hash workers expand each byte to eight field elements and process 32 whole families together. The preceding family's last four rows supply the delay state at each boundary.

**Unequal heights are for local measurement.** The pinned calculation in [design §5.3](design.md#53-scope-of-the-budget) covers equal heights. The feature uses the existing AIRs, rates and query counts with separate per-table heights and a distinct transcript tag. It proves and verifies an in-memory batch and reports its size. It emits no wire proof. Revision 1 remains the default with or without the feature.

```sh
RUSTFLAGS="-Ctarget-cpu=native" cargo build --locked --release -p prover --features mixed-height --bins
export RAYON_NUM_THREADS=18
target/release/bench --rate 1/4 250 1
target/release/bench --mixed --rate 1/4 250 1
target/release/bench --mixed=2 --rate 1/4 250 100
target/release/bench --mixed --rate 1/2 1000 100
target/release/prove-file testdata/integration.json --mixed --rate 1/4
```

### Table sizes

`--mixed` allows up to four Hash instances. `--mixed=N` sets a maximum from 1 to 4. The planner uses the smallest Tree that fits and selects the fewest committed cells among shapes that pack by first fit. It breaks ties by preferring fewer instances. The reported heights in the CLI are row counts. The table gives their base-two logarithms in batch order.

| New / old | log₂ Tree | log₂ Hash | Committed cells | Reduction from v1 |
|---|---:|---|---:|---:|
| 250 / 1 M | 13 | 17, 16, 13, 12 | 110,067,712 | 28.3% |
| 250 / 100 M | 14 | 18, 15, 14 | 165,183,488 | 31.0% |
| 1,000 / 1 M | 15 | 19, 17, 16 | 381,091,840 | 20.4% |
| 1,000 / 100 M | 16 | 20, 16, 12, 9 | 595,478,528 | 37.8% |

### Mac M5 Pro, 18 threads, native build

Old v1 is commit `4c79fbb`. New v1 and Mixed are the revised implementation, built with Rust 1.101.0 and the same locked dependencies and compiler flags. Each process generated one synthetic workload, proved it and self-verified. Each invocation of `bench` runs two such processes. The four-run comparisons used two invocations per configuration, with the original binary at the start and end of each series. The 1,000-leaf comparisons use rate 1/2 to limit memory use. The largest case has no new equal-height timing here. These are local measurements, with no extrapolation to Ryzen.

Times are medians in milliseconds. **Total** is the median of each run's check and row preparation, fill and batch proving times added together. Leaves/s uses that total. The individual medians need not sum to it. Workload generation, serialization and self-verification are outside Total. Verify includes wire decoding for v1 and checks the in-memory proof for Mixed. Body bytes exclude the 85-byte v1 header for comparison. Peak GB is the largest process RSS in decimal GB.

| New / old | Rate | Mode | Runs | Check + rows | Fill | Prove | Total | Verify | Leaves/s | Body bytes | Peak GB |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 250 / 1 M | 1/4 | Old v1 | 4 | 39.06 | 81.98 | 568.92 | 691.20 | 15.20 | 362 | 1,111,701 | 3.182 |
| 250 / 1 M | 1/4 | New v1 | 4 | 40.01 | 18.61 | 589.98 | 647.55 | 15.47 | 386 | 1,111,701 | 3.172 |
| 250 / 1 M | 1/4 | Mixed | 4 | 38.51 | 13.08 | 410.58 | 460.51 | 14.41 | 543 | 1,161,209 | 2.401 |
| 250 / 100 M | 1/4 | Old v1 | 4 | 32.68 | 137.00 | 870.52 | 1040.67 | 28.57* | 240 | 925,976 | 4.978 |
| 250 / 100 M | 1/4 | New v1 | 4 | 33.01 | 24.46 | 888.83 | 947.82 | 12.49 | 264 | 925,976 | 4.961 |
| 250 / 100 M | 1/4 | Mixed | 4 | 32.46 | 15.88 | 617.09 | 665.36 | 12.48 | 376 | 964,834 | 3.648 |
| 1,000 / 1 M | 1/2 | Old v1 | 2 | 38.00 | 256.92 | 1279.43 | 1574.35 | 15.00 | 635 | 1,784,499 | 5.915 |
| 1,000 / 1 M | 1/2 | New v1 | 2 | 40.28 | 34.07 | 1284.23 | 1358.57 | 15.41 | 736 | 1,784,499 | 5.881 |
| 1,000 / 1 M | 1/2 | Mixed | 2 | 36.39 | 32.72 | 1043.52 | 1112.63 | 13.61 | 899 | 1,900,501 | 4.948 |
| 1,000 / 100 M | 1/2 | Mixed | 2 | 49.61 | 48.06 | 1758.34 | 1856.01 | 18.42 | 539 | 2,325,480 | 7.852 |
| 250 / 1 M | 1/2 | Mixed | 2 | 39.12 | 13.52 | 314.88 | 367.52 | 16.26 | 680 | 2,186,535 | 1.431 |
| 250 / 100 M | 1/2 | Mixed | 2 | 32.31 | 20.28 | 451.53 | 504.11 | 13.34 | 496 | 1,809,267 | 2.167 |
| 1,000 / 1 M | 1/4 | Mixed | 2 | 36.52 | 34.39 | 1431.57 | 1502.47 | 12.80 | 666 | 1,021,174 | 8.325 |

\* The 28.57 ms figure is the original four-run median for old v1 at `4c79fbb` on the Mac. Two later checks of that build took 10.9 and 11.6 ms. Treat the original value as an outlier when comparing verification times.

### Cost of fewer Hash instances

At 250 inserts and rate 1/4, the minimum-cell mixed layouts produced bodies 4.2–4.5% larger than revision 1. Limiting the number of Hash tables brought both below the revision-1 sizes.

Each row here uses two processes with the indicated limit. Compared with unrestricted mixed shapes at 250 / 1 M and rate 1/4, capping at three reduced the body by 197,933 bytes for about 10 ms more preparation and proving time. At 250 / 100 M a cap of two saved 213,677 bytes for about 12 ms more. These small timing differences deserve a longer run before choosing a limit for a specific machine.

| New / old | Rate | Limit | log₂ Hash | Prove ms | Total ms | Leaves/s | Body bytes | Peak GB |
|---|---|---:|---|---:|---:|---:|---:|---:|
| 250 / 1 M | 1/4 | 2 | 18 | 507.94 | 543.58 | 460 | 538,616 | 3.083 |
| 250 / 1 M | 1/4 | 3 | 17, 16, 14 | 424.93 | 470.59 | 531 | 963,276 | 2.444 |
| 250 / 100 M | 1/4 | 2 | 18, 16 | 633.39 | 677.59 | 369 | 751,157 | 3.827 |
| 1,000 / 1 M | 1/2 | 2 | 19, 18 | 1083.46 | 1149.63 | 870 | 1,468,449 | 5.347 |
| 1,000 / 100 M | 1/2 | 2 | 20, 17 | 1830.94 | 1914.09 | 522 | 1,496,737 | 8.222 |

## SP1 aggregation

**Start with one Hash table and rate 1/4 for a GPU trial at 250 / 1 M.** Against the unmodified four-table verifier, the guest instruction count fell from 1,208 million to 129 million. The wire proof shrank by 51%. The trade was about 145 ms extra native work compared with four tables in the same build. Rate 1/8 reduced instructions further to 115 million for another 390 ms of native work. At 250 / 100 M, a single table added 724 ms. Keep the existing default for native-only use.

The CPU run missed the goal of one compressed aggregate every 1–2 seconds. Benchmark the same step on the intended GPU hardware before choosing a custom recursive verifier. [Reproduction, input format and scope](../benchmarks/sp1/README.md) cover the guest, CPU and CUDA commands.

### Native and guest work

Measured on the 24 GB M5 Pro, native Rust 1.101.0 with `-Ctarget-cpu=native` and 18 Rayon threads. Each synthetic workload uses one canonical, equal-height proof. Native time includes setup, filling, proving, serialization and self-verification in a fresh process. For 250 / 1 M the values are medians of three runs. Larger cases are individual measurements sensitive to memory pressure. Use the actual table count k in the table as the limit for reproduction, or use limit 4 for default selection.

The batch-capable guest at `0b1868b` (SP1 6.10.0; succinct rustc 1.96.0-dev) verified each proof independently using `execute` with eight Rayon threads on the host. Instructions are millions of RISC-V instructions from the SDK report. SHA counts are precompiled compression calls. The emulation column excludes program setup and contains **no SP1 proving time**. The different rates on the large cases keep native memory within local capacity.

| New / old | Rate | log₂ height | k | Native ms | Wire bytes | Instructions M | SHA calls | Emulation s |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| 250 / 1 M | 1/4 | 16 | 4 | 732 | 1,111,786 | 356.53 | 20,534 | 5.02 |
| 250 / 1 M | 1/4 | 17 | 2 | 712 | 718,320 | 202.78 | 14,518 | 2.87 |
| 250 / 1 M | 1/4 | 18 | 1 | 877 | 541,757 | 128.88 | 12,380 | 1.84 |
| 250 / 1 M | 1/2 | 18 | 1 | 650 | 982,754 | 171.66 | 21,857 | 2.47 |
| 250 / 1 M | 1/8 | 18 | 1 | 1,267 | 396,031 | 114.90 | 9,166 | 1.64 |
| 250 / 100 M | 1/4 | 17 | 3 | 984 | 926,061 | 280.37 | 17,741 | 3.95 |
| 250 / 100 M | 1/4 | 18 | 2 | 1,297 | 741,690 | 205.27 | 15,367 | 2.90 |
| 250 / 100 M | 1/4 | 19 | 1 | 1,708 | 555,277 | 130.27 | 12,751 | 1.85 |
| 1,000 / 1 M | 1/4 | 18 | 3 | 1,872 | 953,015 | 282.56 | 18,712 | 3.97 |
| 1,000 / 1 M | 1/2 | 18 | 3 | 1,308 | 1,784,584 | 357.49 | 34,281 | 5.09 |
| 1,000 / 1 M | 1/2 | 20 | 1 | 2,671 | 1,075,202 | 180.02 | 24,458 | 2.59 |
| 1,000 / 100 M | 1/2 | 19 | 3 | 2,814 | 1,826,376 | 360.37 | 35,526 | 5.13 |

### Checking the plain transcript in the guest

The [direct guest](../benchmarks/sp1/README.md#checking-the-plain-transcript-in-the-guest) decodes and verifies the plain consistency envelope inside SP1. It checks root continuity and commits each 77-byte statement. The four-round run used consecutive changes in disjoint subtrees. These are the original execution logs on the M5 Pro. Envelope bytes exclude the statements. Each SHA call count applies separately to compression and extension.

| New / old | Rounds | Envelope bytes | Instructions | Decode | Verify | SHA calls each | SP1 gas | Execute s |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 250 / 1 M | 1 | 127,672 | 23,751,163 | 2,300,029 | 21,322,129 | 13,146 | 29,432,467 | 0.42 |
| 250 / 100 M | 1 | 185,772 | 35,671,214 | 3,570,718 | 31,958,211 | 19,786 | 44,765,324 | 0.64 |
| 1,000 / 1 M | 1 | 440,682 | 80,970,678 | 8,041,346 | 72,463,077 | 44,596 | 100,769,350 | 1.45 |
| 250 / 1 M | 4 | 510,968 | 95,028,216 | 9,206,719 | 85,319,345 | 52,616 | 111,939,608 | 1.69 |

For 250 / 1 M the plain check used 29.4 M SP1 gas against 116.3 M for the earlier single-round guest verifying a one-table proof at rate 1/4. The batch-capable guest above used 117.3 M for the same proof. The plain check covers the transition directly, with no predecessor proof or recursive history.

One CPU run for the plain 250 / 1 M input produced a compressed proof in 368.00 s and verified it in 0.027 s. The serialized compressed proof was 1,272,542 bytes. The process tree peaked at 11,012 MiB. The run used the [memory-saving settings](../benchmarks/sp1/README.md#cpu-memory-settings) with 16 Rayon threads, two trace chunk slots and single workers. Other work was running on the machine during this trial.

### Where the time went

At 250 / 1 M and rate 1/4, the earlier single-round guest was measured after each change. The final row here predates the batch-capable guest in the preceding table. Each row uses the same four-table proof or the same one-table proof throughout its column. The original guest called `Setup::cached` in a fresh VM, so a native process cache could not amortize the first call.

| Guest variant | k = 4, instructions M | k = 1, instructions M |
|---|---:|---:|
| Runtime setup and original AIR | 1,208.11 | 368.36 |
| Embedded setup and original AIR | 362.32 | 129.65 |
| Embedded setup and revised AIR evaluation | 351.87 | 127.80 |

The guest includes a 20,374-byte layout generated and checked against all 168 equal-height profiles on the build host. Four-table setup alone fell from 851.07 M to 3.12 M instructions. The remaining major cost is running the batch verifier. Fewer tables reduce both the number of opened fields and the number of times it evaluates Hash constraints. At rate 1/4 the opened rows alone drop from 843,120 bytes at k = 4 to 285,840 at k = 1. The proof still uses BabyBear, the degree-five extension and SHA-256 commitments.

The Hash AIR reuses 16-bit A/E limbs across the IV, carry, rounds and digest checks, multiplies by base-field constants, and submits boolean constraints in 32-bit groups. It retains all 496 columns, the same polynomial identities and assertion order. In three interleaved before/after runs the median quotient span changed from 175 to 167 ms at k = 4, and from 272 to 260 ms at k = 1. The total native wall times moved by about 1% in the opposite direction. These samples support a guest saving and no clear native end-to-end gain. Repeated inputs produced identical proof bytes.

The `study` example merges overlapping worker spans within each Plonky3 phase. Spans across phases can overlap, especially in the fused transform and commitment path. Avoid summing them. At k = 4, the median 616 ms batch prove included 220 ms in low-degree extension, 167 ms evaluating the quotient, 94 ms building Merkle trees, 45 ms reducing openings, 23 ms interpolating, 11 ms generating lookup permutations and 2.6 ms in the FRI prover span. These numbers point to transforms, quotient evaluation and matrix traffic as the next native work. The pinned batch prover also clones the main matrices before committing them. Their raw size is 575,930,368 bytes at k = 4 and height 65,536. A change to ownership upstream would need to preserve the rows used to produce the lookup permutations.

### Recursive CPU trial

The timed recursive case used 250 / 1 M, one Hash table and rate 1/8, the least guest work in the table. The Mac generated and verified a real compressed starting checkpoint under the same program key as the next step. The guest issued one deferred verification request and checked the Plonky3 proof, root continuity, history update and all 138 output bytes. It used 114,786,135 instructions and 9,166 SHA compression calls. The execution report took 1.69 s. SP1 6.10.0 checks each attachment independently during `execute`. Only a completed compressed proof enforces the match with the guest’s requests. The CPU prover then started a fresh timed call for the compressed successor.

The default shard limits reached the local 12,000 MiB process-tree guard about a minute into the step. The retry set `ELEMENT_THRESHOLD=134217728`, `HEIGHT_THRESHOLD=2097152` and two trace chunk slots. It generated the starting checkpoint in 30.710 s and verified it in 0.028 s. Both runs used 16 Rayon threads and one worker each for core proving, recursion proving, recursion execution, preparation, splicing and deferred proofs. These are local memory settings. They do not predict performance on other machines.

**The retry still had no compressed successor after 371 seconds of proving.** The external guard stopped the benchmark when the combined sampled resident set reached 12,070 MiB. The timer started on the `start=step` marker, after checkpoint proving and diagnostic execution. This is a lower bound for this run. Other local build checks ran during part of the retry. There is no completed successor or GPU timing to report, and the checkpoint alone does not establish a steady-state rate.

At this shape the two-second target means proving at least 57.4 million guest instructions per second while also handling the precompiles, predecessor and compression. Emulator speed alone cannot establish that throughput. On a target server, time consecutive compressed steps and verify each against the pinned key. If the measured cadence misses the target, prototype a dedicated batch verifier circuit, budgeting separately for the opened rows, SHA-256 paths, extension-field operations and recursive checkpoint. Keep the tree and inclusion proofs unchanged.

### Batching rounds

**Batching the history step can help the schedule. Feeding it all the original shard proofs still leaves almost all the verification work.** For a sustained round every 1–2 seconds, a batch of four has 4–8 seconds to finish on average. A round at the front of a batch waits for three more arrivals before that batch can close. If the requirement is a new published checkpoint every 1–2 seconds, that stricter deadline still applies.

The following run used the [batch-capable guest](../benchmarks/sp1/README.md#batching-and-separate-aggregation) and four consecutive 250-leaf transitions. Each touched a separate subtree with the 1 M workload counts, one Hash table and rate 1/4. The CPU produced and verified an initial SP1 compressed checkpoint in 30.268 s plus 0.025 s. Each measurement used that same real predecessor once and executed a longer prefix of the chain. Every intermediate root and header went into the history. These are execution measurements. The earlier CPU time limit result applies to the single-round guest before batching was added.

| Rounds | Native proof bytes | Full serialized SP1 input | Guest instructions M | M per round | SHA calls |
|---:|---:|---:|---:|---:|---:|
| 1 | 537,085 | 1,809,923 | 127.96 | 127.96 | 12,234 |
| 2 | 1,073,210 | 2,346,056 | 250.66 | 125.33 | 24,419 |
| 3 | 1,611,063 | 2,883,917 | 373.51 | 124.50 | 36,658 |
| 4 | 2,151,220 | 3,424,082 | 496.60 | 124.15 | 48,987 |

Going from one to four rounds saved about 3% of guest instructions per round. Each extra round added roughly 123 M instructions. Setup stayed near 3.08 M for the entire batch. The fixed cost of SP1 compression and deferred proving can also be amortized, but its effect needs a completed proving run. Dividing emulation time by four does not measure that saving.

**Separate aggregation.** With `--split`, workers can produce independent one-round aggregates. The serial history step reads 144 bytes of framing and prior public values plus 85 bytes per header, just 484 guest bytes at four rounds. Its separate proof stream contains five compressed proofs and their keys, including the predecessor. The workers still have to process all the original shard proofs. They need enough parallel capacity to keep up with incoming rounds.

The direct batch's checkpoint proof and key added 1,272,646 bytes to bincode-serialized SP1Stdin. In the split case the four additional proof/key pairs would each have to average below 537,720 bytes to reduce the total history input in this example. That threshold is (2,151,220 − 4 × 85) / 4. A checkpoint's size is only a reference. Actual one-round aggregate sizes, the complete split path and GPU throughput remain unmeasured. Use the paired `--batch 4` and `--batch 4 --split` commands on the target prover.

**Batching before proof creation.** A separate experiment held the starting and ending roots, four sets of 250 inserts, timestamp, rate 1/2 and single Hash table fixed. With independent native proofs the four-round guest read 3,927,656 proof bytes and ran 667.01 M instructions. One 1,000-leaf endpoint proof took 1,071,586 bytes and 177.13 M instructions. The native times were 2.36 s in total for the four proofs and 2.50 s for the joint proof. Both guest runs excluded a predecessor. The joint proof omits the three intermediate roots and their individual transition claims. It only demonstrates the possible saving from sharing proof machinery across a batch.

For full history, the next native design to compare is a single proof over several ordered transitions that still binds each old and new root, timestamp and count, enforces continuity, and commits the ordered history. That would require a new circuit profile and review. Concatenating the synthetic inputs cannot establish those claims.
