# Complete circuit measurements

These runs used revision 1 at commit `4f0f07e`, with equal heights, the pinned Plonky3 revision and native CPU instructions. Each workload ran twice in separate processes. The generator follows [design §16](design.md#16-measurements-commands-and-environment) and creates a balanced stream for the specified old-tree size. Each proof verified.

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

## Mac M5 Pro, 18 threads, rate 1/4

| New / old | log₂ height / Hash count | Run | Check + rows | Fill | Prove | Verify | Proof bytes | Peak GB |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 250 / 1 M | 16 / 4 | 1 | 50.674 | 78.564 | 574.742 | 47.258 | 1111786 | 3.179 |
| 250 / 1 M | 16 / 4 | 2 | 44.088 | 75.838 | 605.963 | 54.389 | 1111786 | 3.175 |
| 250 / 100 M | 17 / 3 | 1 | 26.583 | 121.460 | 793.538 | 38.081 | 926061 | 4.972 |
| 250 / 100 M | 17 / 3 | 2 | 31.883 | 118.975 | 842.134 | 77.718 | 926061 | 4.974 |
| 1000 / 1 M | 18 / 3 | 1 | 33.150 | 224.088 | 1689.831 | 38.828 | 953015 | 9.917 |
| 1000 / 1 M | 18 / 3 | 2 | 32.198 | 223.272 | 1649.269 | 41.504 | 953015 | 9.922 |
| 1000 / 100 M | 19 / 3 | 1 | 32.524 | 433.384 | 14584.335 | 39.205 | 976071 | 13.010 |
| 1000 / 100 M | 19 / 3 | 2 | 37.526 | 428.106 | 8889.235 | 41.660 | 976071 | 17.248 |

## Ryzen 5 3600, 12 threads, rate 1/4

| New / old | log₂ height / Hash count | Run | Check + rows | Fill | Prove | Verify | Proof bytes | Peak GB |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 250 / 1 M | 16 / 4 | 1 | 88.662 | 255.055 | 2547.792 | 99.775 | 1111786 | 3.146 |
| 250 / 1 M | 16 / 4 | 2 | 80.966 | 261.932 | 2556.745 | 109.838 | 1111786 | 3.144 |
| 250 / 100 M | 17 / 3 | 1 | 69.045 | 447.646 | 3957.081 | 77.552 | 926061 | 4.931 |
| 250 / 100 M | 17 / 3 | 2 | 68.586 | 460.977 | 3949.963 | 82.512 | 926061 | 4.932 |
| 1000 / 1 M | 18 / 3 | 1 | 85.113 | 897.697 | 8370.749 | 76.670 | 953015 | 9.855 |
| 1000 / 1 M | 18 / 3 | 2 | 80.526 | 911.385 | 7877.857 | 76.126 | 953015 | 9.853 |
| 1000 / 100 M | 19 / 3 | 1 | 98.450 | 1958.827 | 17354.328 | 76.839 | 976071 | 19.690 |
| 1000 / 100 M | 19 / 3 | 2 | 97.069 | 2057.703 | 16712.904 | 80.688 | 976071 | 19.700 |

## Ryzen 5 3600, 12 threads, rate 1/2

| New / old | log₂ height / Hash count | Run | Check + rows | Fill | Prove | Verify | Proof bytes | Peak GB |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 250 / 1 M | 16 / 4 | 1 | 89.539 | 302.683 | 2149.772 | 103.364 | 2097882 | 1.877 |
| 250 / 1 M | 16 / 4 | 2 | 81.355 | 253.176 | 1941.150 | 102.836 | 2097882 | 1.876 |
| 250 / 100 M | 17 / 3 | 1 | 68.970 | 476.770 | 2968.640 | 79.329 | 1741671 | 2.927 |
| 250 / 100 M | 17 / 3 | 2 | 69.804 | 454.940 | 3026.807 | 79.197 | 1741671 | 2.932 |
| 1000 / 1 M | 18 / 3 | 1 | 80.133 | 866.816 | 5684.434 | 87.769 | 1784584 | 5.871 |
| 1000 / 1 M | 18 / 3 | 2 | 83.403 | 886.503 | 5733.242 | 79.743 | 1784584 | 5.861 |
| 1000 / 100 M | 19 / 3 | 1 | 98.917 | 1983.088 | 11513.210 | 80.080 | 1826376 | 11.705 |
| 1000 / 100 M | 19 / 3 | 2 | 97.703 | 1978.842 | 11481.294 | 79.426 | 1826376 | 11.709 |
