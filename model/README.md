# Reference model

Python (standard library only) model of the two tables and both buses of `docs/design.md`. It is the oracle for the Rust implementation.

| file | content |
|---|---|
| `treemodel.py` | hash rules, port of the reference verifier, witness generator and constraints T1 to T21, both buses |
| `hash_table.py` | rows and constraints H1 to H14 of `Hash`, tuples it supplies |
| `run_tests.py` | reference fixtures, random rounds, changed proofs, forged witnesses of design section 10.7 |
| `tree_forgeries.py` | the eight essential parts of `Tree` that need a witness of another shape, and the reasons for the other 25 |
| `hash_necessity.py` | every part of H1 to H14 left out once, with the tables that then give a wrong digest |
| `flag_automaton.py`, `topology.py` | exhaustive searches over row kinds and over tree shapes |
| `completeness.py` | edge cases and random rounds with real `Hash` rows and exact bus balance |
| `dump_vectors.py` | rows, tuples and counts as JSON test vectors |
| `history.py` | independent history encodings, list paths and network checkpoint vectors |

```
python3 run_tests.py 5 200 8 80     # 2 minutes
python3 flag_automaton.py
python3 hash_necessity.py
python3 tree_forgeries.py
python3 topology.py
python3 completeness.py             # 1 minute
python3 dump_vectors.py > vectors.json
python3 history.py                  # writes ../testdata/history.json
```
