# CHIP404 Proof-of-Work Miners

Proof-of-work miners written for the CHIP404 trial (salt `chip404.trial.v1`).

- `chipar_pow.py` — Python miner (multiprocessing Pool), reference implementation.
- `chipart_pow.c` — C miner, multithreaded (pthreads), hand-rolled Keccak-f[1600].
- `chipart_pow2.c` — C miner, second version with a different rotation-table layout.

## Status

Dormant. No nonce was found; the trial was not completed. Sources kept for reference.

## Build (C)

```sh
gcc -O3 -pthread -o chipar_pow chipar_pow.c
```
