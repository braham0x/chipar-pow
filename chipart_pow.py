import os, time, sys
from Crypto.Hash import keccak
from multiprocessing import Pool

salt = keccak.new(digest_bits=256, data=b"chip404.trial.v1").digest()
sender = bytes.fromhex("fd7703C52dde7C3bCfb74cF334f78100cc37e16B")
TARGET = 1 << 214  # weight 42 approx: h <= 2^214
def search(args):
    start, step = args
    nonce = start
    k = keccak.new(digest_bits=256)
    count = 0
    while True:
        data = salt + sender + nonce.to_bytes(32, 'big')
        kk = keccak.new(digest_bits=256, data=data)
        h = int.from_bytes(kk.digest(), 'big')
        if h <= TARGET:
            return nonce, h
        nonce += step
        count += 1
        if count % 5000000 == 0:
            print(f"worker start {start} reached nonce {nonce}", flush=True)

if __name__ == "__main__":
    n = os.cpu_count() or 4
    print(f"starting {n} workers, target 2^214, sender fd7703...", flush=True)
    with Pool(n) as p:
        for nonce, h in p.imap_unordered(search, [(i, n) for i in range(n)]):
            print(f"FOUND nonce={nonce} hash={h:x}", flush=True)
            open(os.path.expanduser("~/workspace/chipart_nonce.txt"), "w").write(f"{nonce}\n{h:x}\n")
            p.terminate()
            break
