"""E3 (local part): Merkle batching, hash chain, TCP log forwarding, local RFC 3161 TSA, EVM anchor gas.

Usage:
    python e3_local_substrates.py <apt29_day2_json_file> <apt29_events_csv_gz>

Needs: numpy, pandas, eth-tester, py-evm, and the openssl command line tool.
Outputs (next to this script): e3_merkle_batch.csv, e3_substrate_metrics.csv, e3_anchor_load.csv
"""
import hashlib
import math
import os
import socket
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

import numpy as np
import pandas as pd

HERE = Path(__file__).resolve().parent
SRC = Path(sys.argv[1])          # e.g. apt29_evals_day2_manual_2020-05-02035409.json
EVENTS = Path(sys.argv[2])       # apt29_events.csv.gz (columns day, ts, ...)
H = hashlib.sha256

N = 200_000
ev = []
with open(SRC, "rb") as fh:
    for i, line in enumerate(fh):
        if i >= N:
            break
        ev.append(line.rstrip(b"\n"))
sizes = np.array([len(e) for e in ev])

evdf = pd.read_csv(EVENTS, usecols=["day", "ts"])
d2 = pd.to_datetime(evdf.loc[evdf.day == "day2", "ts"], utc=True, format="mixed")
mean_rate = len(d2) / ((d2.max() - d2.min()).total_seconds())


def leaf(b):
    return H(b"\x00" + b).digest()


def root_and_levels(leaves):
    lv, cur = [leaves], leaves
    while len(cur) > 1:
        nxt = [H(b"\x01" + cur[i] + cur[i + 1]).digest() for i in range(0, len(cur) - 1, 2)]
        if len(cur) % 2:
            nxt.append(cur[-1])
        lv.append(nxt)
        cur = nxt
    return cur[0], lv


def proof(lv, idx):
    p = []
    for level in lv[:-1]:
        sib = idx ^ 1
        if sib < len(level):
            p.append((sib < idx, level[sib]))
        idx //= 2
    return p


def verify(lf, p, root):
    h = lf
    for left, s in p:
        h = H(b"\x01" + (s + h if left else h + s)).digest()
    return h == root


rows = []
for label, d in [("10 s", 10), ("1 min", 60), ("5 min", 300), ("15 min", 900)]:
    n = min(int(round(mean_rate * d)), len(ev))
    batch = ev[:n]
    t = time.perf_counter()
    lvs = [leaf(e) for e in batch]
    r, lv = root_and_levels(lvs)
    tb = time.perf_counter() - t
    idxs = np.random.default_rng(1).integers(0, n, 200)
    t = time.perf_counter()
    ok = all(verify(lvs[i], proof(lv, int(i)), r) for i in idxs)
    tv = (time.perf_counter() - t) / len(idxs)
    rows.append(dict(delta=label, delta_s=d, batch_events=n, build_ms=tb * 1e3, events_per_s=n / tb,
                     proof_bytes=32 * math.ceil(math.log2(max(n, 2))), verify_us=tv * 1e6, all_proofs_ok=ok))
pd.DataFrame(rows).to_csv(HERE / "e3_merkle_batch.csv", index=False)

t = time.perf_counter()
h = b"\x00" * 32
for e in ev:
    h = H(h + e).digest()
hc_rate = len(ev) / (time.perf_counter() - t)

recv_ts = []
srv = socket.socket()
srv.bind(("127.0.0.1", 0))
srv.listen(1)
port = srv.getsockname()[1]
M = 50_000


def server():
    c, _ = srv.accept()
    f = c.makefile("rb")
    n = 0
    for _line in f:
        recv_ts.append(time.perf_counter())
        n += 1
        if n >= M:
            break
    c.close()


th = threading.Thread(target=server)
th.start()
cl = socket.create_connection(("127.0.0.1", port))
send_ts = []
t0 = time.perf_counter()
for e in ev[:M]:
    send_ts.append(time.perf_counter())
    cl.sendall(e + b"\n")
cl.close()
th.join()
srv.close()
fw_rate = M / (recv_ts[-1] - t0)
lat = np.array(recv_ts) - np.array(send_ts)

td = tempfile.mkdtemp()
cnf = f"""[ req ]
distinguished_name=dn
prompt=no
[ dn ]
CN=Local Test TSA
[ tsa_ext ]
basicConstraints=critical,CA:false
keyUsage=critical,digitalSignature
extendedKeyUsage=critical,timeStamping
[ tsa ]
default_tsa=tsa_config1
[ tsa_config1 ]
dir={td}
serial={td}/serial
crypto_device=builtin
signer_cert={td}/tsa.crt
signer_key={td}/tsa.key
signer_digest=sha256
default_policy=1.2.3.4.1
digests=sha256
accuracy=secs:1
ess_cert_id_chain=no
ess_cert_id_alg=sha256
"""
Path(td, "tsa.cnf").write_text(cnf)
Path(td, "serial").write_text("01\n")


def run(a):
    return subprocess.run(a, check=True, capture_output=True)


run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
     "-keyout", f"{td}/tsa.key", "-out", f"{td}/tsa.crt", "-days", "30", "-config", f"{td}/tsa.cnf",
     "-extensions", "tsa_ext"])
ts_ms, tok, ver_ok = [], 0, 0
for i in range(40):
    Path(td, "root.bin").write_bytes(H(str(i).encode()).digest())
    t = time.perf_counter()
    run(["openssl", "ts", "-query", "-data", f"{td}/root.bin", "-sha256", "-cert", "-out", f"{td}/q.tsq"])
    run(["openssl", "ts", "-reply", "-config", f"{td}/tsa.cnf", "-queryfile", f"{td}/q.tsq", "-out", f"{td}/r.tsr"])
    ts_ms.append((time.perf_counter() - t) * 1e3)
    tok = os.path.getsize(f"{td}/r.tsr")
    v = subprocess.run(["openssl", "ts", "-verify", "-queryfile", f"{td}/q.tsq", "-in", f"{td}/r.tsr",
                        "-CAfile", f"{td}/tsa.crt", "-untrusted", f"{td}/tsa.crt"], capture_output=True)
    ver_ok += v.returncode == 0

from eth_tester import EthereumTester, PyEVMBackend  # noqa: E402

et = EthereumTester(PyEVMBackend())
acct = et.get_accounts()[0]


def deploy(runtime_hex):
    rt = bytes.fromhex(runtime_hex)
    n = len(rt)
    init = bytes([0x60, n, 0x60, 0x0c, 0x60, 0x00, 0x39, 0x60, n, 0x60, 0x00, 0xf3]) + rt
    txh = et.send_transaction({"from": acct, "data": "0x" + init.hex(), "gas": 500000, "value": 0})
    return et.get_transaction_receipt(txh)["contract_address"]


c_log = deploy("60003560005260206000a000")   # LOG0 of the 32-byte root
c_sto = deploy("426000355500")               # sstore(root, timestamp)
gas = {}
for name, to in [("calldata to EOA", et.get_accounts()[1]), ("event log (LOG0)", c_log), ("storage map (SSTORE)", c_sto)]:
    g = []
    for i in range(5):
        root = H(f"{name}{i}".encode()).digest()
        txh = et.send_transaction({"from": acct, "to": to, "data": "0x" + root.hex(), "gas": 200000, "value": 0})
        g.append(et.get_transaction_receipt(txh)["gas_used"])
    gas[name] = int(np.median(g))

anch = []
for label, d in [("10 s", 10), ("1 min", 60), ("5 min", 300), ("15 min", 900), ("1 h", 3600)]:
    per_day = 86400 // d
    anch.append(dict(delta=label, delta_s=d, anchors_per_day=per_day,
                     **{f"gas_per_day_{k.split(' ')[0]}": v * per_day for k, v in gas.items()}))
pd.DataFrame(anch).to_csv(HERE / "e3_anchor_load.csv", index=False)

pd.DataFrame([
    dict(substrate="(a) local hash chain", throughput_events_s=hc_rate, commit_latency_ms=0.0, artefact_bytes=32,
         note="on host; erased with the host's logs"),
    dict(substrate="(b) TCP log forwarding (loopback)", throughput_events_s=fw_rate,
         commit_latency_ms=float(np.median(lat) * 1e3), artefact_bytes=float(np.median(sizes)),
         note="loopback only; real network adds RTT"),
    dict(substrate="(c) RFC 3161 TSA (local openssl)", throughput_events_s=np.nan,
         commit_latency_ms=statistics.median(ts_ms), artefact_bytes=tok,
         note=f"per batch root; network TSA adds RTT; verified {ver_ok}/40"),
    dict(substrate="(d/e) EVM anchor tx", throughput_events_s=np.nan, commit_latency_ms=np.nan, artefact_bytes=32,
         note=f"gas per anchor: {gas}"),
]).to_csv(HERE / "e3_substrate_metrics.csv", index=False)
