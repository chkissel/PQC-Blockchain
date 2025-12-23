import time
import matplotlib.pyplot as plt
from ecdsa import SigningKey, SECP256k1, VerifyingKey, BadSignatureError
from dilithium_py.dilithium import Dilithium2


ecdsa_sk = SigningKey.generate(curve=SECP256k1)
ecdsa_vk = ecdsa_sk.get_verifying_key()

def ecdsa_sign(msg: str):
    start = time.perf_counter()
    sig = ecdsa_sk.sign(msg.encode('utf-8'))
    elapsed = time.perf_counter() - start
    return sig, elapsed

def ecdsa_verify(msg: str, sig: bytes):
    try:
        return ecdsa_vk.verify(sig, msg.encode('utf-8'))
    except BadSignatureError:
        return False


public_key, private_key = Dilithium2.keygen()

def dilithium_sign(msg: str):
    start = time.perf_counter()
    sig = Dilithium2.sign(private_key, msg.encode('utf-8'))
    elapsed = time.perf_counter() - start
    return sig, elapsed

def dilithium_verify(msg: str, sig: bytes):
    return Dilithium2.verify(public_key, msg.encode('utf-8'), sig)


NUM_TX = 1000
ecdsa_times, dilithium_times = [], []
ecdsa_sig_sizes, dilithium_sig_sizes = [], []
ecdsa_errors, dilithium_errors = 0, 0

for i in range(NUM_TX):
    tx = f"Tx {i}: Alice -> Bob : {i%10} coins"

    sig, t = ecdsa_sign(tx)
    ecdsa_times.append(t)
    ecdsa_sig_sizes.append(len(sig))
    if not ecdsa_verify(tx, sig):
        ecdsa_errors += 1

    sig, t = dilithium_sign(tx)
    dilithium_times.append(t)
    dilithium_sig_sizes.append(len(sig))
    if not dilithium_verify(tx, sig):
        dilithium_errors += 1


def print_summary():
    print("==== Benchmark Summary ====")
    print(f"ECDSA: avg time = {sum(ecdsa_times)/NUM_TX*1000:.4f} ms, avg sig size = {sum(ecdsa_sig_sizes)/NUM_TX} bytes, errors = {ecdsa_errors}")
    print(f"Dilithium: avg time = {sum(dilithium_times)/NUM_TX*1000:.4f} ms, avg sig size = {sum(dilithium_sig_sizes)/NUM_TX} bytes, errors = {dilithium_errors}")

print_summary()

# =========================
# Plotting
# =========================

plt.figure(figsize=(12, 5))

# --- Plot 1: Signature times (log scale) ---
plt.subplot(1, 2, 1)
plt.plot([t * 1000 for t in ecdsa_times], label="ECDSA")
plt.plot([t * 1000 for t in dilithium_times], label="Dilithium")
plt.yscale("log")
plt.title("Signature time per transaction (log scale)")
plt.xlabel("Transaction")
plt.ylabel("Time (ms)")
plt.legend()
plt.grid(True, which="both", linestyle="--", linewidth=0.5)

# --- Plot 2: Signature sizes (bar chart) ---
plt.subplot(1, 2, 2)
labels = ["ECDSA", "Dilithium"]
avg_sizes = [
    sum(ecdsa_sig_sizes) / NUM_TX,
    sum(dilithium_sig_sizes) / NUM_TX,
]

plt.bar(labels, avg_sizes)
plt.title("Average signature size")
plt.ylabel("Bytes")
plt.grid(axis="y", linestyle="--", linewidth=0.5)

plt.tight_layout()
plt.show()
