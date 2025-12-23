import matplotlib.pyplot as plt

NUM_TX = 1000

# Realistische Größen
ECDSA_SIG_SIZE = 64          # bytes
DILITHIUM_SIG_SIZE = 3268    # bytes (Dilithium2)
TX_MESSAGE_SIZE = len("Tx 0: Alice -> Bob : 0 coins".encode("utf-8"))

ecdsa_sizes = []
dilithium_sizes = []

ecdsa_total = 0
dilithium_total = 0

for i in range(NUM_TX):
    ecdsa_total += TX_MESSAGE_SIZE + ECDSA_SIG_SIZE
    dilithium_total += TX_MESSAGE_SIZE + DILITHIUM_SIG_SIZE

    ecdsa_sizes.append(ecdsa_total / 1024)       # kB
    dilithium_sizes.append(dilithium_total / 1024)

plt.figure(figsize=(10, 5))
plt.plot(range(NUM_TX), ecdsa_sizes, label="ECDSA")
plt.plot(range(NUM_TX), dilithium_sizes, label="Dilithium")
plt.title("Cumulative Block Size for 1000 Transactions")
plt.xlabel("Number of Transactions")
plt.ylabel("Block Size (kB)")
plt.legend()
plt.grid(True)
plt.show()

print(f"Final block size (ECDSA):     {ecdsa_sizes[-1]:.2f} kB")
print(f"Final block size (Dilithium): {dilithium_sizes[-1]:.2f} kB")
