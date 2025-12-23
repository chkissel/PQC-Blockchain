import hashlib
import time
from datetime import datetime, timezone
from dilithium_py.dilithium import Dilithium2


class DilithiumSigner:
    def __init__(self):
        self.public_key, self.private_key = Dilithium2.keygen()

    def sign(self, message: bytes):
        start = time.perf_counter()
        signature = Dilithium2.sign(self.private_key, message)
        elapsed = time.perf_counter() - start
        return signature, elapsed

    @staticmethod
    def verify(public_key: bytes, message: bytes, signature: bytes):
        return Dilithium2.verify(public_key, message, signature)


class Block:
    def __init__(self, index, timestamp, data, previous_hash, public_key, signature):
        self.index = index
        self.timestamp = timestamp
        self.data = data
        self.previous_hash = previous_hash
        self.public_key = public_key
        self.signature = signature
        self.hash = self.calculate_hash()

    def calculate_hash(self):
        block_string = f"{self.index}{self.timestamp}{self.data}{self.previous_hash}"
        return hashlib.sha256(block_string.encode()).hexdigest()

    def signing_payload(self):
        return f"{self.index}{self.timestamp}{self.data}{self.previous_hash}".encode()

    def __repr__(self):
        return (
            f"Block(index={self.index}, "
            f"hash={self.hash[:10]}..., "
            f"pk={self.public_key.hex()[:16]}..., "
            f"sig={self.signature.hex()[:16]}...)"
        )


class Blockchain:
    def __init__(self):
        self.signer = DilithiumSigner()
        self.chain = [self.create_genesis_block()]

    def create_genesis_block(self):
        index = 0
        timestamp = datetime.now(timezone.utc).isoformat()
        data = {"message": "Genesis Block"}
        previous_hash = "0"
        payload = f"{index}{timestamp}{data}{previous_hash}".encode()
        signature, _ = self.signer.sign(payload)

        return Block(
            index=index,
            timestamp=timestamp,
            data=data,
            previous_hash=previous_hash,
            public_key=self.signer.public_key,
            signature=signature
        )

    def get_latest_block(self):
        return self.chain[-1]

    def add_block(self, data):
        previous_block = self.get_latest_block()
        index = previous_block.index + 1
        timestamp = datetime.now(timezone.utc).isoformat()
        previous_hash = previous_block.hash

        payload = f"{index}{timestamp}{data}{previous_hash}".encode()
        signature, sign_time = self.signer.sign(payload)

        start_time = time.perf_counter()
        block = Block(
            index=index,
            timestamp=timestamp,
            data=data,
            previous_hash=previous_hash,
            public_key=self.signer.public_key,
            signature=signature
        )
        elapsed = time.perf_counter() - start_time

        self.chain.append(block)
        print(
            f"Block {block.index} created "
            f"(sign: {sign_time*1000:.3f} ms, total: {elapsed*1000:.3f} ms)"
        )
        return block

    def is_chain_valid(self):
        for i in range(1, len(self.chain)):
            current = self.chain[i]
            prev = self.chain[i - 1]

            if current.hash != current.calculate_hash():
                print(f"❌ Invalid hash at block {current.index}")
                return False

            if current.previous_hash != prev.hash:
                print(f"❌ Broken chain at block {current.index}")
                return False

            if not DilithiumSigner.verify(
                current.public_key,
                current.signing_payload(),
                current.signature
            ):
                print(f"❌ Invalid signature at block {current.index}")
                return False

        return True


if __name__ == "__main__":
    blockchain = Blockchain()

    transactions = [
        {"sender": "Alice", "receiver": "Bob", "amount": 10},
        {"sender": "Bob", "receiver": "Charlie", "amount": 5},
        {"sender": "Charlie", "receiver": "Alice", "amount": 2},
    ]

    for tx in transactions:
        blockchain.add_block(tx)

    print("\nBlockchain valid:", blockchain.is_chain_valid())

    for block in blockchain.chain:
        print(block)
