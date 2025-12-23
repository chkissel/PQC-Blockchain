import hashlib
import time
from datetime import datetime, timezone
from ecdsa import SigningKey, VerifyingKey, SECP256k1, BadSignatureError


class Block:
    def __init__(self, index, timestamp, data, previous_hash, public_key, signature):
        self.index = index
        self.timestamp = timestamp
        self.data = data
        self.previous_hash = previous_hash
        self.public_key = public_key      # hex-encoded
        self.signature = signature        # hex-encoded
        self.hash = self.calculate_hash()

    def calculate_hash(self):
        block_string = f"{self.index}{self.timestamp}{self.data}{self.previous_hash}"
        return hashlib.sha256(block_string.encode()).hexdigest()

    def signing_payload(self):
        return f"{self.index}{self.timestamp}{self.data}{self.previous_hash}".encode()

    def __repr__(self):
        return f"Block(index={self.index}, hash={self.hash[:10]}...)"


class Blockchain:
    def __init__(self):
        self.private_key = SigningKey.generate(curve=SECP256k1)
        self.public_key = self.private_key.get_verifying_key()
        self.chain = [self.create_genesis_block()]

    def create_genesis_block(self):
        index = 0
        timestamp = datetime.now(timezone.utc).isoformat()
        data = {"message": "Genesis Block"}
        previous_hash = "0"

        payload = f"{index}{timestamp}{data}{previous_hash}".encode()
        signature = self.private_key.sign(payload)

        return Block(
            index=index,
            timestamp=timestamp,
            data=data,
            previous_hash=previous_hash,
            public_key=self.public_key.to_string().hex(),
            signature=signature.hex()
        )

    def get_latest_block(self):
        return self.chain[-1]

    def add_block(self, data):
        start_time = time.perf_counter()

        previous_block = self.get_latest_block()
        index = previous_block.index + 1
        timestamp = datetime.now(timezone.utc).isoformat()
        previous_hash = previous_block.hash

        payload = f"{index}{timestamp}{data}{previous_hash}".encode()
        signature = self.private_key.sign(payload)

        block = Block(
            index=index,
            timestamp=timestamp,
            data=data,
            previous_hash=previous_hash,
            public_key=self.public_key.to_string().hex(),
            signature=signature.hex()
        )

        self.chain.append(block)
        elapsed = time.perf_counter() - start_time
        print(f"Block {block.index} created in {elapsed*1000:.3f} ms")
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

            try:
                vk = VerifyingKey.from_string(
                    bytes.fromhex(current.public_key),
                    curve=SECP256k1
                )
                vk.verify(
                    bytes.fromhex(current.signature),
                    current.signing_payload()
                )
            except BadSignatureError:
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
        print(block.__dict__)
