"""C Coin: a small learning blockchain. Not for real money."""
import hashlib
import json

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

REWARD = 50          # new coins per mined block
MAX_SUPPLY = 21_000_000
DIFFICULTY = 4       # leading zeros required in a block hash


def digest(data):
    return hashlib.sha256(json.dumps(data, sort_keys=True).encode()).hexdigest()


class Wallet:
    def __init__(self):
        self._key = Ed25519PrivateKey.generate()
        self.address = self._key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        ).hex()

    def send(self, to, amount, nonce):
        tx = {"from": self.address, "to": to, "amount": amount, "nonce": nonce}
        tx["signature"] = self._key.sign(digest(tx).encode()).hex()
        return tx


def signature_ok(tx):
    body = {k: v for k, v in tx.items() if k != "signature"}
    try:
        key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(tx["from"]))
        key.verify(bytes.fromhex(tx["signature"]), digest(body).encode())
        return True
    except (InvalidSignature, KeyError, ValueError):
        return False


def block_hash(block):
    return digest({k: v for k, v in block.items() if k != "hash"})


class Blockchain:
    def __init__(self):
        self.chain = []
        self.pending = []
        self._add_block(None, [])

    def state(self, chain=None):
        """Replay the chain and return (balances, nonces, supply).
        Raises ValueError if anything in it is invalid."""
        chain = self.chain if chain is None else chain
        balances, nonces, supply = {}, {}, 0
        previous = "0" * 64
        for i, block in enumerate(chain):
            if block["previous"] != previous or block["hash"] != block_hash(block):
                raise ValueError(f"block {i} was changed")
            if not block["hash"].startswith("0" * DIFFICULTY):
                raise ValueError(f"block {i} was not mined")
            for tx in block["transactions"]:
                self._apply(tx, balances, nonces)
            if block["miner"] is not None:
                reward = min(REWARD, MAX_SUPPLY - supply)
                supply += reward
                balances[block["miner"]] = balances.get(block["miner"], 0) + reward
            previous = block["hash"]
        return balances, nonces, supply

    @staticmethod
    def _apply(tx, balances, nonces):
        sender, amount = tx.get("from"), tx.get("amount")
        if not signature_ok(tx):
            raise ValueError("bad signature")
        if type(amount) is not int or amount <= 0:
            raise ValueError("amount must be a positive whole number")
        if tx["nonce"] != nonces.get(sender, 0):
            raise ValueError("transaction repeated or out of order")
        if balances.get(sender, 0) < amount:
            raise ValueError("not enough coins")
        balances[sender] -= amount
        balances[tx["to"]] = balances.get(tx["to"], 0) + amount
        nonces[sender] = tx["nonce"] + 1

    def next_nonce(self, address):
        _, nonces, _ = self.state()
        waiting = sum(1 for tx in self.pending if tx["from"] == address)
        return nonces.get(address, 0) + waiting

    def add_transaction(self, tx):
        balances, nonces, _ = self.state()
        for item in self.pending + [tx]:
            self._apply(item, balances, nonces)
        self.pending.append(tx)

    def mine(self, miner_address):
        self._add_block(miner_address, self.pending)
        self.pending = []

    def _add_block(self, miner, transactions):
        block = {
            "previous": self.chain[-1]["hash"] if self.chain else "0" * 64,
            "miner": miner,
            "transactions": list(transactions),
            "proof": 0,
        }
        while not block_hash(block).startswith("0" * DIFFICULTY):
            block["proof"] += 1
        block["hash"] = block_hash(block)
        self.chain.append(block)


def demo():
    coin = Blockchain()
    ali, sara = Wallet(), Wallet()

    coin.mine(ali.address)
    print("Ali mined a block:", coin.state()[0][ali.address], "C")

    coin.add_transaction(ali.send(sara.address, 20, coin.next_nonce(ali.address)))
    coin.mine(ali.address)
    balances = coin.state()[0]
    print("Ali:", balances[ali.address], "C | Sara:", balances[sara.address], "C")

    try:
        coin.add_transaction(sara.send(ali.address, 500, coin.next_nonce(sara.address)))
    except ValueError as error:
        print("Rejected:", error)

    coin.chain[2]["transactions"][0]["amount"] = 49
    try:
        coin.state()
    except ValueError as error:
        print("Tampering caught:", error)


if __name__ == "__main__":
    demo()
