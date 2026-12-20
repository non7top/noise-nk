"""Writes seeded random Noise_NK_25519_ChaChaPoly_BLAKE2s transcripts made by the Python
noiseprotocol package, an implementation independent of this library. The JS test replays
each one with the same keys and expects the same bytes.

usage: python scripts/gen-differential.py test/differential.json
"""

import json
import random
import sys

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from noise.connection import Keypair, NoiseConnection

PROTOCOL = b"Noise_NK_25519_ChaChaPoly_BLAKE2s"
CASES = 60
SEED = 20261220
SIZES = [0, 1, 2, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 255, 600]


def public_of(private: bytes) -> bytes:
    key = X25519PrivateKey.from_private_bytes(private)
    return key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )


def blob(rng: random.Random, size: int) -> bytes:
    return rng.randbytes(size)


def make_case(rng: random.Random, index: int) -> dict:
    prologue = b"" if index == 0 else blob(rng, rng.choice(SIZES))
    resp_static = blob(rng, 32)
    init_e = blob(rng, 32)
    resp_e = blob(rng, 32)
    payload1 = b"" if index == 0 else blob(rng, rng.choice(SIZES))
    payload2 = b"" if index == 0 else blob(rng, rng.choice(SIZES))
    resp_public = public_of(resp_static)

    initiator = NoiseConnection.from_name(PROTOCOL)
    initiator.set_as_initiator()
    initiator.set_prologue(prologue)
    initiator.set_keypair_from_public_bytes(Keypair.REMOTE_STATIC, resp_public)
    initiator.set_keypair_from_private_bytes(Keypair.EPHEMERAL, init_e)
    initiator.start_handshake()

    responder = NoiseConnection.from_name(PROTOCOL)
    responder.set_as_responder()
    responder.set_prologue(prologue)
    responder.set_keypair_from_private_bytes(Keypair.STATIC, resp_static)
    responder.set_keypair_from_private_bytes(Keypair.EPHEMERAL, resp_e)
    responder.start_handshake()

    msg1 = initiator.write_message(payload1)
    assert responder.read_message(msg1) == payload1
    msg2 = responder.write_message(payload2)
    assert initiator.read_message(msg2) == payload2
    assert initiator.handshake_finished and responder.handshake_finished
    assert initiator.get_handshake_hash() == responder.get_handshake_hash()

    transport = []
    for _ in range(rng.randint(0, 6)):
        from_initiator = rng.random() < 0.5
        plaintext = blob(rng, rng.choice(SIZES))
        sender, receiver = (initiator, responder) if from_initiator else (responder, initiator)
        ciphertext = sender.encrypt(plaintext)
        assert receiver.decrypt(ciphertext) == plaintext
        transport.append(
            {
                "from": "initiator" if from_initiator else "responder",
                "plaintext": plaintext.hex(),
                "ciphertext": ciphertext.hex(),
            }
        )

    return {
        "prologue": prologue.hex(),
        "resp_static": resp_static.hex(),
        "resp_public": resp_public.hex(),
        "init_ephemeral": init_e.hex(),
        "resp_ephemeral": resp_e.hex(),
        "payload1": payload1.hex(),
        "payload2": payload2.hex(),
        "msg1": msg1.hex(),
        "msg2": msg2.hex(),
        "handshake_hash": initiator.get_handshake_hash().hex(),
        "transport": transport,
    }


def main() -> None:
    rng = random.Random(SEED)
    document = {
        "protocol": PROTOCOL.decode(),
        "generator": "scripts/gen-differential.py with the Python noiseprotocol package",
        "cases": [make_case(rng, index) for index in range(CASES)],
    }
    with open(sys.argv[1], "w", encoding="ascii") as out:
        json.dump(document, out, indent=1)
        out.write("\n")


main()
