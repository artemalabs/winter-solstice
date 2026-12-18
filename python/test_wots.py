"""Round-trip and tamper tests: python3 test_wots.py"""
from wots import ADDR_BYTES, G_BYTES, NONCE_BYTES, deserialize_sig, serialize_sig
from sign import keygen, sign
from verify import verify

salt, x, hpk, table = keygen()
msg = b"test message"
sig = serialize_sig(*sign(salt, table, hpk, msg))
assert verify(hpk, msg, sig), "valid signature rejected"
assert not verify(hpk, msg + b"!", sig), "wrong message accepted"
assert not verify(bytes(ADDR_BYTES), msg, sig), "wrong HPK accepted"
for pos in [0, G_BYTES, G_BYTES + NONCE_BYTES, len(sig) - 1]:   # salt, nonce, s[0], s[N-1]
    t = bytearray(sig); t[pos] ^= 1
    assert not verify(hpk, msg, bytes(t)), f"tampered byte {pos} accepted"
assert not verify(hpk, msg, sig[:-1]), "truncated signature accepted"
assert deserialize_sig(sig) == deserialize_sig(serialize_sig(*deserialize_sig(sig)))
print("all tests passed")
