# Pure-stdlib Ed25519 (RFC 8032). No dependencies. Only hashlib.
# Implements sign/verify for L5 checkpoints. Test vector: RFC8032 Test 1.
import hashlib

_B = 256
_Q = (1 << 255) - 19
_L = (1 << 252) + 27742317777372353535851937790883648493
_D = -121665 * pow(121666, _Q - 2, _Q) % _Q
_I = pow(2, (_Q - 1) // 4, _Q)

def _H(m: bytes) -> bytes:
    return hashlib.sha512(m).digest()

def _expmod(b, e, m):
    return pow(b, e, m)

def _inv(x):
    return pow(x, _Q - 2, _Q)

def _xrecover(y):
    xx = (y*y - 1) * _inv(_D*y*y + 1) % _Q
    x = pow(xx, (_Q + 3)//8, _Q)
    if (x*x - xx) % _Q != 0:
        x = (x * _I) % _Q
    if x % 2 != 0:
        x = _Q - x
    return x

_By = (4 * _inv(5)) % _Q
_Bx = _xrecover(_By)
_B = (_Bx % _Q, _By % _Q)

def _edwards(P, Q):
    x1, y1 = P
    x2, y2 = Q
    denom = _inv(1 + _D*x1*x2*y1*y2 % _Q)
    x3 = (x1*y2 + x2*y1) * denom % _Q
    denom2 = _inv(1 - _D*x1*x2*y1*y2 % _Q)
    y3 = (y1*y2 + x1*x2) * denom2 % _Q
    return (x3, y3)

def _scalarmult(P, e):
    if e == 0:
        return (0, 1)
    Q = _scalarmult(P, e // 2)
    Q = _edwards(Q, Q)
    if e & 1:
        Q = _edwards(Q, P)
    return Q

def _encodeint(y):
    return y.to_bytes(32, 'little')

def _encodepoint(P):
    x, y = P
    bits = (y & ((1<<255)-1)) | ((x & 1) << 255)
    return bits.to_bytes(32, 'little')

def _decodeint(s: bytes) -> int:
    return int.from_bytes(s, 'little')

def _decodepoint(s: bytes):
    y = _decodeint(s) & ((1<<255)-1)
    sign = (_decodeint(s) >> 255) & 1
    x = _xrecover(y)
    if x & 1 != sign:
        x = _Q - x
    return (x, y)

def _Hint(m: bytes) -> int:
    h = _H(m)
    return int.from_bytes(h, 'little')

def publickey(sk: bytes) -> bytes:
    h = _H(sk)
    a = int.from_bytes(h[:32], 'little')
    a &= (1<<254)-8
    a |= (1<<254)
    A = _scalarmult(_B, a)
    return _encodepoint(A)

def signature(m: bytes, sk: bytes, pk: bytes) -> bytes:
    h = _H(sk)
    a = int.from_bytes(h[:32], 'little')
    a &= (1<<254)-8
    a |= (1<<254)
    r = _Hint(h[32:] + m) % _L
    R = _scalarmult(_B, r)
    S = (r + _Hint(_encodepoint(R) + pk + m) * a) % _L
    return _encodepoint(R) + _encodeint(S)

def checkvalid(sig: bytes, m: bytes, pk: bytes) -> bool:
    if len(sig) != 64 or len(pk) != 32:
        return False
    R = _decodepoint(sig[:32])
    A = _decodepoint(pk)
    S = _decodeint(sig[32:])
    if S >= _L:
        return False
    h = _Hint(sig[:32] + pk + m) % _L
    # [S]B == R + [h]A
    left = _scalarmult(_B, S)
    right = _edwards(R, _scalarmult(A, h))
    return left == right

def keypair_from_seed(seed: bytes):
    # seed = 32-byte private seed, returns (sk_seed, pk)
    # sk stored as seed; signing uses seed directly
    pk = publickey(seed)
    return seed, pk