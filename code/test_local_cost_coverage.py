import sys

import enr
import hermes_session
import measure_hermes as mh
import oqs

CASES = []


def case(name):
    def wrap(fn):
        CASES.append((name, fn))
        return fn
    return wrap


class Counts(dict):
    def bump(self, key):
        self[key] = self.get(key, 0) + 1


class KEMProxy:
    def __init__(self, counts, *a, **kw):
        self._counts = counts
        self._inner = oqs.KeyEncapsulation(*a, **kw)

    def __enter__(self):
        self._inner.__enter__()
        return self

    def __exit__(self, *exc):
        return self._inner.__exit__(*exc)

    def generate_keypair(self):
        self._counts.bump("kem_keygen")
        return self._inner.generate_keypair()

    def encap_secret(self, ek):
        self._counts.bump("kem_encap")
        return self._inner.encap_secret(ek)

    def decap_secret(self, ct):
        self._counts.bump("kem_decap")
        return self._inner.decap_secret(ct)


class SigProxy:
    def __init__(self, counts, inner):
        self._counts = counts
        self._inner = inner

    def __enter__(self):
        self._inner.__enter__()
        return self

    def __exit__(self, *exc):
        return self._inner.__exit__(*exc)

    def sign(self, message):
        self._counts.bump("sign")
        return self._inner.sign(message)

    def verify(self, message, signature, pk):
        self._counts.bump("verify")
        return self._inner.verify(message, signature, pk)

    def __getattr__(self, name):
        return getattr(self._inner, name)


class OQSProxy:
    def __init__(self, counts):
        self._counts = counts

    def KeyEncapsulation(self, *a, **kw):
        return KEMProxy(self._counts, *a, **kw)

    def Signature(self, *a, **kw):
        return SigProxy(self._counts, oqs.Signature(*a, **kw))

    def __getattr__(self, name):
        return getattr(oqs, name)


def instrumented_run(algorithm="ML-DSA-44"):
    one_promotion, record = mh.make_exchange(algorithm)
    counts = Counts()
    saved = (mh.oqs, hermes_session.oqs)
    mh.oqs = OQSProxy(counts)
    hermes_session.oqs = OQSProxy(counts)

    closure = {c.cell_contents.__class__.__name__: c.cell_contents
               for c in one_promotion.__closure__ or []}
    responder = closure["Responder"]
    real_signer = responder._signer
    responder._signer = SigProxy(counts, real_signer)
    try:
        result = one_promotion()
    finally:
        mh.oqs, hermes_session.oqs = saved
        responder._signer = real_signer
    return counts, result, record, responder


@case("each KEM operation runs exactly once: keygen, encap and decap")
def kem_coverage():
    counts, _, _, _ = instrumented_run()
    want = {"kem_keygen": 1, "kem_encap": 1, "kem_decap": 1}
    got = {k: counts.get(k, 0) for k in want}
    return got == want, "counted %s" % got


@case("the responder signs once and the verifier verifies once")
def signature_coverage():
    counts, _, _, _ = instrumented_run()
    got = {"sign": counts.get("sign", 0), "verify": counts.get("verify", 0)}
    return got == {"sign": 1, "verify": 1}, "counted %s" % got


@case("the two sides derive their secrets and bindings independently and agree")
def independent_agreement():
    _, (ok, same_secret, same_binding), _, _ = instrumented_run()
    return ok and same_secret and same_binding, \
        "verified %s, secrets agree %s, bindings agree %s" % (
            ok, same_secret, same_binding)


@case("verification is against the identifier decoded off the wire")
def wire_identifier():
    _, _, record, responder = instrumented_run()
    wire_id, endpoint, seq = enr.HermesIdentity.parse_hint(record)
    same_key = wire_id == hermes_session.commitment("ML-DSA-44", responder.pk)
    tuple_ok = (endpoint, seq) == (responder.endpoint, responder.seq)
    return same_key and tuple_ok, \
        "decoded id is the responder's commitment %s, decoded endpoint and " \
        "sequence match the announcement %s" % (same_key, tuple_ok)


@case("a different keypair behind the same record is refused")
def unrelated_key_refused():
    one_promotion, record = mh.make_exchange("ML-DSA-44")
    other = hermes_session.Responder("ML-DSA-44", endpoint="203.0.113.7:30303",
                                     seq=1)
    wire_id, endpoint, seq = enr.HermesIdentity.parse_hint(record)
    hint = hermes_session.encode_hint(wire_id, endpoint, seq)
    with oqs.KeyEncapsulation(hermes_session.KEM) as kem:
        ek = kem.generate_keypair()
        with oqs.KeyEncapsulation(hermes_session.KEM) as peer:
            ct, ss = peer.encap_secret(ek)
        cb = hermes_session.channel_binding(ss, ct, ek)
    challenge, initiator = b"\x05" * 32, b"\x06" * 32
    t = hermes_session.transcript(initiator, wire_id, challenge, hint,
                                  "ML-DSA-44", ct, cb)
    proof = other._signer.sign(hermes_session.sha3_256(t))
    refused = not hermes_session.verify_promotion(
        wire_id, "ML-DSA-44", other.pk, initiator, challenge, hint, ct, cb,
        proof)
    return refused, "a key unrelated to the record refused %s" % refused


def main():
    passed = 0
    for name, fn in CASES:
        try:
            ok, detail = fn()
        except Exception as exc:
            ok, detail = False, "raised %s: %s" % (type(exc).__name__, exc)
        passed += bool(ok)
        print("  %-68s %s   %s" % (name, "pass" if ok else "FAIL", detail))
    print("\n%d of %d coverage checks pass" % (passed, len(CASES)))
    return 0 if passed == len(CASES) else 1


if __name__ == "__main__":
    sys.exit(main())
