import asyncio
import sys

import hermes_net as net
from hermes_session import Responder

CASES = []


def case(name):
    def wrap(fn):
        CASES.append((name, fn))
        return fn
    return wrap


class CountingResponder(Responder):
    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self.signatures = 0

    def authorise_and_prove(self, *a, **kw):
        proof = super().authorise_and_prove(*a, **kw)
        self.signatures += 1
        return proof


class _CountedKEM:
    def __init__(self, inner):
        self._inner = inner

    def __enter__(self):
        self._inner.__enter__()
        return self

    def __exit__(self, *exc):
        return self._inner.__exit__(*exc)

    def encap_secret(self, ek):
        CountingKEM.calls += 1
        return self._inner.encap_secret(ek)

    def __getattr__(self, name):
        return getattr(self._inner, name)

class CountingKEM:
    calls = 0

    def __init__(self, module):
        self._module = module

    def __getattr__(self, name):
        return getattr(self._module, name)

    def KeyEncapsulation(self, *a, **kw):
        return _CountedKEM(self._module.KeyEncapsulation(*a, **kw))


def counting_kem():
    import oqs as real
    CountingKEM.calls = 0
    net.oqs = CountingKEM(real)

    def restore():
        net.oqs = real
    return restore


ENDPOINT = "198.51.100.9:30303"
SEQ = 7


def responder():
    return CountingResponder("ML-DSA-44", endpoint=ENDPOINT, seq=SEQ)


async def hammer(r, attempts, budget, hint=None, link=None):
    server, port, outcomes = await net.run_responder_folded(
        r, link=link or net.IDEAL, budget=budget)
    async with server:
        endpoint, seq = ENDPOINT, SEQ
        if hint == "wrong":
            endpoint, seq = "203.0.113.1:30303", 99
        tasks = [net.promote_folded(b"\x01" * 32, r.node_id, endpoint, seq,
                                    "127.0.0.1", port)
                 for _ in range(attempts)]
        await asyncio.gather(*tasks, return_exceptions=True)
        await asyncio.sleep(0.05)
    return outcomes


@case("without a budget, inbound crypto work is unbounded")
def unbounded():
    r = responder()
    n = 6
    asyncio.run(hammer(r, n, net.UNLIMITED))

    return r.signatures == n, \
        "%d connections, %d signatures, no budget in place" % (n, r.signatures)


@case("with a budget, admitted work stops at the budget")
def bounded():
    r = responder()
    b = net.InboundBudget(per_period=2, concurrent=8)
    n = 6
    asyncio.run(hammer(r, n, b))
    ok = (r.signatures <= b.per_period
          and b.admitted == b.per_period
          and b.refused_budget == n - b.per_period)
    return ok, ("%d connections, budget %d, admitted %d, signatures %d, "
                "refused %d" % (n, b.per_period, b.admitted, r.signatures,
                                b.refused_budget))


@case("concurrent requests reach the cap, are refused, and it recovers")
def concurrency():
    r = responder()
    b = net.InboundBudget(per_period=64, concurrent=3)
    slow = net.Link(delay_ms=200.0)
    asyncio.run(hammer(r, 6, b, link=slow))
    snap = b.snapshot()
    ok = (snap["peak_in_flight"] == b.concurrent
          and snap["refused_concurrent"] == 3
          and snap["in_flight"] == 0
          and r.signatures == 3)
    return ok, ("cap %d, peak %d, refused on concurrency %d, in flight after "
                "%d, signatures %d" % (b.concurrent, snap["peak_in_flight"],
                                       snap["refused_concurrent"],
                                       snap["in_flight"], r.signatures))

@case("a failed exchange releases its slot")
def release_on_failure():
    async def go():
        r = responder()
        b = net.InboundBudget(per_period=64, concurrent=2)
        slow = net.Link(delay_ms=300.0)
        server, port, _ = await net.run_responder_folded(r, link=slow,
                                                         budget=b)
        async with server:
            task = asyncio.ensure_future(net.promote_folded(
                b"\x01" * 32, r.node_id, ENDPOINT, SEQ, "127.0.0.1", port))
            await asyncio.sleep(0.08)
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass
            await asyncio.sleep(0.8)
        return b.snapshot()
    snap = asyncio.run(go())
    ok = snap["in_flight"] == 0 and snap["admitted"] == 1
    return ok, "admitted %d, in flight after a cancelled peer %d" % (
        snap["admitted"], snap["in_flight"])


@case("the budget charges encapsulations, not only signatures")
def kem_charged():
    restore = counting_kem()
    try:
        r = responder()
        b = net.InboundBudget(per_period=2, concurrent=8)
        asyncio.run(hammer(r, 6, b))
        total = CountingKEM.calls
    finally:
        restore()


    ok = total == b.per_period and r.signatures == b.per_period
    return ok, "budget %d, encap_secret calls %d, signatures %d" % (
        b.per_period, total, r.signatures)


@case("an unauthorised hint is refused before any crypto is done")
def cheap_refusal():
    r = responder()
    b = net.InboundBudget(per_period=8, concurrent=8)
    asyncio.run(hammer(r, 5, b, hint="wrong"))
    ok = (r.signatures == 0 and b.admitted == 0
          and b.refused_unauthorised == 5 and b.spent == 0)
    return ok, ("signatures %d, admitted %d, refused unauthorised %d, "
                "budget spent %d" % (r.signatures, b.admitted,
                                     b.refused_unauthorised, b.spent))


@case("the budget refills, so a limit is a rate and not a quota")
def refill():
    r = responder()
    b = net.InboundBudget(per_period=2, concurrent=8)
    asyncio.run(hammer(r, 4, b))
    first = r.signatures
    b.begin_period()
    asyncio.run(hammer(r, 4, b))
    return first == 2 and r.signatures == 4, \
        "period one %d signatures, two periods %d" % (first, r.signatures)


def main():
    passed = 0
    for name, fn in CASES:
        try:
            ok, detail = fn()
        except Exception as exc:
            ok, detail = False, "raised %s: %s" % (type(exc).__name__, exc)
        passed += bool(ok)
        print("  %-56s %s   %s" % (name, "pass" if ok else "FAIL", detail))
    print("\n%d of %d checks pass" % (passed, len(CASES)))
    return 0 if passed == len(CASES) else 1


if __name__ == "__main__":
    sys.exit(main())
