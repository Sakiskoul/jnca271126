import argparse
import asyncio
from types import SimpleNamespace
import run_sota_bench as bench


async def run(trials):
    args = SimpleNamespace(port=0, endpoint="127.0.0.1:0", bind="127.0.0.1",
                           seq=1, alg="ML-DSA-44", host="127.0.0.1",
                           trials=trials, bucket_trials=trials,
                           contact_counts=(1, 3, 8, 16),
                           label="corrected_loopback",
                           network_description="loopback only; no emulated delay or loss")
    services = await bench.start_services(args)
    args.port = services["port"]
    try:
        return await bench.dial(args)
    finally:
        await bench.close_services(services)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--trials", type=int, default=30)
    raise SystemExit(asyncio.run(run(parser.parse_args().trials)))
