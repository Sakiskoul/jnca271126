import rlp_codec as rlp


NODES_TYPE = 0x04
MESSAGE_TYPE_BYTES = 1

REQUEST_ID = b"\x8b\x3a\x9f\xd1\x00\x11\x22\x33"


def list_header(payload_len: int) -> bytes:
    if payload_len <= 55:
        return bytes([0xC0 + payload_len])
    n = rlp.to_bytes_be(payload_len)
    return bytes([0xF7 + len(n)]) + n


def body(record_blobs, total=1, request_id=REQUEST_ID) -> bytes:
    inner = b"".join(record_blobs)
    inner = list_header(len(inner)) + inner
    payload = rlp.encode(request_id) + rlp.encode(rlp.to_bytes_be(total)) \
        + inner
    return bytes([NODES_TYPE]) + list_header(len(payload)) + payload

def message_size(record_size: int, k: int) -> int:
    return len(body([b"\x00" * record_size] * k))
def overhead(record_size: int, k: int) -> int:
    return message_size(record_size, k) - k * record_size


def capacity(record_size: int, payload: int) -> int:
    if record_size <= 0 or record_size > payload:
        return 0
    k = 0
    while message_size(record_size, k + 1) <= payload:
        k += 1
    return k


def response_bytes(record_size: int, k: int, payload: int,
                   packet_overhead: int):
    per = capacity(record_size, payload)
    if per == 0:
        return None, 0
    datagrams = -(-k // per)
    total = 0
    left = k
    for _ in range(datagrams):
        here = min(per, left)
        total += message_size(record_size, here) + packet_overhead
        left -= here
    return total, datagrams

def _check():
    assert message_size(70, 0) < message_size(70, 1) - 70 + 8

    wrapped = 1 + len(rlp.encode([REQUEST_ID, rlp.to_bytes_be(1),
                                  [b"\x00" * 292] * 4]))
    assert message_size(292, 4) < wrapped, (message_size(292, 4), wrapped)
    return wrapped


if __name__ == "__main__":
    PAYLOAD = 1193
    wrapped = _check()
    print("292-byte records, four of them")
    print("  spliced as lists   %4d bytes  fits %s"
          % (message_size(292, 4), message_size(292, 4) <= PAYLOAD))
    print("  wrapped as strings %4d bytes  fits %s"
          % (wrapped, wrapped <= PAYLOAD))
    print()
    print("%-14s %10s %10s %12s" % ("record", "per message", "overhead",
                                    "message size"))
    for s in (70, 141, 274, 292, 1326):
        per = capacity(s, PAYLOAD)
        if per:
            print("%-14d %10d %10d %12d"
                  % (s, per, overhead(s, per), message_size(s, per)))
        else:
            print("%-14d %10s %10s %12s" % (s, "0", "n/a", "over payload"))
