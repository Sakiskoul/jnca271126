def to_bytes_be(value: int) -> bytes:
    if value < 0:
        raise ValueError("negative integers have no RLP scalar encoding")
    if value == 0:
        return b""
    return value.to_bytes((value.bit_length() + 7) // 8, "big")


def from_bytes_be(raw: bytes) -> int:
    if raw and raw[0] == 0:
        raise ValueError("scalar encoding must not have leading zero bytes")
    return int.from_bytes(raw, "big")


def _encode_length(length: int, offset: int) -> bytes:
    if length < 56:
        return bytes([length + offset])
    header = to_bytes_be(length)
    if len(header) > 8:
        raise ValueError("item too long for RLP")
    return bytes([len(header) + offset + 55]) + header


def encode(item) -> bytes:
    if isinstance(item, (bytes, bytearray)):
        item = bytes(item)
        if len(item) == 1 and item[0] < 0x80:
            return item
        return _encode_length(len(item), 0x80) + item
    if isinstance(item, (list, tuple)):
        payload = b"".join(encode(x) for x in item)
        return _encode_length(len(payload), 0xC0) + payload
    raise TypeError(f"cannot RLP-encode {type(item)!r}")


def _decode_item(data: bytes, pos: int):
    if pos >= len(data):
        raise ValueError("truncated RLP input")
    prefix = data[pos]
    if prefix < 0x80:
        return data[pos:pos + 1], pos + 1
    if prefix < 0xB8:
        size = prefix - 0x80
        return data[pos + 1:pos + 1 + size], pos + 1 + size
    if prefix < 0xC0:
        n = prefix - 0xB7
        size = from_bytes_be(data[pos + 1:pos + 1 + n])
        start = pos + 1 + n
        return data[start:start + size], start + size
    if prefix < 0xF8:
        size = prefix - 0xC0
        end = pos + 1 + size
        return _decode_list(data, pos + 1, end), end
    n = prefix - 0xF7
    size = from_bytes_be(data[pos + 1:pos + 1 + n])
    start = pos + 1 + n
    end = start + size
    return _decode_list(data, start, end), end


def _decode_list(data: bytes, start: int, end: int):
    out, pos = [], start
    while pos < end:
        item, pos = _decode_item(data, pos)
        out.append(item)
    if pos != end:
        raise ValueError("RLP list overruns its declared length")
    return out


def decode(data: bytes):
    item, pos = _decode_item(data, 0)
    if pos != len(data):
        raise ValueError("trailing bytes after RLP item")
    return item
