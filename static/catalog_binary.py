"""Addressables 2.2.2 binary ContentCatalogData layout (version 2)."""
import struct

NONE = 0xffffffff
MAGIC = 0x0DE38942  # Unity-generated ContentCatalogData v2 header.


def decode(data):
    def read(fmt, at):
        if at < 0 or at + struct.calcsize(fmt) > len(data):
            raise ValueError("Catalog offset out of range")
        return struct.unpack_from(fmt, data, at)

    def array(at, fmt):
        if at == NONE:
            return ()
        length, = read("<I", at - 4)
        if at + length > len(data) or length % struct.calcsize(fmt):
            raise ValueError("Invalid catalog array")
        return struct.iter_unpack(fmt, memoryview(data)[at:at+length])

    def string(at, sep):
        if at == NONE:
            return ""
        def plain(offset):
            start = offset & 0x3fffffff
            length, = read("<I", start - 4)
            if length > 1024 * 1024 or start + length > len(data):
                raise ValueError("Invalid catalog string")
            return data[start:start+length].decode("utf-16-le" if offset & 0x80000000 else "ascii")
        if not at & 0x40000000:
            return plain(at)
        parts, seen = [], set()
        while at != NONE:
            if at in seen or len(parts) >= 512:
                raise ValueError("Invalid catalog string chain")
            seen.add(at)
            part, at = read("<II", at & 0x3fffffff)
            parts.append(plain(part))
        return sep.join(reversed(parts))

    magic, version, keys, *_ = read("<ii6I", 0)
    if (magic, version) != (MAGIC, 2):
        raise ValueError("Unsupported binary catalog signature or version")
    offsets, sets = {}, {}
    def refs(at):
        if at not in sets:
            sets[at] = tuple(x for x, in array(at, "<I"))
        return sets[at]
    for _, locations in array(keys, "<II"):
        for loc in refs(locations):
            offsets.setdefault(loc, len(offsets))
    rows, metadata = [], {}
    for at, i in offsets.items():
        _, uri, _, dep, _, extra, _ = read("<7I", at)
        deps = tuple(offsets[p] for p in refs(dep))
        rows.append((string(uri, "/"), deps))
        if extra == NONE:
            continue
        typ, obj = read("<II", extra)
        _, cls = read("<II", typ)
        if string(cls, ".") == "UnityEngine.ResourceManagement.ResourceProviders.AssetBundleRequestOptions":
            h, _, crc, size, _ = read("<5I", obj)
            metadata[i] = dict(crc=crc, size=size, hash=bytes(read("<16B", h)).hex())
    return rows, metadata

