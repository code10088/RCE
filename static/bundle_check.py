"""Compute UnityFS CRC over uncompressed data blocks, excluding archive headers."""
import lzma
import re
import struct
import zlib


def expand(data, length, mode):
    if length > 128 * 1024**2:
        raise ValueError("UnityFS block exceeds verification budget")
    if mode == 0:
        value = data
    elif mode == 1:
        props, dictionary = struct.unpack_from("<BI", data)
        if dictionary > 128 * 1024**2:
            raise ValueError("UnityFS dictionary exceeds verification budget")
        decoder = lzma.LZMADecompressor(format=lzma.FORMAT_RAW, filters=[dict(id=lzma.FILTER_LZMA1,
            dict_size=max(dictionary, 4096), lc=props%9, lp=(props//9)%5, pb=props//45)])
        value = decoder.decompress(data[5:], max_length=length+1)
    elif mode in (2, 3):
        value = bytearray()
        pos = 0
        def count(n):
            nonlocal pos
            if n == 15:
                while True:
                    term = data[pos]
                    pos += 1
                    n += term
                    if term != 255:
                        break
            return n
        while pos < len(data):
            token = data[pos]
            pos += 1
            n = count(token >> 4)
            if pos + n > len(data) or len(value) + n > length:
                raise ValueError("Invalid literal length")
            value.extend(data[pos:pos+n])
            pos += n
            if pos == len(data):
                break
            back, = struct.unpack_from("<H", data, pos)
            pos += 2
            n = count(token & 15) + 4
            if not 0 < back <= len(value) or len(value)+n > length:
                raise ValueError("Invalid match length")
            start = len(value) - back
            chunk = value[start:start + min(back,n)]
            value.extend((chunk * ((n+len(chunk)-1)//len(chunk)))[:n])
    else:
        raise ValueError("Unsupported UnityFS compression")
    if len(value) != length:
        raise ValueError("Incorrect uncompressed size")
    return value


def crc(path):
    with path.open("rb") as f:
        def cstring():
            value = bytearray()
            for _ in range(512):
                c = f.read(1)
                if c == b"\0":
                    return bytes(value)
                if not c:
                    break
                value.extend(c)
            raise ValueError("Invalid UnityFS header")
        if cstring() != b"UnityFS":
            raise ValueError("Unsupported bundle container")
        version, = struct.unpack(">I",f.read(4))
        cstring()
        cstring()
        size, packed, raw, flags = struct.unpack(">QIII", f.read(20))
        if size != path.stat().st_size or version not in (6,7,8) or packed > 128*1024**2:
            raise ValueError("Unsupported UnityFS layout")
        start = f.tell() if version == 6 else (f.tell()+15) & ~15
        f.seek(size-packed if flags & 128 else start)
        info = expand(f.read(packed), raw, flags & 63)
        at = start if flags & 128 else start+packed
        f.seek((at+15) & ~15 if flags & 512 else at)
        n, = struct.unpack_from(">I", info, 16)
        if 20+10*n > len(info):
            raise ValueError("Truncated UnityFS block list")
        checksum = total = 0
        for i in range(n):
            length, compressed, kind = struct.unpack_from(">IIH", info, 20+10*i)
            total += length
            if total > 4 * 1024**3 or compressed > 128*1024**2:
                raise ValueError("Bundle exceeds verification budget")
            checksum = zlib.crc32(expand(f.read(compressed), length, kind & 63), checksum)
        return checksum


def compare(path, expected):
    checks = {}
    if expected.get("size"):
        checks["size"] = path.stat().st_size == expected["size"]
    if expected.get("crc"):
        try:
            checks["crc"] = crc(path) == expected["crc"]
        except (IndexError, OSError, struct.error, lzma.LZMAError, ValueError):
            checks["crc"] = None
    h = expected.get("hash") or ""
    if h and h != "0"*32:
        # The Unity build hash is a version identifier, not a digest of this file.
        ids = re.findall(r"(?:^|_)([0-9a-f]{32})$", path.stem.lower())
        if path.name == "__data" and re.fullmatch("[0-9a-fA-F]{32}", path.parent.name):
            ids.append(path.parent.name.lower())
        checks["version_id"] = h.lower() in ids if ids else None
    return checks

