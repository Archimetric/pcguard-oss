"""MS-OVBA pieces needed to read a VBA project from memory.

* decompress(): the section 2.4.1 compression container (read direction only).
* parse_dir(): the records of the decompressed `dir` stream (section 2.3.4.2),
  reduced to the code page and the module list (stream name + text offset).

Nothing here touches a file. A damaged container raises FormatError whose
`partial` attribute holds the bytes decoded before the damage.
"""
import struct

from vba_limits import FormatError, LimitError

_CHUNK_MAX = 4096

ID_CODEPAGE = 0x0003
ID_VERSION = 0x0009
ID_MODULES = 0x000F
ID_DIR_END = 0x0010
ID_MODULE_NAME = 0x0019
ID_STREAM_NAME = 0x001A
ID_MODULE_END = 0x002B
ID_OFFSET = 0x0031
ID_STREAM_NAME_UNICODE = 0x0032


def decompress(buf, budget, max_out, offset=0):
    """Decompress the container that starts at buf[offset]."""
    size = len(buf)
    if offset < 0 or offset >= size or buf[offset] != 1:
        raise FormatError('bad container signature')
    out = bytearray()
    pos = offset + 1
    while pos < size:
        budget.check()
        if pos + 2 > size:
            raise FormatError('truncated chunk header', out)
        header = buf[pos] | (buf[pos + 1] << 8)
        if (header >> 12) & 0x7 != 0x3:
            raise FormatError('bad chunk signature', out)
        chunk_end = pos + (header & 0x0FFF) + 3
        clipped = chunk_end > size
        if clipped:
            chunk_end = size
        cur = pos + 2
        if header & 0x8000:
            _decode_tokens(buf, cur, chunk_end, out)
        else:
            piece = bytes(buf[cur:cur + _CHUNK_MAX])
            out += piece
            if len(piece) < _CHUNK_MAX:
                raise FormatError('truncated raw chunk', out)
        if clipped:
            raise FormatError('truncated chunk', out)
        if len(out) > max_out:
            raise LimitError('decompressed size over the cap')
        pos = chunk_end
    return bytes(out)


def _decode_tokens(buf, cur, chunk_end, out):
    start = len(out)
    while cur < chunk_end:
        flags = buf[cur]
        cur += 1
        if cur >= chunk_end:
            break
        for bit in range(8):
            if cur >= chunk_end:
                break
            if not (flags >> bit) & 1:
                out.append(buf[cur])
                cur += 1
            else:
                if cur + 2 > chunk_end:
                    raise FormatError('truncated copy token', out)
                token = buf[cur] | (buf[cur + 1] << 8)
                cur += 2
                done = len(out) - start
                if done <= 0:
                    raise FormatError('copy token at chunk start', out)
                bits = max((done - 1).bit_length(), 4)
                length_mask = 0xFFFF >> bits
                offset = ((token & ~length_mask & 0xFFFF) >> (16 - bits)) + 1
                length = (token & length_mask) + 3
                if offset > done:
                    raise FormatError('copy offset before chunk start', out)
                if done + length > _CHUNK_MAX:
                    raise FormatError('chunk longer than 4096 bytes', out)
                src = len(out) - offset
                if offset >= length:
                    out += out[src:src + length]
                else:
                    pattern = bytes(out[src:src + offset])
                    out += (pattern * (length // offset + 1))[:length]
        if len(out) - start > _CHUNK_MAX:
            raise FormatError('chunk longer than 4096 bytes', out)


def parse_dir(data):
    """Return (code_page, modules, complete).

    modules is a list of dicts with keys name (bytes), stream (bytes),
    stream_unicode (bytes or None) and offset (int). complete is False when the
    records stop early (truncated or malformed stream).
    """
    code_page = 1252
    modules = []
    current = None
    in_modules = False
    complete = False
    pos = 0
    total = len(data)
    while pos + 6 <= total:
        record_id = data[pos] | (data[pos + 1] << 8)
        length = struct.unpack_from('<I', data, pos + 2)[0]
        pos += 6
        if record_id == ID_VERSION:
            length = 6          # the size field of this one record is a reserved 4
        if pos + length > total:
            break
        body = data[pos:pos + length]
        pos += length
        if record_id == ID_CODEPAGE and length == 2:
            code_page = struct.unpack('<H', body)[0]
        elif record_id == ID_MODULES:
            in_modules = True
        elif record_id == ID_DIR_END:
            complete = True
            break
        elif in_modules:
            if record_id == ID_MODULE_NAME:
                current = {'name': bytes(body), 'stream': None, 'stream_unicode': None, 'offset': None}
            elif current is None:
                continue
            elif record_id == ID_STREAM_NAME:
                current['stream'] = bytes(body)
            elif record_id == ID_STREAM_NAME_UNICODE and current['stream'] is not None:
                current['stream_unicode'] = bytes(body)
            elif record_id == ID_OFFSET and length == 4:
                current['offset'] = struct.unpack('<I', body)[0]
            elif record_id == ID_MODULE_END:
                modules.append(current)
                current = None
    if current is not None and current['stream'] is not None and current['offset'] is not None:
        modules.append(current)
    return code_page, modules, complete
