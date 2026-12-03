"""Unit checks for the C2-PY decompressor and text folding (standard library only).

Run:   python -I -S check_units.py <engine\\py folder>

Prints one line per check ("OK <name>" or "FAIL <name>: <reason>") and a last
line "SUMMARY pass=N fail=M". The first three vectors are the public examples
of MS-OVBA section 3.2 (no compression, normal compression, maximum compression).
"""
import sys
sys.dont_write_bytecode = True

import os

HERE = os.path.dirname(os.path.abspath(__file__))
if len(sys.argv) != 2:
    print('usage: check_units.py <engine py folder>')
    sys.exit(2)
sys.path.append(sys.argv[1])
sys.path.append(HERE)

import build_fixtures
import ovba_codec
import vba_limits
import vba_rules

PASS = 0
FAIL = 0


def hexb(text):
    return bytes.fromhex(text.replace('\n', ' '))


def budget():
    return vba_limits.Budget(10)


def check(name, func):
    global PASS, FAIL
    try:
        func()
        PASS += 1
        print('OK ' + name)
    except BaseException as err:
        FAIL += 1
        print('FAIL ' + name + ': ' + type(err).__name__ + ' ' + str(err)[:120])


def expect(condition, message='assertion failed'):
    if not condition:
        raise AssertionError(message)


NO_COMPRESSION = hexb('01 19 B0 00 61 62 63 64 65 66 67 68 00 69 6A 6B 6C 6D 6E 6F 70 00 71 72 73 74 75 76 2E')
NORMAL = hexb('01 2F B0 00 23 61 61 61 62 63 64 65 82 66 00 70 61 67 68 69 6A 01 38 08 61 6B 6C 00 20 '
              '6D 6E 6F 70 06 71 02 70 04 00 72 73 74 75 76 10 77 78 79 7A 00 2C')
NORMAL_OUT = hexb('23 61 61 61 62 63 64 65 66 61 61 61 61 67 68 69 6a 61 61 61 61 61 6B 6C 61 61 61 6D 6E 6F 70 71 '
                  '61 61 61 61 61 61 61 61 61 61 61 61 72 73 74 75 76 77 78 79 7A 61 61 61')
MAXIMUM = hexb('01 03 B0 02 61 45 00')


def t_vec_none():
    expect(ovba_codec.decompress(NO_COMPRESSION, budget(), 1 << 20) == b'abcdefghijklmnopqrstuv.')


def t_vec_normal():
    out = ovba_codec.decompress(NORMAL, budget(), 1 << 20)
    expect(out == NORMAL_OUT, 'output differs from the spec bytes')
    expect(out == b'#aaabcdefaaaaghijaaaaaklaaamnopqaaaaaaaaaaaarstuvwxyzaaa')


def t_vec_max():
    expect(ovba_codec.decompress(MAXIMUM, budget(), 1 << 20) == b'a' * 73)


def t_raw_chunk():
    data = bytes((i * 31) % 251 for i in range(4096))
    container = b'\x01' + bytes([0xFF, 0x3F]) + data
    expect(ovba_codec.decompress(container, budget(), 1 << 20) == data)


def t_roundtrip():
    for size in (0, 1, 7, 8, 9, 3599, 3600, 3601, 7200, 20000):
        data = bytes((i * 13 + size) % 256 for i in range(size))
        packed = build_fixtures.ovba_compress(data)
        expect(ovba_codec.decompress(packed, budget(), 1 << 20) == data, 'size %d' % size)


def t_offset_start():
    data = b'0123456789'
    blob = b'\xaa' * 5 + build_fixtures.ovba_compress(data)
    expect(ovba_codec.decompress(blob, budget(), 1 << 20, 5) == data)


def t_bad_signature():
    try:
        ovba_codec.decompress(b'\x02' + NO_COMPRESSION[1:], budget(), 1 << 20)
    except vba_limits.FormatError:
        return
    raise AssertionError('no error')


def t_truncated_keeps_partial():
    try:
        ovba_codec.decompress(NO_COMPRESSION[:-6], budget(), 1 << 20)
    except vba_limits.FormatError as err:
        expect(len(err.partial) > 0 and b'abcdefgh'.startswith(err.partial[:8]), 'partial lost')
        return
    raise AssertionError('no error')


def t_bad_chunk_signature():
    broken = bytearray(NO_COMPRESSION)
    broken[2] &= 0x8F
    try:
        ovba_codec.decompress(bytes(broken), budget(), 1 << 20)
    except vba_limits.FormatError:
        return
    raise AssertionError('no error')


def t_copy_at_chunk_start():
    # flag byte says "copy token" first: nothing to copy from
    container = b'\x01' + bytes([0x03, 0xB0, 0x01, 0x00, 0x00])
    try:
        ovba_codec.decompress(container, budget(), 1 << 20)
    except vba_limits.FormatError:
        return
    raise AssertionError('no error')


def t_output_cap():
    chunk = b'\x03\xb0\x02a\xfc\x0f'
    try:
        ovba_codec.decompress(b'\x01' + chunk * 50, budget(), 100000)
    except vba_limits.LimitError:
        return
    raise AssertionError('no cap error')


def t_deadline():
    spent = vba_limits.Budget(0.0)
    try:
        ovba_codec.decompress(NO_COMPRESSION, spent, 1 << 20)
    except vba_limits.ScanTimeout:
        return
    raise AssertionError('no timeout')


def t_dir_parse():
    modules = [('ThisDocument', 35, True), ('Module1', 35, False)]
    code_page, found, complete = ovba_codec.parse_dir(build_fixtures.build_dir(modules, 949))
    expect(code_page == 949, 'code page')
    expect(complete, 'complete flag')
    expect([m['stream'] for m in found] == [b'ThisDocument', b'Module1'], 'stream names')
    expect([m['offset'] for m in found] == [35, 35], 'offsets')


def t_dir_truncated():
    blob = build_fixtures.build_dir([('Module1', 35, False)])
    code_page, found, complete = ovba_codec.parse_dir(blob[:len(blob) - 40])
    expect(not complete, 'must be incomplete')


def t_fold_chr():
    expect(vba_rules.fold('Chr(104) & Chr(105)') == '"hi"', repr(vba_rules.fold('Chr(104) & Chr(105)')))
    expect(vba_rules.fold('x = "ab" & "cd" + "ef"') == 'x = "abcdef"')
    expect(vba_rules.fold('a & b') == 'a & b')


def t_strip_comments():
    text = 'x = "it\'s" \' tail\r\nRem whole line\r\ny = 1 _\r\n + 2\r\n'
    out = vba_rules.strip_comments(text)
    expect('tail' not in out and 'whole' not in out, 'comments kept')
    expect('"it\'s"' in out, 'string damaged')
    expect('y = 1  + 2' in out.replace('\r', '').replace('\n', ''), 'continuation not joined')


for name, func in (
        ('vector 3.2.1 no compression', t_vec_none),
        ('vector 3.2.2 normal compression', t_vec_normal),
        ('vector 3.2.3 maximum compression', t_vec_max),
        ('raw chunk', t_raw_chunk),
        ('round trip with the fixture compressor', t_roundtrip),
        ('container at a non-zero offset', t_offset_start),
        ('bad container signature', t_bad_signature),
        ('truncated container keeps partial output', t_truncated_keeps_partial),
        ('bad chunk signature', t_bad_chunk_signature),
        ('copy token at chunk start', t_copy_at_chunk_start),
        ('output cap', t_output_cap),
        ('deadline', t_deadline),
        ('dir records parse', t_dir_parse),
        ('dir records truncated', t_dir_truncated),
        ('fold Chr and joined literals', t_fold_chr),
        ('comment stripping', t_strip_comments)):
    check(name, func)

print('SUMMARY pass=%d fail=%d' % (PASS, FAIL))
sys.exit(0 if FAIL == 0 else 1)
