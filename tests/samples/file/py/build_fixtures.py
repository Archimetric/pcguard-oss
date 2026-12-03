"""Fixture generator for the C2-PY VBA scan tests (standard library only).

Run at TEST time:   python -I -S build_fixtures.py <out dir>

It writes small synthetic files into the given folder. Nothing here is real
malware: the macros do nothing, and the suspicious-looking words are put
together from fragments while this script runs, so the repository never
contains a whole trigger word. The compressor below is a literal-only writer
(valid MS-OVBA, never smaller) written from the public MS-CFB and MS-OVBA
specifications.
"""
import sys
sys.dont_write_bytecode = True

import base64
import io
import os
import struct
import zipfile

SIGNATURE = b'\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1'
ENDOFCHAIN = 0xFFFFFFFE
FREESECT = 0xFFFFFFFF
NOSTREAM = 0xFFFFFFFF
FATSECT = 0xFFFFFFFD
DIFSECT = 0xFFFFFFFC

# words assembled at run time
SH = 'WScr' + 'ipt.Sh' + 'ell'
CO = 'Create' + 'Object'
XH = 'MSXML2.' + 'XMLHT' + 'TP'
DL = 'URLDownload' + 'ToFile'
REV = 'Str' + 'Reverse'
WMI = 'win' + 'mgmts:'
W32 = 'Win32_' + 'Process'
PWR = 'power' + 'shell'


# ---- MS-OVBA writer (literal tokens only) ------------------------------------

def ovba_compress(data):
    """Container with literal-only chunks of at most 3600 source bytes each."""
    out = bytearray([1])
    for start in range(0, len(data), 3600):
        piece = data[start:start + 3600]
        body = bytearray()
        for g in range(0, len(piece), 8):
            body.append(0)
            body += piece[g:g + 8]
        header = ((len(body) + 2 - 3) & 0x0FFF) | 0x3000 | 0x8000
        out += struct.pack('<H', header) + body
    return bytes(out)


# ---- MS-CFB writer -------------------------------------------------------------

class _Node(object):
    def __init__(self, name, kind, path=''):
        self.name = name
        self.kind = kind
        self.path = path
        self.children = {}
        self.data = b''
        self.left = NOSTREAM
        self.right = NOSTREAM
        self.child = NOSTREAM
        self.start = 0
        self.size = 0
        self.index = 0


def _name_key(node):
    return (len(node.name), node.name.upper())


def _pack_entry(node):
    raw = node.name.encode('utf-16-le')
    name = raw + b'\x00\x00' if raw else b''
    name_len = len(name)
    return (name.ljust(64, b'\x00') + struct.pack('<HBBIII', name_len, node.kind, 1,
                                                    node.left, node.right, node.child)
            + b'\x00' * 16 + struct.pack('<I', 0) + b'\x00' * 16
            + struct.pack('<IQ', node.start, node.size))


def build_cfb(streams, sector_shift=9):
    """streams: list of (path tuple, bytes). Returns (file bytes, info dict)."""
    ss = 1 << sector_shift
    epf = ss // 4
    root = _Node('Root Entry', 5)
    for path, data in streams:
        node = root
        for part in path[:-1]:
            node = node.children.setdefault(part.lower(), _Node(part, 1))
        leaf = _Node(path[-1], 2, '/'.join(path).lower())
        leaf.data = data
        node.children[path[-1].lower()] = leaf
    order = []

    def number(node):
        node.index = len(order)
        order.append(node)
        for kid in sorted(node.children.values(), key=_name_key):
            number(kid)

    def bst(kids):
        if not kids:
            return NOSTREAM
        mid = len(kids) // 2
        top = kids[mid]
        top.left = bst(kids[:mid])
        top.right = bst(kids[mid + 1:])
        return top.index

    def link(node):
        kids = sorted(node.children.values(), key=_name_key)
        node.child = bst(kids)
        for kid in kids:
            link(kid)

    number(root)
    link(root)

    sectors = []
    fat = []

    def alloc(data, pad=b'\x00'):
        count = max(1, -(-len(data) // ss))
        first = len(sectors)
        for i in range(count):
            piece = data[i * ss:(i + 1) * ss]
            sectors.append(piece + pad * (ss - len(piece)))
            fat.append(first + i + 1 if i < count - 1 else ENDOFCHAIN)
        return first

    info = {'ss': ss, 'stream_first': {}, 'mini_first': {}}
    mini_data = bytearray()
    mini_fat = []
    for node in order[1:]:
        if node.kind != 2:
            continue
        size = len(node.data)
        node.size = size
        if size == 0:
            node.start = ENDOFCHAIN
        elif size < 4096:
            first = len(mini_data) // 64
            count = -(-size // 64)
            for i in range(count):
                mini_fat.append(first + i + 1 if i < count - 1 else ENDOFCHAIN)
            mini_data += node.data + b'\x00' * (count * 64 - size)
            node.start = first
            info['mini_first'][node.path] = first
        else:
            node.start = alloc(node.data)
            info['stream_first'][node.path] = node.start
    if mini_data:
        root.start = alloc(bytes(mini_data))
        root.size = len(mini_data)
    else:
        root.start = ENDOFCHAIN
        root.size = 0
    first_minifat, num_minifat = ENDOFCHAIN, 0
    if mini_fat:
        packed = struct.pack('<%dI' % len(mini_fat), *mini_fat)
        num_minifat = -(-len(packed) // ss)
        first_minifat = alloc(packed, b'\xff')
        info['minifat_offset'] = ss * (first_minifat + 1)
    entries = b''.join(_pack_entry(n) for n in order)
    blank = _Node('', 0)
    per_sector = ss // 128
    while (len(entries) // 128) % per_sector:
        entries += _pack_entry(blank)
    dir_first = alloc(entries)
    num_dir = len(entries) // ss
    info['dir_first'] = dir_first

    nd = len(sectors)
    n_fat = 1
    while True:
        n_difat = 0 if n_fat <= 109 else -(-(n_fat - 109) // (epf - 1))
        need = -(-(nd + n_fat + n_difat) // epf)
        if need <= n_fat:
            break
        n_fat = need
    fat_all = fat + [FATSECT] * n_fat + [DIFSECT] * n_difat
    fat_all += [FREESECT] * (n_fat * epf - len(fat_all))
    fat_numbers = list(range(nd, nd + n_fat))
    header_difat = (fat_numbers[:109] + [FREESECT] * 109)[:109]
    rest = fat_numbers[109:]
    difat_first = nd + n_fat if n_difat else ENDOFCHAIN
    difat_bytes = b''
    for k in range(n_difat):
        chunk = rest[k * (epf - 1):(k + 1) * (epf - 1)]
        chunk = chunk + [FREESECT] * (epf - 1 - len(chunk))
        nxt = difat_first + k + 1 if k < n_difat - 1 else ENDOFCHAIN
        difat_bytes += struct.pack('<%dI' % epf, *(chunk + [nxt]))
    header = SIGNATURE + b'\x00' * 16 + struct.pack('<5H', 0x3E, 3 if ss == 512 else 4, 0xFFFE, sector_shift, 6)
    header += b'\x00' * 6
    header += struct.pack('<9I', 0 if ss == 512 else num_dir, n_fat, dir_first, 0, 4096,
                          first_minifat, num_minifat, difat_first, n_difat)
    header += struct.pack('<109I', *header_difat)
    header = header.ljust(ss, b'\x00')
    body = b''.join(sectors) + struct.pack('<%dI' % len(fat_all), *fat_all) + difat_bytes
    info['fat_offsets'] = [ss * (n + 1) for n in fat_numbers]
    info['epf'] = epf
    return header + body, info


def patch_fat(buf, info, index, value):
    epf = info['epf']
    struct.pack_into('<I', buf, info['fat_offsets'][index // epf] + 4 * (index % epf), value)


def patch_minifat(buf, info, index, value):
    struct.pack_into('<I', buf, info['minifat_offset'] + 4 * index, value)


# ---- VBA project pieces --------------------------------------------------------

def _rec(record_id, body):
    return struct.pack('<HI', record_id, len(body)) + body


def build_dir(modules, code_page=1252):
    """modules: list of (name, offset, is_document)."""
    out = _rec(0x0001, struct.pack('<I', 1))
    out += _rec(0x004A, struct.pack('<I', 2))
    out += _rec(0x0002, struct.pack('<I', 0x409))
    out += _rec(0x0014, struct.pack('<I', 0x409))
    out += _rec(0x0003, struct.pack('<H', code_page))
    out += _rec(0x0004, b'VBAProject')
    out += _rec(0x0005, b'') + _rec(0x0040, b'')
    out += _rec(0x0006, b'') + _rec(0x003D, b'')
    out += _rec(0x0007, struct.pack('<I', 0))
    out += _rec(0x0008, struct.pack('<I', 2))
    out += struct.pack('<HIIH', 0x0009, 4, 1, 0)
    out += _rec(0x000C, b'') + _rec(0x003C, b'')
    libid = b'*\\G{00020430-0000-0000-C000-000000000046}#2.0#0#stdole2.tlb#OLE Automation'
    out += _rec(0x0016, b'stdole') + _rec(0x003E, 'stdole'.encode('utf-16-le'))
    twiddled = struct.pack('<I', len(libid)) + libid + struct.pack('<IH', 0, 0)
    out += _rec(0x002F, twiddled)
    extended = struct.pack('<I', len(libid)) + libid + struct.pack('<IH', 0, 0) + b'\x00' * 16 + struct.pack('<I', 7)
    out += _rec(0x0030, extended)
    out += _rec(0x000D, struct.pack('<I', 3) + b'*\\G' + struct.pack('<IH', 0, 0))
    out += _rec(0x000F, struct.pack('<H', len(modules)))
    out += _rec(0x0013, struct.pack('<H', 0xFFFF))
    for name, offset, is_document in modules:
        raw = name.encode('ascii')
        wide = name.encode('utf-16-le')
        out += _rec(0x0019, raw) + _rec(0x0047, wide)
        out += _rec(0x001A, raw) + _rec(0x0032, wide)
        out += _rec(0x001C, b'') + _rec(0x0048, b'')
        out += _rec(0x0031, struct.pack('<I', offset))
        out += _rec(0x001E, struct.pack('<I', 0))
        out += _rec(0x002C, struct.pack('<H', 0xFFFF))
        out += _rec(0x0022 if is_document else 0x0021, b'')
        out += _rec(0x002B, b'')
    out += _rec(0x0010, b'')
    return out


def vba_source(name, body, document=False):
    lines = ['Attribute VB_Name = "%s"' % name]
    if document:
        lines += ['Attribute VB_Base = "1Normal.ThisDocument"', 'Attribute VB_Exposed = True']
    lines += ['Option Explicit', ''] + list(body)
    return ('\r\n'.join(lines) + '\r\n').encode('cp1252')


CACHE = b'PCACHE-NOT-SOURCE-0123456789ABCDEF'     # stands in for the performance cache before the source


def project_streams(prefix, modules, cache=CACHE, offset_delta=0, dir_hook=None, module_hook=None):
    """modules: list of (name, source bytes, is_document). prefix: tuple of storage names."""
    table = [(name, len(cache) + offset_delta, doc) for name, _src, doc in modules]
    dir_stream = ovba_compress(build_dir(table))
    if dir_hook:
        dir_stream = dir_hook(dir_stream)
    out = [(prefix + ('dir',), dir_stream),
           (prefix + ('_VBA_PROJECT',), b'\xcc\x61\xff\xff\x00\x00\x00')]
    for name, src, _doc in modules:
        stream = cache + ovba_compress(src)
        if module_hook:
            stream = module_hook(name, stream)
        out.append((prefix + (name,), stream))
    return out


def word_doc(modules, **kw):
    streams = project_streams(('Macros', 'VBA'), modules, **kw)
    streams.append((('WordDocument',), b'\xec\xa5\xc1\x00' + b'\x00' * 200))
    streams.append((('Macros', 'PROJECT'), b'ID="{00000000-0000-0000-0000-000000000000}"\r\n'))
    return streams


def excel_book(modules, **kw):
    streams = project_streams(('_VBA_PROJECT_CUR', 'VBA'), modules, **kw)
    streams.append((('Workbook',), b'\x09\x08\x10\x00' + b'\x00' * 200))
    return streams


def make_zip(members):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, 'w', zipfile.ZIP_DEFLATED) as archive:
        for name, data in members:
            archive.writestr(name, data)
    return buf.getvalue()


def ooxml(kind, vba_bin):
    main = {'docm': 'word/document.xml', 'xlsm': 'xl/workbook.xml'}[kind]
    folder = main.split('/')[0]
    members = [('[Content_Types].xml', b'<?xml version="1.0"?><Types xmlns="urn:test"/>'),
               (main, b'<?xml version="1.0"?><root/>')]
    if vba_bin is not None:
        members.append((folder + '/vbaProject.bin', vba_bin))
    return make_zip(members)


# ---- the fixture set -----------------------------------------------------------

def _doc_module(body):
    return ('ThisDocument', vba_source('ThisDocument', body, True), True)


def _std_module(name, body):
    return (name, vba_source(name, body), False)


SHELL_BODY = [
    'Private Sub Document_Open()',
    '    Dim sh As Object',
    '    Set sh = %s("%s")' % (CO, SH),
    '    sh.Run "notepad.exe", 1',
    'End Sub',
]


def build_all():
    files = {}
    cfb = lambda streams, **kw: build_cfb(streams, **kw)[0]

    files['auto_shell.doc'] = cfb(word_doc([_doc_module(SHELL_BODY)]))
    files['auto_shell_v4.doc'] = cfb(word_doc([_doc_module(SHELL_BODY)]), sector_shift=12)

    benign = [
        'Sub RunReport()', '    Dim sh As Object',
        '    Set sh = %s("%s")' % (CO, SH), '    sh.Run "notepad.exe", 1', 'End Sub',
    ]
    files['benign_noauto.xls'] = cfb(excel_book([_std_module('Module1', benign)]))

    files['auto_notrace.doc'] = cfb(word_doc([_doc_module([
        'Private Sub Document_Open()', '    MsgBox "hello"', 'End Sub'])]))

    files['comment_auto.doc'] = cfb(word_doc([_std_module('Module1', [
        "' Sub AutoOpen() is only mentioned in a comment",
        'Rem Sub Auto_Open() same here',
        'Sub Helper()', '    Dim sh As Object',
        '    Set sh = %s("%s")' % (CO, SH), 'End Sub'])]))

    files['comment_trace.doc'] = cfb(word_doc([_doc_module([
        'Private Sub Document_Open()',
        '    \' the old code used %s("%s") here' % (CO, SH),
        '    MsgBox "ok"', 'End Sub'])]))

    dl_body = [
        'Private Declare Function %s Lib "urlmon" Alias "%sA" (ByVal a As Long) As Long' % (DL, DL),
        'Private Sub Workbook_Open()', '    Dim h As Object',
        '    Set h = %s("%s")' % (CO, XH), 'End Sub',
    ]
    files['auto_download.xlsm'] = ooxml('xlsm', cfb(excel_book([_doc_module(dl_body)])))

    wmi_body = [
        'Sub AutoOpen()', '    Dim o As Object',
        '    Set o = GetObject("%s")' % WMI,
        '    o.Get("%s")' % W32, 'End Sub',
    ]
    files['auto_wmi.doc'] = cfb(word_doc([_std_module('Module1', wmi_body)]))

    chr_text = 'Hello test text'
    chr_body = ['Sub Auto_Open()', '    Dim s As String',
                '    s = ' + ' & '.join('Chr(%d)' % ord(c) for c in chr_text),
                '    s = %s(s)' % REV, 'End Sub']
    files['obf_chr.xlsm'] = ooxml('xlsm', cfb(excel_book([_std_module('Module1', chr_body)])))

    split = '" & "'.join([SH[:4], SH[4:10], SH[10:]])
    files['obf_split.doc'] = cfb(word_doc([_std_module('Module1', [
        'Sub AutoOpen()', '    Dim x As String', '    x = "%s"' % split,
        '    Set o = %s(x)' % CO, 'End Sub'])]))

    blob = base64.b64encode(bytes((i * 7 + 3) % 256 for i in range(120))).decode('ascii')
    files['obf_b64.doc'] = cfb(word_doc([_std_module('Module1', [
        'Sub AutoOpen()', '    Dim b As String', '    b = "%s"' % blob, 'End Sub'])]))

    pad = ["' padding line %03d to make this module stream larger than the mini stream cutoff" % i
           for i in range(80)]
    files['multi_module.doc'] = cfb(word_doc([
        _doc_module(['Private Sub Document_Open()', '    Module1.Start', 'End Sub']),
        _std_module('Module1', pad + ['Sub Start()', '    Dim t As String',
                                      '    t = "%s -NoProfile"' % PWR, 'End Sub'])]))

    files['plain_vba.doc'] = cfb(word_doc([_std_module('Module1', ['Sub Hello()', '    MsgBox "hi"', 'End Sub'])]))

    # --- broken variants
    files['broken_dir_trunc.doc'] = cfb(word_doc([_doc_module(SHELL_BODY)],
                                                 dir_hook=lambda d: d[:int(len(d) * 0.6)]))
    files['broken_dir_sig.doc'] = cfb(word_doc([_doc_module(SHELL_BODY)],
                                               dir_hook=lambda d: b'\x02' + d[1:]))
    files['broken_mod_offset.doc'] = cfb(word_doc([_doc_module(SHELL_BODY)], offset_delta=3))

    def bad_chunk_sig(_name, stream):
        pos = len(CACHE) + 1
        return stream[:pos + 1] + bytes([stream[pos + 1] & 0x8F]) + stream[pos + 2:]
    files['broken_mod_chunk.doc'] = cfb(word_doc([_doc_module(SHELL_BODY)], module_hook=bad_chunk_sig))

    pad_big = ["' padding line %03d to make this module stream larger than the mini stream cutoff" % i
               for i in range(80)]
    data, info = build_cfb(word_doc([_std_module('Module1', pad_big + ['Sub Hello()', 'End Sub'])]))
    buf = bytearray(data)
    first = info['stream_first']['macros/vba/module1']
    patch_fat(buf, info, first, first)
    files['fat_loop_mod.doc'] = bytes(buf)

    data, info = build_cfb(word_doc([_doc_module(SHELL_BODY)]))
    buf = bytearray(data)
    patch_fat(buf, info, info['dir_first'], info['dir_first'])
    files['fat_loop_dir.doc'] = bytes(buf)

    data, info = build_cfb(word_doc([_doc_module(SHELL_BODY)]))
    buf = bytearray(data)
    first = info['mini_first']['macros/vba/dir']
    patch_minifat(buf, info, first, first)
    files['minifat_loop.doc'] = bytes(buf)

    bomb_chunk = b'\x03\xb0\x02a\xfc\x0f'          # one chunk that expands to 4096 bytes
    bomb = b'\x01' + bomb_chunk * 4300             # about 17.6 MB when expanded
    streams = project_streams(('Macros', 'VBA'), [_doc_module(SHELL_BODY)])
    streams = [(p, (CACHE + bomb) if p[-1] == 'ThisDocument' else d) for p, d in streams]
    files['bomb.doc'] = cfb(streams)

    pad_stream = bytes(7 * 1024 * 1024 + 300 * 1024)
    streams = excel_book([_doc_module(SHELL_BODY)])
    streams.append((('Pad',), pad_stream))
    files['difat.xls'] = cfb(streams)

    files['novba.doc'] = cfb([(('WordDocument',), b'\xec\xa5\xc1\x00' + b'\x00' * 200)])
    files['garbage_header.doc'] = SIGNATURE + b'\xaa' * 504
    files['zip_novba.docx'] = ooxml('docm', None)
    files['zip_badbin.docm'] = ooxml('docm', b'this is not a compound file')
    files['bad_zip.docx'] = b'PK\x03\x04' + b'\x99' * 300
    files['plain.txt'] = b'just some text, no macros here\r\n'
    files['empty.bin'] = b''
    return files


def main(argv):
    if len(argv) != 2:
        print('usage: build_fixtures.py <out dir>')
        return 2
    out_dir = argv[1]
    os.makedirs(out_dir, exist_ok=True)
    files = build_all()
    for name in sorted(files):
        with open(os.path.join(out_dir, name), 'wb') as handle:
            handle.write(files[name])
    print('wrote %d files' % len(files))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
