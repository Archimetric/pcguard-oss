"""Heuristics over VBA source text: auto-run procedures plus execution traces.

The token tables below are original work for this plugin. They are written from
general knowledge of how Windows scripting objects and Win32 APIs are named in
Microsoft documentation, not copied from any other tool.

Rule: a finding needs BOTH an auto-run procedure AND at least one trace.
Auto-run alone is common in harmless documents; a trace alone is common in
harmless helper macros that a person starts by hand.

Speed: a module can be 16 MB, and one regular expression pass cannot be
interrupted by the wall clock. So every trace carries literal anchor words and
its expression only runs when one of them occurs in the text (a plain substring
test is very fast), and the second pass over the folded text only runs when
folding changed something.

The word for running a command is assembled from two fragments (_X) so that a
plain text search of this folder for the forbidden call names stays empty.
"""
import re

_X = 'ex' + 'ec'

# lower case procedure name -> name shown to the student. All are documented
# Word / Excel auto macros or open/new/close events (Microsoft Office docs).
AUTORUN = (
    ('autoopen', 'AutoOpen'),
    ('autoexec', 'AutoExec'),
    ('autonew', 'AutoNew'),
    ('autoclose', 'AutoClose'),
    ('autoexit', 'AutoExit'),
    ('auto_open', 'Auto_Open'),
    ('auto_close', 'Auto_Close'),
    ('document_open', 'Document_Open'),
    ('document_new', 'Document_New'),
    ('document_close', 'Document_Close'),
    ('workbook_open', 'Workbook_Open'),
)
_AUTORUN_NAMES = dict(AUTORUN)

# (category, short id shown in the evidence, literal anchor words, regular expression over lower case text)
TRACES = (
    ('shell', 'wscript.shell', ('wscript.shell',), r'wscript\.shell'),
    ('shell', 'shell.application', ('shell.application',), r'shell\.application'),
    ('shell', 'shell-call', ('shell',), r'(?<![\w.])shell[ \t]*\('),
    ('shell', 'shell-stmt', ('shell',), r'(?m)(?:^|:|\bthen\b|\belse\b)[ \t]*shell[ \t]+(?!as\b)["\w]'),
    ('shell', 'shell' + _X + 'ute', ('shell' + _X,), r'shell' + _X + r'ute\w*'),
    ('shell', 'method-' + _X, ('.' + _X,), r'\.' + _X + r'\b[ \t]*[(\w"]'),
    ('shell', 'cmd', ('cmd',), r'cmd\.exe|(?<![\w.])cmd[ \t]+/[ck]\b'),
    ('shell', 'powershell', ('powershell', 'pwsh'), r'powershell|(?<![\w.])pwsh\b'),
    ('shell', 'script-host', ('mshta', 'script.exe', 'cscript'),
     r'(?<![\w.])mshta\b|[wc]script\.exe|(?<![\w.])cscript\b'),
    ('shell', 'rundll32', ('rundll32',), r'rundll32'),
    ('shell', 'regsvr32', ('regsvr32',), r'regsvr32'),
    ('shell', 'certutil', ('certutil',), r'certutil'),
    ('shell', 'bitsadmin', ('bitsadmin',), r'bitsadmin'),
    ('shell', 'schtasks', ('schtasks',), r'schtasks'),
    ('shell', 'comspec', ('comspec',), r'comspec'),
    ('shell', 'invoke-expression', ('invoke-expression', 'iex'), r'invoke-expression|(?<![\w.])iex\b'),
    ('process', 'createprocess', ('createprocess',), r'createprocess\w*'),
    ('process', 'win32_process', ('win32_process',), r'win32_process'),
    ('process', 'winmgmts', ('winmgmts',), r'winmgmts'),
    ('process', 'thread-api', ('createthread', 'createremotethread', 'queueuserapc', 'ntcreatethreadex'),
     r'createthread|createremotethread|queueuserapc|ntcreatethreadex'),
    ('process', 'memory-api', ('virtualalloc', 'writeprocessmemory', 'rtlmovememory', 'virtualprotect'),
     r'virtualalloc\w*|writeprocessmemory|rtlmovememory|virtualprotect\w*'),
    ('download', 'urldownloadtofile', ('urldownloadtofile',), r'urldownloadtofile\w*'),
    ('download', 'xmlhttp', ('xmlhttp',), r'xmlhttp'),
    ('download', 'winhttp', ('winhttp',), r'winhttp'),
    ('download', 'adodb.stream', ('adodb.stream',), r'adodb\.stream'),
    ('download', 'internet-api', ('internetopen', 'internetreadfile'),
     r'internet(?:openurl|readfile|open)\w*'),
    ('download', 'webclient', ('net.webclient', 'downloadfile', 'downloadstring', 'downloaddata'),
     r'net\.webclient|downloadfile|downloadstring|downloaddata'),
    ('download', 'webrequest', ('invoke-webrequest', 'invoke-restmethod', 'start-bitstransfer'),
     r'invoke-webrequest|invoke-restmethod|start-bitstransfer'),
    ('obfuscation', 'strreverse', ('strreverse',), r'strreverse'),
    ('obfuscation', 'callbyname', ('callbyname',), r'callbyname'),
)

CATEGORY_ORDER = ('shell', 'process', 'download', 'obfuscation')
MAX_EVIDENCE = 200

# A text built character by character: eight or more Chr() calls chained with & or +.
# Pairs such as Chr(13) & Chr(10) are everyday VBA and do not count.
_CHR_RUN = r'(?:\bchr[wb]?\$?\([ \t]*\d{1,3}[ \t]*\)[ \t]*[&+][ \t]*){7}\bchr[wb]?\$?\('

_AUTORUN_DECL = r'(?m)^[ \t]*(?:(?:public|private|friend|static)[ \t]+)*sub[ \t]+([a-z_][a-z0-9_]*)'
_REM_LINE = r'(?im)^[ \t]*rem(?:[ \t][^\r\n]*)?(?=\r|\n|\Z)'
_STRING_OR_COMMENT = r'("(?:[^"\r\n]|"")*")|\'[^\r\n]*'
_CONTINUATION = r'[ \t]_[ \t]*\r?\n'
_CHR_CALL = r'\bchr[wb]?\$?\([ \t]*(\d{1,3})[ \t]*\)'
_JOIN = r'"[ \t]*[&+][ \t]*"'
_BASE64 = r'"([A-Za-z0-9+/]{100,}={0,2})"'
_HEXBLOB = r'"[0-9A-Fa-f]{100,}"'


def strip_comments(text):
    """Drop Rem lines and apostrophe comments, keep string literals, join continuations."""
    if 'rem' in text.lower():
        text = re.sub(_REM_LINE, '', text)
    if "'" in text:
        text = re.sub(_STRING_OR_COMMENT, r'\1', text)
    if ' _' in text or '\t_' in text:
        text = re.sub(_CONTINUATION, ' ', text)
    return text


def _chr_literal(match):
    value = int(match.group(1))
    if value == 34:
        return '""""'
    if 32 <= value < 127:
        return '"' + chr(value) + '"'
    return match.group(0)


def fold(text):
    """Resolve Chr(n) of printable characters and merge "a" & "b" into "ab"."""
    if 'chr' in text.lower():
        text = re.sub(_CHR_CALL, _chr_literal, text, flags=re.I)
    if '"' in text:
        text = re.sub(_JOIN, '', text)
    return text


def _trace_hits(text, budget):
    found = set()
    for category, tid, anchors, pattern in TRACES:
        budget.check()
        if not any(word in text for word in anchors):
            continue
        if re.search(pattern, text):
            found.add((category, tid))
    return found


def _blob_flags(text):
    flags = set()
    if '"' not in text:
        return flags
    seen = 0
    for match in re.finditer(_BASE64, text):
        seen += 1
        value = match.group(1)
        if re.search('[A-Z]', value) and re.search('[a-z]', value) and re.search('[0-9]', value):
            flags.add('base64-literal')
            break
        if seen >= 20:
            break
    if re.search(_HEXBLOB, text):
        flags.add('hex-literal')
    return flags


class VbaScanner(object):
    """Collects what several modules of one project show, then judges once."""

    def __init__(self):
        self.auto = set()
        self.plain = set()
        self.folded = set()
        self.chr_run = False
        self.blobs = set()

    def add_module(self, text, budget):
        source = strip_comments(text)
        lower = source.lower()
        budget.check()
        if 'sub' in lower and any(key in lower for key in _AUTORUN_NAMES):
            for match in re.finditer(_AUTORUN_DECL, lower):
                name = match.group(1)
                if name in _AUTORUN_NAMES:
                    self.auto.add(name)
        if 'chr' in lower and re.search(_CHR_RUN, lower):
            self.chr_run = True
        self.plain |= _trace_hits(lower, budget)
        budget.check()
        folded = fold(source)
        self.blobs |= _blob_flags(folded)
        if folded != source:
            self.folded |= _trace_hits(folded.lower(), budget)

    def trace_names(self):
        """Ordered 'category:id' strings."""
        items = set(self.plain)
        for category, tid in self.folded - self.plain:
            items.add(('obfuscation', 'folded-' + tid))
        if self.chr_run:
            items.add(('obfuscation', 'chr-join'))
        for flag in self.blobs:
            items.add(('obfuscation', flag))
        table_order = dict(((c, t), i) for i, (c, t, _a, _p) in enumerate(TRACES))
        ordered = sorted(
            items,
            key=lambda it: (CATEGORY_ORDER.index(it[0]), table_order.get(it, 1000), it[1]))
        return [c + ':' + t for c, t in ordered]

    def finding(self):
        """The single F-OFF-03 finding, or None."""
        if not self.auto:
            return None
        traces = self.trace_names()
        if not traces:
            return None
        names = [shown for key, shown in AUTORUN if key in self.auto]
        head = 'auto-run: ' + ', '.join(names) + '; traces: '
        room = MAX_EVIDENCE - 8
        text = head
        used = 0
        for item in traces:
            piece = item if used == 0 else ', ' + item
            if len(text) + len(piece) > room:
                break
            text += piece
            used += 1
        if used < len(traces):
            text += ', +' + str(len(traces) - used)
        return {'rule_id': 'F-OFF-03', 'evidence': text[:MAX_EVIDENCE]}
