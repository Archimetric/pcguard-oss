"""VBA macro deep analysis (FC-11) - standalone, standard library only.

Call:   python -I -S vba_scan.py <target path>
Output: exactly one JSON line on stdout, exit code 0 whenever that line was written.

    {"schema_version":"1","module":"vba_scan","vba_found":true|false,
     "findings":[{"rule_id":"F-OFF-03","evidence":"..."}],
     "not_checked":["<code>", ...],"error":null|"<code>"}

The target is only read. Nothing is extracted to disk, started or sent anywhere.
"""
import sys
sys.dont_write_bytecode = True    # must come before any local import: no cache files in the plugin folder

import codecs
import json
import os
import zipfile
import zlib

# `python -I` leaves the script folder off sys.path, so add it explicitly (at the end:
# the standard library keeps priority and the local module names are all distinct).
_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.append(_HERE)

import cfb_reader
import ovba_codec
import vba_limits
import vba_rules

DEADLINE_ENV = 'PCGUARD_VBA_DEADLINE_SEC'   # test hook: can only shorten the wall clock


class Run(object):
    """State of one scan."""

    def __init__(self, budget):
        self.budget = budget
        self.scanner = vba_rules.VbaScanner()
        self.vba_found = False
        self.not_checked = []
        self.total_text = 0

    def note(self, code):
        if code not in self.not_checked:
            self.not_checked.append(code)


def _deadline_seconds():
    seconds = vba_limits.WALL_CLOCK_SEC
    raw = os.environ.get(DEADLINE_ENV)
    if raw:
        try:
            value = float(raw)
            if 0.0 <= value < seconds:
                seconds = value
        except ValueError:
            pass
    return seconds


def _codec_for(code_page):
    name = 'utf-8' if code_page == 65001 else 'cp%d' % code_page
    try:
        codecs.lookup(name)
        return name
    except LookupError:
        return 'cp1252'


def _module_stream_name(module, codec):
    if module['stream_unicode']:
        try:
            return module['stream_unicode'].decode('utf-16-le').rstrip('\x00')
        except UnicodeDecodeError:
            pass
    return module['stream'].decode(codec, 'replace').rstrip('\x00')


def _scan_storage(run, cfb, streams):
    budget = run.budget
    dir_entry = streams.get('dir')
    if dir_entry is None:
        run.note('vba_parse_error')
        return
    try:
        raw = cfb.read_stream(cfb.entries[dir_entry])
    except vba_limits.FormatError:
        run.note('vba_parse_error')
        return
    try:
        dir_bytes = ovba_codec.decompress(raw, budget, vba_limits.MAX_DECOMPRESSED)
    except vba_limits.FormatError as err:
        dir_bytes = err.partial
        run.note('vba_parse_error')
    except vba_limits.LimitError:
        run.note('vba_too_large')
        return
    code_page, modules, complete = ovba_codec.parse_dir(dir_bytes)
    if not complete:
        run.note('vba_parse_error')
    if len(modules) > vba_limits.MAX_MODULES:
        run.note('vba_too_large')
        modules = modules[:vba_limits.MAX_MODULES]
    codec = _codec_for(code_page)
    for module in modules:
        budget.check()
        entry = streams.get(_module_stream_name(module, codec).lower())
        if entry is None or module['offset'] is None:
            run.note('module_decompress_error')
            continue
        try:
            stream = cfb.read_stream(cfb.entries[entry])
            text = ovba_codec.decompress(stream, budget, vba_limits.MAX_DECOMPRESSED, module['offset'])
        except vba_limits.FormatError as err:
            run.note('module_decompress_error')
            text = err.partial
        except vba_limits.LimitError:
            run.note('vba_too_large')
            continue
        run.total_text += len(text)
        if run.total_text > vba_limits.MAX_TOTAL_TEXT:
            run.note('vba_too_large')
            break
        if text:
            run.scanner.add_module(text.decode(codec, 'replace').replace('\x00', ''), budget)


def _scan_cfb(run, data, known_vba):
    try:
        cfb = cfb_reader.CfbFile(data, run.budget)
        storages = cfb.find_storages('VBA')
    except vba_limits.FormatError:
        run.note('vba_parse_error')
        return
    # An empty VBA storage (templates of some Office programs carry one) is not a project.
    storages = [s for s in storages if 'dir' in s or '_vba_project' in s]
    if not storages:
        if known_vba:
            run.note('vba_parse_error')
        return
    run.vba_found = True
    for streams in storages[:vba_limits.MAX_VBA_PROJECTS]:
        _scan_storage(run, cfb, streams)


def _scan_zip(run, path):
    try:
        archive = zipfile.ZipFile(path, 'r')
    except (zipfile.BadZipFile, OSError, ValueError, NotImplementedError, EOFError):
        run.note('not_a_container')
        return
    with archive:
        infos = archive.infolist()
        if len(infos) > vba_limits.MAX_ZIP_ENTRIES:
            run.note('vba_too_large')
            return
        projects = [i for i in infos if i.filename.replace('\\', '/').lower().endswith('vbaproject.bin')]
        for info in projects[:vba_limits.MAX_VBA_PROJECTS]:
            run.budget.check()
            run.vba_found = True
            if info.file_size > vba_limits.MAX_INPUT_BYTES:
                run.note('vba_too_large')
                continue
            try:
                with archive.open(info) as member:
                    data = member.read(vba_limits.MAX_INPUT_BYTES + 1)
            except (RuntimeError, zipfile.BadZipFile, OSError, EOFError, NotImplementedError,
                    ValueError, zlib.error):
                run.note('vba_parse_error')
                continue
            if len(data) > vba_limits.MAX_INPUT_BYTES:
                run.note('vba_too_large')
                continue
            if data[:8] != cfb_reader.SIGNATURE:
                run.note('vba_parse_error')
                continue
            _scan_cfb(run, data, True)


def _dispatch(run, path):
    """Returns an error code or None."""
    try:
        size = os.path.getsize(path)
        with open(path, 'rb') as handle:
            head = handle.read(8)
            if head == cfb_reader.SIGNATURE:
                if size > vba_limits.MAX_INPUT_BYTES:
                    run.note('vba_too_large')
                    return None
                data = head + handle.read(vba_limits.MAX_INPUT_BYTES)
            else:
                data = None
    except OSError:
        run.note('vba_read_error')
        return 'read_error'
    if data is not None:
        _scan_cfb(run, data, False)
    elif head[:2] == b'PK':
        if size > vba_limits.MAX_ZIP_FILE_BYTES:
            run.note('vba_too_large')
        else:
            _scan_zip(run, path)
    return None


def scan(path):
    run = Run(vba_limits.Budget(_deadline_seconds()))
    error = None
    try:
        error = _dispatch(run, path)
    except vba_limits.ScanTimeout:
        run.note('vba_timeout')
    except vba_limits.LimitError:
        run.note('vba_too_large')
    finding = run.scanner.finding()
    return {
        'schema_version': '1',
        'module': 'vba_scan',
        'vba_found': run.vba_found,
        'findings': [finding] if finding else [],
        'not_checked': run.not_checked,
        'error': error,
    }


def _failure(code, not_checked):
    return {
        'schema_version': '1',
        'module': 'vba_scan',
        'vba_found': False,
        'findings': [],
        'not_checked': not_checked,
        'error': code,
    }


def main(argv):
    try:
        if len(argv) != 2:
            result = _failure('usage', ['vba_read_error'])
        else:
            result = scan(argv[1])
    except BaseException:
        result = _failure('internal_error', ['vba_parse_error'])
    try:
        print(json.dumps(result, ensure_ascii=True, separators=(',', ':')))
    except BaseException:
        pass
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
