"""Read-only reader for the MS-CFB compound file format (public specification).

Works on a bytes object held in memory. Nothing is written, nothing is run.
Every chain walk has a loop guard and a length guard, and every loop that can
get long asks the wall clock budget.
"""
import struct

from vba_limits import FormatError, MAX_DIR_ENTRIES

SIGNATURE = b'\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1'

MAXREGSECT = 0xFFFFFFFA
ENDOFCHAIN = 0xFFFFFFFE
FREESECT = 0xFFFFFFFF
NOSTREAM = 0xFFFFFFFF

KIND_STORAGE = 1
KIND_STREAM = 2
KIND_ROOT = 5

_ENTRY_FORMAT = '<64sHBBIII16sI8s8sIQ'
_ENTRY_SIZE = 128


class DirEntry(object):
    __slots__ = ('name', 'kind', 'left', 'right', 'child', 'start', 'size')

    def __init__(self, name, kind, left, right, child, start, size):
        self.name = name
        self.kind = kind
        self.left = left
        self.right = right
        self.child = child
        self.start = start
        self.size = size


class CfbFile(object):
    def __init__(self, data, budget):
        self.data = data
        self.budget = budget
        self.entries = []
        self._minifat = None
        self._ministream = None
        self._parse_header()
        self._load_fat()
        self._load_directory()

    # ---- header, DIFAT, FAT -------------------------------------------------

    def _parse_header(self):
        data = self.data
        if len(data) < 512 or data[:8] != SIGNATURE:
            raise FormatError('not a compound file')
        major, byte_order, sector_shift, mini_shift = struct.unpack_from('<2xHHHH', data, 24)
        if byte_order != 0xFFFE:
            raise FormatError('bad byte order mark')
        if major not in (3, 4) or sector_shift not in (9, 12) or mini_shift != 6:
            raise FormatError('unsupported header values')
        self.major = major
        self.sector_size = 1 << sector_shift
        self.mini_size = 1 << mini_shift
        if len(data) < self.sector_size:
            raise FormatError('file shorter than one sector')
        fields = struct.unpack_from('<9I', data, 40)
        (_dirs, self.num_fat, self.first_dir, _trans, self.cutoff,
         self.first_minifat, self.num_minifat, self.first_difat, self.num_difat) = fields
        if not (0 < self.cutoff <= (1 << 20)):
            raise FormatError('bad mini stream cutoff')
        self.num_sectors = max(0, -(-(len(data) - self.sector_size) // self.sector_size))
        self.header_difat = list(struct.unpack_from('<109I', data, 76))

    def _sector(self, number):
        if number > MAXREGSECT or number >= self.num_sectors:
            raise FormatError('sector number out of range')
        start = (number + 1) * self.sector_size
        raw = self.data[start:start + self.sector_size]
        if len(raw) < self.sector_size:
            raw = raw + b'\x00' * (self.sector_size - len(raw))
        return raw

    def _load_fat(self):
        per = self.sector_size // 4
        fat_sectors = [v for v in self.header_difat if v not in (FREESECT, ENDOFCHAIN)]
        number = self.first_difat
        seen = set()
        while number not in (ENDOFCHAIN, FREESECT) and len(seen) < self.num_difat:
            self.budget.check()
            if number in seen:
                raise FormatError('DIFAT chain loop')
            seen.add(number)
            values = struct.unpack('<%dI' % per, self._sector(number))
            fat_sectors.extend(v for v in values[:per - 1] if v not in (FREESECT, ENDOFCHAIN))
            number = values[per - 1]
        if self.num_fat and len(fat_sectors) > self.num_fat:
            fat_sectors = fat_sectors[:self.num_fat]
        if not fat_sectors:
            raise FormatError('no FAT sector')
        fat = []
        for index, number in enumerate(fat_sectors):
            if index % 256 == 0:
                self.budget.check()
            fat.extend(struct.unpack('<%dI' % per, self._sector(number)))
        self.fat = fat

    # ---- chains and streams -------------------------------------------------

    def _chain(self, start, table, max_len):
        """Sector numbers of a chain. Stops after max_len; loops and bad links raise."""
        out = []
        seen = set()
        number = start
        while number != ENDOFCHAIN and len(out) < max_len:
            if len(out) % 512 == 0:
                self.budget.check()
            if number > MAXREGSECT or number >= len(table):
                raise FormatError('chain link out of range')
            if number in seen:
                raise FormatError('chain loop')
            seen.add(number)
            out.append(number)
            number = table[number]
        return out

    def _read_regular(self, start, size):
        if size == 0:
            return b''
        need = -(-size // self.sector_size)
        chain = self._chain(start, self.fat, need)
        if len(chain) < need:
            raise FormatError('stream chain shorter than its size')
        parts = []
        for index, number in enumerate(chain):
            if index % 512 == 0:
                self.budget.check()
            parts.append(self._sector(number))
        return b''.join(parts)[:size]

    def _load_minifat(self):
        if self._minifat is None:
            if self.first_minifat == ENDOFCHAIN or self.num_minifat == 0:
                self._minifat = []
            else:
                raw = self._read_regular(self.first_minifat, self.num_minifat * self.sector_size)
                self._minifat = list(struct.unpack('<%dI' % (len(raw) // 4), raw[:len(raw) // 4 * 4]))
        return self._minifat

    def _read_mini(self, start, size):
        if size == 0:
            return b''
        if self._ministream is None:
            root = self.entries[0]
            self._ministream = self._read_regular(root.start, self._entry_size(root))
        need = -(-size // self.mini_size)
        chain = self._chain(start, self._load_minifat(), need)
        if len(chain) < need:
            raise FormatError('mini stream chain shorter than its size')
        parts = []
        for number in chain:
            offset = number * self.mini_size
            piece = self._ministream[offset:offset + self.mini_size]
            if len(piece) < self.mini_size:
                raise FormatError('mini sector beyond the mini stream')
            parts.append(piece)
        return b''.join(parts)[:size]

    def _entry_size(self, entry):
        if self.major == 3:
            return entry.size & 0xFFFFFFFF
        return entry.size

    def read_stream(self, entry):
        if entry.kind != KIND_STREAM:
            raise FormatError('not a stream')
        size = self._entry_size(entry)
        if size >= self.cutoff:
            return self._read_regular(entry.start, size)
        return self._read_mini(entry.start, size)

    # ---- directory ----------------------------------------------------------

    def _load_directory(self):
        chain = self._chain(self.first_dir, self.fat, self.num_sectors + 1)
        if not chain:
            raise FormatError('no directory sector')
        raw = b''.join(self._sector(n) for n in chain)
        count = len(raw) // _ENTRY_SIZE
        if count > MAX_DIR_ENTRIES:
            raise FormatError('too many directory entries')
        entries = []
        for index in range(count):
            fields = struct.unpack_from(_ENTRY_FORMAT, raw, index * _ENTRY_SIZE)
            name_raw, name_len, kind, _color, left, right, child = fields[:7]
            start, size = fields[11], fields[12]
            name = ''
            if 2 <= name_len <= 64 and name_len % 2 == 0:
                name = name_raw[:name_len - 2].decode('utf-16-le', 'replace')
            entries.append(DirEntry(name, kind, left, right, child, start, size))
        if not entries or entries[0].kind != KIND_ROOT:
            raise FormatError('first directory entry is not the root')
        self.entries = entries

    def children(self, index):
        """Entry numbers of the direct children of a storage (walks the sibling tree)."""
        first = self.entries[index].child
        out = []
        if first == NOSTREAM:
            return out
        stack = [first]
        seen = set()
        while stack:
            number = stack.pop()
            if number == NOSTREAM:
                continue
            if number >= len(self.entries) or number in seen:
                raise FormatError('directory tree loop or bad link')
            if len(seen) % 256 == 0:
                self.budget.check()
            seen.add(number)
            out.append(number)
            entry = self.entries[number]
            stack.append(entry.right)
            stack.append(entry.left)
        return out

    def stream_map(self, index):
        """Lower case name -> entry number for the stream children of a storage."""
        result = {}
        for number in self.children(index):
            entry = self.entries[number]
            if entry.kind == KIND_STREAM:
                result.setdefault(entry.name.lower(), number)
        return result

    def find_storages(self, name):
        """Maps of stream children for every storage called `name`.

        Walks the sibling trees from the root. When the trees are unusable the
        flat entry list is used instead, so a damaged tree does not hide the
        project; in that case every stream of the file is offered as a child.
        """
        wanted = name.lower()
        found = []
        try:
            queue = [0]
            seen = set([0])
            while queue:
                current = queue.pop(0)
                for number in self.children(current):
                    entry = self.entries[number]
                    if entry.kind != KIND_STORAGE or number in seen:
                        continue
                    seen.add(number)
                    queue.append(number)
                    if entry.name.lower() == wanted:
                        found.append(self.stream_map(number))
            if found:
                return found
        except FormatError:
            found = []
        has_storage = any(e.kind == KIND_STORAGE and e.name.lower() == wanted for e in self.entries)
        if has_storage:
            flat = {}
            for number, entry in enumerate(self.entries):
                if entry.kind == KIND_STREAM:
                    flat.setdefault(entry.name.lower(), number)
            found.append(flat)
        return found
