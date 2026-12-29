"""Build harmless Linux programs in code. All they can do is to end at once.

They are real programs: on 64-bit x86, Linux starts them, and the exit code is 0.
"""

import struct
from typing import NamedTuple

QUIT = bytes.fromhex("31ff b83c000000 0f05")  # the machine code for exit(0) on 64-bit x86
RIGHTS = {"r": 4, "w": 2, "x": 1, "-": 0}
LOADER = "/lib64/ld-linux-x86-64.so.2"
PAGE = 0x1000


class Form(NamedTuple):
    """How a table looks with 32 or 64 bits, and with this order of the bytes."""

    bits: int
    order: str

    def pack(self, wide, narrow, *values):
        return struct.pack(self.order + (wide if self.bits == 64 else narrow), *values)

    def segment(self, kind, flags, offset, address, size, memory):
        if self.bits == 64:
            values = kind, flags, offset, address, address, size, memory, PAGE
        else:
            values = kind, offset, address, address, size, memory, flags, PAGE
        return self.pack("IIQQQQQQ", "IIIIIIII", *values)

    def section(self, name, kind, offset, size, link=0):
        row = {2: self.symbol(0, 0), 6: self.words(0, 0), 11: self.symbol(0, 0)}.get(kind, b"")
        values = name, kind, 0, 0, offset, size, link, 1 if row else 0, 1 if kind else 0, len(row)
        return self.pack("IIQQQQIIQQ", "IIIIIIIIII", *values)

    def symbol(self, name, place, value=0, info=0x12):  # 0x12 is a function for everybody
        if self.bits == 64:
            return struct.pack(self.order + "IBBHQQ", name, info, 0, place, value, 0)
        return struct.pack(self.order + "IIIBBH", name, value, 0, info, 0, place)

    def words(self, *values):
        return struct.pack(f"{self.order}{len(values)}{'Q' if self.bits == 64 else 'I'}", *values)


def elf(code=QUIT, **options):
    """A Linux program with one segment for code, or with the segments in the options."""
    return linux_program([("r-x", code)], **options)


def static_elf(code=QUIT, **options):
    """The same without a loader and libraries."""
    options = {"loader": "", "libraries": (), "relro": False, "kind": 2} | options
    return elf(code, **options)


def linux_program(
    segments,
    *,
    bits=64,
    order="<",
    machine=62,
    kind=3,  # 2 is a program with a fixed address. 3 can be at any address, like a library
    loader=LOADER,
    libraries=("libc.so.6",),
    imports=(),
    exports=(),
    entries=((21, 0), (30, 8), (0x6FFFFFFB, 0x0800_0001)),  # it is a program, and full RELRO
    named_entries=(),  # the same, but the value is a name
    hash_table="gnu",
    relocations="normal",
    stack="rw-",
    relro=True,
    entry=None,  # the default is the first segment of the list
    more_segments=(),
    shown=None,  # libraries and imports that only the sections show
    sections=True,
    symbols=0,
):
    """Each segment is (rights, content), or with a third value, its size in the memory.

    There is always one more segment in front of them. It has the headers and the tables for the
    loader. So the first one of the list is at 0x1000 in the memory, if the tables are not large.
    In a program with a fixed address, everything is 0x400000 higher.
    """
    form = Form(bits, order)
    base = 0x40_0000 if kind == 2 else 0
    dynamic = bool(libraries or imports or exports)
    count = 2 + len(segments) + len(more_segments)
    count += bool(loader) + dynamic + bool(stack) + relro
    header_size, row = (64, 56) if bits == 64 else (52, 32)
    tables = Tables(form, base, header_size + row * count)

    def part(kind, flags, offset, size):
        return form.segment(kind, flags, offset, base + offset, size, size)

    headers = [part(6, 4, header_size, row * count)]  # it tells the loader where the program is
    if loader:
        headers.append(part(3, 4, tables.add(loader.encode("latin-1") + b"\0"), len(loader) + 1))
    places = {}
    if dynamic:
        wanted = [(1, name) for name in libraries] + list(named_entries)
        places = tables.add_all(
            wanted, imports, exports, list(entries), hash_table, relocations, machine
        )
        start, size = places["dynamic"]
        headers.append(part(2, 6, start, size))
        if relro:
            headers.append(part(0x6474E552, 4, start, size))
    if stack:
        flags = sum(RIGHTS[right] for right in stack)
        headers.append(form.segment(0x6474E551, flags, 0, 0, 0, 0))

    data = tables.data
    headers.append(part(1, 6 if dynamic else 4, 0, len(data)))
    offset = _round(len(data))
    address = base + offset
    entry = address if entry is None else entry
    for rights, content, *memory in segments:
        flags = sum(RIGHTS[right] for right in rights)
        memory = memory[0] if memory else len(content)
        headers.append(form.segment(1, flags, offset, address, len(content), memory))
        data = data.ljust(offset, b"\0") + content
        offset = _round(len(data))
        address += max(PAGE, _round(memory))
    headers += [form.segment(*values) for values in more_segments]

    if shown:  # they are behind the program, so Linux does not even load them
        false = Tables(form, 0, _round(len(data)))
        libraries, imports = shown
        places = false.add_all([(1, n) for n in libraries], imports, (), [], "", "", machine)
        data = data.ljust(_round(len(data)), b"\0") + false.data[_round(len(data)) :]
    sections_at, count_of_sections, data = _add_sections(form, data, places, symbols)
    if not sections:
        sections_at = count_of_sections = 0

    header = b"\x7fELF" + bytes([bits // 32, 1 if order == "<" else 2, 1]) + bytes(9)
    header += form.pack("HHIQQQI", "HHIIIII", kind, machine, 1, entry, header_size, sections_at, 0)
    size = 64 if bits == 64 else 40
    header += struct.pack(
        order + "HHHHHH",
        *(header_size, row, count, size, count_of_sections, max(0, count_of_sections - 1)),
    )
    start = header + b"".join(headers)
    return start + data[len(start) :]


class Tables:
    """The tables for the loader. add() returns the place in the file."""

    def __init__(self, form, base, start):
        self.form = form
        self.base = base  # the address of the first byte of the file
        self.data = bytes(start)

    def add(self, content):
        self.data += bytes(-len(self.data) % 8)
        place = len(self.data)
        self.data += content
        return place

    def address(self, content):
        return self.base + self.add(content)

    def add_all(self, wanted, imports, exports, entries, hash_table, relocations, machine):
        form = self.form
        names = b"\0"
        starts = {}
        for name in [name for _, name in wanted] + [*imports, *exports]:
            if name not in starts:
                starts[name] = len(names)
                names += name.encode("latin-1") + b"\0"
        table = form.symbol(0, 0, info=0)
        table += b"".join(form.symbol(starts[name], 0) for name in imports)
        table += b"".join(form.symbol(starts[name], 1, self.base + PAGE) for name in exports)
        count = 1 + len(imports) + len(exports)
        places = {
            "names": (self.add(names), len(names)),
            "symbols": (self.add(table), len(table)),
        }
        entries = [(number, starts[name]) for number, name in wanted] + entries
        entries += [(5, self.base + places["names"][0]), (6, self.base + places["symbols"][0])]
        entries += [(10, len(names)), (11, len(form.symbol(0, 0)))]
        if machine == 8:  # only MIPS says how many symbols there are
            entries.append((0x70000011, count))
        if hash_table == "gnu":
            entries.append((0x6FFFFEF5, self.address(_gnu_hash(form, len(imports), exports))))
        if hash_table == "old":
            table = struct.pack(form.order + "II", 1, count) + bytes(4 + 4 * count)
            entries.append((4, self.address(table)))
        if imports and relocations:
            entries += self._add_relocations(len(imports), relocations)
        content = b"".join(form.words(*entry) for entry in [*entries, (0, 0)])
        places["dynamic"] = (self.add(content), len(content))
        return places

    def _add_relocations(self, count, kind):
        """For each function, the loader writes the address into an empty place."""
        form, wide = self.form, self.form.bits == 64
        empty = self.address(form.words(*[0] * count))
        size = form.bits // 8
        rows = b""
        for number in range(count):
            info = (number + 1) << (32 if wide else 8) | (7 if kind == "plt" else 6)
            rows += form.words(empty + size * number, info, *([0] if wide else []))
        start = self.address(rows)
        if kind == "plt":
            return [(23, start), (2, len(rows)), (20, 7 if wide else 17)]
        return [(7, start), (8, len(rows)), (9, 24)] if wide else [(17, start), (18, len(rows))]


def kernel_module(imports=(), exports=(), *, link=1, bits=64):
    """An object file has no segments. Linux finds everything with the sections."""
    form = Form(bits, "<")
    names, table = b"\0", form.symbol(0, 0, info=0)
    for name, place in [*((n, 0) for n in imports), *((n, 1) for n in exports)]:
        table += form.symbol(len(names), place)
        names += name.encode() + b"\0"
    start = 64 if bits == 64 else 52
    rows = form.section(0, 0, 0, 0) + form.section(0, 3, start, len(names))
    rows += form.section(0, 2, start + len(names), len(table), link)
    header = b"\x7fELF" + bytes([bits // 32, 1, 1]) + bytes(9)
    sections_at = start + len(names) + len(table)
    header += form.pack("HHIQQQI", "HHIIIII", 1, 62 if bits == 64 else 3, 1, 0, 0, sections_at, 0)
    header += struct.pack("<HHHHHH", start, 0, 0, 64 if bits == 64 else 40, 3, 0)
    return header + names + table + rows


def _add_sections(form, data, places, symbols):
    titles = b"\0.dynstr\0.dynsym\0.dynamic\0.symtab\0.shstrtab\0"
    rows = [(b"", 0, 0, 0, 0)]
    if places:
        rows += [
            (b".dynstr", 3, *places["names"], 0),
            (b".dynsym", 11, *places["symbols"], 1),
            (b".dynamic", 6, *places["dynamic"], 1),
        ]
    if symbols:
        table = form.symbol(0, 0) * symbols
        rows.append((b".symtab", 2, len(data), len(table), 1))
        data += table
    rows.append((b".shstrtab", 3, len(data), len(titles), 0))
    data += titles
    table = b"".join(
        form.section(titles.index(name), kind, offset, size, link)
        for name, kind, offset, size, link in rows
    )
    data += bytes(-len(data) % 8)
    return len(data), len(rows), data + table


def _gnu_hash(form, imports, exports):
    """One chain for all functions, and a filter that says yes to everything."""
    first = 1 + imports
    table = struct.pack(form.order + "IIII", 1, first, 1, 0) + form.words(2**form.bits - 1)
    table += struct.pack(form.order + "I", first if exports else 0)
    for number, name in enumerate(exports, 1):
        value = 5381
        for letter in name.encode("latin-1"):
            value = (value * 33 + letter) % 2**32
        # The lowest bit is the mark for the end.
        table += struct.pack(form.order + "I", value & ~1 | (number == len(exports)))
    return table


def _round(size):
    return -(-size // PAGE) * PAGE


def row_of(program, kind, number=0):
    """Return where the row of a segment is in the file. This is only for 64 bits."""
    start, count = struct.unpack_from("<Q", program, 32)[0], program[56]
    rows = range(start, start + 56 * count, 56)
    return [row for row in rows if struct.unpack_from("<I", program, row)[0] == kind][number]


def changed(program, place, form, *values):
    """Return a copy with other numbers at this place."""
    copy = bytearray(program)
    struct.pack_into("<" + form, copy, place, *values)
    return bytes(copy)
