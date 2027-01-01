"""Find every table a reader of a Markdown page sees, wherever it stands (used by tools/claims.py).

    tables(text) -> (Table(line, section, header, rows, html), ...), in page order

Found: pipe tables with or without outer pipes, indented, in quotes, lists and footnotes (nested too), and HTML
tables (nested ones each on their own). A pipe written `\\|` does not split a cell. Not found, because the reader
does not see a table: anything in a fenced or indented code block, in a code span or in an HTML comment, and a pipe
table inside `<pre>`.

The scan follows the block rules of CommonMark and GitHub's table extension, because that is what decides whether
an indented line is code, a list's content or a table. Where renderers disagree or GitHub shows the raw pipes (a
delimiter row whose cell count differs from the header or that holds a no-break space, a table outside its quote or
list item, a pipe table right after `<details>` with no blank line), it reports a table: a caller that must not miss
one gets a table too many, never one too few. In such raw text every line up to the end of the paragraph is a row,
with or without a pipe, as it is in a table that GitHub draws. Standard library only.
"""
from __future__ import annotations

import html
import re
from functools import lru_cache
from typing import NamedTuple


class Table(NamedTuple):
    line: int                # 1-based line of the header row (HTML: of the <table> tag)
    section: str             # text of the nearest heading above, "" before the first one
    header: list[str]        # cell source text; [] for an HTML table without a row
    rows: list[list[str]]    # body rows, same form
    html: bool = False


class _Item:
    """An open list item or footnote: its content starts `indent` columns into the enclosing block."""

    def __init__(self, indent: int, empty: bool) -> None:
        self.indent, self.empty = indent, empty


NEWLINE = re.compile(r"\r\n|\n|\r")  # not str.splitlines(): a form feed or U+2028 does not end a Markdown line
DELIMITER = re.compile(r"(?=.*[|:])\s*\|?(\s*:?-+:?\s*\|)*\s*:?-+:?\s*\|?\s*")
ODD_BLANK = re.compile(r"[^\S \v\f]")  # a blank GitHub does not take in a delimiter row (tabs are spaces by then)
FENCE = re.compile(r"(`{3,})[^`]*|(~{3,}).*")
HEADING = re.compile(r"#{1,6}(?: +(.*?))??(?: +#+)? *")
SETEXT = re.compile(r"(=+|-+) *")
RULE = re.compile(r"([-*_])( *\1){2,} *")
ITEM = re.compile(r"([-+*]|\d{1,9}[.)])( *)(.*)")
FOOTNOTE = re.compile(r"\[\^[^\]\s]+\]: *(.*)")

_ATTR = r"""\s+[A-Za-z_:][\w.:-]*(?:\s*=\s*(?:[^\s"'=<>`]+|'[^']*'|"[^"]*"))?"""
_TAG = rf"(?:<[A-Za-z][A-Za-z0-9-]*(?:{_ATTR})*\s*/?>|</[A-Za-z][A-Za-z0-9-]*\s*>)"
TAG = re.compile(_TAG)
COMMENT = re.compile(r"<!--.*?-->", re.S)
BLANK_ENDS = re.compile(r"(?!)")  # an HTML block that only a blank line ends (CommonMark kinds 6 and 7)
HTML_BLOCKS = [(re.compile(start, re.I), re.compile(end, re.I)) for start, end in (
    (r"<(?:script|pre|style|textarea)(?:\s|>|$)", r"</(?:script|pre|style|textarea)>"),
    (r"<!--", r"-->"),
    (r"<\?", r"\?>"),
    (r"<![A-Z]", r">"),
    (r"<!\[CDATA\[", r"\]\]>"),
)] + [(re.compile(
    r"</?(?:address|article|aside|base|basefont|blockquote|body|caption|center|col|colgroup|dd|details|dialog|dir|"
    r"div|dl|dt|fieldset|figcaption|figure|footer|form|frame|frameset|h[1-6]|head|header|hr|html|iframe|legend|li|"
    r"link|main|menu|menuitem|nav|noframes|ol|optgroup|option|p|param|search|section|summary|table|tbody|td|tfoot|"
    r"th|thead|title|tr|track|ul)(?:\s|/?>|$)", re.I), BLANK_ENDS)]
LONE_TAG = re.compile(rf"{_TAG}\s*")  # kind 7: any complete tag alone on its line; does not interrupt a paragraph
TABLE_TAG = re.compile(r"<(/?)(table|caption|colgroup|col|thead|tbody|tfoot|tr|td|th)(?=[\s/>])"
                       r"""(?:(?:"[^"]*"|'[^']*'|[^'">])*|[^>]*)>""", re.I)


def split_lines(text: str) -> list[str]:
    return NEWLINE.split(text)


def split_row(line: str) -> list[str]:
    """The cells of a pipe row. `\\|` is a literal pipe, also inside a code span, as GitHub reads it."""
    cells = [""]
    for part in re.findall(r"\\.|[^\\]|\\", line.strip()):
        if part == "|":
            cells.append("")
        else:
            cells[-1] += "|" if part == "\\|" else part
    if len(cells) > 1 and not cells[0].strip():
        cells = cells[1:]
    if len(cells) > 1 and not cells[-1].strip():
        cells = cells[:-1]
    return [c.strip() for c in cells]


def _visible_inline(text: str) -> str:
    """Paragraph text with code spans and comments blanked (newlines kept), so only real tags are left."""
    out: list[str] = []
    i = 0
    while i < len(text):
        c = text[i]
        end = i + 1
        hide = False
        if c == "\\":
            end = min(i + 2, len(text))
        elif c == "`":
            run = re.compile(r"`+").match(text, i)
            assert run is not None
            close = re.compile(rf"(?<!`){run.group()}(?!`)").search(text, run.end())
            end, hide = (close.end(), True) if close else (run.end(), False)
        elif c == "<":
            comment, tag = COMMENT.match(text, i), TAG.match(text, i)
            if comment:
                end, hide = comment.end(), True
            elif tag:
                end = tag.end()
        out.append(re.sub(r"[^\n]", " ", text[i:end]) if hide else text[i:end])
        i = end
    return "".join(out)


class _Scan:
    def __init__(self) -> None:
        self.found: list[Table] = []
        self.section = ""
        self.sections: list[tuple[int, str]] = []
        self.stack: list[_Item | None] = []  # open containers, outermost first; None is a quote
        self.leaf = ""                      # "", "para", "table", "code", "fence" or "html"
        self.fence = ""
        self.html_end = BLANK_ENDS
        self.para: list[str] = []           # the lines of the open paragraph (or HTML block)
        self.rows: list[list[str]] = []     # body of the last table found
        self.plain = False                  # the last paragraph line stands in its container, not indented as code
        self.soft = False                   # the open paragraph or HTML block holds a table GitHub shows as raw text
        # Text a tag can stand in, block by block: (raw HTML?, [(line, text)]).
        self.blocks: list[tuple[bool, list[tuple[int, str]]]] = []

    def close(self, depth: int) -> None:
        """Close the open leaf and the containers below `depth`."""
        del self.stack[depth:]
        self.leaf, self.para, self.soft = "", [], False

    def heading(self, n: int, text: str) -> None:
        self.section = text.strip()
        self.sections.append((n, self.section))

    def start_table(self, n: int) -> None:
        self.rows, self.soft = [], False
        header = split_row(self.para[-1])
        self.found.append(Table(n - 1, self.section, header, self.rows))

    def text(self, n: int, body: str, raw: bool = False) -> None:
        """One more line of the open paragraph or HTML block."""
        if not self.para:
            self.blocks.append((raw, []))
        if self.soft and TAG.sub("", COMMENT.sub("", body)).strip(" >"):
            self.rows.append(split_row(body))
        self.para.append(body)
        self.blocks[-1][1].append((n, body))

    def row(self, n: int, body: str) -> None:
        cells = split_row(body)
        self.rows.append(cells)
        self.blocks += [(False, [(n, c)]) for c in cells]  # a code span never reaches into the next cell

    def html_line(self, n: int, body: str) -> None:
        # GitHub shows a pipe table in here as raw text. A reader still sees a table, so it is reported. Not so in
        # <pre> or a comment, which do not end at a blank line.
        starts = (self.html_end is BLANK_ENDS and bool(self.para) and "|" in self.para[-1]
                  and bool(DELIMITER.fullmatch(body.strip(" >"))))
        if starts:
            self.start_table(n)
        self.text(n, body, raw=True)
        self.soft = starts or self.soft
        if self.html_end.search(body):
            self.close(len(self.stack))

    def containers(self, rest: str) -> tuple[int, str]:
        """How many open containers this line continues, and the line without their prefixes."""
        depth = 0
        for c in self.stack:
            body = rest.lstrip(" ")
            ind = len(rest) - len(body)
            if c is None:
                if ind > 3 or not body.startswith(">"):
                    break
                rest = body[2:] if body.startswith("> ") else body[1:]
            elif not body:
                if c.empty:
                    break
            elif ind >= c.indent:
                rest, c.empty = rest[c.indent:], False
            else:
                break
            depth += 1
        return depth, rest

    def line(self, n: int, raw: str) -> None:
        depth, rest = self.containers(raw.expandtabs(4))
        inside = depth == len(self.stack)  # False: some container was not continued, only a paragraph may go on
        if inside and self.leaf == "fence":
            if re.fullmatch(rf" {{0,3}}{self.fence[0]}{{{len(self.fence)},}} *", rest):
                self.leaf = ""
            return
        if inside and self.leaf == "html" and (rest.strip(" ") or self.html_end is not BLANK_ENDS):
            self.html_line(n, rest)
            return
        if not inside and self.leaf != "para":
            self.close(depth)
            inside = True
        while True:
            body = rest.lstrip(" ")
            ind = len(rest) - len(body)
            in_para = self.leaf == "para"
            if not body:
                self.close(depth)
                return
            starts = in_para and bool(DELIMITER.fullmatch(body))
            if starts:
                head = self.para[-1]
                clear = (self.plain and inside and ind < 4 and not body.startswith("- ")  # "- | -" is a list item
                         and "|" in head and not DELIMITER.fullmatch(head) and not ODD_BLANK.search(body)
                         and len(split_row(head)) == len(split_row(body)))
                self.start_table(n)
                if clear:
                    self.leaf, self.para = "table", []
                    return
                # Raw text on GitHub, or renderers disagree: reported all the same, but the paragraph goes on, so a
                # clear table after it is not taken for its rows.
            if ind > 3 and not in_para:
                self.close(depth)
                self.leaf = "code"
                return
            opened = self.open_block(n, body, ind, depth, in_para, in_para and inside) if ind < 4 else None
            if opened is None:
                break
            if opened == "":
                return
            depth, inside, rest = len(self.stack), True, opened
        if self.leaf == "table":
            self.row(n, body)
        else:
            if self.leaf != "para":
                self.close(depth)
                self.leaf = "para"
            self.text(n, body)
            self.soft, self.plain = starts or self.soft, inside and ind < 4

    def open_block(self, n: int, body: str, ind: int, depth: int, lazy: bool, in_para: bool) -> str | None:
        """Open the block `body` starts. Returns what is left of the line for a new container, "" when the line is
        used up, None when it starts no block (it is text)."""
        if body[0] == ">":
            self.close(depth)
            self.stack.append(None)
            return (body[2:] if body.startswith("> ") else body[1:]) or self.blank()
        if m := HEADING.fullmatch(body):
            self.close(depth)
            self.heading(n, m.group(1) or "")
            self.blocks.append((False, [(n, body)]))
            return ""
        if m := FENCE.fullmatch(body):
            self.close(depth)
            self.leaf, self.fence = "fence", m.group(1) or m.group(2)
            return ""
        end = next((e for start, e in HTML_BLOCKS if start.match(body)), None)
        if end is None and not lazy and LONE_TAG.fullmatch(body):
            end = BLANK_ENDS
        if end is not None:
            in_table = self.leaf == "table"
            self.close(depth)
            self.leaf, self.html_end, self.soft = "html", end, in_table
            self.html_line(n, body)
            return ""
        if in_para and SETEXT.fullmatch(body):
            title = " ".join(self.para)
            self.close(depth)
            self.heading(n, title)
            return ""
        if RULE.fullmatch(body):
            self.close(depth)
            return ""
        if m := FOOTNOTE.fullmatch(body):
            self.close(depth)
            self.stack.append(_Item(4, not m.group(1)))
            return m.group(1) or self.blank()
        m = ITEM.fullmatch(body)
        if m and (m.group(2) or not m.group(3)):
            mark, gap, content = m.groups()
            if in_para and (not content or int(mark[:-1] or 1) != 1):
                return None  # in a paragraph, an empty item or a list that does not start at 1 is text
            self.close(depth)
            if not content or len(gap) > 4:
                content, gap = gap[1:] + content if content else "", " "
            self.stack.append(_Item(ind + len(mark) + len(gap), not content))
            return content or self.blank()
        return None

    def blank(self) -> str:
        self.close(len(self.stack))
        return ""

    def html_tables(self) -> list[Table]:
        """The <table>s in the visible text. One may run over several blocks (blank lines), so they are joined."""
        pieces: list[tuple[int, str]] = []
        for raw, lines in self.blocks:
            text = "\n".join(t for _, t in lines)
            text = COMMENT.sub(lambda m: re.sub(r"[^\n]", " ", m.group()), text) if raw else _visible_inline(text)
            pieces += zip((n for n, _ in lines), text.split("\n"))
        joined = "\n".join(t for _, t in pieces)
        out: list[Table] = []
        open_tables: list[tuple[Table, list[list[str]]]] = []  # (table, all its rows)
        in_row: list[bool] = []             # per open table: is a row open? A cell outside one starts a row
        pos = 0
        for m in TABLE_TAG.finditer(joined):
            if open_tables and open_tables[-1][1] and open_tables[-1][1][-1]:
                open_tables[-1][1][-1][-1] += joined[pos:m.start()]
            pos = m.end()
            closing, tag = bool(m.group(1)), m.group(2).lower()
            if tag == "table" and not closing:
                line = pieces[joined.count("\n", 0, m.start())][0]
                section = next((s for n, s in reversed(self.sections) if n <= line), "")
                out.append(Table(line, section, [], [], html=True))
                open_tables.append((out[-1], []))
                in_row.append(False)
            elif not open_tables:
                continue
            elif tag == "table":
                open_tables.pop()
                in_row.pop()
            elif tag in ("td", "th", "tr") and not closing:
                table, rows = open_tables[-1]
                if tag == "tr" or not in_row[-1]:
                    rows.append(table.header if not rows else [])
                    if len(rows) > 1:
                        table.rows.append(rows[-1])
                    in_row[-1] = True
                if tag != "tr":
                    rows[-1].append("")
            elif tag not in ("td", "th"):
                in_row[-1] = False
        for t in out:
            for cells in (t.header, *t.rows):
                cells[:] = [" ".join(html.unescape(re.sub(r"<[^>]*>", " ", c)).split()) for c in cells]
            t.rows[:] = [r for r in t.rows if r]
        return out


@lru_cache(maxsize=256)  # a caller may ask for the names and the rows of the same page; do not change the result
def tables(text: str) -> tuple[Table, ...]:
    scan = _Scan()
    for n, line in enumerate(split_lines(text), start=1):
        scan.line(n, line)
    return tuple(sorted(scan.found + scan.html_tables(), key=lambda t: t.line))
