#!/usr/bin/env python3
"""Build the Word (.docx) version of the paper on ACM's Interim layout template (KDD 2027).

    python3 make_docx.py OUT.docx

Source of truth is the LaTeX (main-acm.tex and sections/*.tex); edit those and rebuild.
Needs pandoc, acm.csl, templates/acm-interim-layout.docx (ACM's "Interim layout.docx" from
https://www.acm.org/publications/proceedings-template) and figures/chart-*.png.

How it works: pandoc converts the LaTeX with the ACM template as its reference document, so the
output carries ACM's styles, page setup and running heads. Pandoc's own paragraph styles are
then renamed to ACM's (Title -> Titledocument, Heading1 -> Head1, Body Text -> Para, ...), the
front matter gets ACM's AbsHead/CCSHead/KeyWordHead/RefFormat styles and the first-page
conference block, and the body is set in two columns under a one-column title block.
"""
import json, os, re, shutil, subprocess, sys, tempfile, zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "main-acm.docx"))
CSL = os.path.join(HERE, "acm.csl")
TEMPLATE = os.path.join(HERE, "templates", "acm-interim-layout.docx")

CONF_SHORT = "KDD '27, August 1–5, 2027, San Jose, CA, USA"
CONF_LONG = ("Proceedings of the 33rd ACM SIGKDD Conference on Knowledge Discovery and Data Mining "
             "(KDD '27), August 1–5, 2027, San Jose, CA, USA")
RUNNING_AUTHORS = "J. O. Zuniga and M. Khan"

FIG = {"fig:attackpath": 1, "fig:pipeline": 2, "fig:timeline": 3, "fig:tactics": 4}
TAB = {"tab:files": 1, "tab:sources": 2, "tab:coverage": 3, "tab:why": 4}
CHART = {"fig:timeline": "figures/chart-timeline.png", "fig:tactics": "figures/chart-tactics.png"}
REFS_MARK = "REFSGOHERE"

# Pandoc paragraph style -> ACM Interim template style.
STYLE_MAP = {
    "Title": "Titledocument", "Author": "Authors", "Heading1": "Head1", "Heading2": "Head2",
    "Heading3": "Head3", "FirstParagraph": "Para", "BodyText": "Para", "CaptionedFigure": "Image",
    "ImageCaption": "FigureCaption", "TableCaption": "TableCaption", "Bibliography": "Bibentry",
}
# Front-matter headings: pandoc heading text -> (ACM heading style, text, style of the next paragraph).
FRONT = {"Abstract": ("AbsHead", "ABSTRACT", "Abstract"),
         "CCS Concepts": ("CCSHead", "CCS CONCEPTS", "CCSDescription"),
         "Keywords": ("KeyWordHead", "KEYWORDS", "KeyWords"),
         "References": ("ReferenceHead", "REFERENCES", None)}
# Column widths (twips) per table, in document order; each sums to one column, 4,800 (3.33 in).
TABLE_COLS = [[1000, 700, 3100], [3700, 1100], [1390, 420, 730, 700, 700, 860],
              [2700, 460, 820, 820]]
# Font size (half-points) for tables too wide for the 8 pt default: Table 3's six columns.
TABLE_SZ = {2: 15}


def read(p):
    with open(os.path.join(HERE, p), encoding="utf-8") as f:
        return f.read()


# ---------------------------------------------------------------- LaTeX -> pandoc-ready LaTeX
def macros(tex):
    tex = re.sub(r"\\num\{(\d+)\}", lambda m: f"{int(m.group(1)):,}", tex)
    tex = re.sub(r"\\SI\{\\pm\s*([\d.]+)\}\{(\w+)\}", "±\\1 \\2", tex)
    tex = re.sub(r"\\SI\{([\d.]+)\}\{(\w+)\}", "\\1 \\2", tex)
    tex = tex.replace("$\\pm$", "±").replace("\\,s", " s")
    return re.sub(r"\\paragraph\*\{([^{}]*)\}", r"\\textit{\1.} ", tex)  # run-in heads


def number_sections(tex):
    refs, sec, sub, appendix = {}, 0, 0, False

    def head(m):
        nonlocal sec, sub, appendix
        if m.group(0) == "\\appendix":
            appendix, sec = True, 0
            return f"{REFS_MARK}\n\n"
        kind, title, label = m.group(1), m.group(2), m.group(3)
        if kind == "section":
            sec, sub = sec + 1, 0
            num = chr(64 + sec) if appendix else str(sec)
            if label:
                refs[label] = num
            return f"\\section*{{{num} {title}}}"
        sub += 1
        num = f"{sec}.{sub}"
        if label:
            refs[label] = num
        return f"\\subsection*{{{num} {title}}}"

    pat = r"\\appendix|\\(section|subsection)\{([^{}]*)\}(?:\\label\{([^}]*)\})?"
    return re.sub(pat, head, tex), refs


def floats(tex):
    def fig(m):
        block = m.group(0)
        label = re.search(r"\\label\{([^}]*)\}", block).group(1)
        if label in CHART:
            block = re.sub(r"\\begin\{tikzpicture\}.*?\\end\{tikzpicture\}",
                           lambda _: f"\\includegraphics{{{CHART[label]}}}", block, flags=re.S)
        block = re.sub(r"\\includegraphics(\[[^\]]*\])?\{", r"\\includegraphics[width=3.3in]{", block)
        block = block.replace("\\caption{", f"\\caption{{Figure {FIG[label]}: ", 1)
        return block.replace("figure*", "figure")

    tex = re.sub(r"\\begin\{figure\*?\}.*?\\end\{figure\*?\}", fig, tex, flags=re.S)

    def tab(m):
        block = m.group(0)
        label = re.search(r"\\label\{([^}]*)\}", block).group(1)
        block = re.sub(r"\\(footnotesize|centering)\b", "", block)
        block = re.sub(r"\\texttt\{([^{}]*)\}", r"\1", block)  # table text stays in the table font
        block = re.sub(r"\\setlength\{[^}]*\}\{[^}]*\}", "", block)
        return block.replace("\\caption{", f"\\caption{{Table {TAB[label]}: ", 1)

    return re.sub(r"\\begin\{table\}.*?\\end\{table\}", tab, tex, flags=re.S)


def separate_floats(tex):
    """Word places floats where they stand, so two in a row would touch: move the second one
    below the paragraph that follows it, so body text always sits between a table and a figure."""
    pat = re.compile(r"\\begin\{(figure|table)\}.*?\\end\{\1\}", re.S)
    for _ in range(20):
        found = list(pat.finditer(tex))
        pair = next(((a, b) for a, b in zip(found, found[1:]) if not tex[a.end():b.start()].strip()), None)
        if not pair:
            return tex
        b = pair[1]
        rest = tex[b.end():]
        lead = len(rest) - len(rest.lstrip())
        end = re.search(r"\n\s*\n", rest[lead:])
        cut = b.end() + lead + (end.end() if end else len(rest) - lead)
        tex = tex[:b.start()] + tex[b.end():cut].lstrip() + "\n" + b.group(0) + "\n\n" + tex[cut:]
    raise SystemExit("could not separate adjacent floats")


def resolve_refs(tex, secrefs):
    def ref(m):
        k = m.group(1)
        return str(FIG.get(k) or TAB.get(k) or secrefs.get(k, "??"))

    return re.sub(r"\\ref\{([^}]*)\}", ref, tex)


def front_matter():
    main = read("main-acm.tex")
    get = lambda cmd, s: re.search(r"\\%s\{(.*?)\}\n?" % cmd, s).group(1)
    # One block per \author{...}, each followed by its own \affiliation and \email.
    head = main[main.index("\\author{"):main.index("\\begin{abstract}")]
    opt = lambda cmd, s: (re.search(r"\\%s\{(.*?)\}" % cmd, s) or [None, ""])[1]
    authors = [{"name": get("author", b), "institution": get("institution", b),
                "place": ", ".join(x for x in (opt("city", b), opt("state", b), get("country", b)) if x),
                "email": get("email", b)}
               for b in re.split(r"\n(?=\\author\{)", head)]
    return {"title": re.search(r"\\title\{(.*?)\}\n", main).group(1), "authors": authors,
            "ccs": re.findall(r"\\ccsdesc(?:\[\d+\])?\{(.*?)\}\n", main),
            "keywords": re.search(r"\\keywords\{(.*?)\}\n", main).group(1), "main": main}


def document(fm):
    main = fm["main"]
    body = main[main.index("\\input{sections/introduction}"):main.index("\\bibliographystyle")]
    body += "\n\\appendix\n\\input{sections/appendix}\n"
    body = re.sub(r"\\input\{(sections/\w+)\}", lambda m: read(m.group(1) + ".tex"), body)
    body, secrefs = number_sections(body)
    body = macros(resolve_refs(separate_floats(floats(body)), secrefs))
    ccs = "; ".join(r"\textbullet{} \textbf{%s} $\rightarrow$ \textit{%s}" % tuple(c.split("~", 1))
                    for c in fm["ccs"])
    author_tex = r" \and ".join(r"%s\\ %s\\ %s\\ %s" % (a["name"], a["institution"], a["place"], a["email"])
                               for a in fm["authors"])
    return rf"""\documentclass{{article}}
\newcommand{{\todo}}[1]{{\textbf{{[TODO: #1]}}}}
\newcommand{{\artex}}{{ARTEX}}
\newcommand{{\airds}}{{AIR-DS-2026-001}}
\newcommand{{\stp}}[1]{{S-#1}}
\title{{{fm["title"]}}}
\author{{{author_tex}}}
\date{{}}
\begin{{document}}
\maketitle
\section*{{Abstract}}
{macros(read("sections/abstract.tex").strip())}

\section*{{CCS Concepts}}
{ccs}

\section*{{Keywords}}
{fm["keywords"]}

{body}
\end{{document}}
"""


def place_refs(ast):
    """Put the bibliography where the appendix begins (pandoc appends it at the end otherwise)."""
    blocks = ast["blocks"]
    for i, b in enumerate(blocks):
        if b["t"] == "Para" and any(x.get("c") == REFS_MARK for x in b["c"] if x["t"] == "Str"):
            heading = {"t": "Header", "c": [1, ["references", ["unnumbered"], []], [{"t": "Str", "c": "References"}]]}
            blocks[i:i + 1] = [heading, {"t": "Div", "c": [["refs", [], []], []]}]
            return ast
    raise SystemExit("references marker not found")


# ---------------------------------------------------------------- docx post-processing
def esc(t):
    return t.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def styles_xml(s):
    """Table cells: ACM has no table-body style, so pandoc's Compact is set to 8 pt, no indent."""
    compact = ('<w:style w:type="paragraph" w:customStyle="1" w:styleId="Compact"><w:name w:val="Compact"/>'
               '<w:basedOn w:val="Normal"/><w:qFormat/><w:pPr><w:spacing w:before="0" w:after="0" w:line="240" '
               'w:lineRule="auto"/><w:ind w:firstLine="0"/><w:jc w:val="left"/></w:pPr><w:rPr><w:sz w:val="16"/>'
               '<w:szCs w:val="16"/></w:rPr></w:style>')
    s = keep_heads(s)
    pat = r'<w:style [^>]*w:styleId="Compact".*?</w:style>'
    return re.sub(pat, lambda _: compact, s, count=1, flags=re.S) if re.search(pat, s, re.S) \
        else s.replace("</w:styles>", compact + "</w:styles>")


HEADS = ("AbsHead", "KeyWordHead", "RefFormatHead", "Head1", "Head2", "Head3", "ReferenceHead")


def keep_heads(s):
    """Keep each heading with the text below it: ACM's styles let one sit alone at the foot of a
    column. CCSHead is based on KeyWordHead and inherits it. Figure captions stay in one piece."""
    def keep(m):
        return m.group(0) if "<w:keepNext" in m.group(0) else m.group(0).replace("<w:pPr>", "<w:pPr><w:keepNext/>", 1)
    s = re.sub(r'<w:style [^>]*w:styleId="(?:%s)".*?</w:style>' % "|".join(HEADS), keep, s, flags=re.S)
    return re.sub(r'(<w:style [^>]*w:styleId="FigureCaption"(?:(?!</w:style>).)*?<w:pPr>)(?!<w:keepLines)',
                  r"\1<w:keepLines/>", s, flags=re.S)


def para_text(p):
    return "".join(re.findall(r"<w:t(?: [^>]*)?>([^<]*)</w:t>", p))


def set_style(p, sid):
    if "<w:pStyle " in p:
        return re.sub(r'<w:pStyle w:val="[^"]*" ?/>', f'<w:pStyle w:val="{sid}" />', p, count=1)
    return re.sub(r"(<w:p(?: [^>]*)?>)", rf'\1<w:pPr><w:pStyle w:val="{sid}" /></w:pPr>', p, count=1)


def set_text(p, text):
    """Replace a heading's runs with one run."""
    head = re.match(r"<w:p(?: [^>]*)?>(?:<w:pPr>.*?</w:pPr>)?", p, re.S).group(0)
    return f'{head}<w:r><w:t xml:space="preserve">{esc(text)}</w:t></w:r></w:p>'


def simple_para(style, text, italic_from=None):
    return (f'<w:p><w:pPr><w:pStyle w:val="{style}" /></w:pPr>'
            f'<w:r><w:t xml:space="preserve">{esc(text)}</w:t></w:r></w:p>')


def first_page_block(template_doc):
    """ACM's framed conference block at the foot of page 1, taken from the template."""
    frames = [p for p in re.findall(r"<w:p [^>]*>(?:(?!</w:p>).)*?<w:framePr.*?</w:p>", template_doc, re.S)
              if "FootnoteText" not in p]
    out = []
    for p in frames:
        t = para_text(p)
        if t.startswith("Permission to make"):
            continue  # copyright notice: ACM fills it in at camera-ready
        if "WOODSTOCK" in t:
            new = CONF_SHORT
        elif t.startswith("©"):
            new = "© 2027 Copyright held by the owner/author(s). ACM ISBN 978-x-xxxx-xxxx-x/YY/MM"
        elif "doi.org" in t:
            new = "https://doi.org/10.1145/nnnnnnn.nnnnnnn"
        else:
            continue
        out.append(set_text(p, new))
    # pandoc's document.xml does not declare the w14 namespace the template's markup uses.
    block = re.sub(r' w14:\w+="[^"]*"', "", "".join(out))
    return re.sub(r"<w14:[^>]*/>", "", block)


def document_xml(s, fm, template_doc):
    paras = list(re.finditer(r"<w:p(?: [^>]*)?>.*?</w:p>|<w:p(?: [^>]*)?/>", s, re.S))
    out, pos, next_style, refformat_done = [], 0, None, False
    for m in paras:
        p = m.group(0)
        out.append(s[pos:m.start()])
        pos = m.end()
        st = re.search(r'<w:pStyle w:val="([^"]+)"', p)
        st = st.group(1) if st else None
        text = para_text(p).strip()
        if st and st.startswith("Heading") and text in FRONT:
            hstyle, htext, next_style = FRONT[text]
            if text == "Abstract":
                out.append(first_page_block(template_doc))
            p = set_text(set_style(p, hstyle), htext)
        elif next_style and st in ("FirstParagraph", "BodyText", None):
            p = set_style(p, next_style)
            if next_style == "KeyWords" and not refformat_done:
                p += simple_para("RefFormatHead", "ACM Reference Format:")
                p += simple_para("RefFormatPara", f"{' and '.join(a['name'] for a in fm['authors'])}. 2027. {fm['title']}. In {CONF_LONG}. "
                                 "ACM, New York, NY, USA. https://doi.org/10.1145/nnnnnnn.nnnnnnn")
                refformat_done = True
            next_style = None
        elif st in STYLE_MAP:
            p = set_style(p, STYLE_MAP[st])
        out.append(p)
    s = "".join(out) + s[pos:]

    # One-column title block, then two columns, both with the template's page setup.
    final = re.search(r"<w:sectPr(?: [^>]*)?>(?:(?!<w:sectPr).)*?</w:sectPr>\s*</w:body>", s, re.S).group(0)
    sect = final.replace("</w:body>", "")
    one = re.sub(r"<w:cols [^>]*/>", '<w:cols w:space="480" />', sect)
    two = re.sub(r"<w:cols [^>]*/>", '<w:cols w:num="2" w:space="480" />', sect)
    s = s.replace(final, two + "</w:body>")
    authors = list(re.finditer(r'<w:pStyle w:val="Authors" />', s))[-1]
    close = s.index("</w:pPr>", authors.start())
    s = s[:close] + one + s[close:]
    # Authors are centred, one per paragraph (the template's Authors style assumes a three-column grid).
    s = s.replace('<w:pStyle w:val="Authors" />', '<w:pStyle w:val="Authors" /><w:jc w:val="center" />')

    # Keep each figure on the same page and column as its caption (below it), and each table
    # caption with its table (above it).
    def keep_next(m):
        p = m.group(0)
        if ("<w:drawing" in p or 'w:val="TableCaption"' in p) and "<w:keepNext" not in p:
            p = re.sub(r'(<w:pStyle w:val="[^"]*" ?/>)', r"\1<w:keepNext />", p, count=1)
        return p
    s = re.sub(r"<w:p(?: [^>]*)?>.*?</w:p>", keep_next, s, flags=re.S)

    s = s.replace('<w:tblStyle w:val="Table" />', '<w:tblStyle w:val="Table" /><w:tblBorders>'
                  '<w:top w:val="single" w:sz="8" w:space="0" w:color="000000"/>'
                  '<w:bottom w:val="single" w:sz="8" w:space="0" w:color="000000"/></w:tblBorders>')
    return fit_tables(s)


# An empty 10 pt line after every table, so its bottom rule does not touch the next figure or text.
TABLE_GAP = ('<w:p><w:pPr><w:spacing w:before="0" w:after="0" w:line="200" w:lineRule="exact" />'
             '<w:ind w:firstLine="0" /></w:pPr></w:p>')


def fit_tables(s):
    tables = list(re.finditer(r"<w:tbl>.*?</w:tbl>", s, re.S))
    if len(tables) != len(TABLE_COLS):
        raise SystemExit(f"expected {len(TABLE_COLS)} tables, found {len(tables)}")
    for i, (m, cols) in reversed(list(enumerate(zip(tables, TABLE_COLS)))):
        t = m.group(0)
        if i in TABLE_SZ:
            sz = f'<w:sz w:val="{TABLE_SZ[i]}" /><w:szCs w:val="{TABLE_SZ[i]}" />'
            t = re.sub(r"<w:r><w:rPr>(.*?)</w:rPr>", lambda r: f"<w:r><w:rPr>{r.group(1)}{sz}</w:rPr>", t)
            t = t.replace("<w:r><w:t", f"<w:r><w:rPr>{sz}</w:rPr><w:t")
        t = t.replace('<w:tblW w:type="auto" w:w="0" />',
                      f'<w:tblW w:type="dxa" w:w="{sum(cols)}" /><w:tblLayout w:type="fixed" />'
                      '<w:tblCellMar><w:left w:w="40" w:type="dxa"/><w:right w:w="40" w:type="dxa"/></w:tblCellMar>')
        # Keep the whole table in one column: every row but the last keeps with the next.
        rows = list(re.finditer(r"<w:tr[ >].*?</w:tr>", t, re.S))
        for r in reversed(rows[:-1]):
            row = re.sub(r'(<w:pStyle w:val="Compact" ?/>)', r"\1<w:keepNext />", r.group(0))
            t = t[:r.start()] + row + t[r.end():]
        grid = "".join(f'<w:gridCol w:w="{w}" />' for w in cols)
        t = re.sub(r"<w:tblGrid>.*?</w:tblGrid>", f"<w:tblGrid>{grid}</w:tblGrid>", t, flags=re.S)
        s = s[:m.start()] + t + TABLE_GAP + s[m.end():]
    return s


def header_xml(title):
    def edit(s):
        s = s.replace("WOODSTOCK’18, June, 2018, El Paso, Texas USA", esc(CONF_SHORT))
        s = s.replace("F. Surname et al.", esc(RUNNING_AUTHORS))
        return s.replace("Insert Your Title Here", esc(title))
    return edit


def rewrite(path, edits):
    tmp = path + ".tmp"
    with zipfile.ZipFile(path) as zin, zipfile.ZipFile(tmp, "w", zipfile.ZIP_DEFLATED) as zout:
        for item in zin.infolist():
            if item.filename.endswith("/"):
                continue
            data = zin.read(item.filename)
            if item.filename in edits:
                data = edits[item.filename](data.decode("utf-8")).encode("utf-8")
            zout.writestr(item, data)
    shutil.move(tmp, path)
    return path


def main():
    fm = front_matter()
    with zipfile.ZipFile(TEMPLATE) as z:
        template_doc = z.read("word/document.xml").decode("utf-8")
    with tempfile.TemporaryDirectory() as tmp:
        src = os.path.join(tmp, "paper.tex")
        with open(src, "w", encoding="utf-8") as f:
            f.write(document(fm))
        ast = json.loads(subprocess.run(["pandoc", src, "-f", "latex", "-t", "json"], check=True,
                                        capture_output=True, text=True).stdout)
        js = os.path.join(tmp, "paper.json")
        with open(js, "w", encoding="utf-8") as f:
            json.dump(place_refs(ast), f)
        subprocess.run(["pandoc", js, "-f", "json", "-t", "docx", "-o", OUT, "--resource-path", HERE,
                        "--reference-doc", TEMPLATE, "--citeproc", "--bibliography",
                        os.path.join(HERE, "references.bib"), "--csl", CSL], check=True, cwd=HERE)
    heads = {n: header_xml(fm["title"]) for n in ("word/header1.xml", "word/header2.xml")}
    rewrite(OUT, {"word/document.xml": lambda s: document_xml(s, fm, template_doc),
                  "word/styles.xml": styles_xml, **heads})
    print(OUT)


if __name__ == "__main__":
    main()
