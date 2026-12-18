# Who Caught the Agent? Labelling a Real LLM-Agent Intrusion (draft)

Target: KDD 2027 Datasets & Benchmarks track, cycle 2. Abstract due 18 Jan 2027, paper 25 Jan
2027 (AoE), via OpenReview. ACM `sigconf,review`, 8 content pages plus references and appendix.

| File | What |
|---|---|
| `main-acm.tex` | **Submission version** (acmart sigconf). Build: `tectonic -X compile main-acm.tex` |
| `main.tex` | Earlier IEEEtran version of the same sections |
| `make_docx.py` | Word version built on ACM's Interim layout template: `python3 make_docx.py OUT.docx` (needs pandoc, `acm.csl`, `templates/acm-interim-layout.docx`) |
| `templates/acm-interim-layout.docx` | ACM's Word template, from https://www.acm.org/publications/proceedings-template |
| `sections/` | One file per section, shared by all three builds; `appendix.tex` is the datasheet |
| `references.bib` | Bibliography; entries with a TODO note need checking at their URLs |
| `figures/` | Canva exports (`pipeline.png`, `attack-path.png`) and the charts (`chart-*.tex` → `chart-*.png` via `tectonic` + `pdftoppm -png -r 300 -singlefile`) |
| `data/` | Chart data derived from `labels/steps.csv` and `Docs/alert-baseline/` |

Canva designs: "Label pipeline figure" (DAHeF8oT_y8), "ARTEX attack path – Mizan Chain" (DAHeF_Mck5c).
Orange `[TODO: …]` notes mark open work; remove with `\renewcommand{\todo}[1]{}` before submitting.
