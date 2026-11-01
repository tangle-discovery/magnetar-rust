---
name: reader-quality
description: Measure and improve the pages a human reads, with a render audit, a prose check and three cold readers that report numbers to climb. Use before you design a deliverable with a reader, at every milestone, and when you receive reader scores.
---

# Reader quality

A page has a reader who spends minutes on it, and the reader meets its words and its layout before its analysis.
You own both. Nobody downstream rewrites your pages: the operator's rewrite of the Casey packet is the failure this skill exists to end.

Measured 2026-10-11 on the Casey packet's `index.html`, read as slop full of meta-reflection about itself:
30,425 words; "the model" 63 times; "draws" 48; P10, P50 and P90 182; "configuration(s)" 57; "does not", "is not" and "not a" 28; sentences about the document itself ("The model does not pick a build").
The 88 charts carried a hover title and a description each, about 10,000 of those words.
Separately, all 36 charts of the Terraform packet drew 11 to 13 px labels that rendered at about 8 px, and one page collapsed into a 360 px column; Drew found both by eye.
Run the same checks for every play that names a reader.

## Run the checks

Run both on the folder that holds the pages you are about to record, before every milestone:

```sh
node skills/reader-quality/prose.mjs PAGES_DIR     # words, sentences about itself, negations, jargon, figures, numbers traced
node skills/reader-quality/audit.mjs PAGES_DIR     # font size, family, column width, overlap, clipping, contrast, sign wrap, captions
node skills/reader-quality/coldread.mjs PAGE       # the cold readers' prompt; --score REPLY... counts what stopped them (step 5)
```

They read `inputs/reader-standard.json` when it exists: the reader (`use`), the pages, the word budget, the jargon list, the glossary page and whether figures must trace.
Every research play has one; a play that names no `pages:` gets the requester as its reader and the Lab's own words (`LAB_JARGON` in `prose.mjs`) as its jargon.
Pass `--json` for machine output. `prose.mjs` exits 0 whenever it ran; `audit.mjs` exits 0 with no defects, 1 with defects and 2 when it could not run.
Both report numbers with examples. Treat each number as a hill to climb, and read the examples before you decide what to change.
An operator can request `disco scorecard RUN --reader-check` explicitly; use its retained examples to guide edits.

`audit.mjs` drives the first Chromium it finds (`AUDIT_CHROMIUM`, `--chromium PATH`, `chromium` on PATH, Playwright's cache).
It needs no other package and runs one browser at a time; run it once, read the whole report, fix, then run it again.
`--shots` saves a screenshot of every page at every width, so you can look at what it measured.
When no Chromium exists it exits 2 and says so: report the render numbers as unknown.

## Read the prose report

| Line | What it counts | What to do |
| --- | --- | --- |
| Length | Every word a reader or screen reader gets, chart labels, titles and descriptions included, against the budget. `visible` leaves out chart titles and descriptions. | Put the decision on the first screen. Move method, checks and audit trail to pages linked from it. A chart's description is one sentence. |
| About itself | Sentences whose subject is the document or the model ("The model does not pick a build", "This packet shows"), and how often the page names itself. | Say the finding in the sentence. Delete "this page" and "the model" as subject; name the thing the reader acts on. |
| Negations | "does not", "is not", "not a" and the rest, per 100 words, and "not X, but Y" contrasts. | State what holds. Keep a negation when the reader would otherwise assume the opposite. |
| Jargon | Uses of each term on the play's list, and the terms the glossary page does not define. | Replace the term with the reader's word. Keep one only with an entry in the glossary page, defined where the reader can find it in one click. |
| Figures | Percent signs and percentiles (P10, P50, P90) per 100 words. | Give the reader the claim in their units: "one chance in ten of losing more than $4.0M" in place of "P10 −$4.0M". Keep the percentile in the table behind it. |
| Slop and debris | The words and phrases `docs/anti-patterns/copywriting.md` cuts (leverage, robust, "it is worth noting"), and author-side commands, local paths, commit, release and run ids, codes a sentence uses that the page never defines (R10, E1-002) and words run into numbers ("ended13:41:38UTC") in reader text. | Cut or rewrite. Say what a code stands for, or define it where the reader meets it (a table's first cell, "P1: ..."). Link a public source in place of an investigation transcript. |
| Numbers | Figures in prose and tables, and how many link or hover to their formula, inputs and source. | Mark each with a link to its source row, a `data-k` ledger key, or a `title` that states the formula and inputs. Headings, years, dates and footnote marks are skipped. |

The matchers are plain patterns. A flagged sentence can be right ("harness" as a noun, "just" as in "exactly"): the example shows you the sentence, and you decide.

## Read the render report

Each defect names the selector, the value it measured, the limit, and `origin`: the CSS rule, inline style or SVG attribute that wrote the value.
Fix the generator that writes the page, then rerun; one hand-edited page returns the defect on the next build.
The count climbs down by kind, so fix the largest kind first: one rule often writes hundreds of defects (a chart whose 11 px labels scale to 8 px is 36 charts).
The bar is in `audit.mjs`'s header: text of 13 px at 1440 and 12 px at 390, body copy of 16 to 18 px, table text of 14 px or more, one sans family, a main column of at least 640 px, no overlap, no label cut at the edge of its drawing, contrast of at least 4.5:1, no minus sign stranded at a line end.
A play can raise or lower a limit through the `render` object of its standard.

## How to work

1. Before you design a page, read the exemplars the commission names. Write down three things the best practitioner does that a first draft of yours would not (a first-screen answer, a table instead of a paragraph, a chart that labels its own point). Build those in.
2. Staff the work from the first turn: the root spawns the communicator (`inputs/directors/communicator.json`) beside its first research lead, and it owns the reader page's words and staffs a designer for its layout, each with these checks as its definition of done. It is in the team: it asks the researchers and writes the reader page, never their pages. A root that works alone is its own communicator.
3. Write the pages from data and one template, so a fix lands everywhere. Record the template's path in `review/log.md`.
4. At every milestone run prose.mjs and audit.mjs, record the numbers beside the previous ones in `review/log.md`, and name the largest number you will lower next.
5. At every milestone, run three cold readers on the reader page's first screen and climb their number:
   - `node skills/reader-quality/coldread.mjs PAGE > coldread-prompt.txt` writes the prompt: the reader from `use` in `inputs/reader-standard.json`, then the first 400 words of PAGE and nothing else.
   - The script makes no model call: the readers are agents of your run, so their turns are traced and budgeted like any other. Spawn three fresh readers (`spawn_worker`, or your harness's own subagent), each given only that prompt as its task: no tools, no files, no word from you, and the same model at every milestone. Save each reply as it came, one file per reader.
   - A reader runs nothing, so a spawned reader's profile carries `metadata.role: "cold-reader"`: the Lab then asks Sandbox for its smallest box instead of the run's (`runner/pursuit-backend.mjs`). A harness subagent needs no box of its own.
   - `node skills/reader-quality/coldread.mjs --score reply-1.txt reply-2.txt reply-3.txt` prints each reader's three answers and its stuck count: the quoted items on its `Stuck on:` line.
   - Record the three counts and the release in `review/log.md` beside prose.mjs's numbers, then rewrite the words the readers quote most before the next milestone.
   - The pass line: all three readers state your page's recommendation, how sure it is and what would change it, and each is stuck on about as many items as an expert's memo written from the same facts. On the Institutional Compiler (2026-10-31) that memo scored 8, 9 and 8; the solved run's own summary 29, 29 and 35; the next team's first rewrite 39, 37 and 34, and once it was given this number 18/15/15, then 10/9/11, then 10/12/15, where its reader page passed. That band belongs to that page, not every page: in a new field, have a fresh agent write the memo a practitioner would send from your facts, and score it the same way.
   - Only when the pass line holds, add the line `COLD READER PASSED: <what the readers said to do and how sure, and their stuck counts>` to `review/log.md`. The Lab reads that line before it stops a solved run; written before the readers pass, it is a false claim.
   - The operator runs the same readers from the Lab host with `disco readout coldread <runId> --tag rcN`; their counts go in the run's `reader-checks.jsonl` and on its run page.
