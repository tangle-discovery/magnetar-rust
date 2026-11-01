#!/usr/bin/env node
// prose.mjs: what a reader meets in the words of a page, as numbers to climb. No dependencies, Node >= 18.
//
//   node prose.mjs PAGE_OR_DIR... [--standard FILE] [--words N] [--jargon a,b,c] [--glossary PAGE] [--traced]
//                  [--examples N] [--json]
//
// Pages are .html or .md (a directory means every page under it). The standard is the play's reader standard
// (inputs/reader-standard.json): pages, words (the length budget), jargon (the play's list, else LAB_JARGON), glossary (the
// page that defines each kept term) and traced (every number links or hovers to its formula, inputs and source). Flags win.
//
// Per page and in total it reports, with examples and never a verdict:
//   words        every word a reader or screen reader gets (visible text, chart labels, chart titles and descriptions), and
//                the visible words alone, against the budget
//   meta         sentences about the document or the model ("The model does not pick a build"), and how often a page names itself
//   negations    "does not", "is not", "not a" and the rest, per 100 words; "not X, but Y" contrasts
//   jargon       uses of each term on the play's list, per 100 words, and which kept terms the glossary does not define
//   figures      percent signs and percentiles (P10, P50, P90; not the labels of a page that also names P2 or P6) per 100 words
//   slop         the words and phrases docs/anti-patterns/copywriting.md cuts (leverage, robust, "it is worth noting")
//   debris       author-side commands, paths, commit and release ids, codes no glossary, lead-in or table cell defines (R10), words run into numbers
//   numbers      figures in prose and tables that link or hover to their source, formula or inputs, and those that do not
// Exit 0 when it ran; 2 when a page could not be read. A score with examples is the point: nothing here is a ban.
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs'
import { basename, join, relative, resolve, sep } from 'node:path'
import { parseArgs } from 'node:util'
import { fileURLToPath } from 'node:url'

// ---- Reading a page into blocks of text.

const ENTITIES = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: ' ', ndash: '–', mdash: '—', minus: '−', hellip: '…', rsquo: '’', lsquo: '‘', ldquo: '“', rdquo: '”', middot: '·', times: '×', plusmn: '±', le: '≤', ge: '≥', deg: '°', shy: '', zwj: '', zwnj: '', thinsp: ' ', ensp: ' ', emsp: ' ', laquo: '«', raquo: '»', bull: '•', copy: '©', sect: '§', rarr: '→', larr: '←', asymp: '≈', ne: '≠', micro: 'µ', percnt: '%', dollar: '$', euro: '€', pound: '£', infin: '∞', sum: '∑', radic: '√', sup2: '²', sup3: '³', frac12: '½' }
const unescape = (text) => text.replace(/&(#x[0-9a-f]+|#\d+|[a-z][a-z0-9]*);/gi, (all, name) => {
  if (name[0] === '#') { const code = name[1].toLowerCase() === 'x' ? parseInt(name.slice(2), 16) : parseInt(name.slice(1), 10); return code > 0 && code < 0x110000 ? String.fromCodePoint(code) : all }
  return ENTITIES[name] ?? ENTITIES[name.toLowerCase()] ?? all
})
// Tags that sit inside a word's line: a word is not split by them. Block tags end the run of text they sit in; every
// other tag (a link, a span, a superscript) separates words and leaves the sentence running.
const INLINE = new Set(['b', 'i', 'em', 'strong', 'code', 'small', 'mark', 'abbr', 'u', 's', 'kbd', 'samp', 'var', 'cite', 'q', 'tspan', 'wbr', 'bdi', 'bdo', 'time', 'data'])
const BLOCK = new Set('address article aside blockquote body br caption dd details dialog div dl dt fieldset figcaption figure footer form h1 h2 h3 h4 h5 h6 header hr html li main nav ol p pre section summary table tbody td tfoot th thead tr ul svg text title desc button option select'.split(' '))
const VOID = new Set(['area', 'base', 'br', 'col', 'embed', 'hr', 'img', 'input', 'link', 'meta', 'source', 'track', 'wbr'])
const SKIP = new Set(['script', 'style', 'noscript', 'template', 'head', 'textarea'])
// A figure is traced when a link or one of these says where it comes from: a hover title, a ledger key, a formula, a source.
const TRACE_ATTR = /\s(?:title|aria-describedby|data-(?:k|key|ref|sum|src|source|formula|inputs|trace|cite|cites|ledger|calc))=/i
const NOT_PROSE_NUMBER = /^(?:h[1-6]|nav|code|pre|kbd|samp|th|sup|sub|figcaption|summary|button|label)$/
// A figure in a sentence: not part of a word (B200, P10), a modifier (20-year), or an identifier.
const NUMBER = /(?<![\w.$−+-])[+−-]?\$?\d[\d,]*(?:\.\d+)?(?:%|[kKMBT]\b)?(?![\w]|-[a-z])/g
const LABELLED = /\b(?:section|step|figure|fig\.|table|chart|appendix|page|rank|no\.|item|note|footnote|rung|tier|level|part|q)\s*$/i

export function readHtml(html) {
  const blocks = []
  const stack = []
  let buffer = ''
  let numbers = []
  let role = 'text'
  const where = () => {
    const open = stack.map((e) => e.tag)
    const svg = open.includes('svg')
    const alt = svg && (open.at(-1) === 'title' || open.at(-1) === 'desc')
    const role = alt ? 'alt' : svg ? 'label' : open.some((t) => /^h[1-6]$/.test(t)) ? 'heading' : open.some((t) => t === 'td' || t === 'th') ? 'cell' : 'text'
    return { role, prose: !svg && !open.some((t) => NOT_PROSE_NUMBER.test(t)), traced: stack.some((e) => e.traced) }
  }
  const flush = () => {
    const text = buffer.replace(/\s+/g, ' ').trim()
    if (text) {
      blocks.push({ text, role, numbers })
    }
    buffer = ''; numbers = []; role = 'text'
  }
  const addText = (raw) => {
    if (stack.some((e) => SKIP.has(e.tag))) return
    const text = unescape(raw)
    if (!/\S/.test(text)) { buffer += ' '; return }
    const here = where()
    if (buffer.trim() && role !== here.role) flush()
    role = here.role
    for (const m of text.matchAll(NUMBER)) {
      if (!here.prose) continue
      const all = buffer + text
      const at = buffer.length + m.index
      numbers.push({ value: m[0], traced: here.traced, pre: all.slice(Math.max(0, at - 14), at), context: all.slice(Math.max(0, at - 50), at + m[0].length + 50).replace(/\s+/g, ' ').trim() })
    }
    buffer += text
  }
  const tags = /<!--[\s\S]*?-->|<![^>]*>|<(\/?)([a-zA-Z][\w:-]*)((?:"[^"]*"|'[^']*'|[^>"'])*)>/g
  let last = 0
  for (const m of html.matchAll(tags)) {
    if (m.index > last) addText(html.slice(last, m.index))
    last = m.index + m[0].length
    if (m[2] === undefined) continue
    const tag = m[2].toLowerCase()
    const boundary = () => { if (BLOCK.has(tag)) flush(); else if (!INLINE.has(tag)) buffer += ' ' }
    if (m[1] === '/') {
      const at = stack.map((e) => e.tag).lastIndexOf(tag)
      if (at >= 0) stack.length = at
      boundary()
      continue
    }
    const attrs = m[3]
    boundary()
    if (tag === 'img') { const alt = /\balt=(?:"([^"]*)"|'([^']*)')/i.exec(attrs); if (alt && (alt[1] ?? alt[2]).trim()) { flush(); role = 'alt'; buffer = unescape(alt[1] ?? alt[2]); flush() } }
    if (VOID.has(tag) || (/\/\s*$/.test(attrs) && tag !== 'svg')) continue
    stack.push({ tag, traced: (tag === 'a' && /\shref=/i.test(` ${attrs}`)) || TRACE_ATTR.test(` ${attrs}`) })
  }
  if (last < html.length) addText(html.slice(last))
  flush()
  return blocks
}

export function readMarkdown(text) {
  const blocks = []
  let fenced = false
  for (const raw of text.split('\n')) {
    if (/^\s*(```|~~~)/.test(raw)) { fenced = !fenced; continue }
    if (fenced || /^\s*\|?\s*:?-{2,}/.test(raw)) continue
    const line = raw.replace(/^\s{0,3}(?:#{1,6}\s+|>\s?|[-*+]\s+|\d+[.)]\s+)/, '').replace(/^\s*\|/, '').replace(/\|\s*$/, '')
    for (const cell of /\|/.test(line) && /^\s*\|/.test(raw) ? line.split('|') : [line]) {
      // a link's text, or a footnote mark right after a figure, traces it; the syntax itself is not text
      const links = []
      const marks = []
      let out = ''
      let at = 0
      for (const m of cell.matchAll(/!?\[([^\]]*)\]\(([^)]*)\)|\[\^[^\]]+\]|`[^`]*`|<[^>]+>/g)) {
        out += cell.slice(at, m.index); at = m.index + m[0].length
        if (m[0][0] === '`' || m[0][0] === '<') continue
        if (m[1] !== undefined) { links.push([out.length, out.length + m[1].length]); out += m[1] } else marks.push(out.length)
      }
      out += cell.slice(at)
      const prose = !/^\s*#/.test(raw)
      const numbers = prose ? [...out.matchAll(NUMBER)].map((n) => ({
        value: n[0], traced: links.some(([from, to]) => n.index >= from && n.index < to) || marks.some((p) => p >= n.index + n[0].length && p - (n.index + n[0].length) < 3),
        pre: out.slice(Math.max(0, n.index - 14), n.index), context: out.slice(Math.max(0, n.index - 50), n.index + n[0].length + 50).replace(/\s+/g, ' ').trim() })) : []
      const cleaned = out.replace(/[*_]{1,3}(?=\S)|(?<=\S)[*_]{1,3}/g, (s) => s.replace(/./g, '')).replace(/\s+/g, ' ').trim()
      if (cleaned) blocks.push({ text: cleaned, role: /^\s*#/.test(raw) ? 'heading' : /^\s*\|/.test(raw) ? 'cell' : 'text', numbers })
    }
  }
  return blocks
}

// ---- The measures.

const SENTENCE_END = /(?<=[.!?]["”')\]]?)\s+(?=["“(\[]?[A-Z0-9])/
const ABBREVIATION = /\b(?:e\.g|i\.e|etc|vs|approx|fig|no|dr|mr|mrs|ms|st|inc|ltd|u\.s|u\.k|cf|al)\.$/i
const sentencesOf = (text) => {
  const out = []
  let carry = ''
  for (const part of text.split(SENTENCE_END)) {
    carry = carry ? `${carry} ${part}` : part
    if (!ABBREVIATION.test(carry) && /[.!?]["”')\]]?$/.test(carry)) { out.push(carry); carry = '' }
  }
  if (carry.trim()) out.push(carry)
  return out
}

const SUBJECT = 'model|packet|document|page|report|section|analysis|workbook|deck|memo|tool|write-?up|study|figure|chart|table|work|summary|appendix'
const DOCUMENT_VERB = "does(?:\\s+not|n['’]t)?|do\\s+not|is|are|was|were|will|can|cannot|should|must|shows?|says?|tells?|explains?|covers?|contains?|answers?|presents?|reports?|gives?|lists?|treats?|assumes?|ranks?|picks?|chooses?|makes?|claims?|asserts?|states?|describes?|informs?|prices?|reads?|uses?|holds?|keeps?|takes?|has|have|did"
const META_SUBJECT = new RegExp(`^(?:(?:the|this|these|our|every)\\s+)?(?:${SUBJECT})s?(?:['’]s)?\\s+(?:${DOCUMENT_VERB})\\b`, 'i')
const META_WE = /^(?:we|i)\s+(?:do\s+not|did\s+not|have\s+not|will\s+not|show|explain|cover|present|list|built|build|wrote|used|use|chose|choose|model|priced|price)\b/i
const META_POINTER = /\b(?:this|the)\s+(?:packet|document|page|report|memo|workbook|write-?up)\b|\b(?:this|the next|the following)\s+section\b|\b(?:the )?(?:sections?|rest of (?:this|the) page|pages?)\s+(?:below|above)\b|\bas (?:noted|discussed|mentioned|described|shown)\s+(?:above|below|earlier)\b/i
const SELF_REFERENCE = ['the model', 'this model', 'our model', 'the packet', 'this packet', 'this document', 'this page', 'this report', 'this section', 'the report', 'the document', 'the workbook', 'this analysis']

const NEGATIONS = ['does not', 'do not', 'did not', 'is not', 'are not', 'was not', 'were not', 'has not', 'have not', 'had not', 'will not', 'would not', 'cannot', 'can not', 'could not', 'should not', 'must not', 'not a', 'not an', 'not the', 'never', 'no longer', "isn't", "doesn't", "don't", "aren't", "wasn't", "won't", "can't", "didn't"]
const CORE_NEGATIONS = ['does not', 'is not', 'not a']
// One pattern, longest phrase first: "is not a forecast" is one negation, not two.
const NEGATION_PATTERN = new RegExp(`(?<![\\w-])(?:${[...NEGATIONS].sort((a, b) => b.length - a.length).map((p) => p.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('|')})(?![\\w-])`, 'gi')
const BINARY_CONTRAST = /\bnot\s+(?:just|only|merely|simply)\b[^.;]{0,90}\bbut\b|\b(?:isn['’]t|is not|aren['’]t|are not|doesn['’]t|does not|don['’]t|do not)\b[^.;]{1,70}[,;—–-]\s*(?:it['’]s|it is|they['’]re|they are|but)\b/i

// docs/anti-patterns/copywriting.md, "No-AI-Slop Patterns": the words and phrases it cuts.
const SLOP_WORDS = ['delve', 'foster', 'leverage', 'utilize', 'facilitate', 'empower', 'streamline', 'robust', 'cutting-edge', 'paradigm shift', 'game changer', 'tapestry', 'realm', 'beacon', 'multifaceted', 'meticulous', 'intricate', 'paramount', 'transformative', 'elevate', 'embark', 'supercharge', 'ever-evolving', 'seamless', 'unlock', 'pivotal', 'testament']
// "harness" is a noun in an agent write-up; only the verb is the tell.
const SLOP_VERB = /\bharness(?:es|ed|ing)?\s+(?:the|its|their|our|your|a|an|this|that|these|those|all|every|each)\b/gi
const SLOP_ADVERBS = ['just', 'literally', 'honestly', 'simply', 'actually', 'truly', 'fundamentally', 'importantly', 'crucially', 'inherently', 'inevitably']
const SLOP_PHRASES = ["it's worth noting", 'it is worth noting', "it's important to note", 'it is important to note', 'at the end of the day', 'when it comes to', 'at its core', "in today's world", 'in the age of', 'the reality is', 'the truth is', 'in terms of', 'in order to', 'going forward', "let's dive in", 'here is the thing', "here's the thing", 'let me be clear', 'in conclusion', 'better, faster', 'powerful platform', 'end-to-end']
// "Repository debris is not reader content": author-side commands, local paths, commit ids, branch and worktree names.
const DEBRIS = /\bgit\s+(?:show|log|diff|grep|blame)\b|\b(?:sed|awk|curl|rg)\s+-|\bnpm\s+(?:view|run)\b|(?:^|[\s(])(?:~\/|\/(?:home|Users|mnt|tmp|var)\/)[\w./-]+|\b(?:src|runner|tools|prereg|scripts)\/[\w./-]+\.(?:ts|tsx|js|mjs|py|json)\b|\b(?=[0-9a-f]*\d)(?=[0-9a-f]*[a-f])[0-9a-f]{7,40}\b|\b(?:PR|pull request|issue)\s+#\d+|\b[a-z][a-z0-9]*(?:-[a-z0-9]+)*-20\d{6}[a-z]\b|\bworktree\b|\brc\d{1,3}\b|\bsteer \d{1,2}:\d{2}\b|\bpost-freeze\b|\b(?:counter-|C-|K-|critique )S\d+[a-z]?\b|\b(?:CONT-[A-Z0-9]+-\d+|RQ-[A-Z]+\d+)\b|\brun-[a-z]\b(?![\w-])|\bRun [a-z] register\b|\bflags (?:True|False)\b|\b(?:semantic refresh pending|transport rechecked)\b/i
// A code a sentence uses and the page never defines (a review R10, a finding E1-002, a record OH-4582-02), and words run
// into a number by a writer that dropped its spaces ("ended13:41:38UTC", "all14ModeB"). A quarter, a year and a model are
// the reader's: MiniMax M3, Kimi K3, DeepSeek V4, families the Lab has run on its Router whose versions read as codes.
const CODE = /(?<![\w§.$/-])(?<!\b(?:MiniMax|Kimi|DeepSeek) )(?:[A-Z]\d{1,2}(?:-\d{1,4})?|[A-Z]{2,4}(?:-\d+){2,})(?![\w-]|\.\d)(?!\s+(?:19|20)\d\d\b)/g
const GLUED = /(?<![A-Za-z])[a-z]{4,}[A-Z]*\d{2}|\d(?:[a-z]{4,}|[A-Z][a-z]{2,})/
/** Lab words no reader asked for: the jargon a page is measured against when its play names none (runner/play-parser.mjs). */
export const LAB_JARGON = ['Mode A', 'Mode B', 'release candidate', 'success check', 'checker', 'readback', 'hash', 'handoff', 'Knowledge page', 'run id', 'subagent']

const escapeRegExp = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
// A term matches as a word, with its plural: "draws" and "draw" are one term, so are "P10" and "P10s".
const termPattern = (term) => {
  const stem = term.trim().replace(/(?<=[a-z]{3})(?:es|s)$/i, '')
  return new RegExp(`(?<![\\w-])${escapeRegExp(stem)}(?:e?s)?(?![\\w-])`, 'gi')
}
const phrasePattern = (phrase) => new RegExp(`(?<![\\w-])${escapeRegExp(phrase)}(?![\\w-])`, 'gi')
const count = (text, pattern) => (text.match(pattern) ?? []).length
const trimmed = (text, at = 0, n = 160) => {
  if (text.length <= n) return text.trim()
  const from = Math.max(0, Math.min(at - 40, text.length - n))
  return `${from > 0 ? '…' : ''}${text.slice(from, from + n).trim()}${from + n < text.length ? '…' : ''}`
}

/** The terms a glossary page defines: its definition-list terms, headings, bold lead-ins, table first cells and abbr titles. */
export function definedTerms(source, kind) {
  const found = []
  if (kind === 'html') {
    for (const m of source.matchAll(/<(dt|dfn|th|h[2-6]|abbr)\b[^>]*>([\s\S]*?)<\/\1>/gi)) found.push(m[2])
    for (const m of source.matchAll(/<tr\b[^>]*>\s*<(t[dh])\b[^>]*>([\s\S]*?)<\/\1>/gi)) found.push(m[2])
    for (const m of source.matchAll(/<(?:li|p|td)\b[^>]*>\s*<(?:strong|b|em|code)\b[^>]*>([\s\S]*?)<\/(?:strong|b|em|code)>/gi)) found.push(m[1])
    for (const m of source.matchAll(/<abbr\b[^>]*\btitle=/gi)) found.push(m[0])
    return found.map((t) => unescape(t.replace(/<[^>]+>/g, ' ')).replace(/\s+/g, ' ').trim()).filter(Boolean)
  }
  for (const line of source.split('\n')) {
    const lead = /^\s{0,3}(?:#{1,6}\s+|[-*+]\s+|\d+[.)]\s+)?(?:\*\*|__|`)([^*_`]+)(?:\*\*|__|`)/.exec(line) ?? /^\s{0,3}#{1,6}\s+(.+)$/.exec(line) ?? /^\s*\|\s*([^|]+?)\s*\|/.exec(line) ?? /^\s{0,3}(?:[-*+]\s+)?([^:\n]{2,40}?)\s*(?::|—|–| - )\s+\S/.exec(line)
    if (lead) found.push(lead[1])
  }
  return found.map((t) => t.replace(/[*_`]/g, '').trim()).filter(Boolean)
}

/** Measure the blocks of one page. `standard` carries jargon, the budget and whether figures must be traced; `pageTerms` are the codes it defines. */
export function measure(blocks, standard = {}, glossaryTerms = [], examplesPer = 3, pageTerms = []) {
  const all = blocks.map((b) => b.text).join('\n')
  const visible = blocks.filter((b) => b.role !== 'alt').map((b) => b.text).join('\n')
  const words = count(all, /\S+/g)
  const examples = { meta: [], negations: [], contrast: [], jargon: [], slop: [], debris: [], untraced: [] }
  const keep = (list, item) => { if (list.length < examplesPer) list.push(item) }
  const sentences = blocks.filter((b) => b.role === 'text' || b.role === 'cell' || b.role === 'alt').flatMap((b) => sentencesOf(b.text))
    .filter((s) => count(s, /[A-Za-z]{2,}/g) >= 3 && (/[.!?]["”')\]]?$/.test(s) || count(s, /\S+/g) >= 8))
  let meta = 0
  for (const s of sentences) if (META_SUBJECT.test(s.trim()) || META_WE.test(s.trim()) || META_POINTER.test(s)) { meta++; keep(examples.meta, trimmed(s)) }
  const selfReferences = Object.fromEntries(SELF_REFERENCE.map((p) => [p, count(all, phrasePattern(p))]).filter(([, n]) => n > 0))
  const negations = {}
  for (const m of all.matchAll(NEGATION_PATTERN)) negations[m[0].toLowerCase().replace(/’/g, "'")] = (negations[m[0].toLowerCase().replace(/’/g, "'")] ?? 0) + 1
  for (const s of sentences) if (new RegExp(NEGATION_PATTERN.source, 'i').test(s)) keep(examples.negations, trimmed(s))
  const negationCount = Object.values(negations).reduce((a, b) => a + b, 0)
  let contrast = 0
  for (const s of sentences) if (BINARY_CONTRAST.test(s)) { contrast++; keep(examples.contrast, trimmed(s)) }
  const jargon = {}
  const defined = glossaryTerms.map((t) => t.toLowerCase())
  for (const term of standard.jargon ?? LAB_JARGON) {
    const pattern = termPattern(term)
    const uses = count(all, pattern)
    const stem = term.toLowerCase().replace(/(?<=[a-z]{3})(?:es|s)$/i, '')
    jargon[term] = { uses, glossed: defined.some((d) => d.includes(stem)) }
    if (uses > 0) for (const s of sentences) if (new RegExp(pattern.source, 'i').test(s)) { keep(examples.jargon, trimmed(s)); break }
  }
  const jargonUses = Object.values(jargon).reduce((a, j) => a + j.uses, 0)
  const unglossed = Object.entries(jargon).filter(([, j]) => j.uses > 0 && !j.glossed).map(([term, j]) => ({ term, uses: j.uses }))
  const percentSigns = count(all, /%/g)
  const ps = [...all.matchAll(/\bP(\d{1,2})\b/gi)].map((m) => Number(m[1])), labels = ps.some((p) => ![1, 5, 10, 25, 50, 75, 90, 95, 99].includes(p))
  const percentiles = (labels ? 0 : ps.length) + count(all, /\bpercentiles?\b/gi)
  let slop = 0
  const slopHits = {}
  const patterns = [...SLOP_WORDS, ...SLOP_ADVERBS, ...SLOP_PHRASES].map((word) => [word, phrasePattern(word)]).concat([['harness (verb)', SLOP_VERB]])
  for (const b of blocks) {
    if (b.role === 'label') continue
    for (const [word, pattern] of patterns) for (const m of b.text.matchAll(new RegExp(pattern.source, 'gi'))) { slop++; slopHits[word] = (slopHits[word] ?? 0) + 1; keep(examples.slop, trimmed(b.text, m.index, 120)) }
  }
  let debris = 0
  const defining = [...glossaryTerms, ...pageTerms, ...blocks.filter((b) => b.role === 'cell').map((b) => b.text)]
  const undefinedCode = ([code]) => !/^Q[1-4]$/.test(code) && (labels || !/^P\d+$/.test(code)) && !defining.some((t) => t.split(/\s+/, 2).some((word) => word.replace(/[^\w-]+$/, '') === code))
  const hits = (b) => [...b.text.matchAll(new RegExp(DEBRIS.source, 'gi')), ...(b.role === 'text' ? [...b.text.matchAll(CODE)].filter(undefinedCode) : []), ...[...b.text.matchAll(/\S+/g)].filter(([t]) => GLUED.test(t) && !/:\/\/|^www\./.test(t))]
  for (const b of blocks) for (const m of hits(b)) { debris++; keep(examples.debris, trimmed(b.text, m.index, 100)) }
  let numbers = 0, traced = 0
  for (const b of blocks) for (const n of b.numbers) {
    const digits = n.value.replace(/[^\d]/g, '')
    if (/^(?:19|20)\d\d$/.test(n.value) || LABELLED.test(n.pre) || (digits.length === 1 && !/[%$]/.test(n.value))) continue
    numbers++
    if (n.traced) traced++
    else keep(examples.untraced, n.context)
  }
  const per100 = (n) => (words === 0 ? 0 : Math.round((n / words) * 1000) / 10)
  return {
    words, visibleWords: count(visible, /\S+/g), sentences: sentences.length,
    meta: { sentences: meta, share: sentences.length === 0 ? 0 : Math.round((meta / sentences.length) * 1000) / 10, selfReferences },
    negations: { count: negationCount, per100Words: per100(negationCount), core: CORE_NEGATIONS.reduce((n, p) => n + (negations[p] ?? 0), 0), byPhrase: negations, contrasts: contrast },
    jargon: { uses: jargonUses, per100Words: per100(jargonUses), terms: jargon, unglossed },
    figures: { percentSigns, percentiles, per100Words: per100(percentSigns + percentiles) },
    slop: { count: slop, per100Words: per100(slop), byWord: slopHits },
    debris: { count: debris },
    numbers: { total: numbers, traced, untraced: numbers - traced, share: numbers === 0 ? null : Math.round((traced / numbers) * 1000) / 10 },
    examples,
  }
}

// ---- Pages, the standard and the report.

/** A page glob: `*` is any name within a folder, `**` any depth of folders. */
export const globToRegExp = (glob) => new RegExp(`^${glob.split('/').map((part) => (part === '**' ? '(?:.+)?' : escapeRegExp(part).replace(/\\\*/g, '[^/]*'))).join('/').replace('/(?:.+)?/', '/(?:.+/)?')}$`)
const isPage = (name) => /\.(?:html?|md)$/i.test(name)
function listPages(root) {
  const out = []
  const visit = (dir) => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      if (entry.name.startsWith('.') || entry.name === 'node_modules') continue
      const path = join(dir, entry.name)
      if (entry.isDirectory()) visit(path); else if (isPage(entry.name)) out.push(path)
    }
  }
  visit(root)
  return out.sort()
}

/** Resolve the pages to read: files and directories as given, or the standard's `pages` globs under `base`. */
export function resolvePages(inputs, standard, base) {
  const files = []
  for (const input of inputs) { const path = resolve(input); if (!existsSync(path)) throw new Error(`no such page or directory: ${input}`); (statSync(path).isDirectory() ? listPages(path) : [path]).forEach((p) => files.push(p)) }
  if (files.length === 0) {
    const patterns = (standard.pages ?? []).map(globToRegExp)
    for (const path of listPages(base)) if (patterns.length === 0 || patterns.some((re) => re.test(relative(base, path).split(sep).join('/')))) files.push(path)
  }
  return [...new Set(files)]
}

const combine = (results, standard) => {
  const sum = (pick) => results.reduce((n, r) => n + pick(r), 0)
  const words = sum((r) => r.words)
  const per100 = (n) => (words === 0 ? 0 : Math.round((n / words) * 1000) / 10)
  const terms = {}
  for (const r of results) for (const [term, j] of Object.entries(r.jargon.terms)) terms[term] = { uses: (terms[term]?.uses ?? 0) + j.uses, glossed: j.glossed }
  const merge = (pick) => results.reduce((acc, r) => { for (const [k, n] of Object.entries(pick(r))) acc[k] = (acc[k] ?? 0) + n; return acc }, {})
  const numbers = sum((r) => r.numbers.total)
  const traced = sum((r) => r.numbers.traced)
  const budget = Number.isFinite(standard.words) ? standard.words : null
  const jargonUses = sum((r) => r.jargon.uses)
  return {
    words, visibleWords: sum((r) => r.visibleWords), budget, ratio: budget === null ? null : Math.round((words / budget) * 100) / 100, overBy: budget === null ? null : Math.max(0, words - budget),
    sentences: sum((r) => r.sentences),
    meta: { sentences: sum((r) => r.meta.sentences), share: sum((r) => r.sentences) === 0 ? 0 : Math.round((sum((r) => r.meta.sentences) / sum((r) => r.sentences)) * 1000) / 10, selfReferences: merge((r) => r.meta.selfReferences) },
    negations: { count: sum((r) => r.negations.count), per100Words: per100(sum((r) => r.negations.count)), core: sum((r) => r.negations.core), byPhrase: merge((r) => r.negations.byPhrase), contrasts: sum((r) => r.negations.contrasts) },
    jargon: { uses: jargonUses, per100Words: per100(jargonUses), terms, unglossed: Object.entries(terms).filter(([, j]) => j.uses > 0 && !j.glossed).map(([term, j]) => ({ term, uses: j.uses })) },
    figures: { percentSigns: sum((r) => r.figures.percentSigns), percentiles: sum((r) => r.figures.percentiles), per100Words: per100(sum((r) => r.figures.percentSigns + r.figures.percentiles)) },
    slop: { count: sum((r) => r.slop.count), per100Words: per100(sum((r) => r.slop.count)), byWord: merge((r) => r.slop.byWord) },
    debris: { count: sum((r) => r.debris.count) },
    numbers: { total: numbers, traced, untraced: numbers - traced, share: numbers === 0 ? null : Math.round((traced / numbers) * 1000) / 10 },
  }
}

/** Read and measure pages. `base` is the directory page names are reported relative to. */
export function checkPages(files, standard, base, examples = 3) {
  const read = (path) => ({ path, kind: /\.md$/i.test(path) ? 'md' : 'html', source: readFileSync(path, 'utf8') })
  let glossaryTerms = [], glossary = null
  if (standard.glossary) {
    const path = [resolve(base, standard.glossary), resolve(standard.glossary)].find(existsSync)
    if (path) { const page = read(path); glossaryTerms = definedTerms(page.source, page.kind); glossary = { page: standard.glossary, terms: glossaryTerms.length } }
    else glossary = { page: standard.glossary, terms: 0, missing: true }
  }
  const pages = {}
  for (const path of files) {
    const page = read(path)
    pages[relative(base, path).split(sep).join('/') || basename(path)] = measure(page.kind === 'md' ? readMarkdown(page.source) : readHtml(page.source), standard, glossaryTerms, examples, definedTerms(page.source, page.kind))
  }
  const results = Object.values(pages)
  return { standard: { words: standard.words ?? null, jargon: standard.jargon ?? LAB_JARGON, glossary: standard.glossary ?? null, traced: standard.traced === true }, glossary, total: combine(results, standard), pages }
}

const n0 = (n) => Math.round(n).toLocaleString('en-US')
function render(report) {
  const lines = []
  const row = (name, m, budget) => {
    lines.push(`${name}: ${n0(m.words)} words${m.visibleWords !== m.words ? ` (${n0(m.visibleWords)} visible)` : ''}${budget === null || budget === undefined ? '' : `, budget ${n0(budget)}: ${m.words > budget ? `${n0(m.words - budget)} over` : 'within'}`}`)
    lines.push(`  about itself   ${m.meta.sentences} of ${m.sentences} sentences (${m.meta.share}%); names itself: ${Object.entries(m.meta.selfReferences).map(([p, n]) => `${p} ${n}`).join(', ') || 'none'}`)
    lines.push(`  negations      ${m.negations.count} (${m.negations.per100Words} per 100 words); does not / is not / not a: ${m.negations.core}; "not X, but Y": ${m.negations.contrasts}`)
    lines.push(`  jargon         ${m.jargon.uses} uses (${m.jargon.per100Words} per 100 words)${m.jargon.unglossed.length ? `; no glossary entry: ${m.jargon.unglossed.map((j) => `${j.term} ${j.uses}`).join(', ')}` : ''}`)
    lines.push(`  figures        ${m.figures.percentSigns} percent signs, ${m.figures.percentiles} percentiles (${m.figures.per100Words} per 100 words)`)
    lines.push(`  slop           ${m.slop.count} (${m.slop.per100Words} per 100 words)${Object.keys(m.slop.byWord).length ? `: ${Object.entries(m.slop.byWord).map(([w, c]) => `${w} ${c}`).join(', ')}` : ''}`)
    lines.push(`  author debris  ${m.debris.count}`)
    lines.push(`  numbers        ${m.numbers.traced} of ${m.numbers.total} trace to a source${m.numbers.share === null ? '' : ` (${m.numbers.share}%)`}`)
  }
  row('total', report.total, report.total.budget)
  for (const [name, m] of Object.entries(report.pages)) {
    if (Object.keys(report.pages).length > 1) row(name, m, null)
    const shown = Object.entries(m.examples).filter(([, list]) => list.length)
    for (const [kind, list] of shown) for (const example of list) lines.push(`    ${kind}: ${example}`)
  }
  return lines.join('\n')
}

function main(argv) {
  const { values, positionals } = parseArgs({ args: argv, allowPositionals: true, options: { standard: { type: 'string' }, words: { type: 'string' }, jargon: { type: 'string' }, glossary: { type: 'string' }, traced: { type: 'boolean' }, examples: { type: 'string' }, json: { type: 'boolean' }, help: { type: 'boolean', short: 'h' } } })
  if (values.help) { process.stdout.write(readFileSync(fileURLToPath(import.meta.url), 'utf8').split('\n').slice(1, 22).map((l) => l.replace(/^\/\/ ?/, '')).join('\n') + '\n'); return 0 }
  const standard = values.standard ? JSON.parse(readFileSync(values.standard, 'utf8')) : existsSync('inputs/reader-standard.json') ? JSON.parse(readFileSync('inputs/reader-standard.json', 'utf8')) : {}
  if (values.words) standard.words = Number(values.words)
  if (values.jargon) standard.jargon = values.jargon.split(',').map((t) => t.trim()).filter(Boolean)
  if (values.glossary) standard.glossary = values.glossary
  if (values.traced) standard.traced = true
  const base = positionals.length === 1 && existsSync(positionals[0]) && statSync(positionals[0]).isDirectory() ? resolve(positionals[0]) : positionals.length === 1 ? resolve(positionals[0], '..') : process.cwd()
  const files = resolvePages(positionals, standard, base)
  if (files.length === 0) throw new Error('no pages to read: name a page or directory, or give --standard with pages')
  const report = checkPages(files, standard, base, Number(values.examples ?? 3))
  process.stdout.write(values.json ? `${JSON.stringify(report)}\n` : `${render(report)}\n`)
  return 0
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try { process.exitCode = main(process.argv.slice(2)) } catch (error) { process.stderr.write(`prose: ${error.message}\n`); process.exitCode = 2 }
}
