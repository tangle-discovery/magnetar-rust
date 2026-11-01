#!/usr/bin/env node
// coldread.mjs: three cold readers on the first screen of a reader page, as a number to climb. No dependencies, Node >= 18.
//
//   node coldread.mjs PAGE [--standard FILE]       the prompt each fresh reader gets: it is the play's reader (the first
//                                                  sentence of `use` in inputs/reader-standard.json) and sees only the
//                                                  first 400 words of PAGE (.md as written, .html as its text)
//   node coldread.mjs --score REPLY... [--json]    each reader's three answers and its stuck count, one reply file each
//
// A reader answers in three lines (what should I do; how sure is this; what would change the answer), then "Stuck on:"
// with every word or sentence it could not follow without help. Its count is the quoted items on that line. This script
// makes no model call: the readers are three fresh agents of your run, each given only the prompt; save each reply and
// score them (SKILL.md, step 5). `disco readout coldread <runId>` runs the same readers from the Lab host.
// Exit 0 when it ran; 2 when a page, reply or reader could not be read.
import { existsSync, readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { parseArgs } from 'node:util'
import { fileURLToPath } from 'node:url'
import { readHtml } from './prose.mjs'

/** The reader the standard names: the first sentence of its `use` ("Drew, a founder who is not a lawyer, decides in ten minutes ..."). */
const readerSentence = (use) => String(use ?? '').trim().split(/(?<=[.!?])\s+/u)[0]

/** A page's first screen as the 2026-10-31 measurement cut it: its first 400 space-separated words, line breaks kept; an HTML page's visible text. */
export const firstScreen = (source, html = false) => (html ? readHtml(source).filter((block) => block.role !== 'alt').map((block) => block.text).join('\n') : source).split(' ').slice(0, 400).join(' ')

export const coldPrompt = (use, screen) => `You are the reader this report was written for: ${readerSentence(use)} Below is the first screen of the report your research team sent. Read it once, as you would, and answer in exactly three short lines, using only what this text tells you:
1. What should I do?
2. How sure is this?
3. What would change the answer?
Then one line: "Stuck on:" listing every word or sentence you could not understand without help.

REPORT (first screen):
${screen}`

/** One reply: its three answers (null when missing), whether it gave all three, and the quoted items after "Stuck on:". */
export function scoreReply(text) {
  const at = text.indexOf('Stuck on:')
  const head = at < 0 ? text : text.slice(0, at)
  const answers = [1, 2, 3].map((n) => new RegExp(`^\\W*${n}[.)]\\**\\s*(\\S.*)$`, 'mu').exec(head)?.[1].trim() ?? null)
  const stuck = at < 0 ? [] : [...text.slice(at).matchAll(/["“]([^"”]+)["”]/gu)].map((m) => m[1])
  return { answers, answered: answers.every((answer) => answer !== null), stuck, stuckCount: stuck.length }
}

/** The readers as text; a reader the Lab judged carries `agrees`, whether its first answer is the page's recommendation. */
export const renderScores = (readers) => [
  ...readers.flatMap((r, i) => [`reader ${i + 1}: stuck on ${r.stuckCount}; answered ${r.answers.filter((a) => a !== null).length} of 3${r.agrees === undefined ? '' : `; states the page's recommendation: ${r.agrees === null ? 'unknown' : r.agrees ? 'yes' : 'no'}`}`,
    ...r.answers.map((answer, n) => `  ${n + 1}. ${answer ?? '(no answer)'}`), `  stuck on: ${r.stuck.map((item) => `"${item}"`).join('; ') || 'nothing'}`]),
  `stuck per reader: ${readers.map((r) => r.stuckCount).join('/')}; ${readers.filter((r) => r.answered).length} of ${readers.length} answered all three questions${readers.some((r) => r.agrees !== undefined) ? `; ${readers.filter((r) => r.agrees === true).length} of ${readers.length} state the page's recommendation` : ''}`,
].join('\n')

function main(argv) {
  const { values, positionals } = parseArgs({ args: argv, allowPositionals: true, options: { standard: { type: 'string' }, score: { type: 'boolean' }, json: { type: 'boolean' }, help: { type: 'boolean', short: 'h' } } })
  if (values.help) { process.stdout.write(`${readFileSync(fileURLToPath(import.meta.url), 'utf8').split('\n').slice(1, 13).map((line) => line.replace(/^\/\/ ?/u, '')).join('\n')}\n`); return 0 }
  if (values.score) {
    if (positionals.length === 0) throw new Error('--score needs the reply files')
    const readers = positionals.map((file) => scoreReply(readFileSync(file, 'utf8')))
    process.stdout.write(values.json ? `${JSON.stringify({ readers, stuck: readers.map((r) => r.stuckCount) })}\n` : `${renderScores(readers)}\n`)
    return 0
  }
  const standardFile = values.standard ?? 'inputs/reader-standard.json'
  if (positionals.length !== 1 || !existsSync(standardFile)) throw new Error(`usage: coldread.mjs PAGE [--standard FILE] (no ${standardFile}) | coldread.mjs --score REPLY... [--json]`)
  const { use } = JSON.parse(readFileSync(standardFile, 'utf8'))
  if (!use) throw new Error(`${standardFile} names no reader (use)`)
  process.stdout.write(`${coldPrompt(use, firstScreen(readFileSync(positionals[0], 'utf8'), /\.html?$/iu.test(positionals[0])))}\n`)
  return 0
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try { process.exitCode = main(process.argv.slice(2)) } catch (error) { process.stderr.write(`coldread: ${error.message}\n`); process.exitCode = 2 }
}
