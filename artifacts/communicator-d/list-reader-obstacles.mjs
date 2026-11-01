// Supplemental list count. Raw replies and canonical coldread scores stay unchanged.
// The canonical prompt asks for a list; its scorer counts quotation marks only.
// Count semicolon-delimited listed entries when present, otherwise quoted entries.
import { readFileSync } from 'node:fs';
const result = process.argv.slice(2).map((file) => {
  const raw = readFileSync(file, 'utf8');
  const line = raw.split('Stuck on:')[1]?.trim();
  if (line === undefined) throw new Error(`${file}: missing Stuck on line`);
  const quoted = [...line.matchAll(/["“]([^"”]+)["”]/gu)].map(m => m[1]);
  const items = /^(?:none|nothing|no items)[.!]?$/iu.test(line) ? [] :
    line.includes(';') ? line.split(';').map(s => s.trim()).filter(Boolean) : quoted;
  if (!items.length && !/^(?:none|nothing|no items)[.!]?$/iu.test(line))
    throw new Error(`${file}: list format needs human review`);
  const answers = raw.split('Stuck on:')[0].split('\n').map(s => s.trim()).filter(Boolean);
  if (answers.length !== 3) throw new Error(`${file}: expected three answer lines`);
  return {file, answers, quotedCount:quoted.length, listedCount:items.length, items};
});
process.stdout.write(JSON.stringify(result, null, 2)+'\n');
