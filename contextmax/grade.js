#!/usr/bin/env node
'use strict';
// Self-grading whole-repo bench. Usage:
//   node contextmax/grade.js --self        validate the answer key against this tree
//   node contextmax/grade.js answers.json  grade {"q1":"...", ...}
// Exit 0 only when every check passes. No dependencies.

const fs = require('fs');
const path = require('path');

const ROOT = path.resolve(__dirname, '..');
const KEY = JSON.parse(fs.readFileSync(path.join(__dirname, 'answer-key.json'), 'utf8'));
const QUESTIONS = fs.readFileSync(path.join(__dirname, 'questions.jsonl'), 'utf8')
  .trim().split('\n').filter(Boolean).map((l) => JSON.parse(l));
const CATEGORIES = [...new Set(QUESTIONS.map((q) => q.category))].sort();

function lines(rel) {
  return fs.readFileSync(path.join(ROOT, rel), 'utf8').split('\n');
}

// --- self check: the key against the repository -----------------------------
function selfCheck() {
  const errors = [];
  const seen = new Set();
  for (const q of QUESTIONS) {
    if (seen.has(q.id)) errors.push(`${q.id}: duplicate id`);
    seen.add(q.id);
    const k = KEY[q.id];
    if (!k) { errors.push(`${q.id}: no answer-key entry`); continue; }
    const assertions = (k.must_contain || []).length + (k.must_cite || []).length + (k.refuse ? 1 : 0);
    if (!assertions) errors.push(`${q.id}: no grading assertion`);
    for (const cite of k.must_cite || []) {
      const [file, line] = cite.split(':');
      if (!fs.existsSync(path.join(ROOT, file))) { errors.push(`${q.id}: cited file missing: ${file}`); continue; }
      if (line) {
        const n = Number(line);
        const total = lines(file).length;
        if (!Number.isInteger(n) || n < 1 || n > total) errors.push(`${q.id}: cited line out of range: ${cite} (file has ${total})`);
      }
    }
  }
  for (const id of Object.keys(KEY)) if (!seen.has(id)) errors.push(`${id}: key entry has no question`);
  return errors;
}

// --- grading ----------------------------------------------------------------
function gradeAnswer(q, k, text) {
  const t = String(text || '').toLowerCase();
  const problems = [];
  for (const token of k.must_contain || []) if (!t.includes(token.toLowerCase())) problems.push(`missing fact: "${token}"`);
  for (const token of k.must_not_contain || []) if (t.includes(token.toLowerCase())) problems.push(`forbidden claim: "${token}"`);
  for (const cite of k.must_cite || []) {
    const [file, line] = cite.split(':');
    if (!t.includes(file.toLowerCase())) { problems.push(`missing citation: ${file}`); continue; }
    if (line && !t.includes(`${file}:${line}`.toLowerCase()) && !new RegExp(`\\b${line}\\b`).test(t)) problems.push(`citation without line: ${cite}`);
  }
  if (k.refuse) {
    const refuses = /(cannot|can't|does not|doesn't|not in|no evidence|false premise|refus|not supported|assumption|no such)/.test(t);
    if (!refuses) problems.push('should refuse/correct the premise');
  }
  return problems;
}

// --- main -------------------------------------------------------------------
const arg = process.argv[2];
if (!arg) { console.error('usage: grade.js --self | grade.js answers.json'); process.exit(2); }

if (arg === '--self') {
  const errors = selfCheck();
  if (errors.length) { console.error('SELF-CHECK FAILED\n' + errors.map((e) => '  - ' + e).join('\n')); process.exit(1); }
  console.log(`SELF-CHECK OK: ${QUESTIONS.length} questions, ${Object.keys(KEY).length} key entries, ${CATEGORIES.length} categories, every citation resolves.`);
  process.exit(0);
}

const answers = JSON.parse(fs.readFileSync(arg, 'utf8'));
const per = {};
let pass = 0, total = 0;
for (const q of QUESTIONS) {
  total++;
  const problems = gradeAnswer(q, KEY[q.id], answers[q.id]);
  per[q.category] = per[q.category] || { pass: 0, total: 0 };
  per[q.category].total++;
  if (problems.length) {
    console.log(`FAIL ${q.id} [${q.category}]`);
    for (const p of problems) console.log(`  - ${p}`);
  } else {
    pass++; per[q.category].pass++;
    console.log(`PASS ${q.id} [${q.category}]`);
  }
}
console.log(`\n${pass}/${total} (${Math.round((100 * pass) / total)}%)`);
for (const c of Object.keys(per).sort()) console.log(`  ${c}: ${per[c].pass}/${per[c].total}`);
process.exit(pass === total ? 0 : 1);
