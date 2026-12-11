# contextmax/ - a self-grading whole-repo bench

One context, no retrieval: the entire repository is sent to the model in a single
request, then the answers are graded against a held key with required facts and
required citations.

```
questions.jsonl   11 questions: derive, cross-artifact, aggregate, refuse, free-money
answer-key.json   the held key: required facts, required citations, refusal flags
grade.js          zero-dependency grader; --self validates the key against the tree
```

## Run

```bash
node contextmax/grade.js --self           # the key checks itself against the repository
node contextmax/grade.js answers.json     # {"q1": "answer text", ...}
```

`--self` fails if any citation in the key does not resolve to a real file and line,
if a question has no key, or if a key has no grading assertion. A fluent key is not
evidence either: the key is checked before any model is scored.

## How it was built

The whole tree was put in one SubQ Savant request - no chunking, no RAG - and the
questions were written to require joins across files: a domain constant to the test
that proves it, the Rust wire codec to the JS SDK, a README number to the loop that
produces it. False-premise questions are graded as refusals. The free-money
questions ask for the drip arithmetic and for an explicit separation of what is
evidenced from what is assumed - a wrong confident answer loses, and so does a
silent one.
