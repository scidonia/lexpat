# Roadmap: bounded XML writer

`lexpat` releases the parser as `v0.1.0`. This roadmap adds the bounded XML
writer that `scidonia/sc-blob` needs for one small, fixed document, as the
`0.2.0` surface. The writer is deliberately narrow: an element tree of a name,
ordered attributes and text children, encoded as UTF-8, with no comments,
processing instructions, CDATA, DTD or namespaces.

Text escapes `&`, `<` and `>`; attribute values escape `&`, `<` and `"`, and
emit tab, line feed and carriage return as character references so attribute
normalization and line-end normalization cannot change the value. The writer
refuses a name that is not an XML name, a character outside the XML 1.0 `Char`
production, a duplicate attribute name, and output past a caller-provided byte
limit, each with a typed error. The byte limit is checked before each append, so
the returned value never exceeds it.

Evidence is independent of the writer's own predicates: the oracle harness
parses every emitted document with the system libexpat and with `LexPat`, and
requires both to report the intended text and ordered attributes.

## Items

- **W1 — bounded writer core.** `LexPat.Writer` with the tree, escaping,
  refusals and byte budget; unit and property checks in `tests/WriterCases.lean`;
  module registration and the `0.2.0` package version.
- **W2 — oracle differential.** The emitted bytes are parsed by libexpat and by
  `LexPat`, with negative controls.
- **W3 — documentation.** README and the writer's limit notes.

W2 and W3 consume the writer API from W1 and run in parallel once W1 lands.

```json
{
  "version": 2,
  "collector": "dag/xml-writer",
  "base": "origin/main",
  "merge": "merge",
  "delivery": "branch",
  "ci": "advisory",
  "gate": "nix develop -c bash -c 'lake build && bash tests/no-admits.sh'",
  "interfaces": [
    {
      "id": "WRITER",
      "name": "bounded XML writer API",
      "owner": "W1",
      "surface": ["LexPat/Writer.lean", "LexPat.lean"]
    }
  ],
  "settlements": [],
  "items": [
    {
      "id": "W1",
      "title": "Bounded XML writer core",
      "outcome": "LexPat.Writer emits a bounded UTF-8 XML 1.0 element tree with escaped text and attribute values, and refuses an invalid name, an invalid XML character, a duplicate attribute name and output past a caller-provided byte limit with a typed error; the package version is 0.2.0.",
      "dependsOn": [],
      "ownedPaths": ["LexPat/Writer.lean", "LexPat.lean", "lakefile.lean", "tests/WriterCases.lean"],
      "overlap": "exclusive",
      "order": 1,
      "profile": "Assurance",
      "workflow": "build-first",
      "evidence": ["tests/WriterCases.lean asserts the exact emitted bytes for text and attribute escaping", "each refused input returns its typed error, and the byte budget is checked before the append that would cross it", "a control mutates one escape and the byte assertion fails", "lake build and tests/no-admits.sh run clean"],
      "commit": "Add a bounded XML writer"
    },
    {
      "id": "W2",
      "title": "Writer oracle differential",
      "outcome": "A harness parses every emitted writer document with the system libexpat and with LexPat, requires both to accept it and to report the intended text and ordered attributes, and detects a mutated escape, an oversize refusal and an invalid-character refusal.",
      "dependsOn": ["W1"],
      "consumes": ["WRITER"],
      "ownedPaths": ["tests/writer-differential.py"],
      "overlap": "exclusive",
      "order": 2,
      "profile": "Standard",
      "workflow": "build-first",
      "evidence": ["the harness compares libexpat's and LexPat's parsed text and ordered attributes for every emitted document", "a mutated escape is detected by the same comparison", "the oversize and invalid-character cases observe the typed refusals"],
      "commit": "Check writer output against libexpat"
    },
    {
      "id": "W3",
      "title": "Writer documentation",
      "outcome": "The README and the writer's notes describe the bounded writer, its escaping set, its byte budget and its refused inputs.",
      "dependsOn": ["W1"],
      "consumes": ["WRITER"],
      "ownedPaths": ["README.md", "docs/writer.md"],
      "overlap": "exclusive",
      "order": 3,
      "profile": "Focused",
      "workflow": "build-first",
      "evidence": ["the documented escaping set matches the bytes asserted in tests/WriterCases.lean", "the documented budget and refusals match the types and checks in LexPat/Writer.lean"],
      "commit": "Document the bounded XML writer"
    }
  ]
}
```
