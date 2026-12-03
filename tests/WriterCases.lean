import LexPat

/-!
Direct assertions on the public writer API.

Every check goes through `LexPat.Writer.serialize` after importing the public
`LexPat` root module. The argument is always an `Element` root; text and nested
elements appear only as child content, so a bare text run cannot be a document.
The inputs and the expected documents are literals; the only IO is the failure
message. The assertions bind the complete emitted byte string to the submitted
tree, so an escape that changes, moves or disappears changes the compared bytes.
-/

namespace LexPat.WriterCases

open LexPat
open LexPat.Writer

/-- A document root element with ordered attributes and child content. -/
def elem (name : String) (attributes : Array (String × String) := #[])
    (children : Array Node := #[]) : Element :=
  { name, attributes, children }

/-- A nested element as child content. -/
def child (name : String) (attributes : Array (String × String) := #[])
    (children : Array Node := #[]) : Node :=
  .element (elem name attributes children)

def fail (message : String) : IO Unit :=
  throw (IO.userError message)

def expectBytes (label : String) (res : Except Error ByteArray) (expected : String) :
    IO Unit :=
  match res with
  | .ok bytes =>
    if bytes == expected.toUTF8 then pure ()
    else fail s!"{label}: emitted {repr (String.fromUTF8! bytes)}, expected {repr expected}"
  | .error e => fail s!"{label}: expected success, refused with {repr e}"

def expectError (label : String) (res : Except Error ByteArray) (expected : Error) :
    IO Unit :=
  match res with
  | .error e =>
    if e == expected then pure ()
    else fail s!"{label}: refused with {repr e}, expected {repr expected}"
  | .ok bytes => fail s!"{label}: expected refusal {repr expected}, \
      emitted {repr (String.fromUTF8! bytes)}"

/-- Text escapes `&`, `<`, `>` and CR; tab and LF stay literal. -/
def testTextEscaping : IO Unit := do
  let document := elem "r" #[] #[.text "a&b<c>d\r\ne\tf"]
  expectBytes "text-escapes" (serialize 1024 document)
    "<r>a&amp;b&lt;c&gt;d&#xD;\ne\tf</r>"
  -- A quote is not escaped in text, and an escape is applied exactly once.
  expectBytes "text-quote-and-amp" (serialize 1024 (elem "r" #[] #[.text "&amp;\"'"]))
    "<r>&amp;amp;\"'</r>"

/-- Attribute values escape `&`, `<`, `"`, tab, LF and CR, in order. -/
def testAttributeEscaping : IO Unit := do
  let document := elem "r"
    #[("a", "1&2<3\"4\t5\n6\r7"), ("b", "x>y")] #[]
  expectBytes "attribute-escapes" (serialize 1024 document)
    "<r a=\"1&amp;2&lt;3&quot;4&#x9;5&#xA;6&#xD;7\" b=\"x>y\"/>"

/-- Attributes and children keep the submitted order; nesting is preserved. -/
def testOrderAndNesting : IO Unit := do
  let document := elem "root" #[("k", "v"), ("j", "w")]
    #[.text "t", child "a" #[] #[.text "x"], child "b" #[("c", "d")] #[]]
  expectBytes "order-and-nesting" (serialize 1024 document)
    "<root k=\"v\" j=\"w\">t<a>x</a><b c=\"d\"/></root>"
  -- An element without children is self-closing.
  expectBytes "empty-element" (serialize 1024 (elem "e" #[] #[])) "<e/>"

/-- Colon is a name character and `xmlns` is an ordinary attribute name; the
empty and non-`Name` strings are refused with the typed name error. -/
def testNames : IO Unit := do
  expectBytes "qualified-name" (serialize 1024 (elem "p:a" #[("xmlns:p", "urn:x")] #[]))
    "<p:a xmlns:p=\"urn:x\"/>"
  expectBytes "colon-name" (serialize 1024 (elem ":" #[] #[])) "<:/>"
  expectBytes "underscore-name" (serialize 1024 (elem "_a-b.c" #[] #[])) "<_a-b.c/>"
  expectError "empty-name" (serialize 1024 (elem "" #[] #[])) (.invalidName "")
  expectError "digit-first-name" (serialize 1024 (elem "1a" #[] #[])) (.invalidName "1a")
  expectError "space-in-name" (serialize 1024 (elem "a b" #[] #[])) (.invalidName "a b")
  expectError "dash-first-name" (serialize 1024 (elem "-a" #[] #[])) (.invalidName "-a")
  expectError "attribute-name" (serialize 1024 (elem "r" #[("1a", "v")] #[]))
    (.invalidName "1a")
  expectError "empty-attribute-name" (serialize 1024 (elem "r" #[("", "v")] #[]))
    (.invalidName "")

/-- Non-ASCII and supplementary-plane names keep their UTF-8 bytes. -/
def testUnicodeNames : IO Unit := do
  expectBytes "latin-name" (serialize 1024 (elem "é" #[] #[])) "<é/>"
  let name := String.singleton (Char.ofNat 0x10000)
  expectBytes "supplementary-name" (serialize 1024 (elem name #[] #[.text "x"]))
    s!"<{name}>x</{name}>"

/-- Characters outside the XML 1.0 `Char` production are refused in text and
in attribute values; tab, LF and CR remain legal. -/
def testCharacters : IO Unit := do
  expectError "nul-in-text" (serialize 1024 (elem "r" #[] #[.text (String.singleton (Char.ofNat 0))]))
    (.invalidChar 0)
  expectError "control-in-text"
    (serialize 1024 (elem "r" #[] #[.text (String.singleton (Char.ofNat 1))]))
    (.invalidChar 1)
  expectError "noncharacter-in-text"
    (serialize 1024 (elem "r" #[] #[.text (String.singleton (Char.ofNat 0xFFFE))]))
    (.invalidChar 0xFFFE)
  expectError "nul-in-attribute"
    (serialize 1024 (elem "r" #[("a", String.singleton (Char.ofNat 0))] #[]))
    (.invalidChar 0)
  expectBytes "legal-whitespace" (serialize 1024 (elem "r" #[]
      #[.text "\t\n\r"]))
    "<r>\t\n&#xD;</r>"

/-- A repeated attribute name on one element is refused; different elements may
reuse a name. -/
def testDuplicateAttributes : IO Unit := do
  expectError "duplicate-attribute"
    (serialize 1024 (elem "r" #[("a", "1"), ("b", "2"), ("a", "3")] #[]))
    (.duplicateAttribute "a")
  expectBytes "repeat-across-elements"
    (serialize 1024 (elem "r" #[("a", "1")] #[child "s" #[("a", "2")] #[]]))
    "<r a=\"1\"><s a=\"2\"/></r>"

/-- The byte budget counts emitted UTF-8 bytes, is checked before the append
that would cross it, and refuses without returning a partial document. -/
def testBudget : IO Unit := do
  -- `<r>é</r>` is 8 characters but 9 bytes.
  let latin := elem "r" #[] #[.text "é"]
  expectBytes "multibyte-exact" (serialize 9 latin) "<r>é</r>"
  expectError "multibyte-plus-one" (serialize 8 latin) (.limitExceeded 8)
  -- The escape chunk `&amp;` must fit whole: `<r>&</r>` is 12 bytes.
  let amp := elem "r" #[] #[.text "&"]
  expectBytes "escape-exact" (serialize 12 amp) "<r>&amp;</r>"
  expectError "escape-crossing" (serialize 11 amp) (.limitExceeded 11)
  -- Zero leaves no room for even the opening byte.
  expectError "zero-budget" (serialize 0 (elem "r" #[] #[])) (.limitExceeded 0)
  -- Astral, three-byte and two-byte scalars: 3 + 4 + 3 + 2 + 4 = 16 bytes.
  let mixed := elem "r" #[] #[.text "😀€é"]
  expectBytes "mixed-multibyte-exact" (serialize 16 mixed) "<r>😀€é</r>"
  expectError "mixed-multibyte-plus-one" (serialize 15 mixed) (.limitExceeded 15)

/-- Property-shaped check over literal documents: the exact emitted bytes, the
same bytes at a limit equal to their length, and a refusal one byte short. -/
def testBudgetBoundaryProperty : IO Unit := do
  let documents : List (String × Element × String) :=
    [("nested", elem "root" #[("a", "1"), ("b", "2")]
       #[.text "x&y", child "c" #[] #[.text "\r"], child "d" #[] #[]],
      "<root a=\"1\" b=\"2\">x&amp;y<c>&#xD;</c><d/></root>"),
     ("attributes", elem "r" #[("x", "\t\n\r \"<&"), ("y", ">")] #[],
      "<r x=\"&#x9;&#xA;&#xD; &quot;&lt;&amp;\" y=\">\"/>"),
     ("unicode", elem "é" #[] #[.text "€😀"], "<é>€😀</é>"),
     ("text", elem "t" #[] #[.text "a&b<c>d\r"], "<t>a&amp;b&lt;c&gt;d&#xD;</t>")]
  for (label, document, expected) in documents do
    let bytes := expected.toUTF8
    let size := bytes.size
    expectBytes (label ++ "-large") (serialize 1024 document) expected
    expectBytes (label ++ "-exact") (serialize size document) expected
    expectError (label ++ "-short") (serialize (size - 1) document) (.limitExceeded (size - 1))
    -- Serialization is deterministic for the same input.
    match serialize 1024 document, serialize 1024 document with
    | .ok b1, .ok b2 =>
      if b1 == b2 && b1 == bytes then pure ()
      else fail s!"{label}: repeated serialization differs"
    | _, _ => fail s!"{label}: repeated serialization refused"

def runAll : IO Unit := do
  testTextEscaping
  testAttributeEscaping
  testOrderAndNesting
  testNames
  testUnicodeNames
  testCharacters
  testDuplicateAttributes
  testBudget
  testBudgetBoundaryProperty
  IO.println "WriterCases: all direct writer assertions passed"

end LexPat.WriterCases

/-- Entry point for `lean --run`. -/
def main : IO Unit := LexPat.WriterCases.runAll
