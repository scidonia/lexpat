/-
Bounded UTF-8 XML 1.0 writer.

`LexPat.Writer.serialize` turns an element tree into XML 1.0 bytes: element
names, ordered attribute pairs and ordered text children, encoded as UTF-8. Its
argument is an `Element`, so a document always has an element root; text and
nested elements appear only as child content.
Text escapes `&`, `<`, `>` and CR (`&#xD;`), leaving tab and LF literal;
attribute values escape `&`, `<`, `"`, tab (`&#x9;`), LF (`&#xA;`) and CR
(`&#xD;`), so line-end and attribute-value normalization cannot change the
submitted value.

The writer refuses a name that is not an XML `Name`, a character outside the
XML 1.0 `Char` production, a repeated attribute name on one element, and output
past a caller-provided byte limit, each with its own typed error. A colon is an
ordinary name character and `xmlns` is an ordinary attribute name: there is no
namespace resolution. There are no comments, processing instructions, CDATA
sections or DTDs.

The output accumulates in a `ByteArray`, and `out.size + chunk.size ≤ limit` is
checked before every append, so an accepted result never exceeds the limit and a
refused one returns no document at all.
-/
import LexPat.Lexer

namespace LexPat.Writer

mutual
  /-- An XML element: a name, its ordered attributes, and its ordered child
  content. Only an element can be a document root. -/
  structure Element where
    name : String
    /-- Attribute pairs in the order they are emitted. -/
    attributes : Array (String × String) := #[]
    /-- Child content in the order it is emitted. -/
    children : Array Node := #[]
  deriving Repr, Inhabited

  /-- The content of an element: a nested element or a run of character data.
  Text is child content only; it cannot be serialized as a document root. -/
  inductive Node where
    | element (element : Element)
    | text (data : String)
  deriving Repr, Inhabited
end

/-- A child of an element is smaller than the element itself, so serialization
recurses structurally. -/
private theorem sizeOf_lt_of_mem_children {e : Element} {child : Node}
    (h : child ∈ e.children) : sizeOf child < sizeOf (Node.element e) := by
  obtain ⟨name, attributes, children⟩ := e
  have h' := Array.sizeOf_lt_of_mem h
  simp only [Element.mk.sizeOf_spec, Node.element.sizeOf_spec] at h' ⊢
  omega

/-- Why the writer refused to serialize a document. -/
inductive Error where
  /-- The element or attribute name is empty or violates the XML `Name`
  production. -/
  | invalidName (name : String)
  /-- A scalar in text or an attribute value is outside the XML 1.0 `Char`
  production. -/
  | invalidChar (scalar : Nat)
  /-- One element repeats an attribute name. -/
  | duplicateAttribute (name : String)
  /-- The next chunk would make the document exceed the caller's byte limit. -/
  | limitExceeded (limit : Nat)
deriving DecidableEq, Repr

/-- The number of UTF-8 bytes a Unicode scalar value encodes to. -/
private def utf8ByteSize (n : Nat) : Nat :=
  if n < 0x80 then 1 else if n < 0x800 then 2 else if n < 0x10000 then 3 else 4

/-- Append the UTF-8 encoding of a valid Unicode scalar value. -/
private def pushUtf8 (out : ByteArray) (n : Nat) : ByteArray :=
  if n < 0x80 then
    out.push (UInt8.ofNat n)
  else if n < 0x800 then
    out.push (UInt8.ofNat (0xC0 ||| (n >>> 6)))
      |>.push (UInt8.ofNat (0x80 ||| (n &&& 0x3F)))
  else if n < 0x10000 then
    out.push (UInt8.ofNat (0xE0 ||| (n >>> 12)))
      |>.push (UInt8.ofNat (0x80 ||| ((n >>> 6) &&& 0x3F)))
      |>.push (UInt8.ofNat (0x80 ||| (n &&& 0x3F)))
  else
    out.push (UInt8.ofNat (0xF0 ||| (n >>> 18)))
      |>.push (UInt8.ofNat (0x80 ||| ((n >>> 12) &&& 0x3F)))
      |>.push (UInt8.ofNat (0x80 ||| ((n >>> 6) &&& 0x3F)))
      |>.push (UInt8.ofNat (0x80 ||| (n &&& 0x3F)))

/-- Append one byte if the limit leaves room for it. -/
private def pushByte (out : ByteArray) (limit : Nat) (b : UInt8) :
    Except Error ByteArray :=
  if out.size + 1 ≤ limit then .ok (out.push b)
  else .error (.limitExceeded limit)

/-- Append a fixed chunk if the limit leaves room for all of it. -/
private def appendChunk (out : ByteArray) (limit : Nat) (chunk : ByteArray) :
    Except Error ByteArray :=
  if out.size + chunk.size ≤ limit then
    .ok (chunk.foldl (init := out) fun acc b => acc.push b)
  else .error (.limitExceeded limit)

/-- Append one scalar if the limit leaves room for its whole UTF-8 encoding. -/
private def pushScalar (out : ByteArray) (limit : Nat) (n : Nat) :
    Except Error ByteArray :=
  if out.size + utf8ByteSize n ≤ limit then .ok (pushUtf8 out n)
  else .error (.limitExceeded limit)

/-- Append an escape's bytes as one chunk. -/
private def appendEscape (out : ByteArray) (limit : Nat) (escape : String) :
    Except Error ByteArray :=
  appendChunk out limit escape.toUTF8

/-- Whether `name` is a nonempty XML `Name`: an `isNameStartChar`, then
`isNameChar`s. -/
private def checkName (name : String) : Except Error Unit :=
  let (seen, valid) :=
    String.foldl (init := (false, true)) (fun (seen, valid) c =>
      if seen then (true, valid && isNameChar c.toNat)
      else (true, isNameStartChar c.toNat)) name
  if seen && valid then .ok () else .error (.invalidName name)

/-- Append an already validated name, one scalar at a time. -/
private def emitName (out : ByteArray) (limit : Nat) (name : String) :
    Except Error ByteArray :=
  String.foldl (fun acc c => acc.bind fun out => pushScalar out limit c.toNat)
    (.ok out) name

/-- Append character data, escaping `&`, `<`, `>` and CR. Tab and LF stay
literal. -/
private def emitText (out : ByteArray) (limit : Nat) (data : String) :
    Except Error ByteArray :=
  String.foldl (fun acc c =>
    acc.bind fun out =>
      let n := c.toNat
      if !isXmlChar n then .error (.invalidChar n)
      else if n == 0x26 then appendEscape out limit "&amp;"
      else if n == 0x3C then appendEscape out limit "&lt;"
      else if n == 0x3E then appendEscape out limit "&gt;"
      else if n == 0x0D then appendEscape out limit "&#xD;"
      else pushScalar out limit n) (.ok out) data

/-- Append an attribute value, escaping `&`, `<`, `"`, tab, LF and CR. -/
private def emitAttributeValue (out : ByteArray) (limit : Nat) (value : String) :
    Except Error ByteArray :=
  String.foldl (fun acc c =>
    acc.bind fun out =>
      let n := c.toNat
      if !isXmlChar n then .error (.invalidChar n)
      else if n == 0x26 then appendEscape out limit "&amp;"
      else if n == 0x3C then appendEscape out limit "&lt;"
      else if n == 0x22 then appendEscape out limit "&quot;"
      else if n == 0x09 then appendEscape out limit "&#x9;"
      else if n == 0x0A then appendEscape out limit "&#xA;"
      else if n == 0x0D then appendEscape out limit "&#xD;"
      else pushScalar out limit n) (.ok out) value

/-- Append the ordered attributes: ` name="value"` each, after validating every
name and refusing a repeated attribute name on the same element. -/
private def emitAttributes (out : ByteArray) (limit : Nat)
    (attributes : Array (String × String)) : Except Error ByteArray :=
  Id.run do
    let mut out := out
    let mut seen : Array String := #[]
    for (name, value) in attributes do
      match checkName name with
      | .error e => return .error e
      | .ok () => pure ()
      if seen.contains name then return .error (.duplicateAttribute name)
      seen := seen.push name
      match pushByte out limit 0x20 with
      | .error e => return .error e
      | .ok o => out := o
      match emitName out limit name with
      | .error e => return .error e
      | .ok o => out := o
      match pushByte out limit 0x3D with
      | .error e => return .error e
      | .ok o => out := o
      match pushByte out limit 0x22 with
      | .error e => return .error e
      | .ok o => out := o
      match emitAttributeValue out limit value with
      | .error e => return .error e
      | .ok o => out := o
      match pushByte out limit 0x22 with
      | .error e => return .error e
      | .ok o => out := o
    return .ok out

/-- Append one node: an element's markup (self-closing when it has no children)
or a text run. -/
private def emitNode (out : ByteArray) (limit : Nat) (node : Node) :
    Except Error ByteArray :=
  match node with
  | .text data => emitText out limit data
  | .element e => do
    checkName e.name
    let out ← pushByte out limit 0x3C
    let out ← emitName out limit e.name
    let out ← emitAttributes out limit e.attributes
    if e.children.isEmpty then
      let out ← pushByte out limit 0x2F
      pushByte out limit 0x3E
    else
      let out ← pushByte out limit 0x3E
      let out ← e.children.foldlM (fun out child => emitNode out limit child) out
      let out ← pushByte out limit 0x3C
      let out ← pushByte out limit 0x2F
      let out ← emitName out limit e.name
      pushByte out limit 0x3E
termination_by sizeOf node
decreasing_by
  simp_wf
  simpa only [Node.element.sizeOf_spec] using
    sizeOf_lt_of_mem_children ‹_ ∈ e.children›

/-- Serialize the element `root` as UTF-8 XML 1.0 bytes, refusing a result that
would exceed `maxBytes`. -/
def serialize (maxBytes : Nat) (root : Element) : Except Error ByteArray :=
  emitNode ByteArray.empty maxBytes (.element root)

end LexPat.Writer
