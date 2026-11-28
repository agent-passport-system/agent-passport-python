// Generator for the aps-action-ref-v2 / payload_ref cross-implementation
// vector file (tests/cross_impl/action-ref-v2-vectors.json).
//
// Every case, its expected result (accept/reject), its failure code, and its
// expected_provenance are fixed in this script, next to the draft citation
// each case's derivation rests on. This script only fills in digests and
// the TypeScript SDK's own error messages by calling the TS reference
// implementation directly; it does not decide any expected result itself.
// If the TS reference disagrees with a fixed expected result, the script
// exits nonzero and names the offending case instead of silently recording
// whatever TS produced.
//
// The TS repository is located purely through the APS_TS_REPO environment
// variable (a file:// URL is built from it) and the pinned commit purely
// through APS_TS_COMMIT , this file must never contain a local absolute
// path literal, because a pre-commit hook blocks commits containing local
// home paths.
//
// Usage:
//   APS_TS_REPO=/path/to/agent-passport-system \
//   APS_TS_COMMIT=<sha> \
//   npx tsx tests/cross_impl/gen_action_ref_v2_vectors.mts <output.json>

import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { writeFileSync } from 'node:fs'

// -------------------------------------------------------------------------
// Environment / preflight
// -------------------------------------------------------------------------

const tsRepo = process.env.APS_TS_REPO
const tsCommit = process.env.APS_TS_COMMIT
const outPath = process.argv[2]

if (!tsRepo) fail('APS_TS_REPO is not set')
if (!tsCommit) fail('APS_TS_COMMIT is not set')
if (!outPath) fail('output path argument is required')

function fail(message: string): never {
  console.error(`STOP: ${message}`)
  process.exit(1)
}

// Re-verify the precondition already checked once: the TS
// reference must be sitting exactly on the pinned commit with a clean tree.
// This does not embed any path literal , both values are read from the
// environment at run time.
{
  const actualHead = execFileSync('git', ['rev-parse', 'HEAD'], { cwd: tsRepo, encoding: 'utf8' }).trim()
  if (actualHead !== tsCommit) {
    fail(`TS repo HEAD is ${actualHead}, expected ${tsCommit}`)
  }
  const porcelain = execFileSync('git', ['status', '--porcelain'], { cwd: tsRepo, encoding: 'utf8' })
  if (porcelain.trim() !== '') {
    fail(`TS repo is not clean:\n${porcelain}`)
  }
}

const moduleUrl = new URL('src/v2/action-reference/v2.ts', `file://${tsRepo}/`).href
const {
  computeActionRefV2,
  computeActionRefV2FromJson,
  computePayloadRefV1,
  createActionReferenceInputV2,
} = await import(moduleUrl) as {
  computeActionRefV2: (input: unknown) => string
  computeActionRefV2FromJson: (raw: string) => string
  computePayloadRefV1: (payload: unknown) => string
  createActionReferenceInputV2: (input: {
    agent_id: string
    action_type: string
    target: string
    payload_ref: string
    scope_required: readonly string[]
    issued_at: string
    nonce: string
  }) => unknown
}

// -------------------------------------------------------------------------
// Fixed metadata (verbatim, not derived, not invented)
// -------------------------------------------------------------------------

const FAILURE_CODES = [
  { code: 'not_object', meaning: 'input is not a JSON object', draft_lines: '757' },
  { code: 'missing_member', meaning: 'a required member is absent', draft_lines: '757-768' },
  { code: 'unknown_member', meaning: 'a member outside the eight', draft_lines: '813-814' },
  { code: 'duplicate_member', meaning: 'a member name occurs twice in the serialized document, compared after escape decoding', draft_lines: '814-817' },
  { code: 'wrong_profile', meaning: 'profile is not "aps-action-ref-v2"', draft_lines: '789' },
  { code: 'empty_scope_required', meaning: 'scope_required is empty and no applicable profile permits it', draft_lines: '799-800' },
  { code: 'not_string', meaning: 'a string field holds a non-string (number, null, array, object)', draft_lines: '789-799' },
  { code: 'empty_string', meaning: 'a string field or a scope element is ""', draft_lines: '798-799' },
  { code: 'bad_hex', meaning: 'payload_ref not 64 lowercase hex, or nonce not 32 lowercase hex', draft_lines: '793-794, 797-798, 815' },
  { code: 'bad_timestamp', meaning: 'issued_at not exactly YYYY-MM-DDTHH:MM:SS.sssZ, or not a valid calendar instant with seconds 00 through 59, so second 60 is invalid wherever it appears (draft-pidlisnyi-aps-04 section 4.3)', draft_lines: '796-797, 815' },
  { code: 'scope_not_array', meaning: 'scope_required is not an array', draft_lines: '794' },
  { code: 'scope_not_canonical', meaning: 'scope array not NFC, not sorted by UTF-8 bytes, or not duplicate-free', draft_lines: '794-796, 814, 822-824' },
  { code: 'lone_surrogate', meaning: 'a string contains an unpaired UTF-16 surrogate', draft_lines: '819-821' },
  { code: 'non_i_json', meaning: 'a value that is not I-JSON (unsafe integer, non-finite number, invalid JSON text, or a Unicode noncharacter in a string or member name at any depth, RFC 7493 section 2.1)', draft_lines: '814, 804-805' },
  { code: 'empty_scope_required', meaning: 'scope_required is an empty array', draft_lines: '798-800', note: 'no case uses it: the draft leaves the default open, see withheld' },
  { code: 'nesting_limit', meaning: 'a value nested too deeply for an implementation', draft_lines: 'none', note: 'an implementation limit, not a draft rule; no case uses it' },
] as const

const FAILURE_DRAFT_LINES: Record<string, string> = Object.fromEntries(
  FAILURE_CODES.map((row) => [row.code, row.draft_lines]),
)

const WITHHELD: { case: string; reason: string }[] = [
  // Was: scope_required = [], withheld because lines 798-800 let a profile permit an
  // empty array and the input object names no profile, so the default was not determined
  // by the text. A recorded ruling now settles the default: the generic computation
  // refuses, and a caller holding the applicable profile supplies context that permits
  // it. Cases AR-N44 and AR-P44 carry both halves, labelled ruling-derived.
]

const EXPECTED_PROVENANCE_VALUES = {
  'draft-derived':
    'The expected result (accept or reject, the failure code, and any digest the case carries) is fixed by ' +
    "the section 4.1 text alone, or by the RFC 3339 or RFC 7493 provisions it incorporates, independent of " +
    "what the TypeScript SDK's own validation decides: every reject case whose failure code the draft text " +
    'fixes on its own, whether or not its provenance_note explains the rule; every payload_ref digest, a ' +
    'single canonicalization step over an arbitrary I-JSON payload with no validation branches to review; ' +
    'and every accepted object digest computed straight from the section 4.1 formula with canonicalizeJCS, ' +
    "rather than trusted from computeActionRefV2's own accept/reject decision, which is the " +
    'noncharacter-accept cases and is why their provenance_note says so.',
  'ts-conformant-regression':
    "The expected result rests on the corrected TypeScript SDK's own decision for a construction the draft " +
    'text does not by itself fix, once that construction was reviewed against the draft and found to follow ' +
    'it: every accepted object, json and create digest taken directly from computeActionRefV2, ' +
    "computeActionRefV2FromJson or createActionReferenceInputV2's own validate-and-canonicalize pipeline " +
    "(including the create cases' NFC normalization and UTF-8 ordering rule); the SDK's own integer-" +
    "magnitude policy for a payload number the draft's I-JSON reference does not itself bound (RFC 7493 " +
    'section 2.2 states it only as interoperability advice); and a provenance_note case where the draft ' +
    'leaves the exact failure class open and this file pins whichever class the reviewed SDK actually ' +
    'reports.',
  'ruling-derived':
    'The draft names the case but does not fix its outcome, and the expected outcome comes from a ruling ' +
    'recorded by the principal for this programme. Line 799 says all string fields MUST be non-empty ' +
    '"except that a profile MAY permit an empty scope_required array", which leaves open whether the ' +
    'generic computation may permit it itself. The ruling is that it may not: an empty scope_required is ' +
    'refused unless the caller supplies profile context that permits it. These are the cases a later ' +
    'revision would have to state in normative text for the expectation to become draft-derived.',
}

const CROSS_CHECKS = {
  description:
    'Every payload_ref value and every accepted action_ref value in this file is independently recomputed in ' +
    'Python by tests/cross_impl/crosscheck_action_ref_v2_vectors.py, using the rfc8785 package (an RFC 8785 ' +
    'JSON Canonicalization Scheme implementation outside this project, not this project\'s own canonicalizer): ' +
    'payload_ref as sha256(b"APS-ACTION-PAYLOAD-V1\\x00" + rfc8785.dumps(payload)) and an accepted action_ref ' +
    'as sha256(b"APS-ACTION-REF-V2\\x00" + rfc8785.dumps(canonical_input)), both lowercase hex, compared byte ' +
    'for byte against the value recorded in this file. The script does not import agent_passport and does not ' +
    'depend on the TS SDK. A mismatch means the recorded value, the rfc8785 package or the script disagree ' +
    'and must be investigated; agreement shows that two canonicalizers agree on these inputs.',
  command: 'python tests/cross_impl/crosscheck_action_ref_v2_vectors.py',
}

const TS_ERROR_MESSAGES_NOTE =
  "ts_error_message values are the TypeScript SDK's own messages, recorded for reference. They are SDK " +
  'vocabulary, not protocol vocabulary; the normative failure is the failure code.'

// -------------------------------------------------------------------------
// Helpers
// -------------------------------------------------------------------------

type Provenance = 'draft-derived' | 'ts-conformant-regression' | 'ruling-derived'

interface CaseResult {
  id: string
  entry: 'payload' | 'object' | 'json' | 'create'
  [key: string]: unknown
}

const cases: CaseResult[] = []
const counts = {
  total: 0,
  by_entry: { payload: 0, object: 0, json: 0, create: 0 } as Record<string, number>,
  by_expected_provenance: { 'draft-derived': 0, 'ts-conformant-regression': 0, 'ruling-derived': 0 } as Record<string, number>,
}

function record(entry: CaseResult['entry'], provenance: Provenance): void {
  counts.total++
  counts.by_entry[entry]++
  counts.by_expected_provenance[provenance]++
}

/** True for any of the 66 Unicode noncharacters: U+FDD0 through U+FDEF, and
 *  every code point whose low 16 bits are FFFE or FFFF (RFC 7493 section
 *  2.1, by reference to the Unicode Standard). */
function isNoncharacter(codePoint: number): boolean {
  if (codePoint >= 0xfdd0 && codePoint <= 0xfdef) return true
  const low16 = codePoint & 0xffff
  return low16 === 0xfffe || low16 === 0xffff
}

/** Replace every literal Unicode noncharacter code point in `jsonText` with
 *  its JSON \u escape, so the vector file this generator writes never
 *  carries a literal noncharacter byte, only its escape. A BMP
 *  noncharacter becomes one \uXXXX escape in lowercase hex, the same case
 *  JSON.stringify uses for a lone surrogate; a supplementary-plane
 *  noncharacter becomes the \uXXXX\uXXXX surrogate pair JSON.stringify
 *  would itself emit for it. This runs on the already-serialized JSON text,
 *  not on the document object, and only changes spelling: JSON.parse of the
 *  result gives back exactly the same value as JSON.parse of the unescaped
 *  text. */
function escapeNoncharacters(jsonText: string): string {
  let out = ''
  for (let i = 0; i < jsonText.length; i++) {
    const unit = jsonText.charCodeAt(i)
    if (unit >= 0xd800 && unit <= 0xdbff && i + 1 < jsonText.length) {
      const low = jsonText.charCodeAt(i + 1)
      if (low >= 0xdc00 && low <= 0xdfff) {
        const codePoint = (unit - 0xd800) * 0x400 + (low - 0xdc00) + 0x10000
        if (isNoncharacter(codePoint)) {
          out += `\\u${unit.toString(16).padStart(4, '0')}\\u${low.toString(16).padStart(4, '0')}`
        } else {
          out += jsonText[i] + jsonText[i + 1]
        }
        i++
        continue
      }
    }
    out += isNoncharacter(unit) ? `\\u${unit.toString(16).padStart(4, '0')}` : jsonText[i]
  }
  return out
}

function draftLinesForFailure(code: string): string {
  const lines = FAILURE_DRAFT_LINES[code]
  if (!lines) fail(`unknown failure code ${code} referenced by a case`)
  return lines
}

// -------------------------------------------------------------------------
// payload_ref cases
// -------------------------------------------------------------------------

interface PayloadCase {
  id: string
  payload: unknown
  expected: { result: 'accept' } | { result: 'reject'; failure: string }
  provenance?: Provenance
  provenance_note?: string
}

const INTEGER_BOUNDARY_NOTE =
  'Rejection rests on the I-JSON integer boundary both SDKs apply (an integer-valued number above 2**53-1 in magnitude is ' +
  'not accepted). RFC 7493 section 2.2 states that boundary as interoperability advice, so the expected result is the ' +
  'SDK policy for a construction whose TypeScript implementation was reviewed against the draft text and found to ' +
  'follow it, not a value the draft text fixes on its own.'

const NONCHARACTER_REJECT_NOTE =
  'draft-pidlisnyi-aps-03 lines 813-815 require a verifier to reject an object carrying a non-I-JSON value; read ' +
  'with line 204 (JCS runs only over validated I-JSON) and RFC 7493 section 2.1, an I-JSON string or member name ' +
  'must not contain a Unicode noncharacter (U+FDD0 through U+FDEF, or any code point whose low 16 bits are FFFE ' +
  'or FFFF). This rejection applies at every section 4.1 entry point: object, JSON text, create and payload.'

const NONCHARACTER_ACCEPT_NOTE =
  'U+FFFD and U+1F600 are ordinary code points, not Unicode noncharacters, so RFC 7493 section 2.1 admits them ' +
  'and this input is accepted. The expected digest is computed from the section 4.1 formula (APS-ACTION-REF-V2, ' +
  'one zero byte, JCS of the input object) with canonicalizeJCS and checked against computeActionRefV2, the same ' +
  'method the file uses for its other draft-derived digests.'

const payloadCases: PayloadCase[] = [
  { id: 'PR-P01', payload: { amount: '5000', currency: 'USD', merchant: 'example' }, expected: { result: 'accept' } },
  { id: 'PR-P02', payload: {}, expected: { result: 'accept' } },
  { id: 'PR-P03', payload: [], expected: { result: 'accept' } },
  { id: 'PR-P04', payload: { cart: ['sku-1'] }, expected: { result: 'accept' } },
  {
    id: 'PR-P05',
    payload: { a: 1, b: 1.5, c: -0, d: 1.2345e-20, e: 1e-7, f: 0.1, g: -1.25e-10 },
    expected: { result: 'accept' },
    provenance_note:
      'An earlier version of this case also contained the number 1e21, which is integer-valued above ' +
      '2**53-1 and rejected by both SDKs; it is now the reject case PR-N03. The value -0 appears as 0 in ' +
      'this file because JSON serializers write -0 as 0; RFC 8785 also serializes -0 as 0.',
  },
  {
    id: 'PR-P06',
    payload: { '\u20ac': 1, '\r': 2, '\ufb33': 3, '1': 4, '\u{1F600}': 5, '\u0080': 6, '\u00f6': 7 },
    expected: { result: 'accept' },
  },
  {
    id: 'PR-P07',
    payload: { n: null, t: true, f: false, s: 'quote" backslash\\ tab\t newline\n bell\u0007', arr: [1, [2, [3]], { z: 0, a: 0 }] },
    expected: { result: 'accept' },
  },
  { id: 'PR-P08', payload: { u: '\u2028\u2029 \u{1F600} caf\u00e9' }, expected: { result: 'accept' } },
  { id: 'PR-P09', payload: { max: 9007199254740991, min: -9007199254740991 }, expected: { result: 'accept' } },
  { id: 'PR-N01', payload: { big: 9007199254740992 }, expected: { result: 'reject', failure: 'non_i_json' }, provenance: 'ts-conformant-regression', provenance_note: INTEGER_BOUNDARY_NOTE },
  { id: 'PR-N03', payload: { big: 1e21 }, expected: { result: 'reject', failure: 'non_i_json' }, provenance: 'ts-conformant-regression', provenance_note: INTEGER_BOUNDARY_NOTE },
  { id: 'PR-N02', payload: { s: '\uD800' }, expected: { result: 'reject', failure: 'lone_surrogate' } },
]

const payloadRefById = new Map<string, string>()

for (const c of payloadCases) {
  const provenance: Provenance = c.provenance ?? 'draft-derived'
  const draft_lines = c.expected.result === 'accept' ? '804-805' : draftLinesForFailure(c.expected.failure)
  let expectedOut: Record<string, unknown>
  try {
    const ref = computePayloadRefV1(c.payload)
    if (c.expected.result !== 'accept') {
      fail(`${c.id}: TS accepted a payload expected to reject (${c.expected.failure})`)
    }
    payloadRefById.set(c.id, ref)
    expectedOut = { result: 'accept', payload_ref: ref }
  } catch (e) {
    if (c.expected.result !== 'reject') {
      fail(`${c.id}: TS rejected a payload expected to accept: ${(e as Error).message}`)
    }
    expectedOut = { result: 'reject', failure: c.expected.failure, ts_error_message: (e as Error).message }
  }
  record('payload', provenance)
  cases.push({
    id: c.id,
    entry: 'payload',
    input: c.payload,
    expected: expectedOut,
    expected_provenance: provenance,
    draft_lines,
    ...(c.provenance_note ? { provenance_note: c.provenance_note } : {}),
  })
}

// -------------------------------------------------------------------------
// payload_ref cases: section 4.1 rejects noncharacters. Every code
// point below is written as an explicit \u escape (a surrogate pair for a
// supplementary-plane code point), never a literal noncharacter byte.
// -------------------------------------------------------------------------

{
  // U+1FFFE, a noncharacter, surrogate pair \uD83F\uDFFE.
  const payload = { note: 'x' + '\uD83F\uDFFE' }
  let expectedOut: Record<string, unknown>
  try {
    const ref = computePayloadRefV1(payload)
    fail(`PR-N04: TS accepted a payload expected to reject (non_i_json): ${ref}`)
  } catch (e) {
    expectedOut = { result: 'reject', failure: 'non_i_json', ts_error_message: (e as Error).message }
  }
  record('payload', 'draft-derived')
  cases.push({
    id: 'PR-N04',
    entry: 'payload',
    input: payload,
    expected: expectedOut,
    expected_provenance: 'draft-derived',
    draft_lines: '813-815, 204',
    provenance_note: NONCHARACTER_REJECT_NOTE,
  })
}

{
  // U+FDD0, a noncharacter, in a member name.
  const payload = { ['k' + '\uFDD0']: 1 }
  let expectedOut: Record<string, unknown>
  try {
    const ref = computePayloadRefV1(payload)
    fail(`PR-N05: TS accepted a payload expected to reject (non_i_json): ${ref}`)
  } catch (e) {
    expectedOut = { result: 'reject', failure: 'non_i_json', ts_error_message: (e as Error).message }
  }
  record('payload', 'draft-derived')
  cases.push({
    id: 'PR-N05',
    entry: 'payload',
    input: payload,
    expected: expectedOut,
    expected_provenance: 'draft-derived',
    draft_lines: '813-815, 204',
    provenance_note: NONCHARACTER_REJECT_NOTE,
  })
}

{
  // U+FFFF, a noncharacter, in a nested member name.
  const payload = { outer: { ['k' + '\uFFFF']: 1 } }
  let expectedOut: Record<string, unknown>
  try {
    const ref = computePayloadRefV1(payload)
    fail(`PR-N06: TS accepted a payload expected to reject (non_i_json): ${ref}`)
  } catch (e) {
    expectedOut = { result: 'reject', failure: 'non_i_json', ts_error_message: (e as Error).message }
  }
  record('payload', 'draft-derived')
  cases.push({
    id: 'PR-N06',
    entry: 'payload',
    input: payload,
    expected: expectedOut,
    expected_provenance: 'draft-derived',
    draft_lines: '813-815, 204',
    provenance_note: NONCHARACTER_REJECT_NOTE,
  })
}

// -------------------------------------------------------------------------
// BASE input object
// -------------------------------------------------------------------------

const payloadRefP01 = payloadRefById.get('PR-P01')
if (!payloadRefP01) fail('PR-P01 payload_ref unavailable for BASE construction')
const payloadRefP04 = payloadRefById.get('PR-P04')
if (!payloadRefP04) fail('PR-P04 payload_ref unavailable')

const BASE = {
  profile: 'aps-action-ref-v2',
  agent_id: 'did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK',
  action_type: 'commerce_preflight',
  target: 'https://api.example/payments',
  payload_ref: payloadRefP01,
  scope_required: ['commerce:read', 'commerce:write'],
  issued_at: '2026-04-08T12:00:00.000Z',
  nonce: '00112233445566778899aabbccddeeff',
} as const

function base(overrides: Record<string, unknown>): Record<string, unknown> {
  return { ...BASE, ...overrides }
}

// -------------------------------------------------------------------------
// action_ref cases, entry "object"
// -------------------------------------------------------------------------

interface ObjectCase {
  id: string
  input: unknown
  expected: { result: 'accept' } | { result: 'reject'; failure: string }
}

const objectCases: ObjectCase[] = [
  { id: 'AR-P01', input: base({}), expected: { result: 'accept' } },
  { id: 'AR-P02', input: base({ scope_required: ['commerce:write'] }), expected: { result: 'accept' } },
  { id: 'AR-P03', input: base({ target: 'https://api.example/refunds' }), expected: { result: 'accept' } },
  { id: 'AR-P04', input: base({ payload_ref: payloadRefP04 }), expected: { result: 'accept' } },
  { id: 'AR-P05', input: base({ nonce: 'ffeeddccbbaa99887766554433221100' }), expected: { result: 'accept' } },
  { id: 'AR-P06', input: base({ issued_at: '2026-04-08T12:00:00.001Z' }), expected: { result: 'accept' } },
  { id: 'AR-P07', input: base({ scope_required: ['café:read', 'repo:write'] }), expected: { result: 'accept' } },
  { id: 'AR-P08', input: base({ scope_required: ['｡:x', '😀:y'] }), expected: { result: 'accept' } },
  { id: 'AR-P09', input: base({ target: 'https://api.example/p?q="a\\b"\n\u2028' }), expected: { result: 'accept' } },
  { id: 'AR-P10', input: base({ agent_id: 'did:example:😀' }), expected: { result: 'accept' } },
  { id: 'AR-P11', input: base({ issued_at: '2028-02-29T23:59:59.999Z' }), expected: { result: 'accept' } },
  { id: 'AR-P12', input: base({ issued_at: '0001-01-01T00:00:00.000Z' }), expected: { result: 'accept' } },
  { id: 'AR-P13', input: base({ issued_at: '2000-02-29T00:00:00.000Z' }), expected: { result: 'accept' } },
  {
    id: 'AR-P14',
    input: base({
      nonce: '00000000000000000000000000000000',
      payload_ref: 'ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff',
    }),
    expected: { result: 'accept' },
  },
  {
    id: 'AR-P15',
    input: base({
      scope_required: [
        '*', 'commerce:*', 'commerce:read', 'data:read', 'data:write',
        'repo:read', 'repo:write', 'z:1', 'z:10', 'z:2',
      ],
    }),
    expected: { result: 'accept' },
  },
  { id: 'AR-P16', input: base({ target: 'https://api.example/' + 'a'.repeat(980) }), expected: { result: 'accept' } },

  { id: 'AR-N01', input: { ...base({}), extra: 'x' }, expected: { result: 'reject', failure: 'unknown_member' } },
  { id: 'AR-N02', input: (() => { const { nonce, ...rest } = base({}); return rest })(), expected: { result: 'reject', failure: 'missing_member' } },
  { id: 'AR-N03', input: base({ profile: 'aps-action-ref-v1' }), expected: { result: 'reject', failure: 'wrong_profile' } },
  { id: 'AR-N04', input: base({ agent_id: '' }), expected: { result: 'reject', failure: 'empty_string' } },
  { id: 'AR-N05', input: base({ action_type: '' }), expected: { result: 'reject', failure: 'empty_string' } },
  { id: 'AR-N06', input: base({ target: '' }), expected: { result: 'reject', failure: 'empty_string' } },
  { id: 'AR-N07', input: base({ agent_id: 123 }), expected: { result: 'reject', failure: 'not_string' } },
  { id: 'AR-N08', input: base({ target: null }), expected: { result: 'reject', failure: 'not_string' } },
  { id: 'AR-N09', input: base({ payload_ref: payloadRefP01.toUpperCase() }), expected: { result: 'reject', failure: 'bad_hex' } },
  { id: 'AR-N10', input: base({ payload_ref: payloadRefP01.slice(0, 63) }), expected: { result: 'reject', failure: 'bad_hex' } },
  { id: 'AR-N11', input: base({ payload_ref: payloadRefP01.slice(0, 63) + 'g' }), expected: { result: 'reject', failure: 'bad_hex' } },
  { id: 'AR-N12', input: base({ payload_ref: 12345 }), expected: { result: 'reject', failure: 'not_string' } },
  { id: 'AR-N13', input: base({ nonce: BASE.nonce.slice(0, 31) }), expected: { result: 'reject', failure: 'bad_hex' } },
  { id: 'AR-N14', input: base({ nonce: BASE.nonce.toUpperCase() }), expected: { result: 'reject', failure: 'bad_hex' } },
  { id: 'AR-N15', input: base({ issued_at: '2026-04-08T12:00:00Z' }), expected: { result: 'reject', failure: 'bad_timestamp' } },
  { id: 'AR-N16', input: base({ issued_at: '2026-04-08T12:00:00.000000Z' }), expected: { result: 'reject', failure: 'bad_timestamp' } },
  { id: 'AR-N17', input: base({ issued_at: '2026-04-08T12:00:00.000+00:00' }), expected: { result: 'reject', failure: 'bad_timestamp' } },
  { id: 'AR-N18', input: base({ issued_at: '2026-04-08t12:00:00.000z' }), expected: { result: 'reject', failure: 'bad_timestamp' } },
  { id: 'AR-N19', input: base({ issued_at: '2026-02-30T00:00:00.000Z' }), expected: { result: 'reject', failure: 'bad_timestamp' } },
  { id: 'AR-N20', input: base({ issued_at: '2026-04-08T24:00:00.000Z' }), expected: { result: 'reject', failure: 'bad_timestamp' } },
  { id: 'AR-N21', input: base({ issued_at: '2026-13-01T00:00:00.000Z' }), expected: { result: 'reject', failure: 'bad_timestamp' } },
  { id: 'AR-N22', input: base({ issued_at: '2027-02-29T00:00:00.000Z' }), expected: { result: 'reject', failure: 'bad_timestamp' } },
  { id: 'AR-N23', input: base({ issued_at: ['2026-04-08T12:00:00.000Z'] }), expected: { result: 'reject', failure: 'not_string' } },
  { id: 'AR-N24', input: base({ nonce: ['00112233445566778899aabbccddeeff'] }), expected: { result: 'reject', failure: 'not_string' } },
  { id: 'AR-N25', input: base({ payload_ref: [payloadRefP01] }), expected: { result: 'reject', failure: 'not_string' } },
  { id: 'AR-N26', input: base({ payload_ref: [[payloadRefP01]] }), expected: { result: 'reject', failure: 'not_string' } },
  { id: 'AR-N27', input: base({ scope_required: 'commerce:write' }), expected: { result: 'reject', failure: 'scope_not_array' } },
  { id: 'AR-N28', input: base({ scope_required: ['commerce:write', 'commerce:read'] }), expected: { result: 'reject', failure: 'scope_not_canonical' } },
  { id: 'AR-N29', input: base({ scope_required: ['commerce:read', 'commerce:read'] }), expected: { result: 'reject', failure: 'scope_not_canonical' } },
  { id: 'AR-N30', input: base({ scope_required: ['café:read'] }), expected: { result: 'reject', failure: 'scope_not_canonical' } },
  { id: 'AR-N31', input: base({ scope_required: ['😀:y', '｡:x'] }), expected: { result: 'reject', failure: 'scope_not_canonical' } },
  { id: 'AR-N32', input: base({ scope_required: [''] }), expected: { result: 'reject', failure: 'empty_string' } },
  { id: 'AR-N33', input: base({ scope_required: [1] }), expected: { result: 'reject', failure: 'not_string' } },
  {
    id: 'AR-N44',
    input: base({ scope_required: [] }),
    expected: { result: 'reject', failure: 'empty_scope_required' },
    provenance: 'ruling-derived',
    provenance_note:
      'Line 799 puts the permission to carry an empty scope_required in a profile, not in the generic ' +
      'computation, so the generic one refuses. A caller holding the applicable profile supplies the ' +
      'context that permits it, which case AR-P44 covers.',
  },
  {
    id: 'AR-P44',
    input: base({ scope_required: [] }),
    profile_context: { emptyScopeRequiredPermitted: true },
    expected: { result: 'accept' },
    provenance: 'ruling-derived',
    provenance_note:
      'The same input as AR-N44 with profile context that permits an empty scope_required. The context ' +
      'decides admission only: no marker enters the preimage, so this digest is the digest of this input.',
  },
  { id: 'AR-N34', input: base({ agent_id: 'did:example:\uD800' }), expected: { result: 'reject', failure: 'lone_surrogate' } },
  { id: 'AR-N35', input: base({ scope_required: ['\uDC00:x'] }), expected: { result: 'reject', failure: 'lone_surrogate' } },
  { id: 'AR-N36', input: [base({})], expected: { result: 'reject', failure: 'not_object' } },
  { id: 'AR-N37', input: null, expected: { result: 'reject', failure: 'not_object' } },
]

const actionRefById = new Map<string, string>()

for (const c of objectCases) {
  const provenance: Provenance = (c as { provenance?: Provenance }).provenance
    ?? (c.expected.result === 'accept' ? 'ts-conformant-regression' : 'draft-derived')
  const draft_lines = c.expected.result === 'accept' ? '807-808' : draftLinesForFailure(c.expected.failure)
  // Profile context a case supplies, for the one rule the draft puts in a profile rather
  // than in the generic computation: an empty scope_required (line 799). It changes what
  // is admitted and never what is hashed.
  const profileContext = (c as { profile_context?: { emptyScopeRequiredPermitted?: boolean } }).profile_context
  let expectedOut: Record<string, unknown>
  try {
    const ref = computeActionRefV2(c.input, profileContext ?? {})
    if (c.expected.result !== 'accept') {
      fail(`${c.id}: TS accepted an input expected to reject (${c.expected.failure})`)
    }
    actionRefById.set(c.id, ref)
    expectedOut = { result: 'accept', action_ref: ref }
  } catch (e) {
    if (c.expected.result !== 'reject') {
      fail(`${c.id}: TS rejected an input expected to accept: ${(e as Error).message}`)
    }
    expectedOut = { result: 'reject', failure: c.expected.failure, ts_error_message: (e as Error).message }
  }
  record('object', provenance)
  cases.push({
    id: c.id,
    entry: 'object',
    input: c.input,
    ...(profileContext ? { profile_context: profileContext } : {}),
    expected: expectedOut,
    expected_provenance: provenance,
    ...((c as { provenance_note?: string }).provenance_note ? { provenance_note: (c as { provenance_note?: string }).provenance_note } : {}),
    draft_lines,
  })
}

// -------------------------------------------------------------------------
// canonicalizeJCS is used by the section 4.1 formula checks below.
// -------------------------------------------------------------------------

const canonicalJcsModuleUrl = new URL('src/core/canonical-jcs.ts', `file://${tsRepo}/`).href
const { canonicalizeJCS } = (await import(canonicalJcsModuleUrl)) as {
  canonicalizeJCS: (value: unknown) => string
}

// -------------------------------------------------------------------------
// action_ref cases, entry "object": second 60 rejected wherever it appears.
// draft-pidlisnyi-aps-04 section 4.3 rejects the timestamp second value 60,
// including 23:59:60 at month end. AR-N38 was AR-P18 (an accepted
// leap-second case at hour 12). AR-N39 and AR-N40 put the :60 on a day that
// is not the month's last and on minute 58. AR-N45, AR-N46 and AR-N47 were
// AR-P17, AR-P19 and AR-P20, the month-end 23:59:60 values that earlier
// releases accepted. The TS reference must reject every one of them, or this
// script stops without writing.
// -------------------------------------------------------------------------

const SECOND_60_RULE =
  'draft-pidlisnyi-aps-04 section 4.3 rejects the timestamp second value 60 wherever it appears, including 23:59:60 at month end.'

function formerlyAccepted(oldId: string, oldDigest: string): string {
  return (
    `Formerly ${oldId}, an accept case with action_ref ${oldDigest}. Releases up to 4.3.0 (Python) and ` +
    '8.2.0 (TypeScript) accepted this issued_at. ' + SECOND_60_RULE
  )
}

const secondSixtyRejectCases: { id: string; input: Record<string, unknown>; note: string }[] = [
  {
    id: 'AR-N38',
    input: base({ issued_at: '2026-04-08T12:00:60.000Z' }),
    note: 'This case was AR-P18, an accepted leap-second case, before second 60 was restricted. ' + SECOND_60_RULE,
  },
  {
    id: 'AR-N39',
    input: base({ issued_at: '2026-06-29T23:59:60.000Z' }),
    note: SECOND_60_RULE,
  },
  {
    id: 'AR-N40',
    input: base({ issued_at: '2016-12-31T23:58:60.000Z' }),
    note: SECOND_60_RULE,
  },
  {
    id: 'AR-N45',
    input: base({ issued_at: '2016-12-31T23:59:60.000Z' }),
    note: formerlyAccepted('AR-P17', '970594ab1ede3ececd07231e045f2764fc1b5cefad1017df556f98d41ab5a5eb'),
  },
  {
    id: 'AR-N46',
    input: base({ issued_at: '2026-06-30T23:59:60.000Z' }),
    note: formerlyAccepted('AR-P19', 'fd44b4ee89020be294f8faa64968566d7a5589e8392e5a23f2bafc24c9fef1d1'),
  },
  {
    id: 'AR-N47',
    input: base({ issued_at: '2028-02-29T23:59:60.000Z' }),
    note: formerlyAccepted('AR-P20', 'ef4dc5abffef56e46dc797c5ee6b2a4c920cb2e44ae3108d96f1d29e35072bc2'),
  },
]

for (const c of secondSixtyRejectCases) {
  let expectedOut: Record<string, unknown>
  try {
    const ref = computeActionRefV2(c.input)
    fail(`${c.id}: TS accepted an input expected to reject (bad_timestamp): ${ref}`)
  } catch (e) {
    expectedOut = { result: 'reject', failure: 'bad_timestamp', ts_error_message: (e as Error).message }
  }
  record('object', 'draft-derived')
  cases.push({
    id: c.id,
    entry: 'object',
    input: c.input,
    expected: expectedOut,
    expected_provenance: 'draft-derived',
    draft_lines: '796-797',
    provenance_note: c.note,
  })
}

// -------------------------------------------------------------------------
// action_ref cases, entry "object": section 4.1 rejects noncharacters.
// Draft lines 813-815 require a verifier to reject an object
// carrying a non-I-JSON value; read with line 204 (JCS runs only over
// validated I-JSON) and RFC 7493 section 2.1, a noncharacter code point
// (U+FDD0 through U+FDEF, or any code point whose low 16 bits are FFFE or
// FFFF) inside a string or member name is not I-JSON. The two accept cases
// below use ordinary code points (U+FFFD, U+1F600) that are not
// noncharacters, so their expected digest is the section 4.1 formula,
// checked against computeActionRefV2 rather than simply trusted from it.
// Every code point is written as an explicit \u escape (a surrogate pair
// for a supplementary-plane code point), never a literal noncharacter or
// supplementary-plane byte.
// -------------------------------------------------------------------------

{
  const noncharacterAcceptCases: { id: string; input: Record<string, unknown> }[] = [
    // U+FFFD (the replacement character) is an ordinary code point, not a noncharacter.
    { id: 'AR-P21', input: base({ agent_id: BASE.agent_id + '\uFFFD' }) },
    // U+1F600, surrogate pair \uD83D\uDE00, is an ordinary code point, not a noncharacter.
    { id: 'AR-P22', input: base({ target: BASE.target + '\uD83D\uDE00' }) },
  ]
  for (const c of noncharacterAcceptCases) {
    const digest = createHash('sha256')
      .update('APS-ACTION-REF-V2\0' + canonicalizeJCS(c.input), 'utf8')
      .digest('hex')
    try {
      const tsRef = computeActionRefV2(c.input)
      if (tsRef !== digest) {
        fail(`${c.id}: TS computeActionRefV2 digest ${tsRef} does not match the section 4.1 formula digest ${digest}`)
      }
    } catch (e) {
      fail(`${c.id}: TS rejected an input expected to accept per the section 4.1 formula: ${(e as Error).message}`)
    }
    actionRefById.set(c.id, digest)
    record('object', 'draft-derived')
    cases.push({
      id: c.id,
      entry: 'object',
      input: c.input,
      expected: { result: 'accept', action_ref: digest },
      expected_provenance: 'draft-derived',
      draft_lines: '813-815, 204',
      provenance_note: NONCHARACTER_ACCEPT_NOTE,
    })
  }

  const noncharacterRejectCases: { id: string; input: Record<string, unknown> }[] = [
    // U+FDD0, a noncharacter, appended to agent_id.
    { id: 'AR-N41', input: base({ agent_id: BASE.agent_id + '\uFDD0' }) },
    // U+FFFF, a noncharacter, appended to target.
    { id: 'AR-N42', input: base({ target: BASE.target + '\uFFFF' }) },
    // U+10FFFF, a noncharacter, surrogate pair \uDBFF\uDFFF, inside a scope
    // element that still sorts after "commerce:read" by UTF-8 bytes.
    { id: 'AR-N43', input: base({ scope_required: ['commerce:read', 'commerce:write' + '\uDBFF\uDFFF'] }) },
  ]
  for (const c of noncharacterRejectCases) {
    let expectedOut: Record<string, unknown>
    try {
      const ref = computeActionRefV2(c.input)
      fail(`${c.id}: TS accepted an input expected to reject (non_i_json): ${ref}`)
    } catch (e) {
      expectedOut = { result: 'reject', failure: 'non_i_json', ts_error_message: (e as Error).message }
    }
    record('object', 'draft-derived')
    cases.push({
      id: c.id,
      entry: 'object',
      input: c.input,
      expected: expectedOut,
      expected_provenance: 'draft-derived',
      draft_lines: '813-815, 204',
      provenance_note: NONCHARACTER_REJECT_NOTE,
    })
  }
}

// -------------------------------------------------------------------------
// action_ref cases, entry "json"
// -------------------------------------------------------------------------

/** Serialize `entries` (in the given order) as a JSON object text, with a
 *  space after every colon and every comma. Used only for AJ-P01, which
 *  exists to prove the strict parser is order- and whitespace-insensitive. */
function serializeSpaced(entries: [string, unknown][]): string {
  const parts = entries.map(([k, v]) => `${JSON.stringify(k)}: ${JSON.stringify(v)}`)
  return '{' + parts.join(', ') + '}'
}

const AJ_P01_RAW = serializeSpaced([
  ['nonce', BASE.nonce],
  ['issued_at', BASE.issued_at],
  ['scope_required', BASE.scope_required],
  ['payload_ref', BASE.payload_ref],
  ['target', BASE.target],
  ['action_type', BASE.action_type],
  ['agent_id', BASE.agent_id],
  ['profile', BASE.profile],
])

const AJ_N01_INSERT = '"agent_id":"did:example:attacker",'
const AJ_N01_RAW = (() => {
  const plain = JSON.stringify(base({}))
  return '{' + AJ_N01_INSERT + plain.slice(1)
})()

// "escaped duplicate": the inserted member name decodes to the same logical
// name ("agent_id") as AJ-N01, but is written with a JSON \u escape for one
// of its characters, so the duplicate is only visible after escape
// decoding , the exact case draft lines 814-817 describe ("compared after
// escape decoding" / "MUST NOT accept the last occurrence silently").
const AJ_N02_INSERT = '"\\u0061gent_id":"did:example:attacker",'
const AJ_N02_RAW = (() => {
  const plain = JSON.stringify(base({}))
  return '{' + AJ_N02_INSERT + plain.slice(1)
})()

// The JSON *escape text* for a lone high surrogate, not a raw code unit:
// JSON.stringify already emits \uXXXX for an unpaired surrogate (a
// well-formed-JSON.stringify guarantee), so building the target from an
// actual lone-surrogate JS string and then JSON.stringify-ing the object
// produces exactly that escape text in the raw document.
const AJ_N03_RAW = JSON.stringify(base({ target: 'https://api.example/\uD800' }))

const AJ_N04_RAW = JSON.stringify(base({})) + ' {}'

const AJ_N05_RAW = (() => {
  const plain = JSON.stringify(base({}))
  return plain.slice(0, -1) + ',"x":1e400}'
})()

interface JsonCase {
  id: string
  raw: string
  expected: { result: 'accept' } | { result: 'reject'; failure?: string }
  equalsActionRefOf?: string
  provenance?: Provenance
  provenance_note?: string
}

const AJ_N05_PROVENANCE_NOTE =
  'The draft text rejects this document but admits two failure classes here (a non-I-JSON value, or an ' +
  'unknown member). The TypeScript SDK reports non_i_json, and this case pins that class.'

const jsonCases: JsonCase[] = [
  { id: 'AJ-P01', raw: AJ_P01_RAW, expected: { result: 'accept' }, equalsActionRefOf: 'AR-P01' },
  { id: 'AJ-N01', raw: AJ_N01_RAW, expected: { result: 'reject', failure: 'duplicate_member' } },
  { id: 'AJ-N02', raw: AJ_N02_RAW, expected: { result: 'reject', failure: 'duplicate_member' } },
  { id: 'AJ-N03', raw: AJ_N03_RAW, expected: { result: 'reject', failure: 'lone_surrogate' } },
  { id: 'AJ-N04', raw: AJ_N04_RAW, expected: { result: 'reject', failure: 'non_i_json' } },
  {
    id: 'AJ-N05',
    raw: AJ_N05_RAW,
    expected: { result: 'reject' }, // failure class recorded from actual TS behavior
    provenance: 'ts-conformant-regression',
    provenance_note: AJ_N05_PROVENANCE_NOTE,
  },
]

for (const c of jsonCases) {
  let failure = c.expected.result === 'reject' ? c.expected.failure : undefined
  let expectedOut: Record<string, unknown>
  try {
    const ref = computeActionRefV2FromJson(c.raw)
    if (c.expected.result !== 'accept') {
      fail(`${c.id}: TS accepted a JSON document expected to reject`)
    }
    if (c.equalsActionRefOf) {
      const other = actionRefById.get(c.equalsActionRefOf)
      if (ref !== other) {
        fail(`${c.id}: action_ref ${ref} does not equal ${c.equalsActionRefOf} (${other}) as the draft requires`)
      }
    }
    expectedOut = { result: 'accept', action_ref: ref }
  } catch (e) {
    if (c.expected.result !== 'reject') {
      fail(`${c.id}: TS rejected a JSON document expected to accept: ${(e as Error).message}`)
    }
    const message = (e as Error).message
    if (!failure) {
      // AJ-N05 only: the draft leaves the failure class open here, so this
      // records whichever class TS actually reports, STOPping only if TS
      // does not reject at all (handled by the catch itself firing).
      if (/non-finite number|non-I-JSON|IJsonValidationError|unsupported/i.test(message)) {
        failure = 'non_i_json'
      } else if (/unknown field/i.test(message)) {
        failure = 'unknown_member'
      } else {
        fail(`${c.id}: TS rejected but its message matches neither non_i_json nor unknown_member: ${message}`)
      }
    }
    expectedOut = { result: 'reject', failure, ts_error_message: message }
  }
  const provenance: Provenance = c.provenance ?? (c.expected.result === 'accept' ? 'ts-conformant-regression' : 'draft-derived')
  const draft_lines = c.expected.result === 'accept' ? '807-808' : draftLinesForFailure(failure as string)
  record('json', provenance)
  cases.push({
    id: c.id,
    entry: 'json',
    input_json: c.raw,
    expected: expectedOut,
    expected_provenance: provenance,
    draft_lines,
    ...(c.provenance_note ? { provenance_note: c.provenance_note } : {}),
  })
}

// -------------------------------------------------------------------------
// action_ref cases, entry "json": section 4.1 rejects noncharacters.
// -------------------------------------------------------------------------

{
  // The base valid input's JSON text, with action_type's value carrying a
  // literal JSON \u escape for U+FFFF (a noncharacter) rather than a raw
  // code unit, so the noncharacter survives strict JSON parsing intact.
  const AJ_N06_RAW = JSON.stringify(base({})).replace('commerce_preflight', 'commerce_preflight\\uffff')
  let expectedOut: Record<string, unknown>
  try {
    const ref = computeActionRefV2FromJson(AJ_N06_RAW)
    fail(`AJ-N06: TS accepted a JSON document expected to reject (non_i_json): ${ref}`)
  } catch (e) {
    expectedOut = { result: 'reject', failure: 'non_i_json', ts_error_message: (e as Error).message }
  }
  record('json', 'draft-derived')
  cases.push({
    id: 'AJ-N06',
    entry: 'json',
    input_json: AJ_N06_RAW,
    expected: expectedOut,
    expected_provenance: 'draft-derived',
    draft_lines: '813-815, 204',
    provenance_note: NONCHARACTER_REJECT_NOTE,
  })
}

// -------------------------------------------------------------------------
// action_ref cases, entry "create"
// -------------------------------------------------------------------------

interface CreateCase {
  id: string
  scopeInput: string[]
  expected: { result: 'accept' } | { result: 'reject'; failure: string }
  equalsActionRefOf?: string
}

const createCases: CreateCase[] = [
  { id: 'AC-P01', scopeInput: ['repo:write', 'cafe\u0301:read'], expected: { result: 'accept' }, equalsActionRefOf: 'AR-P07' },
  { id: 'AC-P02', scopeInput: ['commerce:write', 'commerce:read'], expected: { result: 'accept' }, equalsActionRefOf: 'AR-P01' },
  { id: 'AC-P03', scopeInput: ['😀:y', '｡:x'], expected: { result: 'accept' }, equalsActionRefOf: 'AR-P08' },
  { id: 'AC-N01', scopeInput: ['caf\u00e9:read', 'cafe\u0301:read'], expected: { result: 'reject', failure: 'scope_not_canonical' } },
]

for (const c of createCases) {
  const createInput = {
    agent_id: BASE.agent_id,
    action_type: BASE.action_type,
    target: BASE.target,
    payload_ref: BASE.payload_ref,
    scope_required: c.scopeInput,
    issued_at: BASE.issued_at,
    nonce: BASE.nonce,
  }
  const provenance: Provenance = c.expected.result === 'accept' ? 'ts-conformant-regression' : 'draft-derived'
  const draft_lines = c.expected.result === 'accept' ? '794-796, 807-808, 819-824' : draftLinesForFailure(c.expected.failure)
  let expectedOut: Record<string, unknown>
  try {
    const canonical = createActionReferenceInputV2(createInput)
    if (c.expected.result !== 'accept') {
      fail(`${c.id}: TS accepted a create input expected to reject (${c.expected.failure})`)
    }
    const ref = computeActionRefV2(canonical)
    if (c.equalsActionRefOf) {
      const other = actionRefById.get(c.equalsActionRefOf)
      if (ref !== other) {
        fail(`${c.id}: action_ref ${ref} does not equal ${c.equalsActionRefOf} (${other}) as the draft requires`)
      }
    }
    expectedOut = { result: 'accept', action_ref: ref, canonical_input: canonical }
  } catch (e) {
    if (c.expected.result !== 'reject') {
      fail(`${c.id}: TS rejected a create input expected to accept: ${(e as Error).message}`)
    }
    expectedOut = { result: 'reject', failure: c.expected.failure, ts_error_message: (e as Error).message }
  }
  record('create', provenance)
  cases.push({
    id: c.id,
    entry: 'create',
    create_input: createInput,
    expected: expectedOut,
    expected_provenance: provenance,
    draft_lines,
  })
}

// -------------------------------------------------------------------------
// action_ref cases, entry "create": section 4.1 rejects noncharacters.
// -------------------------------------------------------------------------

{
  const createInput = {
    agent_id: BASE.agent_id,
    action_type: BASE.action_type,
    target: 'https://api.example/pay' + '\uFDEF', // U+FDEF, a noncharacter.
    payload_ref: BASE.payload_ref,
    scope_required: ['commerce:read'],
    issued_at: BASE.issued_at,
    nonce: BASE.nonce,
  }
  let expectedOut: Record<string, unknown>
  try {
    const canonical = createActionReferenceInputV2(createInput)
    fail(`AC-N02: TS accepted a create input expected to reject (non_i_json): ${JSON.stringify(canonical)}`)
  } catch (e) {
    expectedOut = { result: 'reject', failure: 'non_i_json', ts_error_message: (e as Error).message }
  }
  record('create', 'draft-derived')
  cases.push({
    id: 'AC-N02',
    entry: 'create',
    create_input: createInput,
    expected: expectedOut,
    expected_provenance: 'draft-derived',
    draft_lines: '813-815, 204',
    provenance_note: NONCHARACTER_REJECT_NOTE,
  })
}

// -------------------------------------------------------------------------
// Assemble and write
// -------------------------------------------------------------------------

const document = {
  name: 'aps-action-ref-v2 and payload_ref vectors',
  draft: 'draft-pidlisnyi-aps-03 section 4.1 (published text lines 751-832)',
  generated_from: {
    repository: 'aeoess/agent-passport-system',
    commit: tsCommit,
    module: 'src/v2/action-reference/v2.ts',
    generator: 'tests/cross_impl/gen_action_ref_v2_vectors.mts',
  },
  expected_provenance_values: EXPECTED_PROVENANCE_VALUES,
  failure_codes: FAILURE_CODES,
  withheld: WITHHELD,
  counts,
  cross_checks: CROSS_CHECKS,
  ts_error_messages_note: TS_ERROR_MESSAGES_NOTE,
  cases,
}

writeFileSync(outPath, escapeNoncharacters(JSON.stringify(document, null, 2)) + '\n', 'utf8')
console.log(`wrote ${cases.length} cases to ${outPath}`)
console.log(JSON.stringify(counts, null, 2))
