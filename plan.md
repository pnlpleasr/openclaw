# Implementation Plan: ABI-Based Tool Call Encoding System for OpenClaw

## Overview

Build an Ethereum-style ABI encoding system for tool calls in OpenClaw. This provides deterministic binary encoding of tool invocations with 4-byte selectors (keccak256-based), head/tail encoding for static/dynamic types, and a registry for tool ABIs.

## Type System

**Static types** (fixed-size, encoded in 32-byte words):
- `uint8`..`uint256`, `int8`..`int256` (BigInt for >53 bits)
- `bool` (1 byte, zero-padded to 32 bytes)
- `address` (20 bytes, zero-padded to 32 bytes)
- `bytes1`..`bytes32` (fixed-length byte arrays)

**Dynamic types** (offset pointer in head, data in tail):
- `string` (UTF-8, length-prefixed)
- `bytes` (arbitrary length, length-prefixed)
- `<type>[]` (dynamic arrays), `<type>[N]` (fixed arrays)
- `(type1,type2,...)` (tuples)

## File Structure

```
src/abi/
  errors.ts                 -- Custom error classes
  types.ts                  -- ABI type definitions and interfaces
  keccak.ts                 -- Pure JS keccak-256 implementation
  type-parser.ts            -- Parse canonical type strings ("uint256", "string[]")
  selector.ts               -- 4-byte tool selector computation
  encode.ts                 -- ABI parameter encoding (head/tail layout)
  decode.ts                 -- ABI parameter decoding
  schema-bridge.ts          -- TypeBox JSON Schema -> ABI type bridge
  registry.ts               -- Tool ABI registry (register, lookup)
  index.ts                  -- Public API re-exports
  *.test.ts                 -- Colocated tests for each module
```

## Implementation Steps

### Step 1: `errors.ts` + `types.ts` (no deps)
- Error classes: `AbiEncodeError`, `AbiDecodeError`, `AbiTypeError`, `AbiSelectorCollisionError`
- Core types: `AbiType` (discriminated union), `AbiParam`, `AbiToolDefinition`, `AbiRegistry`
- `WORD_SIZE = 32` constant, `isDynamic()` helper

### Step 2: `keccak.ts` (no deps)
- Pure TypeScript keccak-256 (~200 lines sponge construction)
- Uses keccak padding (`0x01`) not SHA-3 (`0x06`)
- Validated against known Ethereum test vectors
- Export: `keccak256(data: Uint8Array): Uint8Array`

### Step 3: `type-parser.ts` (depends on types)
- Recursive descent parser for Solidity-style type strings
- Handles elementary types, array suffixes, tuples, nested types
- Export: `parseAbiType(canonical: string): AbiType`, `canonicalize(type: AbiType): string`

### Step 4: `selector.ts` (depends on keccak, types)
- `computeSelector(name, inputs)`: keccak256 of `name(type1,type2,...)`, take first 4 bytes
- `selectorToHex(selector)`: convert to `0x...` hex string

### Step 5: `encode.ts` (depends on types, type-parser)
- Standard Ethereum ABI encoding: head section (static values / offset pointers) + tail section (dynamic data)
- Big-endian, right-padded for bytes/string, left-padded for integers
- `encodeParams(types, values): Uint8Array`
- `encodeToolCall(def, values): Uint8Array` (prepends 4-byte selector)
- `encodePacked(...)` for non-padded compact encoding

### Step 6: `decode.ts` (depends on types, type-parser)
- Inverse of encoding: extract selector, follow offsets, decode values
- `decodeParams(types, data): unknown[]`
- `decodeToolCall(registry, calldata): { name, selector, params }`

### Step 7: `schema-bridge.ts` (depends on types, type-parser)
- Bridge TypeBox JSON Schemas to ABI params:
  - `Type.String()` -> `string`
  - `Type.Number()` -> `int256` (or `uint256` if minimum: 0)
  - `Type.Boolean()` -> `bool`
  - `Type.Array(T)` -> `T[]`
  - `Type.Object({...})` -> tuple
  - `Type.Optional(T)` -> same as T (missing = zero value)

### Step 8: `registry.ts` (depends on all above)
- `ToolAbiRegistry` class with `register()`, `registerFromSchema()`, `lookupByName()`, `lookupBySelector()`
- Selector collision detection
- JSON serialization round-trip (`toJSON()` / `fromJSON()`)

### Step 9: `index.ts` (re-exports)

## Tests
- Round-trip encode/decode for all type combinations
- Known Ethereum ABI test vectors (e.g., `transfer(address,uint256)` = `0xa9059cbb`)
- Type parser: elementary, arrays, tuples, nested, invalid strings
- Registry: register, lookup, collision, JSON round-trip
- Schema bridge: real TypeBox schemas -> ABI params

## Key Design Decisions
1. **Pure keccak-256**: No external crypto dependency, validated against test vectors
2. **BigInt for integers**: All int types use BigInt internally; decoder returns BigInt for >53-bit types
3. **Optional params**: Encoded as zero values (matching Solidity defaults)
4. **Selector stability**: Selector changes when schema changes (prevents mismatched encoding)
5. **Self-contained**: No changes to existing tool definitions; `src/abi/` stands alone

## Build Order (parallelizable)
```
errors.ts ──┐
types.ts  ──┼── type-parser.ts ──┬── encode.ts ──┐
keccak.ts ──┴── selector.ts     ├── decode.ts   ├── registry.ts ── index.ts
                                 └── schema-bridge.ts
```
