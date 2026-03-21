# ABI-Based Tool Call Encoding

This guide explains how to encode and decode tool calls using an ABI (Application Binary Interface) inspired by Ethereum's contract ABI. The system provides a deterministic, compact binary representation of tool call parameters that can be used for hashing, on-chain attestation, inter-gateway communication, and compact transport.

## Overview

In OpenClaw, tools are defined with JSON Schema parameters (via TypeBox). The ABI encoding layer sits **alongside** this existing system as an opt-in translation layer:

```
┌──────────────────────────────────────────────────────┐
│  Tool Definition (TypeBox / JSON Schema)             │
│  { name: "memory_search",                            │
│    parameters: Type.Object({                         │
│      query: Type.String(),                           │
│      maxResults: Type.Number() }) }                  │
└──────────────┬───────────────────────────────────────┘
               │
       toolToAbi()          ← JSON Schema → ABI type mapping
               │
               ▼
┌──────────────────────────────────────────────────────┐
│  ABI Definition                                      │
│  { name: "memory_search",                            │
│    inputs: [                                         │
│      { name: "query", type: { kind: "string" } },   │
│      { name: "maxResults",                           │
│        type: { kind: "uint", bits: 256 } } ] }      │
└──────────────┬───────────────────────────────────────┘
               │
     encodeToolCall()       ← deterministic binary encoding
               │
               ▼
┌──────────────────────────────────────────────────────┐
│  Binary Output                                       │
│  [4-byte selector | ABI-encoded parameters]          │
│  0xa9059cbb 0000...0020 0000...0005 ...              │
└──────────────────────────────────────────────────────┘
```

## Concepts

### Tool Selector (4 bytes)

Every tool gets a unique 4-byte identifier derived from its **canonical signature**:

```
signature  = "memory_search(string,uint256)"
selector   = sha256(signature)[0..4]
           = 0x1a2b3c4d
```

This is analogous to Ethereum's function selector (`keccak256(sig)[0:4]`), but uses SHA-256 since we don't need on-chain compatibility and `node:crypto` already provides it.

The canonical signature is built from the tool name and the ordered ABI type names of its inputs:

```
toolName(type1,type2,...,typeN)
```

For tuple (struct) types, parenthesized component types are inlined:

```
create_event(string,(uint256,uint256),bool)
```

### ABI Type System

The ABI type system distinguishes **static** types (fixed 32-byte encoding) from **dynamic** types (offset-based encoding with variable-length tail data).

#### Static Types

| Type | Description | Encoding |
|------|-------------|----------|
| `uint<N>` | Unsigned integer (N = 8,16,32,64,128,256) | Big-endian, left-padded to 32 bytes |
| `int<N>` | Signed integer (N = 8,16,32,64,128,256) | Two's complement, sign-extended to 32 bytes |
| `bool` | Boolean | `0` or `1`, left-padded to 32 bytes |
| `address` | 20-byte identifier | Left-padded to 32 bytes |
| `bytes<N>` | Fixed-length bytes (N = 1..32) | Right-padded to 32 bytes |

#### Dynamic Types

| Type | Description | Encoding |
|------|-------------|----------|
| `string` | UTF-8 string | Length prefix (32 bytes) + UTF-8 data + right-pad to 32-byte boundary |
| `bytes` | Dynamic byte array | Length prefix (32 bytes) + data + right-pad |
| `T[]` | Dynamic-length array | Length prefix + encoded elements |
| `T[N]` | Fixed-length array | Encoded elements (no length prefix) |
| `tuple` | Struct/record | Concatenated component encoding (recursive head/tail) |

### Head/Tail Encoding Layout

Parameters are encoded using Ethereum's head/tail scheme. Each parameter occupies one **slot** in the head section:

- **Static** parameters: the value is placed directly in the head (32 bytes).
- **Dynamic** parameters: the head contains a `uint256` offset pointing to where the data begins in the tail section.

```
┌─────────────────── Head ───────────────────┐
│ param[0]: value (static) or offset (dyn)   │  32 bytes
│ param[1]: value (static) or offset (dyn)   │  32 bytes
│ ...                                        │
├─────────────────── Tail ───────────────────┤
│ param[1] data: length + padded content     │  variable
│ ...                                        │
└────────────────────────────────────────────┘
```

## Type Mapping: JSON Schema → ABI

When converting existing OpenClaw tool definitions (TypeBox/JSON Schema) to ABI definitions, the following mapping applies:

| JSON Schema | ABI Type | Notes |
|-------------|----------|-------|
| `type: "string"` | `string` | Dynamic encoding |
| `type: "number"` | `uint256` | Default; override with `x-abi-type` |
| `type: "integer"` | `uint256` | Default; override with `x-abi-type` |
| `type: "boolean"` | `bool` | Static encoding |
| `type: "object"` | `tuple` | Components from `properties` |
| `type: "array"` | `T[]` | Element type from `items` |
| `enum` (string) | `string` | Enum values validated at application layer |

To override the default numeric mapping, annotate the TypeBox schema:

```typescript
const MyToolSchema = Type.Object({
  amount: Type.Number({ "x-abi-type": "int256" }),
  count:  Type.Number({ "x-abi-type": "uint32" }),
});
```

## Usage Guide

### 1. Convert a Tool Definition to ABI

```typescript
import { toolToAbi } from "../abi/index.js";

const memorySearchTool = {
  name: "memory_search",
  parameters: Type.Object({
    query: Type.String({ description: "Search query" }),
    maxResults: Type.Number({ description: "Max results to return" }),
  }),
  // ...
};

const abiDef = toolToAbi(memorySearchTool);
// {
//   name: "memory_search",
//   inputs: [
//     { name: "query", type: { kind: "string" } },
//     { name: "maxResults", type: { kind: "uint", bits: 256 } }
//   ],
//   outputs: []
// }
```

### 2. Compute the Tool Selector

```typescript
import { computeSelector, computeSignature, selectorToHex } from "../abi/index.js";

const sig = computeSignature(abiDef);
// "memory_search(string,uint256)"

const selector = computeSelector(abiDef);
// Uint8Array(4) [ 0x1a, 0x2b, 0x3c, 0x4d ]

const hex = selectorToHex(selector);
// "0x1a2b3c4d"
```

### 3. Encode a Tool Call

```typescript
import { encodeToolCall } from "../abi/index.js";

const encoded = encodeToolCall(abiDef, {
  query: "recent conversations",
  maxResults: 10,
});
// Uint8Array: [selector (4 bytes) | ABI-encoded params]
```

The binary layout for this call:

```
Bytes 0-3:    selector (4 bytes)
---- Head ----
Bytes 4-35:   offset to "query" data (= 0x40, i.e. 64)
Bytes 36-67:  maxResults value (= 0x0a, i.e. 10)
---- Tail ----
Bytes 68-99:  query string length (= 0x14, i.e. 20)
Bytes 100-131: "recent conversations" UTF-8, right-padded to 32 bytes
```

### 4. Decode a Tool Call

```typescript
import { AbiRegistry, decodeToolCall } from "../abi/index.js";

// Build a registry from known tool ABIs
const registry = new AbiRegistry();
registry.register(abiDef);

const result = decodeToolCall(registry, encoded);
// {
//   selector: "0x1a2b3c4d",
//   name: "memory_search",
//   params: { query: "recent conversations", maxResults: 10n }
// }
```

Note: integers wider than 53 bits are returned as `bigint` to avoid JavaScript precision loss.

### 5. Build a Registry from Existing Tools

```typescript
import { buildAbiRegistryFromTools } from "../agents/abi-bridge.js";

const tools: AnyAgentTool[] = [memorySearchTool, canvasTool, browserTool];
const registry = buildAbiRegistryFromTools(tools);

// Look up by selector
const def = registry.lookup("0x1a2b3c4d");

// Look up by name
const def2 = registry.lookupByName("memory_search");

// Serialize for transport
const json = registry.toJSON();
const restored = AbiRegistry.fromJSON(json);
```

## Encoding Examples

### Static-only parameters

```typescript
// Tool: set_volume(uint8,bool)
// Call: set_volume(75, true)

// Head only (no tail needed):
// [selector]
// [00...004b]  ← 75 as uint256
// [00...0001]  ← true as uint256
```

### Mixed static and dynamic

```typescript
// Tool: send_message(string,uint256,bool)
// Call: send_message("hello", 42, true)

// [selector]
// ---- Head ----
// [00...0060]  ← offset to string data (96 = 3 × 32)
// [00...002a]  ← 42
// [00...0001]  ← true
// ---- Tail ----
// [00...0005]  ← string length (5)
// [68656c6c6f00...00]  ← "hello" right-padded to 32
```

### Nested tuple

```typescript
// Tool: create_event(string,(uint256,uint256))
// ABI signature: "create_event(string,(uint256,uint256))"

// Call: create_event("standup", { start: 1700000000, end: 1700003600 })

// [selector]
// ---- Head ----
// [00...0040]  ← offset to string data (64)
// [00...0080]  ← offset to tuple data (128)
// ---- Tail ----
// [00...0007]  ← string length (7)
// [7374616e64757000...00]  ← "standup" padded
// ---- Tuple (inline, both components static) ----
// [00...65a0bc00]  ← 1700000000
// [00...65a0ca10]  ← 1700003600
```

### Dynamic array

```typescript
// Tool: tag_items(string[])
// Call: tag_items(["urgent", "bug"])

// [selector]
// ---- Head ----
// [00...0020]  ← offset to array data (32)
// ---- Tail ----
// [00...0002]  ← array length (2)
// [00...0040]  ← offset to element 0 within array encoding
// [00...0080]  ← offset to element 1 within array encoding
// [00...0006]  ← "urgent" length
// [757267656e7400...00]  ← "urgent" padded
// [00...0003]  ← "bug" length
// [62756700...00]  ← "bug" padded
```

## ABI JSON Format

Tool ABI definitions can be serialized as JSON for transport or storage:

```json
[
  {
    "name": "memory_search",
    "type": "tool",
    "inputs": [
      { "name": "query", "type": "string" },
      { "name": "maxResults", "type": "uint256" }
    ],
    "outputs": [
      { "name": "results", "type": "(string,uint256)[]" }
    ]
  },
  {
    "name": "send_message",
    "type": "tool",
    "inputs": [
      { "name": "content", "type": "string" },
      { "name": "channelId", "type": "uint256" },
      { "name": "urgent", "type": "bool" }
    ],
    "outputs": [
      { "name": "success", "type": "bool" }
    ]
  }
]
```

This format mirrors Solidity's ABI JSON and can be parsed with `parseAbiJson()`.

## Architecture

### Module Layout

```
src/abi/
├── types.ts        Type system (AbiType, AbiParam, isStaticType, canonicalTypeName)
├── selector.ts     Selector computation (computeSignature, computeSelector)
├── encode.ts       Binary encoding (encodeParams, encodeToolCall)
├── decode.ts       Binary decoding (decodeParams, decodeToolCall)
├── registry.ts     ABI registry + toolToAbi converter
├── schema.ts       ABI JSON schema validation (TypeBox)
├── index.ts        Barrel export
├── types.test.ts
├── selector.test.ts
├── encode.test.ts
├── decode.test.ts
└── registry.test.ts

src/agents/
└── abi-bridge.ts   Bridge: existing AgentTool[] ↔ ABI registry
```

### Design Decisions

| Decision | Choice | Rationale |
|----------|--------|-----------|
| Hash function | SHA-256 | Already used in `tool-call-id.ts`; no new dependencies. Swap to keccak256 later via `@noble/hashes` if Ethereum interop is needed. |
| Word size | 32 bytes | Matches Ethereum ABI for consistency. Enables hex-dump debugging. |
| Numeric default | `uint256` | JSON Schema `number`/`integer` maps to unsigned 256-bit. Override via `x-abi-type` annotation. |
| BigInt for large ints | Yes | Decoder returns `bigint` for any `uint`/`int` with `bits > 53` to prevent precision loss. Encoder accepts both `number` and `bigint`. |
| Separate module | `src/abi/` | Cross-cutting concern; not agent-specific. Could serve inter-gateway or on-chain use cases. |
| No new dependencies | Yes | Pure TypeScript using `node:crypto` and `@sinclair/typebox` (already in the project). |

### Integration with Existing Tool Pipeline

The ABI layer is **opt-in** and does not modify the existing JSON-based tool call flow:

```
Existing pipeline (unchanged):
  Tool definitions → normalizeToolParameters → provider API → JSON tool calls

ABI pipeline (additive):
  Tool definitions → toolToAbi → AbiRegistry
  JSON tool calls  → encodeToolCall → binary (for hashing, transport, etc.)
  Binary           → decodeToolCall → JSON tool calls
```

## Selector Collision Handling

The 4-byte selector space (2^32 values) can produce collisions. The registry detects and rejects collisions at registration time:

```typescript
const registry = new AbiRegistry();
registry.register(toolA); // OK
registry.register(toolB); // Throws if toolB has same 4-byte selector as toolA
```

In practice, collisions are extremely rare with < 1000 tools. If a collision occurs, rename the tool.

## Caveats

- **Floating point**: ABI types are integer-only. JSON Schema `number` with fractional values must be scaled (e.g., multiply by 10^18) before encoding as `uint256`. Use `x-abi-type: "string"` as an alternative.
- **Optional parameters**: JSON Schema `optional` fields have no direct ABI equivalent. Optional params are encoded as their zero value (`0` for integers, `""` for strings) when absent. Consider using a sentinel value or a wrapper tuple with a `bool` presence flag.
- **Enum strings**: String enums are encoded as the full string, not as an index. This preserves readability at the cost of encoding size.
- **Nested `anyOf`/`oneOf`**: Union types in JSON Schema do not map cleanly to ABI. The converter flattens unions using the same strategy as `normalizeToolParameters` in `pi-tools.schema.ts`.
