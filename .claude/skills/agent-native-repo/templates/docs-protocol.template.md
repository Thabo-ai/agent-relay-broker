# Interface / protocol (authoritative spec)

Source of truth: {{files and symbols}}. If this file and the code disagree, the
code wins; fix this file in the same change.

## Transport and framing
{{Endpoint, encoding, limits.}}

## Message schema
{{Schema plus per-field rules and the error produced by each violation.}}

## Message / frame types
| Type | Direction | Payload | When / effect |
|---|---|---|---|

## Handshake / auth
{{Numbered steps with exact signed strings, timeouts, failure behavior.}}

## Delivery semantics
{{Guarantees, ordering, retries, expiry, what is lost and when.}}

## Error codes
| Code | Trigger | Connection effect |
|---|---|---|

## Close / status codes
| Code | Reason | Meaning |
|---|---|---|

## Sequences
{{Happy path and each failure path as short diagrams.}}

## Other interfaces (HTTP, CLI, library API)
{{Tables of routes/commands/events with exact behavior.}}

## Implementing a client from scratch
{{Numbered checklist.}}
