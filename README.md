# event-router-server

A tiny, in-memory **TCP event router** with **EventBridge-style** pattern matching.  
No persistence, no broker dependencies — just a single Node.js process doing pattern compile + push to subscribers.  
You can find the client for it here [Event Router Client](https://www.npmjs.com/package/event-router-server).

## Features

* **Push over TCP** (length-prefixed JSON frames).
* **EventBridge-like rules** (`prefix`, `suffix`, `anything-but`, `numeric`, `exists`, `cidr`, `wildcard`, `equals-ignore-case`).
* Per-subscription rule compilation via `json-rules-engine`.
* Multi-connection fan-out; backpressure via TCP.
* Minimal ops: start the server, connect clients, publish/subscribe.

## Install

```bash
npm i
npm build
```

## Quick start

```bash
HOST=0.0.0.0 PORT=4040 npm start
```

## Event format

Any JSON object. The server auto-fills:

* `id` (UUID) if missing
* `time` (ISO string) if missing

Example:

```json
{
  "source": "app.orders",
  "detail-type": "order",
  "detail": { "status": "created.v1", "id": "o-1" }
}
```

## Pattern syntax (subset of EventBridge)

Patterns are JSON objects. For each key in the pattern, the event must match that subtree.

Supported operators:

* `prefix`: `{ "detail": { "status": [{ "prefix": "created" }] } }`
* `suffix`: `{ "detail-type": [{ "suffix": "order" }] }`
* `anything-but`: scalar/array or nested prefix/suffix negation
* `numeric`: `{ "detail": { "total": [{ "numeric": { ">=": 10, "<": 100 } }] } }`
* `exists`: `{ "detail": { "coupon": [{ "exists": true }] } }`
* `cidr`: IP containment on a string field
* `wildcard`: glob(s) via picomatch
* `equals-ignore-case`: case-insensitive equals

Notes:

* Arrays in patterns are **OR** lists.
* Arrays in events match if **any element** satisfies the clause.
* Nested objects recurse.

## TCP wire protocol

Every frame is: **[4-byte big-endian length][UTF-8 JSON]**

### Client → Server (`C2S`)

* `{"op":"subscribe","subId":"<uuid>","pattern":{...}}`
* `{"op":"unsubscribe","subId":"<uuid>"}`
* `{"op":"publish","reqId":1,"event":{...}}`
* `{"op":"ping"}`

### Server → Client (`S2C`)

* `{"op":"subscribed","subId":"<uuid>"}`
* `{"op":"unsubscribed","subId":"<uuid>"}`
* `{"op":"event","subId":"<uuid>","event":{...}}`
* `{"op":"ack","reqId":1,"delivered":N}`
* `{"op":"error","message":"...","ref":"subscribe|publish|..." }`
* `{"op":"pong"}`

## Operational notes

* **No persistence** or acks to subscribers. If a client is slow/disconnected, it just stops receiving until it’s back.
* Backpressure: TCP handles it; keep events small and consumers fast.
* You can run multiple bus instances behind a TCP LB if you’re okay with **non-sticky** subscriptions (client will reconnect & resubscribe).
