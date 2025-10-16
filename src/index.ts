import net from 'node:net';
import crypto from 'node:crypto';
import { Engine, RuleProperties } from 'json-rules-engine';
import CIDRMatcher from 'cidr-matcher';
import picomatch from 'picomatch';

type Json = Record<string, any>;
type EventLike = Record<string, any>;

type C2S =
    | { op: 'subscribe'; subId: string; pattern: Json }
    | { op: 'unsubscribe'; subId: string }
    | { op: 'publish'; reqId: number; event: EventLike }
    | { op: 'ping' };

type S2C =
    | { op: 'subscribed'; subId: string }
    | { op: 'unsubscribed'; subId: string }
    | { op: 'event'; subId: string; event: EventLike }
    | { op: 'ack'; reqId: number; delivered: number }
    | { op: 'error'; message: string; ref?: string }
    | { op: 'pong' };

const encode = (obj: S2C) => {
    const body = Buffer.from(JSON.stringify(obj), 'utf8');
    const buf = Buffer.allocUnsafe(4 + body.length);
    buf.writeUInt32BE(body.length, 0);
    body.copy(buf, 4);
    return buf;
};
class Decoder {
    private buf = Buffer.alloc(0);
    push(chunk: Buffer): C2S[] {
        this.buf = Buffer.concat([this.buf, chunk]);
        const out: C2S[] = [];
        while (this.buf.length >= 4) {
            const len = this.buf.readUInt32BE(0);
            if (this.buf.length < 4 + len) break;
            const json = this.buf.subarray(4, 4 + len).toString('utf8');
            out.push(JSON.parse(json));
            this.buf = this.buf.subarray(4 + len);
        }
        return out;
    }
}

/** -------- EventBridge-ish operators (array-aware) -------- */
const any = (fact: any, f: (v: any) => boolean) => Array.isArray(fact) ? fact.some(f) : f(fact);
const opPrefix = (fact: any, v: string) => any(fact, x => String(x).startsWith(v));
const opSuffix = (fact: any, v: string) => any(fact, x => String(x).endsWith(v));
const opAnythingBut = (fact: any, value: any) => any(fact, x => {
    if (Array.isArray(value)) return !value.includes(x);
    if (value && typeof value === 'object') {
        if ('prefix' in value) return !String(x).startsWith((value as any).prefix);
        if ('suffix' in value) return !String(x).endsWith((value as any).suffix);
    }
    return x !== value;
});
const opNumeric = (fact: any, range: Record<string, number>) =>
    any(fact, (x) => {
        const n = Number(x); if (Number.isNaN(n)) return false;
        return Object.entries(range).every(([op, v]) =>
            op === '>' ? n > v :
                op === '>=' ? n >= v :
                    op === '<' ? n < v :
                        op === '<=' ? n <= v :
                            op === '=' ? n === v : false
        );
    });
const opExists = (fact: any, expect: boolean) => (fact !== undefined) === !!expect;
const opCidr = (fact: any, cidr: string | string[]) =>
    any(fact, (x) => new CIDRMatcher(Array.isArray(cidr) ? cidr : [cidr]).contains(String(x)));
const opWildcard = (fact: any, pattern: string | string[]) => {
    const arr = Array.isArray(pattern) ? pattern : [pattern];
    return any(fact, (x) => arr.some(p => picomatch.isMatch(String(x), p)));
};
const opEqualsIgnoreCase = (fact: any, value: string | string[]) => {
    const arr = Array.isArray(value) ? value : [value];
    return any(fact, (x) => arr.some(v => String(x).toLowerCase() === String(v).toLowerCase()));
};
const opEq = (fact: any, value: any) => any(fact, (x) => x === value);

function makeEngine() {
    const engine = new Engine();
    engine.addOperator('prefix', opPrefix);
    engine.addOperator('suffix', opSuffix);
    engine.addOperator('anythingBut', opAnythingBut);
    engine.addOperator('numeric', opNumeric);
    engine.addOperator('exists', opExists);
    engine.addOperator('cidr', opCidr);
    engine.addOperator('wildcard', opWildcard);
    engine.addOperator('equalsIgnoreCase', opEqualsIgnoreCase);
    engine.addOperator('eq', opEq);
    return engine;
}

type Cond = RuleProperties['conditions'];
const OP_KEYS = new Set([
    'prefix', 'suffix', 'anything-but', 'numeric', 'exists', 'cidr', 'wildcard', 'equals-ignore-case'
]);

function compilePattern(pattern: Json) {
    const engine = makeEngine();
    const conditions = buildConditions(pattern);
    const rule: RuleProperties = { conditions, event: { type: 'match' } };
    engine.addRule(rule);
    return async (event: Json) => {
        const { events } = await engine.run({ event });
        return events.some(e => e.type === 'match');
    };
}
function buildConditions(pattern: Json, prefix = ''): Cond {
    const all: Cond[] = [];
    for (const [k, node] of Object.entries(pattern)) {
        const path = prefix ? `${prefix}.${k}` : k;
        all.push(nodeToAnyCond(path, node));
    }
    return { all };
}
function nodeToAnyCond(path: string, node: any): Cond {
    if (Array.isArray(node)) return { any: node.map((c) => clauseToCond(path, c)) as any };
    return clauseToCond(path, node);
}
function clauseToCond(path: string, clause: any): Cond {
    if (clause && typeof clause === 'object' && !Array.isArray(clause)) {
        if (hasOperatorKeys(clause)) return operatorCond(path, clause);
        return buildConditions(clause, path);
    }
    return atomEq(path, clause);
}
function hasOperatorKeys(obj: any) { return Object.keys(obj).some(k => OP_KEYS.has(k)); }
function atomEq(path: string, value: any): Cond {
    return { all: [{ fact: 'event', path, operator: 'eq', value }] as any };
}
function operatorCond(path: string, obj: any): Cond {
    const parts: any[] = [];
    if ('exists' in obj) parts.push({ fact: 'event', path, operator: 'exists', value: !!obj['exists'] });
    if ('anything-but' in obj) parts.push({ fact: 'event', path, operator: 'anythingBut', value: obj['anything-but'] });
    if ('prefix' in obj) parts.push({ fact: 'event', path, operator: 'prefix', value: obj['prefix'] });
    if ('suffix' in obj) parts.push({ fact: 'event', path, operator: 'suffix', value: obj['suffix'] });
    if ('numeric' in obj) parts.push({ fact: 'event', path, operator: 'numeric', value: obj['numeric'] });
    if ('cidr' in obj) parts.push({ fact: 'event', path, operator: 'cidr', value: obj['cidr'] });
    if ('wildcard' in obj) parts.push({ fact: 'event', path, operator: 'wildcard', value: obj['wildcard'] });
    if ('equals-ignore-case' in obj) parts.push({ fact: 'event', path, operator: 'equalsIgnoreCase', value: obj['equals-ignore-case'] });
    return parts.length === 1 ? { all: [parts[0]] } : { all: parts };
}

/** -------- TCP server -------- */
interface Subscription {
    subId: string;
    match: (event: Json) => Promise<boolean>;
}
interface Conn {
    sock: net.Socket;
    decoder: Decoder;
    subs: Map<string, Subscription>;
    send: (m: S2C) => Promise<void>;
}
const conns = new Set<Conn>();

const server = net.createServer((sock) => {
    sock.setNoDelay(true);
    const decoder = new Decoder();
    const conn: Conn = {
        sock,
        decoder,
        subs: new Map(),
        send: async (m) => {
            const ok = sock.write(encode(m));
            if (!ok) await new Promise<void>(r => sock.once('drain', r));
        }
    };
    conns.add(conn);

    sock.on('data', async (chunk) => {
        try {
            for (const msg of decoder.push(chunk)) await handle(conn, msg);
        } catch (e: any) {
            await conn.send({ op: 'error', message: e?.message ?? 'bad message' });
        }
    });
    sock.on('error', () => { });
    sock.on('close', () => {
        conn.subs.clear();
        conns.delete(conn);
    });
});

async function handle(conn: Conn, m: C2S) {
    switch (m.op) {
        case 'ping': return conn.send({ op: 'pong' });
        case 'unsubscribe': {
            if (conn.subs.delete(m.subId)) await conn.send({ op: 'unsubscribed', subId: m.subId });
            return;
        }
        case 'subscribe': {
            if (!m.subId || typeof m.subId !== 'string') return conn.send({ op: 'error', message: 'subId required', ref: 'subscribe' });
            if (!m.pattern || typeof m.pattern !== 'object' || Array.isArray(m.pattern)) {
                return conn.send({ op: 'error', message: 'pattern object required', ref: 'subscribe' });
            }
            let match: Subscription['match'];
            try { match = compilePattern(m.pattern); }
            catch { return conn.send({ op: 'error', message: 'invalid pattern', ref: 'subscribe' }); }
            conn.subs.set(m.subId, { subId: m.subId, match });
            return conn.send({ op: 'subscribed', subId: m.subId });
        }
        case 'publish': {
            const ev = normalizeEvent(m.event);
            let delivered = 0;
            for (const c of conns) {
                for (const sub of c.subs.values()) {
                    try {
                        if (await sub.match(ev)) {
                            delivered++;
                            await c.send({ op: 'event', subId: sub.subId, event: ev });
                        }
                    } catch { }
                }
            }
            return conn.send({ op: 'ack', reqId: m.reqId, delivered });
        }
    }
}

function normalizeEvent(event: EventLike): EventLike {
    if (!event || typeof event !== 'object' || Array.isArray(event)) {
        throw new Error('event object required');
    }
    return {
        ...event,
        id: event.id ?? crypto.randomUUID(),
        time: event.time ?? new Date().toISOString(),
    };
}

const PORT = Number(process.env.PORT ?? 4040);
const HOST = process.env.HOST ?? '127.0.0.1';
server.listen(PORT, HOST, () => {
    console.log(`tcp-bus up on ${HOST}:${PORT}`);
});
