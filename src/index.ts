// app.ts
import express, { Request, Response } from 'express';
import http from 'node:http';
import crypto from 'node:crypto';
import { Engine } from 'json-rules-engine';
import CIDRMatcher from 'cidr-matcher';
import picomatch from 'picomatch';

type Json = any;
type EventLike = Record<string, any>;

const OP_KEYS = new Set([
    'prefix',
    'suffix',
    'anything-but',
    'numeric',
    'exists',
    'cidr',
    'wildcard',
    'equals-ignore-case',
]);

// ---- Operators (pure funcs) ----
const opPrefix = (fact: any, value: string) => String(fact).startsWith(value);
const opSuffix = (fact: any, value: string) => String(fact).endsWith(value);
const opAnythingBut = (fact: any, value: any) => {
    if (Array.isArray(value)) return !value.includes(fact);
    if (value && typeof value === 'object') {
        if ('prefix' in value) return !opPrefix(fact, (value as any).prefix);
        if ('suffix' in value) return !opSuffix(fact, (value as any).suffix);
    }
    return fact !== value;
};
const opNumeric = (fact: number, range: Record<string, number>) => {
    if (typeof fact !== 'number') return false;
    return Object.entries(range).every(([op, v]) =>
        op === '>' ? fact > v :
            op === '>=' ? fact >= v :
                op === '<' ? fact < v :
                    op === '<=' ? fact <= v :
                        op === '=' ? fact === v : false
    );
};
const opExists = (fact: any, expect: boolean) => (fact !== undefined) === expect;
const opCidr = (ip: string, cidr: string | string[]) =>
    new CIDRMatcher(Array.isArray(cidr) ? cidr : [cidr]).contains(ip);
const opWildcard = (fact: string, pattern: string | string[]) => {
    const arr = Array.isArray(pattern) ? pattern : [pattern];
    return arr.some(p => picomatch.isMatch(String(fact), p));
};
const opEqualsIgnoreCase = (fact: string, value: string | string[]) => {
    const f = String(fact).toLowerCase();
    const arr = Array.isArray(value) ? value : [value];
    return arr.some(v => f === String(v).toLowerCase());
};

// ---- Engine with operators (available for future rule use) ----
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
    return engine;
}
const engine = makeEngine();

// ---- EventBridge-style matcher (subset, fast, no persistence) ----
function matchesEvent(pattern: Json, event: Json): boolean {
    // For every key in pattern, that subtree must match.
    if (pattern == null || typeof pattern !== 'object' || Array.isArray(pattern)) {
        throw new Error('pattern must be an object');
    }
    return Object.keys(pattern).every((k) => matchNode(pattern[k], event?.[k]));
}

function matchNode(patternNode: Json, eventValue: Json): boolean {
    // If array => OR of clauses
    if (Array.isArray(patternNode)) {
        // EventBridge semantics: match if ANY clause matches the field (or any element of the field if it’s an array)
        return patternNode.some((clause) => matchClause(clause, eventValue));
    }

    // If operator object (e.g., { "prefix": "x" } or { "exists": true })
    if (isOperatorObject(patternNode)) {
        return applyOperatorObject(patternNode, eventValue);
    }

    // If plain object (nested structure) => all subkeys must match
    if (patternNode && typeof patternNode === 'object') {
        if (eventValue == null || typeof eventValue !== 'object') return false;
        return Object.keys(patternNode).every((k) => matchNode(patternNode[k], eventValue[k]));
    }

    // Primitive equality
    if (Array.isArray(eventValue)) return eventValue.some((v) => v === patternNode);
    return eventValue === patternNode;
}

function matchClause(clause: Json, eventValue: Json): boolean {
    if (Array.isArray(eventValue)) return eventValue.some((v) => matchClause(clause, v));

    if (isOperatorObject(clause)) return applyOperatorObject(clause, eventValue);

    if (clause && typeof clause === 'object') {
        // Nested object clause (e.g., detail: [{ state: ["running"] }])
        if (eventValue == null || typeof eventValue !== 'object') return false;
        return Object.keys(clause).every((k) => matchNode(clause[k], eventValue[k]));
    }

    // Primitive equality
    return eventValue === clause;
}

function isOperatorObject(x: any): boolean {
    if (!x || typeof x !== 'object' || Array.isArray(x)) return false;
    return Object.keys(x).some((k) => OP_KEYS.has(k));
}

function applyOperatorObject(opObj: any, fact: any): boolean {
    // exists short-circuit: if exists=false and value is undefined => match; if true and defined => continue/true
    if ('exists' in opObj) return opExists(fact, !!opObj['exists']);

    if ('anything-but' in opObj) {
        // can be scalar, array, or nested { prefix/suffix }
        if (!opAnythingBut(fact, opObj['anything-but'])) return false;
    }
    if ('prefix' in opObj && !opPrefix(fact, opObj['prefix'])) return false;
    if ('suffix' in opObj && !opSuffix(fact, opObj['suffix'])) return false;
    if ('numeric' in opObj && !opNumeric(Number(fact), opObj['numeric'])) return false;
    if ('cidr' in opObj && !opCidr(String(fact), opObj['cidr'])) return false;
    if ('wildcard' in opObj && !opWildcard(String(fact), opObj['wildcard'])) return false;
    if ('equals-ignore-case' in opObj && !opEqualsIgnoreCase(String(fact), opObj['equals-ignore-case'])) return false;

    return true;
}

// ---- In-memory long-poll subscribers ----
interface Subscriber {
    id: string;
    pattern: Json;
    res: Response;
    timer: NodeJS.Timeout;
}

const subscribers = new Map<string, Subscriber>();

function fulfill(sub: Subscriber, events: EventLike[]) {
    clearTimeout(sub.timer);
    // Each long-poll request returns at most one batch; here we send first matching event.
    sub.res.status(200).json({ events });
    subscribers.delete(sub.id);
}

// ---- Express app ----
const app = express();
app.disable('x-powered-by');
app.use(express.json({ limit: '1mb' }));

app.post('/subscribe', (req: Request, res: Response) => {
    const pattern = req.body?.pattern as Json;
    const timeoutMs = Math.max(1000, Math.min(120_000, Number(req.body?.timeoutMs ?? 25_000)));

    if (!pattern || typeof pattern !== 'object' || Array.isArray(pattern)) {
        return res.status(400).json({ error: 'pattern (object) is required' });
    }

    const id = crypto.randomUUID();
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('Content-Type', 'application/json; charset=utf-8');

    const timer = setTimeout(() => {
        // 204 on long-poll timeout to keep payloads small
        if (!res.headersSent) res.status(204).end();
        subscribers.delete(id);
    }, timeoutMs);

    // Clean up if client disconnects
    res.on('close', () => {
        clearTimeout(timer);
        subscribers.delete(id);
    });

    subscribers.set(id, { id, pattern, res, timer });
});

app.post('/publish', async (req: Request, res: Response) => {
    const event: EventLike = req.body;
    if (!event || typeof event !== 'object' || Array.isArray(event)) {
        return res.status(400).json({ error: 'event (object) is required' });
    }

    // Enrich minimally
    const enriched = {
        ...event,
        id: event.id ?? crypto.randomUUID(),
        time: event.time ?? new Date().toISOString(),
    };

    // Fan-out to all waiting subscribers whose pattern matches
    const matches: Subscriber[] = [];
    for (const sub of subscribers.values()) {
        try {
            if (matchesEvent(sub.pattern, enriched)) matches.push(sub);
        } catch {
            // If a subscriber sent an invalid pattern, drop it gracefully
            clearTimeout(sub.timer);
            if (!sub.res.headersSent) sub.res.status(400).json({ error: 'invalid pattern' });
            subscribers.delete(sub.id);
        }
    }

    // Respond to matched subscribers (one event per response)
    for (const sub of matches) fulfill(sub, [enriched]);

    res.status(202).json({ delivered: matches.length, waiting: subscribers.size });
});

if (import.meta.env.PROD)
    app.listen(3000);

export const viteNodeApp = app;