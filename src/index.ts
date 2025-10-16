// app.ts
import express, { Request, Response } from 'express';
import http from 'node:http';
import crypto from 'node:crypto';
import { Engine, RuleProperties } from 'json-rules-engine';
import CIDRMatcher from 'cidr-matcher';
import picomatch from 'picomatch';

type Json = Record<string, any>;
type EventLike = Record<string, any>;

const app = express();
app.disable('x-powered-by');
app.use(express.json({ limit: '1mb' }));

// operators (array-aware)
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

// engine factory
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

// pattern → json-rules-engine conditions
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
    if (Array.isArray(node)) {
        return { any: node.map((c) => clauseToCond(path, c)) as any };
    }
    return clauseToCond(path, node);
}

function clauseToCond(path: string, clause: any): Cond {
    if (clause && typeof clause === 'object' && !Array.isArray(clause)) {
        if (hasOperatorKeys(clause)) return operatorCond(path, clause);
        // nested object: all subkeys must match
        return buildConditions(clause, path);
    }
    return atomEq(path, clause);
}

function hasOperatorKeys(obj: any) {
    return Object.keys(obj).some(k => OP_KEYS.has(k));
}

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

// long-poll subscribers with compiled matchers
interface Subscriber {
    id: string;
    res: Response;
    timer: NodeJS.Timeout;
    match: (event: Json) => Promise<boolean>;
}

const subscribers = new Map<string, Subscriber>();

function fulfill(sub: Subscriber, events: EventLike[]) {
    clearTimeout(sub.timer);
    sub.res.status(200).json({ events });
    subscribers.delete(sub.id);
}

app.post('/subscribe', (req: Request, res: Response) => {
    const pattern = req.body?.pattern as Json;
    const timeoutMs = Math.max(1000, Math.min(120_000, Number(req.body?.timeoutMs ?? 25_000)));
    if (!pattern || typeof pattern !== 'object' || Array.isArray(pattern)) {
        return res.status(400).json({ error: 'pattern (object) is required' });
    }

    let match: Subscriber['match'];
    try {
        match = compilePattern(pattern);
    } catch {
        return res.status(400).json({ error: 'invalid pattern' });
    }

    const id = crypto.randomUUID();
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('Content-Type', 'application/json; charset=utf-8');

    const timer = setTimeout(() => {
        if (!res.headersSent) res.status(204).end();
        subscribers.delete(id);
    }, timeoutMs);

    res.on('close', () => {
        clearTimeout(timer);
        subscribers.delete(id);
    });

    subscribers.set(id, { id, res, timer, match });
});

app.post('/publish', async (req: Request, res: Response) => {
    const event: EventLike = req.body;
    if (!event || typeof event !== 'object' || Array.isArray(event)) {
        return res.status(400).json({ error: 'event (object) is required' });
    }
    const enriched = { ...event, id: event.id ?? crypto.randomUUID(), time: event.time ?? new Date().toISOString() };

    const matches: Subscriber[] = [];
    for (const sub of subscribers.values()) {
        try {
            if (await sub.match(enriched)) matches.push(sub);
        } catch {
            clearTimeout(sub.timer);
            if (!sub.res.headersSent) sub.res.status(400).json({ error: 'invalid pattern' });
            subscribers.delete(sub.id);
        }
    }

    for (const sub of matches) fulfill(sub, [enriched]);
    res.status(202).json({ delivered: matches.length, waiting: subscribers.size });
});

if (import.meta.env.PROD)
    app.listen(3000);

export const viteNodeApp = app;