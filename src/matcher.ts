import { Engine } from 'json-rules-engine';
import CIDRMatcher from 'cidr-matcher';
import picomatch from 'picomatch';

export function makeEngine() {
    const engine = new Engine();

    engine.addOperator('prefix', (fact: any, value: string) => String(fact).startsWith(value));
    engine.addOperator('suffix', (fact: any, value: string) => String(fact).endsWith(value));
    engine.addOperator('anythingBut', (fact: any, value: any) =>
        Array.isArray(value) ? !value.includes(fact) :
            typeof value === 'object' && 'prefix' in value ? !String(fact).startsWith(value.prefix) :
                typeof value === 'object' && 'suffix' in value ? !String(fact).endsWith(value.suffix) :
                    fact !== value
    );
    engine.addOperator('numeric', (fact: number, range: Record<string, number>) =>
        Object.entries(range).every(([op, v]) =>
            op === '>' ? fact > v :
                op === '>=' ? fact >= v :
                    op === '<' ? fact < v :
                        op === '<=' ? fact <= v :
                            op === '=' ? fact === v : false
        )
    );
    engine.addOperator('exists', (fact: any, expect: boolean) => (fact !== undefined) === expect);
    engine.addOperator('cidr', (ip: string, cidr: string | string[]) =>
        new CIDRMatcher(Array.isArray(cidr) ? cidr : [cidr]).contains(ip)
    );
    engine.addOperator('wildcard', (fact: string, pattern: string | string[]) =>
        (Array.isArray(pattern) ? pattern : [pattern]).some(p => picomatch.isMatch(String(fact), p))
    );

    return engine;
}
