/*
 * The conditions this repository tells people to paste, so that their job stops
 * on a finding. Every `if:` on a step in README.md's YAML examples and in
 * action.yml's comments is read out of the file and evaluated for each state a
 * scan can leave behind. A condition on a step that exits 1 is a gate, and a
 * gate stops whenever there is no answer to read.
 *
 * THE RULES are GitHub's (docs.github.com, "Evaluate expressions in workflows
 * and actions"): two values of different types are compared as numbers, null and
 * '' are 0, other text is not a number and makes `>` false, and text is compared
 * without case. A missing property is null in the runner (actions/runner,
 * Expressions2/Sdk/Operators/Index.cs). The docs say it evaluates to an empty
 * string, which is how it prints. The difference matters here: '' is not '0',
 * and null is.
 *
 * Run with `node --test .github/gate-examples.test.mjs`. Nothing is installed.
 */

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { describe, it } from 'node:test';

const read = (file) => readFileSync(new URL(`../${file}`, import.meta.url), 'utf8');
const README = read('README.md');
const ACTION = read('action.yml');

/** Every step with an `if:` in a text of YAML: its condition, its lines, and the steps before it in the same list. */
function conditionalSteps(yaml) {
  const lines = yaml.split('\n');
  const found = [];
  for (const [i, line] of lines.entries()) {
    const dash = /^( *)- \S/.exec(line);
    if (dash === null) continue;
    const deeper = (l) => l.trim() !== '' && /^ */.exec(l)[0].length > dash[1].length;
    let end = i + 1;
    while (end < lines.length && deeper(lines[end])) end += 1;
    const step = lines.slice(i, end).join('\n');
    const condition = /^ *(?:- )?if: (.+)$/m.exec(step);
    if (condition === null) continue;
    let start = i;
    while (start > 0 && (deeper(lines[start - 1]) || lines[start - 1].startsWith(`${dash[1]}- `))) start -= 1;
    found.push({ condition: condition[1], step, before: lines.slice(start, i).join('\n') });
  }
  return found;
}

const commentsOf = (yaml) => yaml.split('\n').map((l) => /^ *# ?(.*)$/.exec(l)?.[1] ?? '').join('\n');
const examples = [
  ...[...README.matchAll(/^```yaml\n([\s\S]*?)^```$/gm)].flatMap((m) => conditionalSteps(m[1])).map((e) => ({ ...e, file: 'README.md' })),
  ...conditionalSteps(commentsOf(ACTION)).map((e) => ({ ...e, file: 'action.yml' })),
];
const gates = examples.filter((e) => /^ *exit 1$/m.test(e.step));

/** A workflow expression, evaluated by the rules above. Only the grammar a condition here uses. */
function evaluate(text, context) {
  const tokens = text.match(/'(?:[^']|'')*'|\d+(?:\.\d+)?|==|!=|>=|<=|&&|\|\||[()<>!.]|[A-Za-z_][\w-]*|\S/g);
  const take = (token) => {
    if (token !== undefined) assert.equal(tokens[0], token, `${token} expected in: ${text}`);
    return tokens.shift();
  };
  const number = (v) => (v === null || v === '' ? 0 : typeof v === 'object' ? NaN : Number(v));
  const kind = (v) => (v === null ? 'null' : typeof v);
  const equal = (a, b) => (kind(a) !== kind(b) ? number(a) === number(b) : typeof a === 'string' ? a.toLowerCase() === b.toLowerCase() : a === b);
  const compare = { '==': equal, '!=': (a, b) => !equal(a, b), '>': (a, b) => number(a) > number(b), '<': (a, b) => number(a) < number(b), '>=': (a, b) => number(a) >= number(b), '<=': (a, b) => number(a) <= number(b) };
  // Each part is a function of nothing, so that `||` and `&&` leave out what they do not need, as the runner does.
  const value = () => {
    const token = take();
    let v;
    if (token === '!') {
      const inner = value();
      return () => !inner();
    }
    if (token === '(') {
      v = either();
      take(')');
    } else if (token === 'fromJSON') {
      take('(');
      const inner = either();
      take(')');
      v = () => JSON.parse(inner() ?? '');
    } else if (token.startsWith("'")) v = () => token.slice(1, -1).replaceAll("''", "'");
    else if (/^\d/.test(token)) v = () => Number(token);
    else {
      assert.ok(Object.hasOwn(context, token), `${token} is not known here, in: ${text}`);
      v = () => context[token];
    }
    while (tokens[0] === '.') {
      take('.');
      const name = take();
      const of = v;
      v = () => of()?.[name] ?? null;
    }
    return v;
  };
  const comparison = () => {
    const a = value();
    if (!Object.hasOwn(compare, tokens[0] ?? '')) return a;
    const test = compare[take()];
    const b = value();
    return () => test(a(), b());
  };
  const chain = (next, op, goesOn) => () => {
    const parts = [next()];
    while (tokens[0] === op) {
      take(op);
      parts.push(next());
    }
    return () => {
      let v;
      for (const part of parts) {
        v = part();
        if (!goesOn(v)) break;
      }
      return v;
    };
  };
  const both = chain(comparison, '&&', (v) => Boolean(v));
  const either = chain(both, '||', (v) => !v);
  const whole = either();
  assert.deepEqual(tokens, [], `not read to the end: ${text}`);
  return Boolean(whole());
}

/**
 * Whether a job with one scan step and this condition on a step after it ends red. `outputs` is what the scan step
 * left. With no status function in it, a condition is only read while the job has not failed, and a step that failed
 * under `continue-on-error` does not fail the job.
 */
function jobIsRed(condition, { id = 'achilles', outputs = {}, failed = false, continueOnError = false } = {}) {
  assert.doesNotMatch(condition, /\b(?:always|failure|cancelled|success)\(/, 'this test does not know status functions');
  if (failed && !continueOnError) return true;
  return evaluate(condition, { github: { event_name: 'pull_request' }, steps: { [id]: { outputs } } });
}

const outputOf = (gate) => {
  const read = [...gate.condition.matchAll(/steps\.([\w-]+)\.outputs\.([\w-]+)/g)].map((m) => [m[1], m[2]]);
  assert.ok(read.length > 0, gate.condition);
  for (const one of read) assert.deepEqual(one, read[0], `one step and one output: ${gate.condition}`);
  return { id: read[0][0], name: read[0][1] };
};

/** What a finished scan writes: one value that must pass and the values that must not. */
const ANSWERS = {
  'security-reach': {
    pass: ['{"limited":false,"functions":36,"probes":{},"sourceFiles":null,"partial":false,"packages":null}'],
    stop: ['{"limited":true,"partial":false}', '{"limited":false,"partial":true}'],
  },
  count: { pass: ['0'], stop: ['1', '3', '12'] },
};

describe('the gate examples', () => {
  it('are found where they are written, and every other condition is known', () => {
    const readme = gates.filter((g) => g.file === 'README.md').map((g) => outputOf(g).name);
    assert.deepEqual(readme, ['security-findings', 'security-reach']);
    // Not a gate: it uploads the patches when there are any, and no output means there are none.
    assert.deepEqual(examples.filter((e) => !gates.includes(e)).map((e) => e.condition), ["steps.credda.outputs.fix-patches != ''"]);
  });

  for (const gate of gates) {
    const { id, name } = outputOf(gate);
    describe(`${gate.file}: ${name}`, () => {
      const red = (state) => jobIsRed(gate.condition, { id, ...state });

      it('names the step above it and an output this action declares', () => {
        assert.match(gate.before, /uses: achilleshq\/action@v1\n/);
        assert.match(gate.before, new RegExp(`^ *id: ${id}$`, 'm'));
        assert.match(ACTION, new RegExp(`^outputs:\\n[\\s\\S]*^  ${name}:\\n[\\s\\S]*?^    value: `, 'm'));
      });

      it('stops on what it is there for, and lets the job pass otherwise', () => {
        const { pass, stop } = ANSWERS[name] ?? ANSWERS.count;
        for (const value of pass) assert.equal(red({ outputs: { [name]: value } }), false, value);
        for (const value of stop) assert.equal(red({ outputs: { [name]: value } }), true, value);
      });

      it('stops when there is no answer', () => {
        assert.equal(red({ outputs: {} }), true, 'no such output: an older version, or a scan step that was skipped');
        assert.equal(jobIsRed(gate.condition, { id: 'another-id', outputs: { [name]: '3' } }), true, 'a step id that does not match');
        assert.equal(red({ outputs: { [name]: '' } }), true, 'an empty output');
        assert.equal(red({ failed: true }), true, 'a failed scan');
        for (const outputs of [{}, { [name]: '' }]) assert.equal(red({ failed: true, continueOnError: true, outputs }), true, 'a failed scan under continue-on-error');
      });

      it('says so in its message, because it also stops when nothing was proven', () => {
        assert.match(gate.step, /echo "::error::Achilles [^"]*, or the scan gave no answer\. See the job summary\."/);
      });
    });
  }
});

describe('why the conditions are not shorter', () => {
  const name = 'steps.achilles.outputs.security-findings';
  const answers = (condition) => [{}, { 'security-findings': '' }, { 'security-findings': '0' }, { 'security-findings': '3' }].map((outputs) => jobIsRed(condition, { outputs }));
  it('each shorter form passes in silence when there is no output, or when it is empty', () => {
    //                                      missing  empty  0      3
    assert.deepEqual(answers(`${name} != '0'`), [false, true, false, true]);
    assert.deepEqual(answers(`${name} != 0`), [false, false, false, true]);
    assert.deepEqual(answers(`${name} > 0`), [false, false, false, true]);
    assert.deepEqual(answers(`${name} == '' || ${name} > 0`), [true, true, false, true]);
  });
  it('fromJSON of an output that is not there is an error, so `== \'\'` is read before it', () => {
    assert.throws(() => jobIsRed('fromJSON(steps.achilles.outputs.security-reach).limited'), SyntaxError);
  });
});
