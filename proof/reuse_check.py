#!/usr/bin/env python3
"""Check that no verified lemma rests on an unproved [reuse] lemma.

Reads results/table.txt (model|lemma|secs|rss_kb|verdict) and the .spthy
files.  For every *verified* lemma it lists the [reuse] lemmas that stand
before it in its theory and fails if one of them is not verified in the same
table.  Writes results/reuse.txt.

The table of reuse.txt is empty when no lemma carries the attribute. The check is
kept so that a helper lemma added later cannot go unnoticed.
"""
import os
import sys

BASE = os.path.dirname(os.path.abspath(__file__))
MODEL_FILE = {'ntl': 'ntl.spthy', 'registry': 'registry.spthy'}


def lemmas_of(path):
    out = []
    for line in open(path):
        s = line.strip()
        if s.startswith('lemma '):
            rest = s[6:]
            head = rest.split(':')[0]
            name = head.split('[')[0].strip()
            attrs = head[len(name):]
            out.append((name, 'reuse' in attrs))
    return out


def main():
    table = os.environ.get('TABLE') or os.path.join(BASE, 'results', 'table.txt')
    if not os.path.isabs(table):
        table = os.path.join(BASE, table)
    rows = [l.rstrip('\n').split('|') for l in open(table) if l.strip()][1:]
    verdict = {(r[0], r[1]): r[-1] for r in rows}
    lines, bad = [], []
    for r in rows:
        tag, lem = r[0], r[1]
        f = MODEL_FILE.get(tag, 'variants/%s.spthy' % tag)
        if not os.path.exists(os.path.join(BASE, f)):
            f = tag + '.spthy'
        path = os.path.join(BASE, f)
        if not os.path.exists(path):
            continue
        ls = lemmas_of(path)
        names = [n for n, _ in ls]
        if lem not in names:
            continue
        i = names.index(lem)
        reuse_before = [n for n, rr in ls[:i] if rr]
        if 'verified' in r[-1]:
            for n in reuse_before:
                if 'verified' not in verdict.get((tag, n), ''):
                    bad.append((tag, lem, n, verdict.get((tag, n), 'not run')))
            if reuse_before:
                lines.append('%s|%s|%s' % (tag, lem, ','.join(reuse_before)))
    with open(os.path.join(BASE, 'results', 'reuse.txt'), 'w') as fh:
        fh.write('model|lemma|reuse lemmas before it\n')
        fh.write('\n'.join(lines) + '\n')
    if bad:
        print('FAIL: verified lemmas resting on unproved [reuse] lemmas:')
        for tag, lem, n, v in bad:
            print('  %s / %s rests on %s (%s)' % (tag, lem, n, v))
        return 1
    print('reuse check: every verified lemma has all preceding [reuse] lemmas verified (%d rows)' % len(lines))
    return 0


if __name__ == '__main__':
    sys.exit(main())
