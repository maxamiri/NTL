#!/usr/bin/env python3
"""Run one Tamarin job (one lemma of one theory) and print one table row.

  run_one.py TAG LEMMA FILE TIMEOUT OUTPREFIX

Writes OUTPREFIX/<tag>__<lemma>.txt (the tool's output) and prints
  tag|lemma|secs|rss_kb|verdict
rss_kb is the peak resident set of the tamarin-prover process (getrusage of the
child); it is reported for the lemmas that hit the time limit.

The environment variable HEURISTIC is passed as --heuristic=<value> when set.
The jobs use ``--heuristic=P`` (the default 's' did not finish on the first
lemmas within 100 s).  The environment variable MEMCAP, when
set (e.g. 6G), is passed to the GHC run time as ``+RTS -M<value> -RTS``: the
heap limit of one job.
"""
import os
import resource
import subprocess
import sys
import time


def main():
    tag, lemma, path, timeout, prefix = sys.argv[1:6]
    timeout = int(timeout)
    out = os.path.join(prefix, '%s__%s.txt' % (tag, lemma))
    heur = os.environ.get('HEURISTIC', '')
    memcap = os.environ.get('MEMCAP', '')
    cmd = ['tamarin-prover', '--derivcheck-timeout=60']
    if heur:
        cmd.append('--heuristic=%s' % heur)
    cmd += ['--prove=%s' % lemma, path]
    if memcap:
        cmd += ['+RTS', '-M%s' % memcap, '-RTS']
    t0 = time.time()
    with open(out, 'w') as fh:
        try:
            proc = subprocess.run(cmd, stdout=fh, stderr=subprocess.STDOUT, timeout=timeout)
            code = proc.returncode
        except subprocess.TimeoutExpired:
            code = None
    secs = int(round(time.time() - t0))
    rss = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
    verdict = ''
    with open(out) as fh:
        text = fh.read()
    for line in text.splitlines():
        s = line.strip()
        if s.startswith(lemma + ' ('):
            verdict = s
    if not verdict:
        low = text.lower()
        if 'out of memory' in low or 'heap overflow' in low or 'heap exhausted' in low:
            verdict = '%s (%s): stopped at the memory limit (%s, wall clock %ds)' % (
                lemma, tag, memcap, secs)
        else:
            verdict = '%s (%s): not proved (time limit %ds)' % (lemma, tag, timeout)
    print('%s|%s|%d|%d|%s' % (tag, lemma, secs, rss, verdict))


if __name__ == '__main__':
    main()
