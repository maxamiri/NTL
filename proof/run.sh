#!/usr/bin/env bash
#
# Run the NTL 1.0.0 Tamarin models and the variants, print the
# table and check that no verified lemma rests on an unproved [reuse] lemma.
#
#   ./run.sh                 all jobs, 6 jobs, 900 s and 6 GB per lemma
#   TIMEOUT=60 ./run.sh      shorter limit
#   JOBS=4 ./run.sh          fewer jobs
#   ONLY=ntl ./run.sh       only the jobs whose tag matches
#   LEMMAS="a b" ONLY=ntl ./run.sh   only these lemmas of that tag
#
# Output: results/table.txt   model|lemma|secs|rss_kb|verdict
#         results/reuse.txt   model|lemma|[reuse] lemmas before it
#         results/jobs.txt    tag lemma file heuristic
#         results/out/<tag>__<lemma>.txt  the tool's output of every job
#         results/wf.txt      the wellformedness check of every theory
# Exit 0 only if every theory is wellformed, the table was produced and the
# reuse check passed.
#
# Tamarin 1.12.0 from /opt/provers.  Heuristic per job (last column of
# jobs.txt).  MEMCAP=6G: the heap of one job (+RTS -M6G -RTS).
# Every lemma of ntl.spthy and registry.spthy is run, in file order.

set -u
cd "$(dirname "$0")"

export PATH=/opt/provers/bin:$PATH
export MAUDE_LIB=${MAUDE_LIB:-/opt/provers/maude}
TIMEOUT=${TIMEOUT:-900}
JOBS=${JOBS:-6}
MEMCAP=${MEMCAP:-6G}
ONLY=${ONLY:-}
LEMMAS=${LEMMAS:-}
R=results
T=${TABLE:-$R/table.txt}
mkdir -p "$R/out"

lemmas_of() { grep -E '^lemma ' "$1" | sed -E 's/^lemma +([A-Za-z0-9_]+).*/\1/'; }

# variants: file lemma heuristic
VJOBS="variants/no_w_in_aad.spthy data_agreement P
variants/b_eq_w.spthy use_unique P
variants/one_key.spthy use_unique P
variants/fetch_no_b.spthy fetch_agreement P
variants/ack_no_mn.spthy ack_agreement P
variants/reg_no_step.spthy reg_apply_auth s
have_once.spthy keys_secret P
have_once.spthy have_from_accept P
have_once.spthy data_accept_once_per_B P
have_once.spthy have_once P
have_run.spthy run_have s
have_run_reused.spthy run_number_reused s
have_run_false.spthy run_false_payload P
have_var_no_b.spthy attack_replay s
have_var_nonce_b.spthy attack_nonce_twice s"

# wellformedness of every theory
: > "$R/wf.txt"
wf_ok=1
for f in ntl.spthy registry.spthy have_*.spthy variants/*.spthy; do
  [ -f "$f" ] || continue
  out=$(tamarin-prover --quit-on-warning --precompute-only --derivcheck-timeout=600 "$f" 2>&1)
  rc=$?
  {
    echo "== $f (exit $rc)"
    echo "$out" | grep -E 'WARNING|rules|sources' || true
  } >> "$R/wf.txt"
  if [ $rc -ne 0 ] || echo "$out" | grep -q 'WARNING'; then wf_ok=0; fi
done

jobs_file="$R/jobs.txt"
: > "$jobs_file"
# heuristic per lemma of ntl: P, except these (found by exploration)
HEUR_NTL_S="use_unique use_unique_unconditional use_unique_battery_unconditional"
for l in $(lemmas_of ntl.spthy); do
  h=P
  for x in $HEUR_NTL_S; do [ "$l" = "$x" ] && h=s; done
  echo "ntl $l ntl.spthy $h" >> "$jobs_file"
done
[ -f registry.spthy ] && for l in $(lemmas_of registry.spthy); do echo "registry $l registry.spthy s" >> "$jobs_file"; done
echo "$VJOBS" | while read -r vf vl vh; do
  [ -z "${vf:-}" ] && continue
  [ -f "$vf" ] || continue
  echo "$(basename "${vf%.spthy}") $vl $vf $vh" >> "$jobs_file"
done

if [ -n "$ONLY" ]; then
  grep "^$ONLY " "$jobs_file" > "$jobs_file.only" || true
  mv "$jobs_file.only" "$jobs_file"
fi
if [ -n "$LEMMAS" ]; then
  : > "$jobs_file.only"
  for l in $LEMMAS; do grep " $l " "$jobs_file" >> "$jobs_file.only" || true; done
  mv "$jobs_file.only" "$jobs_file"
fi

export TIMEOUT R MEMCAP

xargs -P "$JOBS" -L 1 bash -c 'HEURISTIC="$3" python3 run_one.py "$0" "$1" "$2" "$TIMEOUT" "$R/out"' \
    < "$jobs_file" > "$R/table.tmp"

echo "model|lemma|secs|rss_kb|verdict" > "$T"
while read -r tag lemma file heur; do
  grep "^$tag|$lemma|" "$R/table.tmp" >> "$T" || true
done < "$jobs_file"
rm -f "$R/table.tmp"
cat "$T"
cat "$R/wf.txt"

[ $wf_ok -eq 1 ] || { echo "run.sh: wellformedness check failed"; exit 1; }
TABLE="$T" python3 reuse_check.py || { echo "run.sh: reuse check failed"; exit 1; }
echo "table in $R/table.txt, reuse check in $R/reuse.txt"
exit 0
