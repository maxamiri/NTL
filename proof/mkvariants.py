#!/usr/bin/env python3
"""Make variants/<name>.spthy from ntl.spthy and reg_no_step.spthy from
registry.spthy, each with ONE change of the design; every substitution must apply
the stated number of times."""
import re, sys

def rule_block(s, name):
    i = s.index('\nrule %s:' % name)
    j = s.index('\nrule ', i + 1) if '\nrule ' in s[i+1:] else len(s)
    k = s.find('\n/* ====', i + 1)
    if k != -1 and k < j: j = k
    l = s.find('\nlemma ', i + 1)
    if l != -1 and l < j: j = l
    return i, j

def sub_in_rules(s, rules, old, new, count_each=None):
    for r in rules:
        i, j = rule_block(s, r)
        blk = s[i:j]
        n = blk.count(old)
        if n == 0 or (count_each is not None and n != count_each):
            sys.exit('variant: %r found %d times in rule %s' % (old, n, r))
        s = s[:i] + blk.replace(old, new) + s[j:]
    return s

def header(s, theory, title, change):
    s = s.replace('theory %s\n' % theory, 'theory %s\n' % title, 1)
    return '/* VARIANT (must fail): %s */\n' % change + s

core = open('ntl.spthy').read()

# 1. W not covered by the check of the data message
v = sub_in_rules(core, ['B_1'], "<'01', b, rv, d, w, len(~m)>", "<'01', b, rv, d, len(~m)>", 1)
v = sub_in_rules(v, ['W_2_none', 'W_2_offer'], "<'01', b, rv, d, ~w, l>", "<'01', b, rv, d, l>", 1)
open('variants/no_w_in_aad.spthy', 'w').write(header(v, 'NTL', 'NTL_no_w_in_aad',
    'the AAD of the data message is <01, b, rv, d, len> - W removed (sender and receiver)'))

# 2. the battery uses W as its nonce
v = sub_in_rules(core, ['B_1'], "Fr(~bn), ", "", 1)
v = sub_in_rules(v, ['B_1'], "~bn", "w")
for r in ['B_2', 'B_nr', 'B_3']:
    v = sub_in_rules(v, [r], "~bn", "bn")
open('variants/b_eq_w.spthy', 'w').write(header(v, 'NTL', 'NTL_b_eq_w',
    'the battery seals the data message with the W of the nonce message as its nonce (no own B)'))

# 3. one key for both directions
v = sub_in_rules(core, ['W_2_none', 'W_2_offer', 'B_2', 'W_nr', 'B_nr', 'W_3', 'B_3'],
                 "lbl_wb)", "lbl_bw)", 1)
open('variants/one_key.spthy', 'w').write(header(v, 'NTL', 'NTL_one_key',
    'one key for both directions: K_WB = K_BW = hkdf(Z, lbl_bw)'))

# 4. fetched data (and "not ready") whose check does not cover B
v = sub_in_rules(core, ['W_nr', 'W_3'], "<'03', d, b, n, mn,", "<'03', d, b, mn,", 1)
v = sub_in_rules(v, ['B_nr', 'B_3'], "<'03', d, b, ~bn, mn,", "<'03', d, b, mn,", 1)
open('variants/fetch_no_b.spthy', 'w').write(header(v, 'NTL', 'NTL_fetch_no_b',
    'the AAD of message 7 (fetched data and not ready) is <03, d, b, mn, len> - B removed'))

# 5. ACK that does not cover the message number
v = sub_in_rules(core, ['W_2_none'], "<'02', d, ~w, h(m), '0'>", "<'02', d, ~w, h(m)>", 1)
v = sub_in_rules(v, ['W_2_offer'], "<'02', d, ~w, h(m), mn>", "<'02', d, ~w, h(m)>", 1)
v = sub_in_rules(v, ['B_2'], "<'02', d, w, h(~m), mn>", "<'02', d, w, h(~m)>", 1)
open('variants/ack_no_mn.spthy', 'w').write(header(v, 'NTL', 'NTL_ack_no_mn',
    'the AAD of the ACK (message 5) is <02, d, W, h(m)> - the message number removed'))

# 6. registry signature that does not cover the step
reg = open('registry.spthy').read()
v = sub_in_rules(reg, ['Plat_sign'], "sign(<'reg', %v, %v %+ %1, ch>, sk)", "sign(<'reg', ch>, sk)", 1)
v = sub_in_rules(v, ['B_apply'], "verify(sig, <'reg', %v, %v %+ %1, ch>, pk)", "verify(sig, <'reg', ch>, pk)", 1)
open('variants/reg_no_step.spthy', 'w').write(header(v, 'NTL_registry', 'NTL_reg_no_step',
    'the platform signs <reg, change> only - the step "from n to n + 1" removed'))
print('variants written')
