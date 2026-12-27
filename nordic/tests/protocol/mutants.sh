#!/bin/sh
# Mutants that the tests must catch.
#
# Each mutant changes one place of a copy of core/ntl in a temporary
# folder, builds the host test (tests/protocol/host) against that copy and runs
# it. A mutant is KILLED when the host test fails (non-zero exit).
#
# The host test uses the deterministic crypto stand-in, so it cannot verify an
# ECDSA signature: the mutants of the signed registry changes (a change
# skipped, repeated or with a wrong signature applied, a version committed
# without its change) are caught by the ztest cases S-08, S-09, S-10 and S-16
# of tests/protocol on qemu_cortex_m3 (with PSA), not here.
#
#   sh tests/protocol/mutants.sh            run all mutants of this file
#
# Runs from any folder. Exit 0 when every mutant is killed.
set -u
cd "$(dirname "$0")/../.." || exit 2
SRC=../core/ntl
OUT=${TMPDIR:-/tmp}/ntl_mutants
rm -rf "$OUT"
mkdir -p "$OUT"
HOST=tests/protocol/host

build() { # $1 = mutant dir
	gcc -std=c11 -O0 -w -DNTL_MAX_PAYLOAD=1024 -I "$1" -o "$1/test" \
	    "$HOST/host_main.c" "$HOST/fake_crypto.c" "$1/ntl_vectors.c" \
	    "$1/ntl_wired_session.c" "$1/ntl_battery_session.c" \
	    "$1/ntl_codec.c" "$1/ntl_registry.c" "$1/ntl_bytes.c" \
	    "$1/ntl_store.c" "$1/ntl_accept.c" "$1/ntl_ble.c" \
	    "$1/ntl_ble_adv.c" "$1/ntl_ble_bat.c" "$1/ntl_ble_wired.c" \
	    "$1/ntl_frame154.c" "$1/ntl_154_wired.c" "$1/ntl_154_battery.c"
}

# mutate <name> <file> <old> <new>
mutate() {
	name=$1
	file=$2
	old=$3
	new=$4
	d="$OUT/$name"
	mkdir -p "$d"
	cp "$SRC"/*.c "$SRC"/*.h "$d"/
	python3 - "$d/$file" "$old" "$new" <<'EOF' || return 1
import sys
p, old, new = sys.argv[1], sys.argv[2], sys.argv[3]
s = open(p).read()
if s.count(old) != 1:
    print("pattern %d times in %s" % (s.count(old), p))
    sys.exit(1)
open(p, "w").write(s.replace(old, new))
EOF
	if ! build "$d" 2>"$d/build.err"; then
		echo "BUILD FAILED $name"
		return 2
	fi
	"$d/test" >"$d/test.out" 2>&1
	rc=$?
	if [ $rc -eq 0 ]; then
		echo "SURVIVED  $name"
		return 3
	else
		first=$(grep -m1 FAIL "$d/test.out" | head -c 120)
		echo "KILLED    $name  [$first]"
		return 0
	fi
}

killed=0
survived=0
total=0
t() { # run one mutant and count
	total=$((total + 1))
	if mutate "$@"; then
		killed=$((killed + 1))
	else
		rc=$?
		if [ $rc -eq 3 ]; then
			survived=$((survived + 1))
		else
			echo "ERROR     $1"
			survived=$((survived + 1))
		fi
	fi
}

t w_not_used_up ntl_wired_session.c \
  "	/* step 5: accepted. The W is used up (REQ-N-6). */
	w->has_w = false;" \
  "	/* MUTANT: the W is not used up */"

t ack_accepted_without_check ntl_battery_session.c \
  "	ntl_memzero(k_wb, sizeof(k_wb));
	if (rc != NTL_OK) {
		finish(b, NTL_OUTCOME_BAD_TAG, false, true);
		return;
	}
	b->ack_number = number;" \
  "	ntl_memzero(k_wb, sizeof(k_wb));
	if (rc != NTL_OK) {
		rc = NTL_OK; /* MUTANT: the ACK is accepted without the check */
	}
	b->ack_number = number;"

t data_handed_over_before_check ntl_battery_session.c \
  "	rc = ntl_fetched_open(k_wb, b->wired_id, b->cfg.own_id, b->b,
			      b->ack_number, b->buf, b->fetch_recv, &hdr, &n);" \
  "	n = hdr.length;
	if (b->cfg.on_fetch != NULL) { /* MUTANT: delivered before the check */
		b->cfg.on_fetch(b->cfg.fetch_ctx, NTL_OUTCOME_OK, b->ack_number,
				b->buf + 14, n);
	}
	rc = ntl_fetched_open(k_wb, b->wired_id, b->cfg.own_id, b->b,
			      b->ack_number, b->buf, b->fetch_recv, &hdr, &n);"

t not_ready_taken_as_data ntl_battery_session.c \
  "	if (n == 0) {
		/* REQ-M-54, REQ-M-56: \"not ready\" */" \
  "	if (n == 0xFFFFu) { /* MUTANT: not ready is taken as data */"

t W_not_covered_data_aad ntl_codec.c \
  "	memcpy(out + 11, w, NTL_CHALLENGE_LEN);
	ntl_put_u16le(out + 19, length);" \
  "	memset(out + 11, 0, NTL_CHALLENGE_LEN); /* MUTANT: W not covered */
	ntl_put_u16le(out + 19, length);"

t length_not_covered_data_aad ntl_codec.c \
  "	ntl_put_u16le(out + 19, length);
	return NTL_OK;" \
  "	ntl_put_u16le(out + 19, 0); /* MUTANT: the length not covered */
	return NTL_OK;"

t registry_version_not_covered ntl_codec.c \
  "	ntl_put_u16le(out + 5, registry_version);" \
  "	ntl_put_u16le(out + 5, 0); /* MUTANT: registry version not covered */"

t message_number_not_covered_ack_aad ntl_codec.c \
  "	ntl_put_u16le(out + 45, message_number);" \
  "	ntl_put_u16le(out + 45, 0); /* MUTANT: message number not covered */"

t second_nonce_message ntl_wired_session.c \
  "	case NTL_WIRED_NONCE_ISSUED:
	case NTL_WIRED_RECEIVING:
	case NTL_WIRED_REJECTED:
	case NTL_WIRED_BROADCASTING:
	default:
		refuse(w, NTL_REFUSE_NOT_NOW);
		return;" \
  "	case NTL_WIRED_NONCE_ISSUED: { /* MUTANT: a second read gets a second nonce message */
		uint8_t ch2[NTL_CHALLENGE_LEN];
		ntl_registry_entry_t own2;
		ntl_wcommand_t *c2;

		if (ntl_registry_lookup(&w->reg.view, w->cfg.own_id,
					NTL_REGISTRY_ROLE_WIRED,
					&own2) != NTL_OK ||
		    !draw(ch2, sizeof(ch2))) {
			refuse(w, NTL_REFUSE_NOT_NOW);
			return;
		}
		(void)ntl_nonce_message_encode(NTL_PROTOCOL_VERSION,
					       w->cfg.own_id, ch2,
					       own2.broadcast_key,
					       w->send_buf);
		memcpy(w->w, ch2, NTL_CHALLENGE_LEN);
		w->state = NTL_WIRED_NONCE_ISSUED;
		c2 = emit(w, NTL_WCMD_SEND_MESSAGE);
		if (c2 != NULL) {
			c2->kind = (uint8_t)NTL_KIND_NONCE_MESSAGE;
			c2->data = w->send_buf;
			c2->len = NTL_NONCE_MESSAGE_LEN;
		}
		return;
	}
	case NTL_WIRED_RECEIVING:
	case NTL_WIRED_REJECTED:
	default:
		refuse(w, NTL_REFUSE_NOT_NOW);
		return;"

t fetched_piece_sent_again ntl_wired_session.c \
  "	w->fetch_sent += take;
}" \
  "	(void)take; /* MUTANT: the same piece is sent again */
}"

t offer_number_dropped ntl_wired_session.c \
  "			number = o != NULL ? o->message_number : 0;" \
  "			number = 0; /* MUTANT: the offered number is dropped */"

t broadcast_code_not_verified ntl_accept.c \
  "	if (!ntl_broadcast_mac_ok(entry.broadcast_key, payload)) {
		return NTL_VERDICT_BAD_MAC;
	}" \
  "	/* MUTANT: the broadcast code is not verified */"

t fetched_length_unchecked ntl_battery_session.c \
  "	if (b->fetch_has_len && total > b->fetch_total) {
		goto protocol; /* REQ-M-48 */
	}" \
  "	if (false && b->fetch_has_len && total > b->fetch_total) {
		goto protocol; /* MUTANT: the length is not checked */
	}"

echo "mutants: $total, killed $killed, survived $survived"
[ "$survived" -eq 0 ] && [ "$total" -gt 0 ]

# ---------------------------------------------------------------------------
# Mutants of the signed registry changes. They need the real ECDSA check, so
# they run against the ztest suite on qemu_cortex_m3 (the S-08, S-09, S-10 and
# S-16 cases). The source file is changed in place, the suite is run and
# the file is restored:
#
#   sh tests/protocol/mutants.sh twister
# ---------------------------------------------------------------------------
if [ "${1:-}" = "twister" ]; then
	SRC=../core/ntl
	LOG=${TMPDIR:-/tmp}/ntl_mutant_twister.log
	tw=0
	bad=0
	tw_mutate() { # name file old new
		name=$1
		file=$2
		old=$3
		new=$4
		cp "$SRC/$file" "/tmp/ntl_mut_backup.$$" || return 1
		if ! python3 - "$SRC/$file" "$old" "$new" <<'PYEOF'
import sys
p, old, new = sys.argv[1], sys.argv[2], sys.argv[3]
s = open(p).read()
if s.count(old) != 1:
    print("pattern %d times in %s" % (s.count(old), p))
    sys.exit(1)
open(p, "w").write(s.replace(old, new))
PYEOF
		then
			cp "/tmp/ntl_mut_backup.$$" "$SRC/$file"
			echo "ERROR     $name (pattern)"
			return 1
		fi
		sh ../tools/test-emulator.sh > "$LOG" 2>&1
		rc=$?
		cp "/tmp/ntl_mut_backup.$$" "$SRC/$file"
		rm -f "/tmp/ntl_mut_backup.$$"
		tw=$((tw + 1))
		if [ $rc -ne 0 ]; then
			first=$(grep -m1 "failed at:" "$LOG" | head -c 100)
			echo "KILLED    $name  [$first]"
		else
			echo "SURVIVED  $name"
			bad=$((bad + 1))
		fi
	}

	tw_mutate change_skipped ntl_registry.c \
	  "		off += ch.raw_len;
		n++;" \
	  "		off += ch.raw_len;
		if (off < list_len) { /* MUTANT: every other change skipped */
			ntl_change_t sk;
			if (ntl_change_parse(list + off, list_len - off, &sk) ==
			    NTL_OK) {
				off += sk.raw_len;
			}
		}
		n++;"

	tw_mutate change_repeated ntl_registry.c \
	  "		if (op == 0x01u) { /* add: no entry of that device ID */
			if (find_entry(&h->view, id, &off, &elen)) {
				return NTL_OUTCOME_BAD_STATE;
			}" \
	  "		if (op == 0x01u) { /* MUTANT: an add of a held device is allowed */
			(void)off;
			(void)elen;"

	tw_mutate wrong_signature_applied ntl_registry.c \
	  "	rc = ntl_change_verify(platform_pub33, ch);
	if (rc != NTL_OK) {
		return rc;
	}" \
	  "	rc = ntl_change_verify(platform_pub33, ch); /* MUTANT: the signature is not checked */
	(void)rc;"

	tw_mutate version_committed_without_change ntl_wired_session.c \
	  "	if (w->cfg.store != NULL && change != NULL && change_len != 0) {" \
	  "	if (false && w->cfg.store != NULL && change != NULL &&
	    change_len != 0) { /* MUTANT: committed without keeping the change */"

	echo "twister mutants: $tw, survived $bad"
	[ "$bad" -eq 0 ] && [ "$tw" -gt 0 ]
	exit $?
fi
