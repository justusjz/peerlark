#!/bin/sh
# Runs all CryptoVerif proofs (see README.md). Each run is limited to two
# minutes; all of them together take about three minutes.
#
# Usage: CRYPTOVERIF_DIR=/path/to/cryptoverif2.13 ./run.sh
# (the directory with the cryptoverif binary and its libraries, including
# pq.ocvl). Generated models and CryptoVerif's output go to out/.
#
# Expects "All queries proved" for every proof and "Could not prove" for the
# sanity runs, where every component's secrets are given to the adversary.
set -u
cd "$(dirname "$0")"
: "${CRYPTOVERIF_DIR:?set CRYPTOVERIF_DIR to the CryptoVerif directory}"
fail=0
mkdir -p out

run() { # model name expect lib proof-file m4-defines...
    model=$1 name=$2 expect=$3 lib=$4 proof=$5
    shift 5
    p=""
    [ "$proof" != - ] && p=$(cat "proofs/$proof")
    m4 "$@" -D PROOF="$p" "$model" > "out/$name.ocv" || exit 1
    timeout 120 "$CRYPTOVERIF_DIR/cryptoverif" -lib "$CRYPTOVERIF_DIR/$lib" \
        "out/$name.ocv" > "out/$name.out" 2>&1
    if [ "$expect" = proved ]; then
        if grep -q "^RESULT Could not" "out/$name.out" ||
            ! grep -q "^All queries proved" "out/$name.out"; then
            echo "FAIL  $name"
            fail=1
        else
            echo "ok    $name"
        fi
    else
        if grep -q "^RESULT Could not" "out/$name.out"; then
            echo "ok    $name (not proved, as expected)"
        else
            echo "FAIL  $name (should not be proved)"
            fail=1
        fi
    fi
}

m=handshake.m4.ocv
run $m kem_secret_i            proved pq      kem_secret_i.txt -D GOOD=KEM -D SECRET_I
run $m kem_secret_r            proved pq      kem_secret_r.txt -D GOOD=KEM -D SECRET_R
run $m kem_agreement           proved pq      agreement.txt    -D GOOD=KEM -D AGREEMENT_RUN
run $m psk_secret_i            proved pq      psk_secret.txt   -D GOOD=PSK -D SECRET_I
run $m psk_secret_r            proved pq      psk_secret.txt   -D GOOD=PSK -D SECRET_R
run $m psk_agreement           proved pq      agreement.txt    -D GOOD=PSK -D AGREEMENT_RUN
run $m dh_secret_i             proved default dh_secret_i.txt  -D GOOD=DH -D SECRET_I
run $m dh_secret_r             proved default dh_secret_r.txt  -D GOOD=DH -D SECRET_R
run $m dh_agreement            proved default agreement.txt    -D GOOD=DH -D AGREEMENT_RUN
run $m none_secret_i           fails  pq      -                -D GOOD=NONE -D SECRET_I
run $m none_secret_r           fails  pq      -                -D GOOD=NONE -D SECRET_R

# mutants (see the model): each must make the proof fail. The freshness,
# matching and signature mutants run with HIDE_MATCHED, where the
# signatures alone prove secrecy (mut_baseline_* check that the variant
# itself is proved); MUT_M3_PLAIN attacks a matched session and runs on the
# model itself.
h="-D GOOD=KEM -D HIDE_MATCHED"
run $m mut_baseline_i          proved pq      agreement.txt    $h -D SECRET_I
run $m mut_baseline_r          proved pq      agreement.txt    $h -D SECRET_R
run $m mut_i_nonfresh          fails  pq      agreement.txt    $h -D SECRET_I -D MUT_I_NONFRESH
run $m mut_r_nonfresh          fails  pq      agreement.txt    $h -D SECRET_R -D MUT_R_NONFRESH
run $m mut_match_m1            fails  pq      agreement.txt    $h -D SECRET_I -D MUT_MATCH_M1
run $m mut_no_rsig             fails  pq      agreement.txt    $h -D SECRET_I -D MUT_NO_RSIG
run $m mut_no_isig             fails  pq      agreement.txt    $h -D SECRET_R -D MUT_NO_ISIG
run $m mut_no_rsig_agr         fails  pq      agreement.txt    -D GOOD=KEM -D AGREEMENT_RUN -D MUT_NO_RSIG
run $m mut_no_isig_agr         fails  pq      agreement.txt    -D GOOD=KEM -D AGREEMENT_RUN -D MUT_NO_ISIG
run $m mut_m3_plain_psk        fails  pq      psk_secret.txt   -D GOOD=PSK -D SECRET_I -D MUT_M3_PLAIN
run $m mut_m3_plain_kem        fails  pq      kem_secret_i.txt -D GOOD=KEM -D SECRET_I -D MUT_M3_PLAIN

# initiator identity hiding (see the model): MUT_CORRUPTED needs a
# component the adversary doesn't get from the corrupted peer, so it runs
# with KEM; message 3 in the clear runs with PSK, where no other proof step
# depends on it
m=initiator_privacy.m4.ocv
run $m ip_psk                  proved pq      initiator_privacy_psk.txt  -D GOOD=PSK
run $m ip_kem                  proved pq      initiator_privacy_kem.txt  -D GOOD=KEM
run $m ip_dh                   proved default initiator_privacy_dh.txt   -D GOOD=DH
run $m mut_ip_corrupted        fails  pq      initiator_privacy_kem.txt  -D GOOD=KEM -D MUT_CORRUPTED
run $m mut_ip_plain            fails  pq      initiator_privacy_psk.txt  -D GOOD=PSK -D MUT_PLAIN
run $m mut_ip_length           fails  pq      initiator_privacy_kem.txt  -D GOOD=KEM -D MUT_LENGTH

# responder identity hiding with contact keys
m=responder_privacy.m4.ocv
run $m rp_psk                  proved pq      responder_privacy_psk.txt  -D GOOD=PSK
run $m rp_kem                  proved pq      responder_privacy_kem.txt  -D GOOD=KEM
run $m rp_dh                   proved default responder_privacy_dh.txt   -D GOOD=DH
run $m mut_rp_open             fails  pq      mut_responder_privacy_open.txt -D GOOD=PSK -D MUT_OPEN
run $m mut_rp_length           fails  pq      responder_privacy_kem.txt  -D GOOD=KEM -D MUT_LENGTH

# the composite signature (e.g. ML-DSA-65 + ECDSA P-384) is EUF-CMA if either
# component is
m=hybrid_signature.m4.ocv
run $m hybrid_sig_1           proved pq - -D GOOD=1
run $m hybrid_sig_2           proved pq - -D GOOD=2
run $m mut_hybrid_one_check_1 fails  pq - -D GOOD=1 -D MUT_ONE_CHECK
run $m mut_hybrid_one_check_2 fails  pq - -D GOOD=2 -D MUT_ONE_CHECK

exit $fail
