#!/bin/sh
# Run scripts (a)-(g) in order, then the PyCryptodome cross-check and
# the binary-checker fixture test, and report a per-section PASS/FAIL
# line. The cross-check and the fixture test are part of this combined
# run, so the acceptance count at the end covers them too -- the
# "N passed, 0 failed" line is true of the combined log, not just of
# scripts (a)-(g). (An earlier version ran only the 7 scripts while
# the cross-check and fixtures lived in separate logs.)
# Usage: cd scripts && sh run_all.sh [extra args passed to d_timing.py]
# Exit 0 iff every section exits 0. All output is printed unedited;
# pipe through tee to capture the combined log.
set -u
cd "$(dirname "$0")"
pass=0
fail=0
run_section() {
    # $1 = section name, $2... = command
    name="$1"
    shift
    echo "===== $name ====="
    "$@"
    rc=$?
    if [ $rc -eq 0 ]; then
        echo "run_all: $name PASS"
        pass=$((pass + 1))
    else
        echo "run_all: $name FAIL (exit $rc)"
        fail=$((fail + 1))
    fi
}
for s in a_kat_verify b_tail_mutation_sweep c_input_check_battery \
         d_timing e_kma_probe f_caller_misuse g_fo_detector; do
    if [ "$s" = "d_timing" ]; then
        run_section "$s" python3 "$s.py" "$@"
    else
        run_section "$s" python3 "$s.py"
    fi
done
run_section pycryptodome_crosscheck python3 pycryptodome_crosscheck.py
run_section binary_check_fixtures sh binary-check/fixtures/test_checker.sh
echo "run_all: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
