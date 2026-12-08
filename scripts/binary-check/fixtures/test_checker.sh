#!/bin/sh
# Prove the binary checker (scripts/d_timing.py, check_binary) against
# its adversarial fixtures: build each fixture as a shared object and
# assert the checker's verdict -- fixed-trip fixtures must VERIFY,
# adversarial fixtures must be flagged (FINDING, exit 1).
#
# Usage: cd scripts/binary-check/fixtures && ./test_checker.sh
# Exit 0 iff every fixture gets its expected verdict.
#
# This exercises check_binary() directly (not the full d_timing run,
# which also times both backends); the real binary is exercised via
# d_timing.py --check-binary in the neutral re-run (see
# fresh-clone-repro.md §4). The built .so files are test artefacts,
# not shipped (see .gitignore).
set -u
cd "$(dirname "$0")"
pass=0
fail=0
check() {
    # $1 = fixture name, $2 = expected verdict (verify|finding)
    f="$1"
    want="$2"
    gcc -shared -fPIC -o "$f.so" "$f.s" || {
        echo "test_checker: $f BUILD FAILED"
        fail=$((fail + 1))
        return
    }
    if python3 -c "import sys; sys.path.insert(0, '../..'); import d_timing; sys.exit(0 if d_timing.check_binary('$f.so') else 1)" > "$f.out" 2>&1; then
        got=verify
    else
        got=finding
    fi
    if [ "$got" = "$want" ]; then
        echo "test_checker: $f PASS (expected $want, got $got)"
        pass=$((pass + 1))
    else
        echo "test_checker: $f FAIL (expected $want, got $got)"
        sed 's/^/    /' "$f.out"
        fail=$((fail + 1))
    fi
}
check2() {
    # $1 = fixture name, $2 = expected verdict (verify|finding),
    # $3/$4 = source files, linked in that order (the link order
    # sets the address order of the two same-named local functions
    # in the duplicate-symbol fixtures).
    f="$1"
    want="$2"
    gcc -shared -fPIC -o "$f.so" "$3" "$4" || {
        echo "test_checker: $f BUILD FAILED"
        fail=$((fail + 1))
        return
    }
    if python3 -c "import sys; sys.path.insert(0, '../..'); import d_timing; sys.exit(0 if d_timing.check_binary('$f.so') else 1)" > "$f.out" 2>&1; then
        got=verify
    else
        got=finding
    fi
    if [ "$got" = "$want" ]; then
        echo "test_checker: $f PASS (expected $want, got $got)"
        pass=$((pass + 1))
    else
        echo "test_checker: $f FAIL (expected $want, got $got)"
        sed 's/^/    /' "$f.out"
        fail=$((fail + 1))
    fi
}
check_reloc() {
    # $1 = fixture name, $2 = expected verdict (verify|finding),
    # $3/$4 = source files, assembled separately and combined with
    # `ld -r` into ONE relocatable object. Unlike check2, the link
    # does not assign distinct addresses: same-named local
    # functions in separate sections stay at address 0, which is
    # exactly the ambiguous input the round-6 fix must fail closed
    # on. The combined .o is a test artefact, not shipped (see
    # .gitignore).
    f="$1"
    want="$2"
    as -o "$f.1.o" "$3" && as -o "$f.2.o" "$4" && \
        ld -r -o "$f.o" "$f.1.o" "$f.2.o" || {
        echo "test_checker: $f BUILD FAILED"
        fail=$((fail + 1))
        return
    }
    if python3 -c "import sys; sys.path.insert(0, '../..'); import d_timing; sys.exit(0 if d_timing.check_binary('$f.o') else 1)" > "$f.out" 2>&1; then
        got=verify
    else
        got=finding
    fi
    if [ "$got" = "$want" ]; then
        echo "test_checker: $f PASS (expected $want, got $got)"
        pass=$((pass + 1))
    else
        echo "test_checker: $f FAIL (expected $want, got $got)"
        sed 's/^/    /' "$f.out"
        fail=$((fail + 1))
    fi
}
check fixed_immediate_bound verify
check fixed_register_bound verify
check bound_from_memory finding
check jrcxz_message finding
check counter_overwrite finding
check condition_memory_operand finding
check partial_register_jrcxz finding
check call_clobbers_counter finding
check notrack_indirect_call finding
check rep_movsb_clobbers_rcx finding
check rep_cmpsb_clobbers_rcx finding
check prefixed_nop_fixed_loop verify
check2 duplicate_unsafe_first finding duplicate_unsafe_first_1.s duplicate_unsafe_first_2.s
check2 duplicate_benign_first finding duplicate_benign_first_1.s duplicate_benign_first_2.s
check_reloc same_address_ambiguous finding same_address_ambiguous_1.s same_address_ambiguous_2.s
check imul_one_operand_message finding
check imul_one_operand_memory finding
check imul_one_operand_register finding
check imul_two_operand_fixed verify
check imul_three_operand_fixed verify
echo "test_checker: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
