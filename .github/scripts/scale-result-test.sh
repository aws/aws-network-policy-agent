#!/usr/bin/env bash
# Tests for scale-result.sh with a stub aws CLI and a fake clock.
# Run: bash .github/scripts/scale-result-test.sh
set -uo pipefail
reader=$(cd "$(dirname "$0")" && pwd)/scale-result.sh
work=$(mktemp -d); trap 'rm -rf "${work}"' EXIT
mkdir "${work}/bin"
cat > "${work}/bin/aws" <<'EOF'
#!/usr/bin/env bash
# get-object: $MODE missing -> 403, expired -> ExpiredToken, after:N -> 403 for the first N-1 reads.
n=$(( $(cat "${WORK}/reads" 2>/dev/null || echo 0) + 1 )); echo "${n}" > "${WORK}/reads"
case "${MODE}" in
  missing) echo "An error occurred (AccessDenied) when calling the GetObject operation" >&2; exit 254 ;;
  expired) echo "An error occurred (ExpiredToken) when calling the GetObject operation" >&2; exit 254 ;;
  after:*) (( n < ${MODE#after:} )) && { echo "An error occurred (AccessDenied)" >&2; exit 254; } ;;
esac
cp "${WORK}/result.json" "${@: -1}"
EOF
printf '#!/usr/bin/env bash\ncat "${WORK}/now"\n' > "${work}/bin/date"
printf '#!/usr/bin/env bash\necho $(( $(cat "${WORK}/now") + $1 )) > "${WORK}/now"\n' > "${work}/bin/sleep"
chmod +x "${work}/bin/"*

failures=0
# check <name> <mode> <result json> <want exit code> <want output>
check() {
  echo 0 > "${work}/now"; rm -f "${work}/reads"; printf '%s' "$3" > "${work}/result.json"
  local out rc=0
  out=$(PATH="${work}/bin:${PATH}" WORK="${work}" MODE="$2" bash "${reader}" bucket 42-1 2>/dev/null) || rc=$?
  if [[ "${rc}" == "$4" && "${out}" == "$5" ]]; then echo "ok    $1"; else
    echo "FAIL  $1: exit ${rc}, output $(printf '%q' "${out}")"; failures=$((failures + 1)); fi
}
check "PASS" found '{"verdict":"PASS","violatedGateNames":[],"errorCategory":""}' 0 $'verdict=PASS\ngates=\ncategory='
check "FAIL with gate names" found '{"verdict":"FAIL","violatedGateNames":["NPAMemoryFullLoad","UnnamedGate"],"errorCategory":""}' 0 $'verdict=FAIL\ngates=NPAMemoryFullLoad, UnnamedGate\ncategory='
check "ERROR busy" found '{"verdict":"ERROR","violatedGateNames":[],"errorCategory":"busy"}' 0 $'verdict=ERROR\ngates=\ncategory=busy'
check "ERROR internal" found '{"verdict":"ERROR","violatedGateNames":[],"errorCategory":"internal"}' 0 $'verdict=ERROR\ngates=\ncategory=internal'
check "result after three 403s" after:4 '{"verdict":"PASS","violatedGateNames":[],"errorCategory":""}' 0 $'verdict=PASS\ngates=\ncategory='
check "no result in the window" missing '' 0 'verdict=TIMEOUT'
check "rejected credentials" expired '' 1 ''
check "verdict with separators" found '{"verdict":"P-A-S-S","violatedGateNames":[],"errorCategory":""}' 1 ''
check "unknown category" found '{"verdict":"ERROR","violatedGateNames":[],"errorCategory":"busy2"}' 1 ''
check "gate list is a string" found '{"verdict":"PASS","violatedGateNames":"NPAMemoryFullLoad","errorCategory":""}' 1 ''
check "gate name with a digit" found '{"verdict":"FAIL","violatedGateNames":["p99-latency"],"errorCategory":""}' 1 ''
check "FAIL without gates" found '{"verdict":"FAIL","violatedGateNames":[],"errorCategory":""}' 1 ''
check "not JSON" found 'not json' 1 ''
check "gate name ending in a newline" found '{"verdict":"FAIL","violatedGateNames":["Abc\n"],"errorCategory":""}' 1 ''
check "two JSON values" found '{"verdict":"PASS","violatedGateNames":[],"errorCategory":""}{"verdict":"PASS","violatedGateNames":[],"errorCategory":""}' 1 ''
(( failures == 0 )) && echo "scale-result: all cases passed" || { echo "scale-result: ${failures} case(s) failed"; exit 1; }
