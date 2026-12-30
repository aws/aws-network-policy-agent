#!/usr/bin/env bash
# Usage: scale-result.sh <bucket> <request-id>
#
# Polls for the result object of one scale-test request (one read every 10
# minutes for up to 340 minutes) and prints GitHub step outputs: verdict=
# PASS, FAIL, ERROR, or TIMEOUT when no result arrives, plus gates= and
# category=. Fails, printing nothing, if the credentials are rejected or the
# result is not a valid result object. The caller decides what each verdict
# means. Gate names must be letters, spaces, dashes and underscores only, so
# a measured value can never reach public output.
# Tests: scale-result-test.sh.
set -euo pipefail
BUCKET=$1 REQUEST_ID=$2

result=$(mktemp)
deadline=$(( $(date +%s) + 340 * 60 ))
until err=$(aws s3api get-object --bucket "${BUCKET}" --key "results/${REQUEST_ID}.json" "${result}" 2>&1 >/dev/null); do
  # A missing key answers 403 (the role has no ListBucket), and other errors
  # may be transient: keep polling. Rejected credentials never recover.
  if grep -qE 'ExpiredToken|InvalidAccessKeyId|InvalidClientTokenId|InvalidToken|SignatureDoesNotMatch|UnrecognizedClientException|Unable to locate credentials' <<< "${err}"; then
    echo "::error::credentials rejected while reading the scale result" >&2
    exit 1
  fi
  if (( $(date +%s) >= deadline )); then
    echo "verdict=TIMEOUT"
    exit 0
  fi
  sleep 600
done

# One checked parse of exactly one object; nothing is printed unless it is valid.
if ! outputs=$(jq -ers '
    def public: type == "string" and test("\\A[A-Za-z][A-Za-z _-]*\\z");
    if length == 1 then .[0] else error("not one JSON value") end
    | (.violatedGateNames // []) as $gates | (.errorCategory // "") as $category
    | if ($gates | type) == "array" and all($gates[]; public)
         and ((.verdict == "PASS" and $category == "" and ($gates | length) == 0)
           or (.verdict == "FAIL" and $category == "" and ($gates | length) > 0)
           or (.verdict == "ERROR" and ($category | IN("validation", "busy", "internal")) and ($gates | length) == 0))
      then "verdict=\(.verdict)\ngates=\($gates | join(", "))\ncategory=\($category)"
      else error("not a valid result") end' "${result}" 2>/dev/null); then
  echo "::error::the scale result for request ${REQUEST_ID} is not a valid result object" >&2
  exit 1
fi
echo "${outputs}"
