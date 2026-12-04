#!/usr/bin/env bash
# Usage: cloudfront_invalidate.sh DISTRIBUTION_ID PATH...
#
# CloudFront bills every invalidation path past the first 1000 a month, and a
# wildcard path is billed as one path. Several paths below the same top-level
# folder (one language edition) are therefore sent as a single "/<folder>/*".
# Objects that did not change are simply refetched from S3 on the next request.
# A folder with one path and files at the site root keep their exact path, and
# a request that would touch several editions becomes a single "/*".
#
# Only 15 wildcard invalidations may be in progress at once, and every language
# job of a run publishes at the same time, so that error is retried.
set -euo pipefail

distribution=${1:?distribution id required}
shift
(($#)) || { echo "No CloudFront paths to invalidate."; exit 0; }

mapfile -t paths < <(printf '%s\n' "$@" | awk -F/ '
  NF <= 2 { if (!root[$0]++) print; next }
  {
    if (!($2 in count)) order[++folders] = $2
    count[$2]++
    if (!($2 in first)) first[$2] = $0
    else if (first[$2] != $0) several[$2] = 1
  }
  END {
    for (i = 1; i <= folders; i++) {
      folder = order[i]
      print ((folder in several) ? "/" folder "/*" : first[folder])
    }
  }')

# Several editions in one request (site-wide UI assets) would need one wildcard
# each, past the limit of 15 in progress, and one file in every edition (error
# pages, license redirects) is billed per edition. "/*" is one path.
if (($(printf '%s\n' "${paths[@]}" | grep -c '/\*$') > 1 || ${#paths[@]} > 15)); then
  paths=("/*")
fi

echo "Invalidating ${#paths[@]} CloudFront path(s) for $# published path(s): ${paths[*]}"
for attempt in 1 2 3 4 5 6 7 8; do
  if output=$(aws cloudfront create-invalidation --distribution-id "$distribution" \
      --paths "${paths[@]}" --query Invalidation.Id --output text 2>&1); then
    echo "Created invalidation $output"
    exit 0
  fi
  echo "$output" >&2
  if ! grep -q TooManyInvalidationsInProgress <<<"$output" || ((attempt == 8)); then
    exit 1
  fi
  sleep $((attempt * 20))
done
