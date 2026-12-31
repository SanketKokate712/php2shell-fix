#!/usr/bin/env bash
# Tests how find-php.sh reads distro changelogs. Run: bash tests/find_php_test.sh
#
# Puts a fake php and a fake rpm first on PATH, so the real script runs against
# a package whose version and changelog each test chooses.

set -u
SCRIPT="$(cd "$(dirname "$0")/.." && pwd)/skills/php2shell-fix/scripts/find-php.sh"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
failures=0

ORIGINAL='CVE-2026-109618 CVE-2026-109619'

cat > "$TMP/php" <<'STUB'
#!/usr/bin/env bash
case "$*" in
  -v) echo "PHP $FAKE_VERSION (cli)" ;;
  *--verdict=*) echo CHECK_VENDOR ;;
esac
STUB
cat > "$TMP/rpm" <<'STUB'
#!/usr/bin/env bash
case "$*" in
  *--changelog*) printf -- '- fix %s\n' $FAKE_CHANGELOG ;;
  *VERSION*) printf '%s' "$FAKE_VERSION" ;;
  -qf*|-qa*) echo php-common-fake ;;
esac
STUB
printf '#!/bin/sh\nexit 1\n' > "$TMP/dpkg"
chmod +x "$TMP/php" "$TMP/rpm" "$TMP/dpkg"

# check <label> <php version> <CVEs in changelog> <patched|unpatched>
check() {
  local out binary package got
  out=$(FAKE_VERSION="$2" FAKE_CHANGELOG="$3" PATH="$TMP:$PATH" bash "$SCRIPT" 2>/dev/null)
  binary=$(printf '%s\n' "$out" | grep -F " $TMP/php")
  package=$(printf '%s\n' "$out" | grep -F ' php-common-fake ')
  case "$binary|$package" in
    'PATCHED (backport)'*'|PATCHED '*) got=patched ;;
    'CHECK_VENDOR'*'|NOT LISTED '*)    got=unpatched ;;
    *) got="unexpected output: $binary|$package" ;;
  esac
  if [ "$got" = "$4" ]; then
    echo "ok    $1"
  else
    echo "FAIL  $1: expected $4, got $got"
    failures=$((failures + 1))
  fi
}

check '8.2 needs only the original CVEs'         8.2.30 "$ORIGINAL" patched
check '8.2 with one of the two is not patched'   8.2.30 'CVE-2026-109618' unpatched
check '8.3 with only the original CVEs'          8.3.6  "$ORIGINAL" unpatched
check '8.3 with CVE-2026-129481 too'             8.3.6  "$ORIGINAL CVE-2026-129481" patched
check '8.4 with only the original CVEs'          8.4.5  "$ORIGINAL" unpatched
check '8.5 without CVE-2026-129182'              8.5.4  "$ORIGINAL CVE-2026-129481" unpatched
check '8.5 with all four CVEs'                   8.5.4  "$ORIGINAL CVE-2026-129481 CVE-2026-129182" patched
check '7.4 backport needs only the original CVEs' 7.4.33 "$ORIGINAL" patched
check 'changelog without any of the CVEs'        8.3.6  'CVE-2020-0001' unpatched

if [ "$failures" -eq 0 ]; then
  printf '\nAll tests passed.\n'
else
  printf '\n%s test(s) failed.\n' "$failures"
  exit 1
fi
