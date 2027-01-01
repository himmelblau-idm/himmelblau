#!/bin/sh
# Functional test for the update-nss helper. No build or package required:
# it drives the helper against a fixture nsswitch.conf under DPKG_ROOT.
set -eu

helper="$(CDPATH='' cd "$(dirname "$0")/../src" && pwd)/update-nss"
work="$(mktemp -d "${TMPDIR:-.}/nss-test.XXXXXX")"
trap 'rm -rf "$work"' EXIT

conf="$work/etc/nsswitch.conf"
fail=0

fixture() { mkdir -p "$work/etc"; printf '%s\n' "$@" >"$conf"; }
dbline() { [ -f "$conf" ] && awk -v d="$1:" '$1==d' "$conf" || true; }
run() { DPKG_ROOT="$work" "$helper" "$1"; }
check() {
  if [ "$2" = "$3" ]; then
    printf 'ok   - %s\n' "$1"
  else
    printf 'FAIL - %s\n       expected: [%s]\n       actual:   [%s]\n' "$1" "$2" "$3"
    fail=1
  fi
}

fixture \
  "passwd:         files systemd" \
  "group:          files systemd" \
  "shadow:         files" \
  "gshadow:        files" \
  "hosts:          files dns" \
  "initgroups:     files"

run add
check "add appends to passwd"     "passwd:         files systemd himmelblau" "$(dbline passwd)"
check "add appends to group"      "group:          files systemd himmelblau" "$(dbline group)"
check "add appends to shadow"     "shadow:         files himmelblau"         "$(dbline shadow)"
check "add appends to initgroups" "initgroups:     files himmelblau"         "$(dbline initgroups)"
check "add leaves hosts alone"    "hosts:          files dns"                "$(dbline hosts)"
check "add leaves gshadow alone"  "gshadow:        files"                    "$(dbline gshadow)"

run add
check "add is idempotent" "passwd:         files systemd himmelblau" "$(dbline passwd)"

run remove
check "remove restores passwd"     "passwd:         files systemd" "$(dbline passwd)"
check "remove restores group"      "group:          files systemd" "$(dbline group)"
check "remove restores shadow"     "shadow:         files"         "$(dbline shadow)"
check "remove restores initgroups" "initgroups:     files"         "$(dbline initgroups)"

run remove
check "remove is idempotent" "passwd:         files systemd" "$(dbline passwd)"

fixture "passwd:         files himmelblau systemd himmelblau_extra"
run remove
check "remove takes only the exact service" "passwd:         files systemd himmelblau_extra" "$(dbline passwd)"
run add
check "add ignores a lookalike token" "passwd:         files systemd himmelblau_extra himmelblau" "$(dbline passwd)"

fixture "passwd: files himmelblau himmelblau"
run remove
check "remove takes trailing duplicates" "passwd: files" "$(dbline passwd)"

fixture "passwd:         files himmelblau systemd himmelblau"
run remove
check "remove takes every occurrence" "passwd:         files systemd" "$(dbline passwd)"

tab="$(printf '\t')"
fixture "  passwd:${tab}files systemd himmelblau"
run remove
check "remove preserves leading indentation" "  passwd:${tab}files systemd" "$(dbline passwd)"
fixture "  passwd:${tab}files systemd"
run add
check "add preserves leading indentation" "  passwd:${tab}files systemd himmelblau" "$(dbline passwd)"

fixture "passwd:${tab}files  himmelblau${tab}systemd"
run remove
check "remove keeps separators between remaining services" "passwd:${tab}files${tab}systemd" "$(dbline passwd)"

fixture "passwd:         files systemd # local note"
run add
check "add inserts before an inline comment" "passwd:         files systemd himmelblau # local note" "$(dbline passwd)"
run remove
check "remove restores a commented line" "passwd:         files systemd # local note" "$(dbline passwd)"

fixture "passwd:         files systemd # himmelblau"
run add
check "add ignores the service inside a comment" "passwd:         files systemd himmelblau # himmelblau" "$(dbline passwd)"
run remove
check "remove keeps the service inside a comment" "passwd:         files systemd # himmelblau" "$(dbline passwd)"

rm -f "$conf"
mkdir -p "$work/usr/etc"
printf 'passwd: files\n' >"$work/usr/etc/nsswitch.conf"
run add
check "add seeds /etc from /usr/etc" "passwd: files himmelblau" "$(dbline passwd)"

# A no-op transaction must not replace a regular file or its metadata.
ln "$conf" "$work/unchanged"
run add
check "unchanged add keeps the inode" yes "$(test "$conf" -ef "$work/unchanged" && echo yes)"

# authselect owns both the link and its generated target. Check the link
# itself as well as the data: identical bytes alone do not mean success.
mkdir -p "$work/etc/authselect"
managed="$work/etc/authselect/nsswitch.conf"
for action in add remove; do
  rm -f "$conf"
  printf 'passwd: files himmelblau systemd\n' >"$managed"
  ln -s authselect/nsswitch.conf "$conf"
  run "$action"
  check "$action keeps authselect link" authselect/nsswitch.conf "$(readlink "$conf" || :)"
  check "$action leaves managed data alone" 'passwd: files himmelblau systemd' "$(cat "$managed")"
done

rm -f "$conf"
printf 'group: files custom\n' >"$work/etc/custom"
ln -s custom "$conf"
run add
check "add preserves admin symlink" custom "$(readlink "$conf" || :)"
check "add does not edit the admin target" 'group: files custom' "$(cat "$work/etc/custom")"

# The vendor fallback above is still available, but a dangling link is
# not permission to seed a new file or write through the link.
rm -f "$conf"
ln -s not-yet-generated "$conf"
if run add; then status=0; else status=$?; fi
check "dangling link does not fail installation" 0 "$status"
check "dangling link stays intact" not-yet-generated "$(readlink "$conf" || :)"
check "dangling target stays absent" yes "$(test ! -e "$work/etc/not-yet-generated" && echo yes)"

rm -f "$conf"
rm -rf "${work:?}/usr"
run remove
check "remove is a no-op without a conf" "" "$(dbline passwd)"

if [ "$fail" -eq 0 ]; then
  echo "All tests passed"
else
  echo "Some tests failed"
  exit 1
fi
