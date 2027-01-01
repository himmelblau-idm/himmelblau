# Shared service restart guards for Debian postinst and RPM post/posttrans.
# Sourced by package hooks; do not execute directly.

policy_forbids_action() {
    hb_policy_unit=$1
    hb_policy_action=$2
    if [ ! -x /usr/sbin/policy-rc.d ]; then
        return 1
    fi
    set +e
    /usr/sbin/policy-rc.d "$hb_policy_unit" "$hb_policy_action" >/dev/null 2>&1
    hb_policy_rc=$?
    set -e
    [ "$hb_policy_rc" -eq 101 ]
}

install_runtime_daemon_override_without_upholds() {
    hb_vendor=/usr/lib/systemd/system/himmelblaud.service
    hb_target=/run/systemd/system/himmelblaud.service
    if [ ! -f "$hb_vendor" ]; then
        echo "Warning: $hb_vendor is missing; an inactive himmelblaud-tasks.service may be started by Upholds=" >&2
        return 0
    fi
    if ! grep -q '^Upholds=' "$hb_vendor" 2>/dev/null; then
        return 0
    fi
    if [ -e "$hb_target" ] && ! grep -q 'himmelblau-upgrade-runtime-override' "$hb_target" 2>/dev/null; then
        echo "Warning: $hb_target already exists and is not an upgrade override; not replacing it" >&2
        return 0
    fi
    hb_tmp=${hb_target}.tmp
    set +e
    {
        echo '# himmelblau-upgrade-runtime-override: Upholds= removed so an inactive'
        echo '# himmelblaud-tasks.service stays inactive while himmelblaud.service is'
        echo '# restarted. Discarded on reboot. Enablement is not changed.'
        grep -v '^Upholds=' "$hb_vendor"
    } > "$hb_tmp"
    hb_status=$?
    set -e
    if [ "$hb_status" -gt 1 ]; then
        echo "Warning: could not write a runtime override for himmelblaud.service" >&2
        rm -f "$hb_tmp"
        return 0
    fi
    if ! mv "$hb_tmp" "$hb_target"; then
        echo "Warning: could not install $hb_target" >&2
        rm -f "$hb_tmp"
        return 0
    fi
    systemctl daemon-reload >/dev/null 2>&1 || true
}

clear_runtime_daemon_override() {
    hb_target=/run/systemd/system/himmelblaud.service
    if [ -f "$hb_target" ] && grep -q 'himmelblau-upgrade-runtime-override' "$hb_target" 2>/dev/null; then
        rm -f "$hb_target"
        systemctl daemon-reload >/dev/null 2>&1 || true
    fi
}

restart_preserving_inactive_units() {
    hb_action=$1
    shift
    if [ "$#" -eq 0 ]; then
        return 0
    fi
    if [ "$hb_action" != start ] && [ "$hb_action" != restart ]; then
        echo "Warning: not applying unexpected action $hb_action" >&2
        return 0
    fi
    for hb_unit in "$@"; do
        if policy_forbids_action "$hb_unit" "$hb_action"; then
            echo "policy-rc.d forbids $hb_action of $hb_unit; leaving Himmelblau unit state unchanged" >&2
            return 0
        fi
    done
    hb_daemon_active=0
    hb_tasks_active=0
    for hb_unit in "$@"; do
        case "$hb_unit" in
            himmelblaud.service) hb_daemon_active=1 ;;
            himmelblaud-tasks.service) hb_tasks_active=1 ;;
        esac
    done
    if [ "$hb_tasks_active" -eq 1 ]; then
        clear_runtime_daemon_override
    elif [ "$hb_daemon_active" -eq 1 ]; then
        install_runtime_daemon_override_without_upholds
    fi
    if [ "$hb_daemon_active" -eq 0 ] && [ "$hb_tasks_active" -eq 1 ]; then
        systemctl "$hb_action" --job-mode=ignore-dependencies himmelblaud-tasks.service 2>/dev/null || true
        return 0
    fi
    systemctl "$hb_action" "$@" 2>/dev/null || true
}
