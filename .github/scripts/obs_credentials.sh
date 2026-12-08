# Sourced only by trusted OBS API steps on clean runners.
: "${OBS_USER:?OBS_USER is required}" "${OBS_PASSWORD:?OBS_PASSWORD is required}"
umask 077
osc_config=$(mktemp "$RUNNER_TEMP/obs-credentials.XXXXXXXX")
cat > "$osc_config" <<EOF
[general]
apiurl = $OBS_API_URL

[$OBS_API_URL]
user = $OBS_USER
pass = $OBS_PASSWORD
credentials_mgr_class = osc.credentials.PlaintextConfigFileCredentialsManager
EOF
unset OBS_PASSWORD OBS_USER

osc_api() {
  /usr/bin/osc --config "$osc_config" -A "$OBS_API_URL" "$@"
}
