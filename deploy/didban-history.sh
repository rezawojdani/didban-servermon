# Didban fallback command logger (installed only when auditd is unavailable, e.g. LXC/OpenVZ).
# Sends every interactive bash command to journald with tag "didban-cmd".
# NOTE: a user can bypass this (unlike auditd). Installed to /etc/profile.d/didban-history.sh
if [ -n "$BASH_VERSION" ] && [ -n "$PS1" ] && command -v logger >/dev/null 2>&1; then
  __sm_ip="${SSH_CLIENT%% *}"
  __sm_last=""
  __sm_log() {
    local c
    c="$(HISTTIMEFORMAT= history 1 | sed -e 's/^ *[0-9]\+ *//')"
    [ -z "$c" ] || [ "$c" = "$__sm_last" ] && return
    __sm_last="$c"
    c="${c//\\/\\\\}"; c="${c//\"/\\\"}"
    logger -t didban-cmd -- "{\"user\":\"$(id -un)\",\"ip\":\"${__sm_ip}\",\"tty\":\"$(tty 2>/dev/null)\",\"pid\":$$,\"cwd\":\"${PWD//\"/}\",\"cmd\":\"$c\"}"
  }
  case ";${PROMPT_COMMAND};" in *";__sm_log;"*) ;; *) PROMPT_COMMAND="__sm_log${PROMPT_COMMAND:+;$PROMPT_COMMAND}";; esac
fi
