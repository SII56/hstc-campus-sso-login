#!/usr/bin/env bash
#
# campus-sso-login.sh - headless campus-network login for the HSTC Dr.COM portal
# that fronts the school CAS single sign-on ("unified identity").
#
#   portal : http://rz.hstc.edu.cn/    (same host as http://192.168.2.34/)
#   CAS    : https://hscas.hstc.edu.cn/cas/
#
# How the flow was derived (from the portal's own JavaScript, not guesswork):
#
#   1) While unauthenticated, http://connect.rom.miui.com/generate_204 is
#      intercepted and answered with 200 + a redirect page:
#        <script>top.self.location.href='https://rz.hstc.edu.cn/a79.htm
#          ?wlanuserip=..&usermac=..&wlanacip=..&wlanacname=..&...'</script>
#      Those four values identify this client. The backend does NOT validate
#      them (it echoes whatever you send), so they must come from the real
#      redirect, otherwise the session gets bound to the wrong IP/MAC.
#
#   2) The portal page template registers an authorisation link:
#        GET {portal_api}cas/create?login_method=1
#              &wlan_user_ip=..&wlan_user_mac=..&wlan_ac_ip=..&wlan_ac_name=..
#        -> {"result":1,"authorize_uri":"https://.../cas/login?service=<urlenc>"}
#
#   3) CAS serves its login page with a per-session `execution` token. The RSA
#      public key is at /cas/jwt/publicKey; the password is encrypted with
#      PKCS#1 v1.5 and prefixed with "__RSA__" (that is what JSEncrypt does).
#      Form fields: username, password, execution, _eventId=submit,
#      geolocation, mfaState, currentMenu=1, failN=-1
#
#   4) A successful POST redirects to  service?ticket=ST-...  and the portal
#      then completes the network authentication.
#
# Logging out is NOT the usual /drcom/logout. A HAR capture of this deployment's
# own portal page showed that with unBindMac=1 it calls user.unbind_mac() instead:
#      GET <portal>:802/eportal/portal/mac/unbind
#            ?user_account=..&wlan_user_mac=000000000000&wlan_user_ip=..
#            &wlan_user_ipv6=::&unbind_type=1&...
#      GET <portal>:802/eportal/portal/cas/logout?wlan_user_ip=..
#            -> then follow the returned switch_uri to clear the CAS session
# /drcom/logout answers "Logout Error(no webmode)" for a session created via CAS.
#
# If CAS already trusts this client (IP-level SSO, or the authorisation link it
# just registered) it returns a ticket straight away, with no login form at all.
# That path is handled as well, and needs no credentials.
#
# Usage:
#   ./campus-sso-login.sh            login if not already online
#   ./campus-sso-login.sh --menu     force the interactive menu (also shown
#                                    automatically when run with no arguments
#                                    from a terminal)
#   ./campus-sso-login.sh --check    only report the online state
#   ./campus-sso-login.sh --logout   log out (unbind MAC, then CAS sign-off)
#   ./campus-sso-login.sh --force    ignore the online state
#   ./campus-sso-login.sh --dry-run  walk the chain, never submit a password
#   ./campus-sso-login.sh --sms 138xxxxxxxx
#                                    log in with an SMS code instead of a password
#                                    (interactive: the code is sent to your phone)
#
# Configuration: campus.conf next to this script, or environment variables
#   CAMPUS_USER / CAMPUS_PASS. Credentials are only requested when the CAS login
#   form is actually needed (prompted on a TTY, password is not echoed).
#   Nothing is written to disk: the password only ever lives in this process,
#   and the cookie jar is deleted on exit.
#
set -u
umask 077                      # cookie jar and dumps stay private to this user

SELF_DIR="$(cd "$(dirname "$0")" && pwd)"
CONF="${CAMPUS_CONF:-$SELF_DIR/campus.conf}"
# shellcheck disable=SC1090
[ -f "$CONF" ] && . "$CONF"

USERNAME="${CAMPUS_USER:-}"
PASSWORD="${CAMPUS_PASS:-}"
FORCE_REDIRECT="${CAMPUS_REDIRECT:-}"
PROBE="${CAMPUS_PROBE:-http://connect.rom.miui.com/generate_204}"
PORTAL="${CAMPUS_PORTAL:-https://rz.hstc.edu.cn}"
# Terminal type reported to the portal: 1 = phone, 0 = anything else.
# The page computes mac_type = (term.type == 2 ? 1 : 0), where term.type is
# 1 PC / 2 phone / 3 tablet, and the value is carried into the CAS "state"
# (second field), which is what the self-service backend displays.
MAC_TYPE="${CAMPUS_MAC_TYPE:-1}"
EP_HTTP_PORT="${CAMPUS_EP_HTTP_PORT:-801}"
EP_HTTPS_PORT="${CAMPUS_EP_HTTPS_PORT:-802}"
CAS_BASE="${CAMPUS_CAS:-https://hscas.hstc.edu.cn/cas}"
UA="${CAMPUS_UA:-Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36}"
WORK="${CAMPUS_WORK:-/tmp/campus-sso}"
LOG="${CAMPUS_LOG:-/tmp/campus-sso-login.log}"
PAGE_PROGRAM=""      # filled in from loadConfig on demand
PAGE_INDEX=""

usage(){
  cat <<'USAGE'
usage: ./campus-sso-login.sh [option]

  (no option)     log in; skip if already online
  --menu          interactive menu
  --sms [mobile]  log in with an SMS code sent to your phone
  --mp            report as a phone (default, 2 device slots)
  --pc            report as a PC (1 device slot)
  --check         only report the online state
  --logout        log out (unbind MAC, then CAS sign-off)
  --force         ignore the online state
  --dry-run       walk the chain but never submit a password
  --init          create campus.conf (writes your password to disk)
  --debug         show waits, retries and request timings
  -h, --help      show this list
USAGE
}

CHECK=0; FORCE=0; DRY=0; LOGOUT=0; SMS=0; SMS_MOBILE=""; MENU=0; INIT=0
# The menu is opt-in (--menu). With no arguments the script logs in, as before.
[ "${CAMPUS_MENU:-0}" = 1 ] && MENU=1
while [ $# -gt 0 ]; do
  case "$1" in
    --menu)    MENU=1 ;;
    --login)   : ;;
    --check)   CHECK=1 ;;
    --logout)  LOGOUT=1 ;;
    --force)   FORCE=1 ;;
    --dry-run) DRY=1; FORCE=1 ;;
    --init)    INIT=1 ;;
    --sms)
      SMS=1
      shift
      case "${1:-}" in
        ""|--*) ;;
        *) SMS_MOBILE="$1"; shift ;;
      esac
      continue
      ;;
    --pc)      MAC_TYPE=0 ;;
    --mp)      MAC_TYPE=1 ;;
    --debug) export CAMPUS_DEBUG=1 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
  shift
done

# BSD date lacks %N. Keep second-resolution logging on minimal systems.
if command -v perl >/dev/null && perl -MTime::HiRes -e 1 2>/dev/null; then
  timestamp(){
    perl -MTime::HiRes=gettimeofday -MPOSIX=strftime -e '
      my ($s, $us) = gettimeofday();
      printf "%s.%03d", strftime("%Y-%m-%d %H:%M:%S", localtime $s), $us / 1000'
  }
else
  timestamp(){ date '+%F %T'; }
fi

log(){
  local stamp
  stamp="$(timestamp)"
  printf '%s %s\n' "${stamp#* }" "$*"
  printf '%s %s\n' "$stamp" "$*" >> "$LOG"
}
info(){ log "  [info] $*"; }
debug(){
  if [ "${CAMPUS_DEBUG:-0}" = 1 ]; then
    log "  [debug] $*"
  else
    log "  [debug] $*" >/dev/null
  fi
}
die(){ log "ERROR: $*"; exit 1; }

command -v curl    >/dev/null 2>&1 || die "curl not found"
command -v openssl >/dev/null 2>&1 || die "openssl not found"
command -v base64  >/dev/null 2>&1 || die "base64 not found"

mkdir -p "$WORK"; chmod 700 "$WORK" 2>/dev/null
JAR="$WORK/cookies.txt"; rm -f "$JAR"
# The jar can hold a CAS session cookie, which is a reusable credential.
trap 'rm -f "$JAR" 2>/dev/null' EXIT

# FD 3 keeps diagnostic output separate from curl bodies captured by callers.
exec 3>&1
timed_curl(){
  local label="$1" rc duration TIMEFORMAT='%3R'
  shift
  # Preserve curl stdout and stderr while capturing only Bash's elapsed time.
  duration="$( { time curl "$@" >&4 2>&5; } 2>&1 )"
  rc=$?
  duration="${duration/[, .]/}"
  debug "[timing] $label $((10#$duration))ms $rc" >&3
  return "$rc"
} 4>&1 5>&2

online(){ [ "$(timed_curl probe -s -o /dev/null -w '%{http_code}' -m 8 -A "$UA" "$PROBE" 2>/dev/null)" = "204" ]; }

# Only an actual campus redirect confirms sign-out. A failed probe is inconclusive.
wait_for_state(){
  local target="$1" phase="$2" ms response code state
  local delays=(500 750 1000)
  [ "$phase" = logout ] && delays=(500 1000 1500)
  for ms in "${delays[@]}"; do
    debug "Waiting ${ms}ms ($phase)."
    sleep "$(printf '%d.%03d' "$((ms / 1000))" "$((ms % 1000))")"
    state=unknown
    if response="$(timed_curl probe -s -i -m 3 -A "$UA" -w '\n%{http_code}' "$PROBE" 2>/dev/null)"; then
      code="${response##*$'\n'}"
      case "$code" in
        204) state=online ;;
        200|30[12378])
          case "$response" in
            *wlanuserip=*usermac=*|*usermac=*wlanuserip=*) state=portal ;;
          esac ;;
      esac
    fi
    [ "$state" = "$target" ] && return 0
    debug "Network check: $state."
  done
  [ "$state" != unknown ] || return 2
  return 1
}

local_ip(){
  # With several interfaces the first non-loopback address is often the wrong
  # one (e.g. a wired LAN next to the campus Wi-Fi). Ask the kernel which source
  # address it would use to reach the outside world instead.
  if command -v ip >/dev/null 2>&1; then
    local a
    a="$(ip route get 1.1.1.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p' | head -1)"
    [ -n "$a" ] && { printf '%s\n' "$a"; return; }
  fi
  local ifc
  ifc="$(route -n get default 2>/dev/null | sed -n 's/.*interface: *//p' | head -1)"
  if [ -n "$ifc" ] && command -v ipconfig >/dev/null 2>&1; then
    a="$(ipconfig getifaddr "$ifc" 2>/dev/null)"
    [ -n "$a" ] && { printf '%s\n' "$a"; return; }
  fi
  ifconfig 2>/dev/null | awk '/inet /&&!/127\.0\.0\.1/{sub(".*inet ","");sub(" .*","");print;exit}'
}

# Every portal jsonp call carries program_index / page_index / v / lang on top of
# callback+jsVersion (see util._jsonp). The two indices come from loadConfig; note
# that wlan_ac_ip and wlan_user_ipv6 must be present even when empty.
page_indices(){
  local base="$1" ip="$2"
  PAGE_PROGRAM=""; PAGE_INDEX=""
  [ -n "$ip" ] || return 1
  local b64; b64="$(printf '%s' "$ip" | base64 | tr -d '\n')"
  local r
  r="$(timed_curl config -sS --connect-timeout 4 -m 8 -A "$UA" \
       "$base/page/loadConfig?callback=cb&program_index=&wlan_user_ip=$b64&wlan_ac_ip=&wlan_user_ipv6=&jsVersion=4.1" 2>/dev/null)"
  PAGE_PROGRAM="$(printf '%s' "$r" | sed -n 's/.*"program_index":"\([^"]*\)".*/\1/p')"
  PAGE_INDEX="$(printf '%s' "$r" | sed -n 's/.*"page_index":"\([^"]*\)".*/\1/p')"
}

# ---------------------------------------------------------------- logout
logout_now(){
  log "Signing out..."
  local host="${PORTAL#*//}"; host="${host%%/*}"
  local base="https://$host:$EP_HTTPS_PORT/eportal/portal"
  local ref="https://$host/"
  local rnd; rnd=$((RANDOM % 9000 + 1000))
  page_indices "$base" "$(local_ip)"

  # The portal tells us who we are: uid is the account, ss5 is the client IP as
  # the portal itself sees it. Both are needed by the unbind call below.
  local st uid cip
  st="$(timed_curl status -sS -m 10 -A "$UA" "$PORTAL/drcom/chkstatus?callback=cb&jsVersion=4.2.2" 2>/dev/null)"
  uid="$(printf '%s' "$st" | LC_ALL=C sed -n 's/.*"uid":"\([^"]*\)".*/\1/p')"
  cip="$(printf '%s' "$st" | LC_ALL=C sed -n 's/.*"ss5":"\([^"]*\)".*/\1/p')"
  [ -n "$cip" ] || cip="$(local_ip)"

  # 1) Unbind the terminal MAC. THIS is the call that actually drops the session.
  #    (The web-mode /drcom/logout endpoint is never used by this deployment:
  #     with unBindMac=1 the page calls user.unbind_mac() instead, which posts
  #     unbind_type=1 here.)
  timed_curl unbind -sS -m 12 -A "$UA" -H "Referer: $ref" -G "$base/mac/unbind" \
        --data-urlencode "callback=dr$rnd" \
        --data-urlencode "user_account=${uid:-}" \
        --data-urlencode "wlan_user_mac=000000000000" \
        --data-urlencode "wlan_user_ip=$cip" \
        --data-urlencode "wlan_user_ipv6=::" \
        --data-urlencode "unbind_type=1" \
        --data-urlencode "jsVersion=4.2.2" \
        --data-urlencode "program_index=$PAGE_PROGRAM" \
        --data-urlencode "page_index=$PAGE_INDEX" \
        --data-urlencode "v=$((RANDOM % 10000 + 500))" \
        --data-urlencode "lang=zh-cn" >/dev/null 2>&1

  if wait_for_state portal unbind; then
    info "Campus portal confirmed. CAS sign-out was not requested."
    log "Signed out."
    return 0
  elif [ "$?" = 2 ]; then
    log "Network check inconclusive. Sign-out could not be confirmed."
    return 2
  fi

  info "Internet still reachable. Continuing with CAS sign-out."
  # 2) CAS single sign-on sign-off, then follow the returned switch_uri.
  local r2
  r2="$(timed_curl logout -sS -m 12 -A "$UA" -H "Referer: $ref" -G "$base/cas/logout" \
        --data-urlencode "callback=dr$((rnd + 1))" \
        --data-urlencode "wlan_user_ip=$cip" \
        --data-urlencode "jsVersion=4.2.2" \
        --data-urlencode "program_index=$PAGE_PROGRAM" \
        --data-urlencode "page_index=$PAGE_INDEX" \
        --data-urlencode "v=$((RANDOM % 10000 + 500))" \
        --data-urlencode "lang=zh-cn" 2>/dev/null)"

  local sw
  sw="$(printf '%s' "$r2" | LC_ALL=C sed -n 's/.*"switch_uri":"\([^"]*\)".*/\1/p' | sed 's#\\/#/#g')"
  if [ -n "$sw" ]; then
    timed_curl signout-redirect -sS -m 12 -A "$UA" -o /dev/null "$sw" 2>/dev/null
  fi

  if ! wait_for_state portal logout; then
    log "Sign-out could not be confirmed. Check your campus connection."
    return 2
  fi
  info "Campus portal confirmed. CAS sign-out requested, session status unverified."
  log "Signed out."
  return 0
}

if [ "$LOGOUT" = 1 ]; then logout_now; exit $?; fi

# ---------------------------------------------------------------- init
# Escape the few characters that would break a double-quoted shell assignment.
dq_escape(){ printf '%s' "$1" | sed 's/[\\"$`]/\\&/g'; }

init_conf(){
  local f="$SELF_DIR/campus.conf"
  if [ -e "$f" ]; then
    printf '%s already exists.\n' "$f" >&2
    printf 'Overwrite it? [y/N] ' >&2
    read -r ans
    case "$ans" in y|Y|yes|YES) ;; *) log "aborted, nothing changed"; return 1 ;; esac
  fi
  printf 'Student/Staff ID: ' >&2
  read -r in_user
  printf 'Unified-auth password (not echoed): ' >&2
  read -rs in_pass; echo >&2
  if [ -z "$in_user" ] || [ -z "$in_pass" ]; then
    log "both fields are required, nothing changed"
    return 1
  fi
  ( umask 077
    printf '# created by --init; never commit this file\nCAMPUS_USER="%s"\nCAMPUS_PASS="%s"\n' \
      "$(dq_escape "$in_user")" "$(dq_escape "$in_pass")" > "$f" )
  chmod 600 "$f"
  log "wrote $f (mode 600)"
  log "note: the password is stored in plain text - keep the file private"
  return 0
}

# ---------------------------------------------------------------- 0. menu
# A thin wrapper: every entry just re-runs this script with the equivalent
# flags in a child process, so the prompts (password / SMS code) keep working.
menu_loop(){
  local self="$SELF_DIR/$(basename "$0")"
  local typeflag=""
  while :; do
    # Recomputed every round so the switch below takes effect immediately.
    case "$MAC_TYPE" in 0) typeflag="--pc" ;; 1) typeflag="--mp" ;; *) typeflag="" ;; esac
    printf '\n  HSTC Campus Network\n  --------------------------------------------------\n'
    if online 2>/dev/null; then printf '   Network   Online\n'
    else printf '   Network   Internet access not confirmed\n'; fi
    case "$MAC_TYPE" in
      1) printf '   Device    Phone (2 slots)\n' ;;
      0) printf '   Device    PC (1 slot)\n' ;;
      *) printf '   Device    Type %s (unverified)\n' "$MAC_TYPE" ;;
    esac
    printf '  --------------------------------------------------\n'
    printf '   1) Sign in\n'
    printf '   2) Sign in with an SMS code\n'
    printf '   3) Check connection\n'
    printf '   4) Sign out\n'
    printf '   5) Reconnect (sign out and back in)\n'
    printf '   6) Switch device type (current: %s)\n' "$( [ "$MAC_TYPE" = 1 ] && echo phone || echo PC )"
    printf '   7) Create campus.conf  (stores password in plain text)\n'
    printf '   h) Help\n'
    printf '   0) Quit\n\n'
    printf '  Choose an option: '
    read -r pick || return 1
    case "$pick" in
      1) CAMPUS_MENU=0 "$self" --login $typeflag ;;
      2) CAMPUS_MENU=0 "$self" --sms $typeflag ;;
      3) CAMPUS_MENU=0 "$self" --check ;;
      4) CAMPUS_MENU=0 "$self" --logout ;;
      5) CAMPUS_MENU=0 "$self" --logout && CAMPUS_MENU=0 "$self" --login $typeflag ;;
      6) if [ "$MAC_TYPE" = 1 ]; then MAC_TYPE=0; else MAC_TYPE=1; fi
         continue ;;
      7) CAMPUS_MENU=0 "$self" --init ;;
      h|help) CAMPUS_MENU=0 "$self" --help ;;
      0|q|quit) return 0 ;;
      *) printf '  Invalid choice. Try again.\n' >&2 ;;
    esac
    printf '\n  Press Enter to return to the menu' >&2
    read -r _ || return 1
  done
}

if [ "$INIT" = 1 ]; then init_conf; exit $?; fi
if [ "$MENU" = 1 ]; then menu_loop; exit $?; fi

if [ "$CHECK" = 1 ]; then
  if online; then log "online"; exit 0; fi
  log "not online"; exit 1
fi
if [ -n "$FORCE_REDIRECT" ] && [ "$FORCE" = 0 ] && online; then log "Already online. No sign-in needed."; exit 0; fi
log "Contacting the campus portal..."

# Credentials are deliberately NOT collected here: cas/create does not need
# them. They are only requested further down, if CAS really serves a login form.

# ---------------------------------------------------------------- 1. client params
if [ -n "$FORCE_REDIRECT" ]; then
  REDIR="$FORCE_REDIRECT"
else
  # The captive portal either answers with a Location header or with a 200 page
  # whose body contains the redirect. Only accept a URL that carries the client
  # parameters - otherwise some unrelated URL in an error/XML page gets picked up.
  rm -f "$WORK/probe.hdr" "$WORK/probe.body" "$WORK/probe.err"
  CODE="$(timed_curl discovery -sS -m 8 -A "$UA" -D "$WORK/probe.hdr" -o "$WORK/probe.body" \
          -w '%{http_code}' "$PROBE" 2>"$WORK/probe.err")"
  if [ "$CODE" = "204" ]; then log "Already online. No sign-in needed."; exit 0; fi
  REDIR="$(LC_ALL=C grep -i '^location:' "$WORK/probe.hdr" 2>/dev/null | head -1 \
           | sed 's/^[Ll]ocation:[[:space:]]*//' | tr -d '\r')"
  if [ -z "$REDIR" ]; then
    REDIR="$(LC_ALL=C grep -oE "https?://[^'\"<> ]*wlanuserip=[^'\"<> ]*" "$WORK/probe.body" 2>/dev/null | head -1)"
  fi
  if [ -z "$REDIR" ]; then
    debug "probe -> HTTP ${CODE:-000}, $(wc -c < "$WORK/probe.body" 2>/dev/null | tr -d ' ') bytes"
    debug "hint: HTTP 000 means the probe host itself was unreachable - no internet,"
    debug "      or a network that blocks it. Point CAMPUS_PROBE elsewhere to test."
    die "Campus portal not detected. Check your campus connection and DNS settings."
  fi
fi

getq(){ printf '%s' "$1" | sed -n "s/.*[?&]$2=\([^&]*\).*/\1/p"; }
# Read numeric assignments only. Never execute downloaded scripts.
read_port(){
  LC_ALL=C awk -v key="$1" '
    match($0, "(^|[^[:alnum:]_$])" key "[[:space:]]*=[[:space:]]*[0-9]+[[:space:]]*(;|$)") {
      value = substr($0, RSTART, RLENGTH)
      sub(/^.*=/, "", value)
      if (value+0 >= 1 && value+0 <= 65535) {print value+0; exit}
    }'
}

portal_asset(){
  local response
  response="$(timed_curl "$1" -gsS --connect-timeout 5 -m 8 --max-filesize 1048576 \
    -A "$UA" -w '\n%{http_code}' "$2" 2>"$WORK/$1.err")" || return 1
  [ "${response##*$'\n'}" = 200 ] || return 1
  printf '%s' "${response%$'\n'*}"
}

page_ports(){
  local html h t source script
  if ! html="$(portal_asset portal-page "$REDIR")" || [ -z "$html" ]; then
    debug "No usable portal page."
    return 0
  fi
  h="$(read_port epHTTPPort <<< "$html")"
  t="$(read_port enHTTPSPort <<< "$html")"
  # Only the known root-level HTTPS portal can load the bundled configuration.
  local page_re='^https://rz[.]hstc[.]edu[.]cn(:443)?/[^/?#]+([?].*)?$'
  local tag_re="<script[[:space:]]+src[[:space:]]*=[[:space:]]*[\"']([.]/|/)?a41[.]js([?]version=[0-9]+)?[\"']"
  if [[ ( -z "$h" || -z "$t" ) && "$REDIR" =~ $page_re && "$html" =~ $tag_re ]]; then
    local version="${BASH_REMATCH[2]:-}"
    debug "Checking a41.js for missing port settings..."
    if script="$(portal_asset portal-config "https://rz.hstc.edu.cn/a41.js$version")"; then
      [ -n "$h" ] || h="$(read_port epHTTPPort <<< "$script")"
      [ -n "$t" ] || t="$(read_port enHTTPSPort <<< "$script")"
    else
      debug "Portal configuration unavailable."
    fi
  fi
  [ -n "$h" ] && EP_HTTP_PORT="$h"
  [ -n "$t" ] && EP_HTTPS_PORT="$t"
  if [ -n "$h" ] && [ -n "$t" ]; then
    source="detected"
  elif [ -n "$h" ]; then
    source="HTTP detected, HTTPS fallback"
  elif [ -n "$t" ]; then
    source="HTTP fallback, HTTPS detected"
  else
    source="no usable port settings found"
  fi
  debug "Portal ports: HTTP $EP_HTTP_PORT / HTTPS $EP_HTTPS_PORT ($source)"
}

# Some ACs hand out the parameters URL-encoded (wlanssid=HSTC%5FWIFI,
# wlanacname=AC1%5FMaster, wlanacip=172%2E16%2E100%2E11), others do not.
urldecode(){ printf '%b' "$(printf '%s' "$1" | sed 's/%/\\x/g')"; }
PHOST="$(printf '%s' "$REDIR" | sed -E 's#^https?://([^/]+).*#\1#' | sed -E 's#:[0-9]+$##')"
WIP="$(urldecode "$(getq "$REDIR" wlanuserip)")"
# The client MAC is called usermac on some ACs and wlanusermac on others.
UMAC="$(getq "$REDIR" usermac)"
[ -n "$UMAC" ] || UMAC="$(getq "$REDIR" wlanusermac)"
ACIP="$(urldecode "$(getq "$REDIR" wlanacip)")"
ACNAME="$(urldecode "$(getq "$REDIR" wlanacname)")"
UMAC="$(printf '%s' "$UMAC" | tr -d ':-' | tr 'A-F' 'a-f')"
[ -n "$WIP" ] && [ -n "$UMAC" ] || die "The portal did not provide device details. Reconnect to campus Wi-Fi or Ethernet and retry."
# ---------------------------------------------------------------- 2. cas/create
# Read the portal HTML only if the configured endpoints fail.
AUTHZ=""
tried=" "
debug "Portal ports: HTTP $EP_HTTP_PORT / HTTPS $EP_HTTPS_PORT (initial)"
for phase in initial fallback; do
  if [ "$phase" = fallback ]; then
    debug "Checking the portal page for alternative ports..."
    page_ports
  fi
  bases=()
  for host in "$PHOST" rz.hstc.edu.cn; do
    bases+=("http://$host:$EP_HTTP_PORT/eportal/portal"
            "https://$host:$EP_HTTPS_PORT/eportal/portal")
  done
  if [ "$phase" = fallback ]; then
    bases+=("http://$PHOST:80/eportal/portal")
  fi
  for base in "${bases[@]}"; do
    case "$tried" in *" $base "*) continue ;; esac
    tried+="$base "
    endpoint="${base%/eportal/portal}"
    debug "Trying portal port ${endpoint##*:}"
    page_indices "$base" "$WIP"
    rm -f "$WORK/create.body" "$WORK/create.hdr" "$WORK/create.err"
    CODE="$(timed_curl authorization -sS -o "$WORK/create.body" -D "$WORK/create.hdr" -w '%{http_code}' \
      --connect-timeout 5 -m 10 -A "$UA" -H "Referer: $REDIR" -G "$base/cas/create" \
      --data-urlencode "callback=cb" \
      --data-urlencode "program_index=$PAGE_PROGRAM" \
      --data-urlencode "page_index=$PAGE_INDEX" \
      --data-urlencode "v=$((RANDOM % 10000 + 500))" \
      --data-urlencode "lang=zh-cn" \
      --data-urlencode "login_method=1" \
      --data-urlencode "wlan_user_ip=$WIP" \
      --data-urlencode "wlan_user_mac=$UMAC" \
      --data-urlencode "wlan_ac_ip=$ACIP" \
      --data-urlencode "wlan_ac_name=$ACNAME" \
      --data-urlencode "mac_type=$MAC_TYPE" \
      --data-urlencode "jsVersion=4.1" 2>"$WORK/create.err")"
    if [ ! -s "$WORK/create.hdr" ]; then
      debug "No response from portal endpoint."
      continue
    fi
    CREATE="$(cat "$WORK/create.body" 2>/dev/null)"
    info "Portal authorization: HTTP ${CODE:-000}"
    AUTHZ="$(printf '%s' "$CREATE" | sed -n 's/.*"authorize_uri":"\([^"]*\)".*/\1/p' | sed 's#\\/#/#g')"
    [ -n "$AUTHZ" ] && break
  done
  [ -n "$AUTHZ" ] && break
done
[ -n "$AUTHZ" ] || die "Could not start sign-in. Check the campus portal and retry."
log "Signing in..."

# ---------------------------------------------------------------- 3. CAS entry
# CAS often answers 302 first (to drop a session cookie) before serving the
# login page, so follow a few hops manually and keep the cookie jar.
CAS_URL="$AUTHZ"; CAS_PAGE=""; TICKET_SEEN=0
for _hop in 1 2 3 4 5 6; do
  rm -f "$WORK/cas.hdr" "$WORK/cas.body" "$WORK/cas.err"
  timed_curl sign-in-page -sS -m 15 -A "$UA" -c "$JAR" -b "$JAR" -D "$WORK/cas.hdr" -o "$WORK/cas.body" "$CAS_URL" 2>"$WORK/cas.err"
  CAS_PAGE="$(cat "$WORK/cas.body" 2>/dev/null)"
  if [ ! -s "$WORK/cas.hdr" ]; then
    CERR="$(tr -d '\n' < "$WORK/cas.err" 2>/dev/null)"
    info "No response from the sign-in server."
    case "$CERR" in
      *certificate*|*'(60)'*)
        log "Certificate verification failed. Check the campus network and retry."
        ;;
    esac
    break
  fi
  ST="$(LC_ALL=C head -1 "$WORK/cas.hdr" 2>/dev/null | sed -n 's#^HTTP/[0-9.]* \([0-9]*\).*#\1#p')"
  LOC="$(LC_ALL=C grep -i '^location:' "$WORK/cas.hdr" 2>/dev/null | head -1 | sed 's/^[Ll]ocation:[[:space:]]*//' | tr -d '\r')"
  info "Sign-in page: HTTP ${ST:-?}"
  case "$ST" in 30*) ;; *) break ;; esac
  [ -n "$LOC" ] || break
  case "$LOC" in *ticket=ST-*) TICKET_SEEN=1 ;; esac
  case "$LOC" in
    http*) ;;
    /*) LOC="$(printf '%s' "$CAS_URL" | sed -E 's#^(https?://[^/]+).*#\1#')$LOC" ;;
    *)  LOC="$(printf '%s' "$CAS_URL" | sed -E 's#^(https?://[^/]+).*#\1#')/$LOC" ;;
  esac
  debug "Following sign-in redirect."
  CAS_URL="$LOC"
done
printf '%s' "$CAS_PAGE" > "$WORK/cas-login.html"

if [ -z "$CAS_PAGE" ]; then
  info "Empty sign-in response."
  die "CAS server was not reached (details in $WORK/cas.err)"
fi

if [ "$TICKET_SEEN" = 1 ]; then
  info "CAS issued a ticket without asking for credentials"
  if wait_for_state online verification; then log "Connected. Internet access verified."; exit 0; fi
  debug "ticket was seen but the probe is still not 204 - falling back to the login form"
fi

EXEC="$(printf '%s' "$CAS_PAGE" | tr '>' '\n' \
        | LC_ALL=C grep -o 'name="execution"[[:space:]]\+value="[^"]*"' \
        | sed -n 's/.*value="\([^"]*\)".*/\1/p' | LC_ALL=C grep -v '\$' | head -1)"
[ -n "$EXEC" ] || die "Could not read the sign-in form. Open the campus portal in a browser and retry."

HDR="$WORK/post.hdr"; OUT="$WORK/post.html"
finish_login(){
  if [ -s "$WORK/post.err" ]; then
    info "Sign-in request reported a network error."
  fi
  local POST_STATUS
  POST_STATUS="$(awk '/^HTTP\// {print $2; exit}' "$HDR" 2>/dev/null)"
  info "Sign-in response: HTTP ${POST_STATUS:-000}"

  if LC_ALL=C grep -qi 'ticket=ST-' "$HDR"; then
    info "CAS issued a ticket"
  else
    info "No sign-in ticket received."
  fi

  log "Checking internet access..."
  if wait_for_state online verification; then log "Connected. Internet access verified."; exit 0; fi
  log "Could not confirm internet access. Check $1 and try again."
  exit 2
}

# ---------------------------------------------------------------- 4a. SMS login
# The SMS code is delivered to the phone, so this path is interactive by nature.
# Flow: POST /cas/passwordlessTokenSend (username=<mobile>), then submit the fm2
# form with _eventId=submitPasswordlessToken and the code in the "password" field.
if [ "$SMS" = 1 ]; then
  if [ -z "$SMS_MOBILE" ] && [ -t 0 ]; then
    printf 'Mobile number: ' >&2
    read -r SMS_MOBILE
  fi
  [ -n "$SMS_MOBILE" ] || die "no mobile number given"

  if [ "$DRY" = 1 ]; then
    log "Dry run complete. No SMS sent."
    exit 0
  fi

  log "Requesting a verification code..."
  rm -f "$WORK/sms.body" "$WORK/sms.err"
  timed_curl sms-send -sS --connect-timeout 5 -m 15 -A "$UA" -b "$JAR" -c "$JAR" \
        -H "Referer: $AUTHZ" -H "X-Requested-With: XMLHttpRequest" \
        -o "$WORK/sms.body" -X POST "$CAS_BASE/passwordlessTokenSend" \
        --data-urlencode "username=$SMS_MOBILE" 2>"$WORK/sms.err"
  if grep -q '"error"' "$WORK/sms.body" 2>/dev/null; then
    die "The portal refused to send a code. Check the phone number and try again."
  fi

  printf 'SMS code from your phone: ' >&2
  read -r SMS_CODE
  [ -n "$SMS_CODE" ] || die "no SMS code entered"

  rm -f "$HDR" "$OUT"
  timed_curl sms-submit -sS --connect-timeout 5 -m 25 -A "$UA" -b "$JAR" -c "$JAR" -L --max-redirs 10 \
    -H "Referer: $AUTHZ" -H "Origin: ${CAS_BASE%/cas}" \
    -D "$HDR" -o "$OUT" 2>"$WORK/post.err" \
    --data-urlencode "username=$SMS_MOBILE" \
    --data-urlencode "password=$SMS_CODE" \
    --data-urlencode "captcha=" \
    --data-urlencode "currentMenu=2" \
    --data-urlencode "_eventId=submitPasswordlessToken" \
    --data-urlencode "execution=$EXEC" \
    --data-urlencode "geolocation=" \
    --data-urlencode "failN=-1" \
    "$AUTHZ"

  finish_login "the SMS code"
fi

# ---------------------------------------------------------------- 4. RSA encrypt
# Reaching this point means CAS really wants the login form filled in, so this
# is where credentials become necessary.
if [ -z "$USERNAME" ] && [ -t 0 ]; then printf 'Student/Staff ID: ' >&2; read -r USERNAME; fi
if [ -z "$PASSWORD" ] && [ -t 0 ]; then printf 'Unified-auth password (not echoed): ' >&2; read -rs PASSWORD; echo >&2; fi
[ -n "$USERNAME" ] || die "account required: set CAMPUS_USER in $CONF or type it in"
[ -n "$PASSWORD" ] || die "password required: set CAMPUS_PASS in $CONF or type it in"

PUB="$WORK/cas_pub.pem"
timed_curl public-key -sS -m 15 -A "$UA" "$CAS_BASE/jwt/publicKey" -o "$PUB" 2>/dev/null
LC_ALL=C grep -q 'BEGIN PUBLIC KEY' "$PUB" || die "could not fetch the CAS public key"
ENC="$(printf '%s' "$PASSWORD" \
      | openssl pkeyutl -encrypt -pubin -inkey "$PUB" -pkeyopt rsa_padding_mode:pkcs1 2>/dev/null \
      | base64 | tr -d '\n')"
[ -n "$ENC" ] || die "RSA encryption failed"
debug "password RSA-encrypted ($(printf '%s' "$ENC" | wc -c | tr -d ' ') base64 chars)"

if [ "$DRY" = 1 ]; then
  log "dry-run finished: the whole chain parsed fine, no password was submitted"
  exit 0
fi

# ---------------------------------------------------------------- 5. POST to CAS
# The encrypted password is fed through stdin (--data-urlencode password@-) so it
# never shows up in the process list.
rm -f "$HDR" "$OUT"
printf '%s' "__RSA__$ENC" | timed_curl password-submit -sS -m 25 -A "$UA" -b "$JAR" -c "$JAR" -L --max-redirs 10 \
  -H "Referer: $AUTHZ" -H "Origin: ${CAS_BASE%/cas}" \
  -D "$HDR" -o "$OUT" 2>"$WORK/post.err" \
  --data-urlencode "username=$USERNAME" \
  --data-urlencode "password@-" \
  --data-urlencode "execution=$EXEC" \
  --data-urlencode "_eventId=submit" \
  --data-urlencode "geolocation=" \
  --data-urlencode "mfaState=" \
  --data-urlencode "currentMenu=1" \
  --data-urlencode "failN=-1" \
  "$AUTHZ"

finish_login "your account and network"
