#!/usr/bin/env bash
# Set up the Nova platform on this machine, step by step.
#
#   ./setup.sh             asks what to set up
#   ./setup.sh platform    the API, dashboard, worker and database (docker-compose.yml)
#   ./setup.sh turn        the TURN relay (deploy/turn), on a machine with a public address
#   ./setup.sh edge        the tunnel's edge (deploy/edge), on a machine with a public address:
#                          stations that open no port on their router are reached through it
#   ./setup.sh check       tests an existing setup: Cloudflare, DNS records, containers, the API
#   ./setup.sh --dry-run   writes the settings files and shows the commands, starts nothing
#
# It writes .env (and deploy/turn/.env, deploy/edge/.env) from your answers, makes every secret itself, and
# starts the containers. Run it again to change an answer: what you gave before is the
# default. Needs Docker with the compose plugin, and openssl (or /dev/urandom); with curl
# it also tests your Cloudflare token and can add the platform's DNS records for you.
# New to Cloudflare? docs/cloudflare-setup.md goes through it step by step.
set -euo pipefail

cd "$(dirname "$0")"
HERE=$(pwd)
DRY=0
MODE=""
for a in "$@"; do
  case "$a" in
    --dry-run) DRY=1 ;;
    platform|turn|edge|both|check) MODE="$a" ;;
    -h|--help) sed -n '2,17p' "$0"; exit 0 ;;
    *) echo "Unknown option: $a (try --help)" >&2; exit 2 ;;
  esac
done

bold() { printf '\n\033[1m%s\033[0m\n' "$*"; }
note() { printf '  %s\n' "$*"; }
warn() { printf '\033[33m  ! %s\033[0m\n' "$*"; }
fail() { printf '\033[31m  x %s\033[0m\n' "$*" >&2; exit 1; }
good() { printf '\033[32m  ✓\033[0m %s\n' "$*"; }
PROBLEMS=0
bad() { printf '\033[31m  ✗ %s\033[0m\n' "$*"; PROBLEMS=$((PROBLEMS + 1)); }

# ---------------------------------------------------------------- answers and secrets

declare -A OLD=()
load_old() { # KEY=VALUE lines of an existing settings file become the defaults
  local file=$1 line key
  [ -f "$file" ] || return 0
  while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in ''|\#*) continue ;; esac
    key=${line%%=*}
    OLD[$key]=${line#*=}
    # A value written in single quotes (SMTP_PASSWORD) is read without them.
    case "${OLD[$key]}" in \'*\') OLD[$key]=${OLD[$key]:1:${#OLD[$key]}-2} ;; esac
  done < "$file"
}
old() { printf '%s' "${OLD[$1]:-${2:-}}"; }

INPUT_ENDED=0 # set once there is nothing more to read (answers piped in ran out)
ask() { # ask VAR "question" default
  local var=$1 q=$2 def=${3:-} reply=""
  if [ -n "$def" ]; then read -r -p "  $q [$def]: " reply || INPUT_ENDED=1; else read -r -p "  $q: " reply || INPUT_ENDED=1; fi
  reply=${reply#"${reply%%[![:space:]]*}"}; reply=${reply%"${reply##*[![:space:]]}"}
  printf -v "$var" '%s' "${reply:-$def}"
}
ask_required() {
  local var=$1
  while :; do
    ask "$@"
    [ -n "${!var}" ] && return 0
    [ "$INPUT_ENDED" = 1 ] && fail "No answer for \"$2\", and nothing more to read."
    warn "This one is needed."
  done
}
ask_secret() { # like ask_required, but a saved value is offered without being shown
  local var=$1 q=$2 def=${3:-} reply=""
  while :; do
    if [ -n "$def" ]; then read -r -p "  $q [Enter keeps the saved one]: " reply || INPUT_ENDED=1; else read -r -p "  $q: " reply || INPUT_ENDED=1; fi
    reply=${reply//[[:space:]]/}
    printf -v "$var" '%s' "${reply:-$def}"
    [ -n "${!var}" ] && return 0
    [ "$INPUT_ENDED" = 1 ] && fail "No answer for \"$q\", and nothing more to read."
    warn "This one is needed."
  done
}
ask_password() { # ask_password VAR "question" default: optional; a saved value is kept without being shown
  local var=$1 q=$2 def=${3:-} reply=""
  if [ -n "$def" ]; then read -r -s -p "  $q [Enter keeps the saved one]: " reply || INPUT_ENDED=1; else read -r -s -p "  $q: " reply || INPUT_ENDED=1; fi
  echo
  printf -v "$var" '%s' "${reply:-$def}"
}
ask_domain() { # ask_domain VAR "question" default: a bare domain name, tidied (no https://, no path)
  local var=$1 v
  while :; do
    ask_required "$@"
    v=${!var,,}; v=${v#*://}; v=${v%%/*}; v=${v%.}
    if [[ "$v" =~ ^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z][a-z0-9-]*[a-z0-9]$ ]]; then printf -v "$var" '%s' "$v"; return 0; fi
    [ "$INPUT_ENDED" = 1 ] && fail "\"$v\" is not a domain name."
    warn "That does not look like a domain name. Give it like: myradiohost.com"
  done
}
choose() { # choose VAR "question" default option...
  local var=$1 q=$2 def=$3; shift 3
  local opts="$*" reply
  while :; do
    reply=""
    read -r -p "  $q ($opts) [$def]: " reply || INPUT_ENDED=1
    reply=${reply:-$def}; reply=${reply,,}
    for o in "$@"; do [ "$reply" = "$o" ] && { printf -v "$var" '%s' "$reply"; return 0; }; done
    [ "$INPUT_ENDED" = 1 ] && fail "\"$reply\" is not one of: $opts"
    warn "Answer one of: $opts"
  done
}
secret() { # secret BYTES: hex, no characters that need quoting anywhere
  if command -v openssl >/dev/null 2>&1; then openssl rand -hex "$1"; else head -c "$1" /dev/urandom | od -An -tx1 | tr -d ' \n'; fi
}
keep_or_new() { local v; v=$(old "$1"); [ -n "$v" ] && [ "$v" != "change-me" ] && printf '%s' "$v" || secret "$2"; }

write_env() { # write_env FILE: the KEY=VALUE pairs in ENV_ORDER, private to this user
  local file=$1 tmp
  tmp=$(mktemp)
  {
    echo "# Written by setup.sh on $(date -u +%Y-%m-%d). Keep it private; never commit it."
    for k in "${ENV_ORDER[@]}"; do
      # A password may hold spaces or #: single quotes keep it as typed.
      if [ "$k" = SMTP_PASSWORD ] && [ -n "${ENV[$k]}" ]; then printf "%s='%s'\n" "$k" "${ENV[$k]}"; else printf '%s=%s\n' "$k" "${ENV[$k]}"; fi
    done
  } > "$tmp"
  chmod 600 "$tmp"
  mv "$tmp" "$file"
  note "Wrote $file (readable by you only)."
}

run() { # show a command, and run it unless --dry-run
  printf '  $ %s\n' "$*"
  [ "$DRY" = 1 ] || "$@"
}

need_docker() {
  command -v docker >/dev/null 2>&1 || fail "Docker is not installed: https://docs.docker.com/engine/install/"
  docker compose version >/dev/null 2>&1 || fail "Docker's compose plugin is missing (docker compose version failed)."
  if [ "$DRY" = 0 ] && ! docker info >/dev/null 2>&1; then
    fail "Docker is installed but not running, or this user may not use it (try sudo, or add yourself to the docker group)."
  fi
}

resolves_to() { getent ahosts "$1" 2>/dev/null | awk 'NR==1 {print $1}'; }
is_ip() { [[ "$1" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || [[ "$1" == *:*:* && "$1" =~ ^[0-9a-fA-F:]+$ ]]; }
ask_port() { # ask_port VAR "question" default: one port number
  local var=$1
  while :; do
    ask_required "$@"
    [[ "${!var}" =~ ^[0-9]+$ ]] && [ "${!var}" -ge 1 ] && [ "${!var}" -le 65535 ] && return 0
    [ "$INPUT_ENDED" = 1 ] && fail "\"${!var}\" is not a port."
    warn "A port is a number from 1 to 65535."
  done
}
ask_ports() { # ask_ports VAR "question" default: ports, comma separated (spaces dropped)
  local var=$1 v p ok
  while :; do
    ask_required "$@"
    v=${!var//[[:space:]]/}; ok=1
    for p in ${v//,/ }; do { [[ "$p" =~ ^[0-9]+$ ]] && [ "$p" -ge 1 ] && [ "$p" -le 65535 ]; } || ok=0; done
    if [ "$ok" = 1 ] && [ -n "$v" ]; then printf -v "$var" '%s' "$v"; return 0; fi
    [ "$INPUT_ENDED" = 1 ] && fail "\"${!var}\" are not ports."
    warn "Give ports like: 25433 or 443,25433"
  done
}
open_ufw() { # open_ufw RULE...: offer to open ports on this machine's own firewall, when ufw is on
  # Read from its settings file: "ufw status" needs root, and this must not ask for a password for nothing.
  command -v ufw >/dev/null 2>&1 && grep -qis '^ENABLED=yes' "${NOVA_UFW_CONF:-/etc/ufw/ufw.conf}" || return 1
  local OPEN rule as=()
  [ "$(id -u)" = 0 ] || as=(sudo)
  bold "This machine's firewall (ufw) is on"
  note "It refuses every port not on its list, so the relay needs these: $*"
  [ "$INPUT_ENDED" = 1 ] && OPEN=no || choose OPEN "Open them now" yes yes no
  if [ "$OPEN" = yes ]; then
    for rule in "$@"; do run "${as[@]}" ufw allow "$rule" || warn "ufw did not take $rule: add it yourself."; done
  else
    warn "Not opened. Nothing reaches the relay until you run:"
    for rule in "$@"; do note "  sudo ufw allow $rule"; done
  fi
}
ask_ip() { # ask_ip VAR "question" default: an IPv4 or IPv6 address
  local var=$1
  while :; do
    ask_required "$@"
    is_ip "${!var}" && return 0
    [ "$INPUT_ENDED" = 1 ] && fail "\"${!var}\" is not an IP address."
    warn "That is not an IP address. Give it like: 203.0.113.50"
  done
}

# ---------------------------------------------------------------- Cloudflare
# The same checks as the dashboard's Admin > Setup page, with the same wording as
# docs/cloudflare-setup.md. Everything here needs curl and CLOUDFLARE_API_TOKEN.

CF_API=${NOVA_CF_API:-https://api.cloudflare.com/client/v4}
CF_GUIDE="docs/cloudflare-setup.md"
CF_BODY=""; CF_STATUS=""; CF_OK=0
CF_ZONE_ID=""; CF_ZONE_NAME=""

cf() { # cf METHOD PATH [JSON]: fills CF_BODY and CF_STATUS; true when Cloudflare said yes
  local method=$1 path=$2 data=${3:-} out
  local args=(-sS -m 20 -X "$method" -H "Content-Type: application/json" -w '\n%{http_code}')
  [ -n "$data" ] && args+=(--data "$data")
  # The token goes to curl through a config on a pipe, so it never shows in the process list.
  out=$(curl "${args[@]}" -K <(printf 'header = "Authorization: Bearer %s"\n' "$CLOUDFLARE_API_TOKEN") "$CF_API$path" 2>/dev/null) || { CF_BODY=""; CF_STATUS=000; return 1; }
  CF_STATUS=${out##*$'\n'}; CF_BODY=${out%$'\n'*}
  [[ "$CF_STATUS" == 2* ]] && printf '%s' "$CF_BODY" | grep -q '"success"[[:space:]]*:[[:space:]]*true'
}
cf_field() { # the first "KEY": "VALUE" in the last answer
  printf '%s' "$CF_BODY" | grep -o "\"$1\"[[:space:]]*:[[:space:]]*\"[^\"]*\"" | head -n 1 | sed 's/^[^:]*:[[:space:]]*"\(.*\)"$/\1/' || true
}
cf_refused() { # say why the last request failed, in the guide's words
  case "$CF_STATUS" in
    000) warn "Cloudflare could not be reached from this machine. Check its internet connection." ;;
    401) warn "Cloudflare did not accept the token. It may be copied incompletely, deleted, or be"
         warn "the Global API Key. See $CF_GUIDE, step 5." ;;
    403) warn "The token may not use this domain. It was made for another domain, or the Zone ID"
         warn "is another domain's. See $CF_GUIDE, steps 4 and 5." ;;
    400|404)
      if printf '%s' "$CF_BODY" | grep -qiE 'token|authoriz|header'; then
        warn "Cloudflare did not accept the token. Paste all of it. See $CF_GUIDE, step 5."
      else
        warn "Cloudflare does not know this Zone ID. Copy the Zone ID again (not the Account ID)."
        warn "See $CF_GUIDE, step 4."
      fi ;;
    *) warn "Cloudflare answered $CF_STATUS: $(cf_field message)" ;;
  esac
}
cf_find_zone() { # cf_find_zone DOMAIN: the zone holding it (itself or a parent) -> CF_ZONE_ID, CF_ZONE_NAME
  local name=$1
  CF_ZONE_ID=""; CF_ZONE_NAME=""
  while [[ "$name" == *.* ]]; do
    if cf GET "/zones?name=$name"; then
      if printf '%s' "$CF_BODY" | grep -q "\"name\"[[:space:]]*:[[:space:]]*\"$name\""; then
        CF_ZONE_ID=$(cf_field id); CF_ZONE_NAME=$name
        [[ "$CF_ZONE_ID" =~ ^[0-9a-f]{32}$ ]] && return 0
        CF_ZONE_ID=""
      fi
    else
      return 1 # the token itself was refused: looking further up will not help
    fi
    name=${name#*.}
  done
  return 1
}
cf_verify() { # may the token read and change this zone's records, and is the zone the right, active one?
  local zone=$CLOUDFLARE_ZONE_ID probe="_nova-setup-check.$ROOT_DOMAIN" id got status servers
  if ! cf GET "/zones/$zone/dns_records?per_page=1"; then cf_refused; return 1; fi
  good "The token and the Zone ID belong together."
  if cf GET "/zones/$zone"; then
    got=$(cf_field name); status=$(cf_field status)
    if [ -n "$got" ] && [ "$got" != "$ROOT_DOMAIN" ] && [[ "$ROOT_DOMAIN" != *".$got" ]]; then
      warn "This Zone ID belongs to $got, but your domain is $ROOT_DOMAIN. Copy the Zone ID of"
      warn "the right domain. See $CF_GUIDE, step 4."
      return 1
    fi
    if [ -n "$status" ] && [ "$status" != active ]; then
      servers=$(printf '%s' "$CF_BODY" | grep -o '"name_servers"[[:space:]]*:[[:space:]]*\[[^]]*\]' | grep -o '"[a-z0-9.-]*\.[a-z]*"' | tr -d '"' | paste -sd' ' - || true)
      warn "The domain is not active at Cloudflare yet (status: $status). At your registrar, set"
      warn "the nameservers to: ${servers:-the two Cloudflare gave you}. Then wait: certificates"
      warn "cannot be issued until it is active. See $CF_GUIDE, step 3."
    else
      good "The domain is active at Cloudflare."
    fi
  fi
  if [ "$DRY" = 1 ]; then note "(dry run: not adding a test record)"; return 0; fi
  if cf POST "/zones/$zone/dns_records" "{\"type\":\"TXT\",\"name\":\"$probe\",\"content\":\"\\\"nova-$(secret 6)\\\"\",\"ttl\":60}"; then
    id=$(cf_field id); got=$(cf_field name)
    [ -z "$id" ] || cf DELETE "/zones/$zone/dns_records/$id" || true
    if [ -n "$got" ] && [ "$got" != "$probe" ]; then
      warn "This Zone ID belongs to ${got#"$probe".}, but your domain is $ROOT_DOMAIN. Copy the"
      warn "Zone ID of the right domain. See $CF_GUIDE, step 4."
      return 1
    fi
    good "The token can change the domain's records (a test record was added and removed)."
  elif [ "$CF_STATUS" = 403 ] || [ "$CF_STATUS" = 401 ]; then
    warn "The token can read but not change records. Create a new one from the \"Edit zone DNS\""
    warn "template. See $CF_GUIDE, step 5."
    return 1
  else
    warn "Cloudflare refused a test record ($CF_STATUS: $(cf_field message))."
    return 1
  fi
}
cf_point() { # cf_point NAME IP: add the record if it is missing; never change one that is there
  local name=$1 ip=$2 type=A have
  [[ "$ip" == *:* ]] && type=AAAA
  if ! cf GET "/zones/$CLOUDFLARE_ZONE_ID/dns_records?type=$type&name=$name"; then
    warn "Could not look up $name at Cloudflare; add it yourself: $type $name -> $ip (grey cloud)."
    return 0
  fi
  have=$(cf_field content)
  if [ "$have" = "$ip" ]; then
    good "$name already points to $ip."
  elif [ -n "$have" ]; then
    warn "$name points to $have, not $ip. Left as it is: change it at Cloudflare if that is wrong."
  elif [ "$DRY" = 1 ]; then
    note "(dry run) would add: $type $name -> $ip"
  elif cf POST "/zones/$CLOUDFLARE_ZONE_ID/dns_records" "{\"type\":\"$type\",\"name\":\"$name\",\"content\":\"$ip\",\"ttl\":1,\"proxied\":false}"; then
    good "Added $name -> $ip (grey cloud, DNS only)."
  else
    warn "Cloudflare did not add $name ($CF_STATUS: $(cf_field message)). Add it yourself: $type $name -> $ip."
  fi
}
public_ip() { curl -s -m 5 https://1.1.1.1/cdn-cgi/trace 2>/dev/null | sed -n 's/^ip=//p' || true; }

# ---------------------------------------------------------------- the platform

setup_platform() {
  bold "The Nova platform: API, dashboard, worker and database"
  load_old .env
  need_docker

  bold "1. Your domain"
  note "Stations get <name>.DOMAIN; the API is api.DOMAIN, the dashboard app.DOMAIN, TURN turn.DOMAIN."
  ask_domain ROOT_DOMAIN "Domain" "$(old ROOT_DOMAIN)"

  bold "2. DNS for station names"
  note "cloudflare: station names and their certificates work. The free Cloudflare plan is"
  note "            enough. You need an API token that may edit this domain's DNS."
  note "            Never done this? $CF_GUIDE goes through it step by step."
  note "memory:     no Cloudflare. Station names are NOT published and their certificates"
  note "            fail; the dashboard and the TURN relay still work."
  choose DNS_PROVIDER "DNS provider" "$(old DNS_PROVIDER cloudflare)" cloudflare memory
  CLOUDFLARE_API_TOKEN=""; CLOUDFLARE_ZONE_ID=""; CF_OK=0
  if [ "$DNS_PROVIDER" = cloudflare ]; then
    local again
    while :; do
      ask_secret CLOUDFLARE_API_TOKEN "Cloudflare API token" "$(old CLOUDFLARE_API_TOKEN)"
      if ! command -v curl >/dev/null 2>&1; then
        ask_required CLOUDFLARE_ZONE_ID "Cloudflare Zone ID" "$(old CLOUDFLARE_ZONE_ID)"
        warn "curl is not installed, so the token was not tested. Later: ./setup.sh check"
        break
      fi
      note "Asking Cloudflare about $ROOT_DOMAIN..."
      if cf_find_zone "$ROOT_DOMAIN"; then
        good "Found $CF_ZONE_NAME at Cloudflare; its Zone ID is $CF_ZONE_ID."
        CLOUDFLARE_ZONE_ID=$CF_ZONE_ID
      elif [ "$CF_STATUS" = 200 ] || [ "$CF_STATUS" = 403 ]; then
        note "This token cannot look the Zone ID up. It is on the domain's Overview page at"
        note "Cloudflare, lower right, under API ($CF_GUIDE, step 4)."
        ask_required CLOUDFLARE_ZONE_ID "Cloudflare Zone ID" "$(old CLOUDFLARE_ZONE_ID)"
      else
        CLOUDFLARE_ZONE_ID=$(old CLOUDFLARE_ZONE_ID)
      fi
      if [ -n "$CLOUDFLARE_ZONE_ID" ] && cf_verify; then CF_OK=1; break; fi
      [ -n "$CLOUDFLARE_ZONE_ID" ] || cf_refused
      [ "$INPUT_ENDED" = 1 ] && again=no || choose again "Enter the token again" yes yes no
      if [ "$again" = no ]; then
        [ -n "$CLOUDFLARE_ZONE_ID" ] || ask_required CLOUDFLARE_ZONE_ID "Cloudflare Zone ID" "$(old CLOUDFLARE_ZONE_ID)"
        warn "Going on with these values. Station names will not work until this is fixed;"
        warn "test again any time with: ./setup.sh check"
        break
      fi
    done
  else
    warn "Memory DNS: station names will not resolve on the internet. Fine for the relay; not for names."
  fi

  bold "3. Certificates (Let's Encrypt)"
  while :; do
    ask_required ACME_EMAIL "Email for Let's Encrypt notices" "$(old ACME_EMAIL "ops@$ROOT_DOMAIN")"
    [[ "$ACME_EMAIL" == ?*@?*.?* ]] && break
    [ "$INPUT_ENDED" = 1 ] && fail "\"$ACME_EMAIL\" is not an email address."
    warn "That does not look like an email address."
  done
  local was_prod=staging
  [ "$(old ACME_DIRECTORY_URL)" = "https://acme-v02.api.letsencrypt.org/directory" ] && was_prod=production
  note "Start with staging (test certificates, generous limits); switch to production once it works."
  choose ACME_MODE "Let's Encrypt" "$was_prod" staging production
  if [ "$ACME_MODE" = production ]; then
    ACME_DIRECTORY_URL=https://acme-v02.api.letsencrypt.org/directory
  else
    ACME_DIRECTORY_URL=https://acme-staging-v02.api.letsencrypt.org/directory
  fi

  bold "4. People and email"
  ask_required ADMIN_EMAILS "Admin email(s), comma separated (they become admins when they sign up)" "$(old ADMIN_EMAILS)"
  note "Email sends sign-up confirmations and password resets. Your provider gives you a host, port, username and password."
  note "You can also set it later in the dashboard (Admin > Settings > Email), with a test button."
  # An SMTP_URL from an earlier version: its parts are offered as the answers.
  local u="$(old SMTP_URL)" uhost="" uport="" usec="" uuser="" upass=""
  if [[ "$u" =~ ^(smtps?)://(([^:@]*)(:([^@]*))?@)?([^:/]+)(:([0-9]+))? ]]; then
    usec=$([ "${BASH_REMATCH[1]}" = smtps ] && echo ssl || echo starttls)
    uuser=$(printf '%b' "${BASH_REMATCH[3]//%/\\x}"); upass=$(printf '%b' "${BASH_REMATCH[5]//%/\\x}")
    uhost=${BASH_REMATCH[6]}; uport=${BASH_REMATCH[8]}
  fi
  ask SMTP_HOST "SMTP host, e.g. smtp.gmail.com (empty: emails are only written to the dashboard's log)" "$(old SMTP_HOST "$uhost")"
  SMTP_PORT="" SMTP_SECURITY="" SMTP_USER="" SMTP_PASSWORD=""
  if [ -n "$SMTP_HOST" ]; then
    SMTP_HOST=${SMTP_HOST#*://}; SMTP_HOST=${SMTP_HOST%%[:/]*}
    note "ssl: encrypted from the start (port 465). starttls: upgraded after connecting (port 587). none: no encryption (port 25)."
    choose SMTP_SECURITY "Security" "$(old SMTP_SECURITY "${usec:-ssl}")" ssl starttls none
    local port_def=465; [ "$SMTP_SECURITY" = starttls ] && port_def=587; [ "$SMTP_SECURITY" = none ] && port_def=25
    while :; do
      ask SMTP_PORT "Port" "$(old SMTP_PORT "${uport:-$port_def}")"
      [[ "$SMTP_PORT" =~ ^[0-9]{1,5}$ ]] && [ "$SMTP_PORT" -ge 1 ] && [ "$SMTP_PORT" -le 65535 ] && break
      [ "$INPUT_ENDED" = 1 ] && fail "\"$SMTP_PORT\" is not a port."
      warn "A port is a number, usually 465 or 587."
    done
    ask SMTP_USER "Username (often your email address; empty if the server needs no sign-in)" "$(old SMTP_USER "$uuser")"
    if [ -n "$SMTP_USER" ]; then
      while :; do
        ask_password SMTP_PASSWORD "Password (not shown as you type)" "$(old SMTP_PASSWORD "$upass")"
        case "$SMTP_PASSWORD" in *"'"*) warn "A password with ' in it cannot go in .env: leave it empty here and enter it in the dashboard (Admin > Settings > Email)."; SMTP_PASSWORD=""; [ "$INPUT_ENDED" = 1 ] && break ;; *) break ;; esac
      done
    fi
  else
    warn "No email: find confirmation links with: docker compose logs dashboard | grep -A3 '\[mail\]'"
  fi

  bold "5. In front of the API and dashboard"
  note "caddy:  this machine takes ports 80 and 443 and gets certificates by itself."
  note "proxy:  your own reverse proxy (Nginx Proxy Manager...) already has 80/443 and forwards"
  note "        api.$ROOT_DOMAIN and app.$ROOT_DOMAIN to this machine's ports."
  local was_front=caddy
  [ -f docker-compose.proxy.yml ] && was_front=proxy
  choose FRONT "Front" "$was_front" caddy proxy
  API_PORT=8080; DASHBOARD_PORT=8081; TRUSTED_PROXIES=172.28.0.10
  if [ "$FRONT" = proxy ]; then
    ask_required PROXY_IP "Your proxy's IP address, as this machine sees it" "$(old PROXY_IP)"
    ask_required API_PORT "Port for the API on this machine" "$(old API_PORT 8080)"
    ask_required DASHBOARD_PORT "Port for the dashboard on this machine" "$(old DASHBOARD_PORT 8081)"
    # Docker may show the proxy's connections as coming from the bridge's gateway.
    TRUSTED_PROXIES="$PROXY_IP,172.28.0.1"
  fi

  bold "6. Secrets"
  POSTGRES_PASSWORD=$(keep_or_new POSTGRES_PASSWORD 24)
  SESSION_SECRET=$(keep_or_new SESSION_SECRET 48)
  TURN_SHARED_SECRET=$(keep_or_new TURN_SHARED_SECRET 32)
  TURN_USAGE_TOKEN=$(keep_or_new TURN_USAGE_TOKEN 32)
  note "Made (or kept) the database password, the session secret and the TURN secrets."
  [ -n "$(old SESSION_SECRET)" ] || note "Keep .env safe: a new SESSION_SECRET signs everyone out."

  bold "7. The tunnel's edge (optional)"
  note "Stations behind a router that forwards nothing, or an internet provider that shares one"
  note "address among many customers, cannot be reached directly. With an edge they dial out to"
  note "it and presenters reach them through it (Nova does this by itself; TLS still ends in Nova)."
  note "Set it up on its machine afterwards with: ./setup.sh edge"
  local was_edge=no
  [ -n "$(old EDGE_IP)" ] && was_edge=yes
  choose EDGE "Run an edge" "$was_edge" yes no
  EDGE_IP=""; EDGE_HOST=""; EDGE_PORTS=$(old EDGE_PORTS)
  EDGE_TOKEN=$(old EDGE_TOKEN)
  if [ "$EDGE" = yes ]; then
    note "Behind your own router this is the router's public address (the same one api.$ROOT_DOMAIN uses)."
    ask_ip EDGE_IP "The edge's public IP address" "$(old EDGE_IP)"
    # Its ports: TCP 443 is the proxy's (Nginx Proxy Manager, or Caddy) wherever they share
    # an address, and the edge must not sit behind it: forwarded straight to the edge machine,
    # or every presenter would look like the proxy and share one connection limit.
    local udp_def=443 tcp_def="443,25433" was_udp
    was_udp=$(old EDGE_HOST); was_udp=${was_udp##*:}
    [ "$FRONT" = proxy ] && tcp_def=25433
    note "Ports forwarded on the router STRAIGHT to the edge machine (not through $([ "$FRONT" = proxy ] && echo "your proxy" || echo "Caddy")):"
    note "  one UDP port for stations, and the TCP port(s) presenters use."
    [ "$FRONT" = proxy ] && note "  TCP 443 is your proxy's, so presenters use 25433 (the port Nova's addresses carry)."
    note "  A router forwards a port to one machine only: if 25433 already goes to a Nova station"
    note "  on this network, give the edge another one (e.g. 25434); stations are told which."
    ask_port EDGE_UDP "UDP port stations dial" "${was_udp:-$udp_def}"
    ask_ports EDGE_PORTS "TCP port(s) for presenters, comma separated" "$(old EDGE_PORTS "$tcp_def")"
    EDGE_HOST="edge.$ROOT_DOMAIN:$EDGE_UDP"
    EDGE_TOKEN=$(keep_or_new EDGE_TOKEN 32)
    note "Made (or kept) EDGE_TOKEN, which the edge uses to ask this platform about stations."
  else
    note "No edge: stations are only reached directly (open port 25433 on their router)."
  fi

  bold "8. The audio relay's TLS port"
  note "For presenters whose network only lets TCP out. Set here only: stations are told it, and"
  note "./setup.sh turn asks this platform for it. It goes straight to the relay, never through a"
  note "proxy, so not 443 where a proxy or Caddy shares the relay's address."
  local clash
  while :; do
    ask_port TURN_TLS_PORT "TCP port for TURN over TLS" "$(old TURN_TLS_PORT 5349)"
    clash=""
    [ "$TURN_TLS_PORT" = 443 ] && clash="TCP 443 is $([ "$FRONT" = proxy ] && echo "your proxy's" || echo "Caddy's") on this address"
    [ -n "$EDGE_IP" ] && [[ ",$EDGE_PORTS," == *",$TURN_TLS_PORT,"* ]] && clash="TCP $TURN_TLS_PORT is one of the edge's"
    [ -n "$clash" ] || break
    warn "$clash: right only if the relay has a public address of its own."
    [ "$INPUT_ENDED" = 1 ] && break
    local KEEP
    choose KEEP "Use $TURN_TLS_PORT all the same" no yes no
    [ "$KEEP" = yes ] && break
    OLD[TURN_TLS_PORT]=5349
  done

  declare -gA ENV=(
    [ROOT_DOMAIN]=$ROOT_DOMAIN [DASHBOARD_URL]="https://app.$ROOT_DOMAIN"
    [POSTGRES_PASSWORD]=$POSTGRES_PASSWORD
    [DATABASE_URL]="postgres://nova:$POSTGRES_PASSWORD@postgres:5432/nova"
    [DNS_PROVIDER]=$DNS_PROVIDER [CLOUDFLARE_API_TOKEN]=$CLOUDFLARE_API_TOKEN [CLOUDFLARE_ZONE_ID]=$CLOUDFLARE_ZONE_ID
    [ACME_DIRECTORY_URL]=$ACME_DIRECTORY_URL [ACME_EMAIL]=$ACME_EMAIL [CERT_WEEKLY_LIMIT]=$(old CERT_WEEKLY_LIMIT 50)
    [TURN_SHARED_SECRET]=$TURN_SHARED_SECRET [TURN_SHARED_SECRET_PREVIOUS]=$(old TURN_SHARED_SECRET_PREVIOUS)
    [TURN_HOST]="turn.$ROOT_DOMAIN" [TURN_TLS_PORT]=$TURN_TLS_PORT [TURN_USAGE_TOKEN]=$TURN_USAGE_TOKEN [API_BASE]="https://api.$ROOT_DOMAIN"
    [SESSION_SECRET]=$SESSION_SECRET [SMTP_HOST]=$SMTP_HOST [SMTP_PORT]=$SMTP_PORT [SMTP_SECURITY]=$SMTP_SECURITY [SMTP_USER]=$SMTP_USER [SMTP_PASSWORD]=$SMTP_PASSWORD [MAIL_FROM]="$(old MAIL_FROM "Nova <no-reply@$ROOT_DOMAIN>")"
    [ADMIN_EMAILS]=$ADMIN_EMAILS [SUBDOMAIN_LIMIT]=$(old SUBDOMAIN_LIMIT 1)
    [TRUSTED_PROXIES]=$TRUSTED_PROXIES [API_PORT]=$API_PORT [DASHBOARD_PORT]=$DASHBOARD_PORT
    [PROXY_IP]=${PROXY_IP:-}
    [EDGE_IP]=$EDGE_IP [EDGE_HOST]=$EDGE_HOST [EDGE_PORTS]=$EDGE_PORTS [EDGE_TOKEN]=$EDGE_TOKEN
  )
  ENV_ORDER=(ROOT_DOMAIN DASHBOARD_URL POSTGRES_PASSWORD DATABASE_URL DNS_PROVIDER CLOUDFLARE_API_TOKEN
    CLOUDFLARE_ZONE_ID ACME_DIRECTORY_URL ACME_EMAIL CERT_WEEKLY_LIMIT TURN_SHARED_SECRET
    TURN_SHARED_SECRET_PREVIOUS TURN_HOST TURN_TLS_PORT TURN_USAGE_TOKEN API_BASE SESSION_SECRET SMTP_HOST SMTP_PORT SMTP_SECURITY SMTP_USER SMTP_PASSWORD MAIL_FROM
    ADMIN_EMAILS SUBDOMAIN_LIMIT TRUSTED_PROXIES API_PORT DASHBOARD_PORT PROXY_IP EDGE_IP EDGE_HOST EDGE_PORTS EDGE_TOKEN)
  if [ -f .env ] && [ -n "$(old POSTGRES_PASSWORD)" ] && [ "$(old POSTGRES_PASSWORD)" != "$POSTGRES_PASSWORD" ]; then
    warn "The database password changed; an existing database keeps its old one. Keep the old .env if it has data."
  fi
  write_env .env

  local compose=(docker compose -f docker-compose.yml)
  local services=()
  if [ "$FRONT" = proxy ]; then
    cat > docker-compose.proxy.yml <<YAML
# Written by setup.sh: the platform behind your own reverse proxy (no Caddy).
# Forward https://api.$ROOT_DOMAIN to this machine's port $API_PORT and
# https://app.$ROOT_DOMAIN to port $DASHBOARD_PORT.
services:
  api:
    ports: ["$API_PORT:$API_PORT"]
  dashboard:
    ports: ["$DASHBOARD_PORT:$DASHBOARD_PORT"]
YAML
    note "Wrote docker-compose.proxy.yml (the two ports, no Caddy)."
    compose+=(-f docker-compose.proxy.yml)
    services=(postgres migrate api dashboard worker)
  else
    rm -f docker-compose.proxy.yml
  fi

  bold "9. The platform's own DNS records"
  local a name ip="" add=no names=("api.$ROOT_DOMAIN" "app.$ROOT_DOMAIN")
  [ "$MODE" = both ] && names+=("turn.$ROOT_DOMAIN")
  if [ "$CF_OK" = 1 ]; then
    note "${names[*]} must point at this site's public IP address."
    choose add "Check them at Cloudflare, and add the missing ones" yes yes no
  fi
  if [ "$add" = yes ]; then
    ask ip "This site's public IP" "$(public_ip)"
    if [ -n "$ip" ]; then
      for name in "${names[@]}"; do cf_point "$name" "$ip"; done
    else
      warn "No address given: add the records yourself ($CF_GUIDE, step 6)."
    fi
  else
    for name in "${names[@]}"; do
      a=$(resolves_to "$name" || true)
      note "$name -> ${a:-(not found yet)}   should be this site's public IP"
    done
    note "Add them at your DNS provider as A records, DNS only ($CF_GUIDE, step 6)."
  fi
  [ "$MODE" = both ] || note "turn.$ROOT_DOMAIN -> the TURN machine's public IP (add it by hand; then ./setup.sh turn there)"
  if [ "$EDGE" = yes ]; then
    # Its own machine, its own address.
    if [ "$CF_OK" = 1 ] && [ "$add" = yes ]; then
      cf_point "edge.$ROOT_DOMAIN" "$EDGE_IP"
    else
      a=$(resolves_to "edge.$ROOT_DOMAIN" || true)
      note "edge.$ROOT_DOMAIN -> ${a:-(not found yet)}   should be $EDGE_IP (the edge machine)"
    fi
  fi

  bold "10. Starting"
  run "${compose[@]}" config --quiet
  run "${compose[@]}" up -d --build "${services[@]}"
  if [ "$DRY" = 0 ]; then
    note "Waiting for the API to answer..."
    local ok=0
    for _ in $(seq 1 60); do
      if "${compose[@]}" exec -T api node -e "fetch('http://127.0.0.1:'+(process.env.API_PORT||8080)+'/healthz').then(r=>process.exit(r.ok?0:1),()=>process.exit(1))" >/dev/null 2>&1; then ok=1; break; fi
      sleep 3
    done
    [ "$ok" = 1 ] && note "The API is up." || warn "The API did not answer within 3 minutes: ${compose[*]} logs api migrate"
    if [ "$EDGE" = yes ] && [ "$ok" = 1 ]; then
      # edge.ROOT_DOMAIN is the platform's from now on; a station that already had the name keeps it.
      local taken
      taken=$("${compose[@]}" exec -T postgres psql -U nova -d nova -tAc "SELECT 1 FROM subdomains WHERE label = 'edge'" 2>/dev/null || true)
      if [ -n "$taken" ]; then
        warn "A station is already called \"edge\": the edge's name and certificate clash with it."
        warn "Rename that station in the dashboard (Admin > Stations) before using the edge."
      fi
    fi
  fi

  bold "Next"
  if [ "$FRONT" = proxy ]; then
    note "In Nginx Proxy Manager, two proxy hosts, each with a Let's Encrypt certificate and Force SSL:"
    note "  api.$ROOT_DOMAIN -> http://<this machine's IP>:$API_PORT"
    note "  app.$ROOT_DOMAIN -> http://<this machine's IP>:$DASHBOARD_PORT"
  else
    note "Ports 80 and 443 must reach this machine (port forward them on your router/firewall)."
  fi
  note "Sign up at https://app.$ROOT_DOMAIN with an admin email. Admin > Setup there shows"
  note "what is unfinished, the Cloudflare guide, and a button that tests the connection."
  [ "$ACME_MODE" = staging ] && note "Certificates are test ones for now: once a station works, run this again and choose production."
  note "To test this setup at any time: ./setup.sh check"
  note "On the TURN machine: ./setup.sh turn, with these values:"
  note "  TURN_SHARED_SECRET=$TURN_SHARED_SECRET"
  note "  TURN_USAGE_TOKEN=$TURN_USAGE_TOKEN"
  note "  API_BASE=https://api.$ROOT_DOMAIN   TURN_HOST=turn.$ROOT_DOMAIN"
  if [ "$EDGE" = yes ]; then
    note "On the edge machine: ./setup.sh edge, with these values:"
    note "  EDGE_API_BASE=https://api.$ROOT_DOMAIN"
    note "  EDGE_TOKEN=$EDGE_TOKEN"
    note "  UDP port $EDGE_UDP for stations, TCP $EDGE_PORTS for presenters"
    note "On the router, forward them straight to the edge machine (UDP $EDGE_UDP; TCP $EDGE_PORTS)."
    note "The worker issues edge.$ROOT_DOMAIN's certificate once its DNS record is in place."
  fi
  note "In Nova, put this in <Nova Data>/remote/config.json, then restart Nova:"
  note "  {\"root_domain\": \"$ROOT_DOMAIN\", \"api_base\": \"https://api.$ROOT_DOMAIN\"}"
  note "Later, the same command again: ${compose[*]} up -d --build ${services[*]}"
}

# ---------------------------------------------------------------- the TURN relay

setup_turn() {
  bold "The TURN relay (coturn): carries presenters' audio when a direct path fails"
  note "It runs either on a cloud server with its own public address, or on your own"
  note "network behind your router (beside Nova), with a few ports forwarded to it."
  load_old .env
  load_old deploy/turn/.env
  need_docker

  ask_domain ROOT_DOMAIN "Domain (as on the platform)" "$(old ROOT_DOMAIN)"
  ask_required TURN_HOST "This relay's name" "$(old TURN_HOST "turn.$ROOT_DOMAIN")"
  ask_required API_BASE "The platform's API" "$(old API_BASE "https://api.$ROOT_DOMAIN")"
  note "The next two come from the platform's .env (setup.sh printed them)."
  ask_required TURN_SHARED_SECRET "TURN_SHARED_SECRET" "$(old TURN_SHARED_SECRET)"
  ask_required TURN_USAGE_TOKEN "TURN_USAGE_TOKEN" "$(old TURN_USAGE_TOKEN)"
  local was_where=cloud
  # TURN_ALLOWED_PEER_IP: how an earlier version's home relay is known. It is no longer used.
  [ "$(old TURN_WHERE)" = home ] || [ -n "$(old TURN_ALLOWED_PEER_IP)" ] && was_where=home
  note "cloud: a server with its own public address (or 1:1 NAT, as AWS, Google, Oracle)."
  note "home:  this machine is on a network behind your own router."
  choose WHERE "Where is this relay" "$was_where" cloud home
  if [ "$WHERE" = home ]; then
    note "Your public IP and this machine's LAN IP, as PUBLIC/PRIVATE (e.g. 203.0.113.7/192.168.1.40)."
    note "Stations need nothing here: the relay reaches them wherever they are."
    while :; do
      ask_required TURN_EXTERNAL_IP "External IP (PUBLIC/PRIVATE)" "$(old TURN_EXTERNAL_IP)"
      [[ "$TURN_EXTERNAL_IP" == */* ]] && is_ip "${TURN_EXTERNAL_IP%%/*}" && is_ip "${TURN_EXTERNAL_IP#*/}" && break
      [ "$INPUT_ENDED" = 1 ] && fail "\"$TURN_EXTERNAL_IP\" is not PUBLIC/PRIVATE."
      warn "Give both addresses, with a / between them."
    done
    note "A small port range to forward, away from the ports Windows gives Nova (49152 and up)."
    ask_required TURN_MIN_PORT "First relay port" "$(old TURN_MIN_PORT 40000)"
    ask_required TURN_MAX_PORT "Last relay port" "$(old TURN_MAX_PORT 40999)"
  else
    note "Machines behind 1:1 NAT see a private address on the machine and a public one"
    note "outside: give both as PUBLIC/PRIVATE. Empty if the public address is on the machine."
    ask TURN_EXTERNAL_IP "External IP (PUBLIC/PRIVATE)" "$(old TURN_EXTERNAL_IP)"
    TURN_MIN_PORT=$(old TURN_MIN_PORT 49152); TURN_MAX_PORT=$(old TURN_MAX_PORT 65535)
  fi
  if ! [ "$TURN_MIN_PORT" -lt "$TURN_MAX_PORT" ] 2>/dev/null; then
    fail "The first relay port must be a number below the last one."
  fi
  # The TLS port is the platform's to say (stations are told it there): asked of its API, else
  # read from its .env when both run from this checkout, else asked for.
  TURN_TLS_PORT=""
  if command -v curl >/dev/null 2>&1; then
    TURN_TLS_PORT=$(curl -s -m 10 -K <(printf 'header = "Authorization: Bearer %s"\n' "$TURN_USAGE_TOKEN") "${API_BASE%/}/internal/turn/config" 2>/dev/null \
      | tr -d ' ' | grep -o '"tls_port":[0-9]*' | cut -d: -f2 || true)
  fi
  [ -n "$TURN_TLS_PORT" ] || TURN_TLS_PORT=$(sed -n 's/^TURN_TLS_PORT=\([0-9][0-9]*\)$/\1/p' .env 2>/dev/null || true)
  if [ -n "$TURN_TLS_PORT" ]; then
    good "The platform says: TURN over TLS on TCP $TURN_TLS_PORT (change it there: ./setup.sh platform)."
  else
    warn "The platform did not say its TLS port (update it: git pull, ./setup.sh platform)."
    note "Give the same one as there (TURN_TLS_PORT in its .env)."
    ask_port TURN_TLS_PORT "TLS port" 5349
  fi

  declare -gA ENV=(
    [TURN_HOST]=$TURN_HOST [API_BASE]=$API_BASE [TURN_SHARED_SECRET]=$TURN_SHARED_SECRET
    [TURN_SHARED_SECRET_PREVIOUS]=$(old TURN_SHARED_SECRET_PREVIOUS) [TURN_USAGE_TOKEN]=$TURN_USAGE_TOKEN
    [TURN_EXTERNAL_IP]=$TURN_EXTERNAL_IP [ROOT_DOMAIN]=$ROOT_DOMAIN [TURN_WHERE]=$WHERE
    [TURN_MIN_PORT]=$TURN_MIN_PORT [TURN_MAX_PORT]=$TURN_MAX_PORT [TURN_TLS_PORT]=$TURN_TLS_PORT
  )
  ENV_ORDER=(ROOT_DOMAIN TURN_HOST API_BASE TURN_SHARED_SECRET TURN_SHARED_SECRET_PREVIOUS TURN_USAGE_TOKEN TURN_EXTERNAL_IP
    TURN_WHERE TURN_MIN_PORT TURN_MAX_PORT TURN_TLS_PORT)
  write_env deploy/turn/.env

  local a
  a=$(resolves_to "$TURN_HOST" || true)
  note "$TURN_HOST -> ${a:-(not found yet)}   should be this machine's public IP"

  run docker compose -f deploy/turn/docker-compose.yml config --quiet
  # Recreated every time: the relay reads its config only as it starts.
  run docker compose -f deploy/turn/docker-compose.yml up -d --build --force-recreate

  local firewall=no
  open_ufw 3478 "$TURN_TLS_PORT/tcp" "$TURN_MIN_PORT:$TURN_MAX_PORT/udp" && firewall=done

  bold "Next"
  if [ "$WHERE" = home ]; then
    local lan=${TURN_EXTERNAL_IP#*/}
    note "On your router (OPNsense: Firewall > NAT > Port Forward), to $lan:"
    note "  UDP and TCP 3478"
    note "  UDP $TURN_MIN_PORT-$TURN_MAX_PORT"
    note "  TCP $TURN_TLS_PORT (TURN over TLS)"
    [ "$firewall" = done ] || note "And this machine's own firewall, if it has one: the same ports."
    note "If your public IP changes, run ./setup.sh turn again with the new one."
  else
    note "Open on this machine's firewall (and the cloud provider's): UDP+TCP 3478,"
    note "TCP $TURN_TLS_PORT, UDP $TURN_MIN_PORT-$TURN_MAX_PORT."
  fi
  note "Then test it from the platform's machine: ./setup.sh check"
  note "Logs: docker compose -f deploy/turn/docker-compose.yml logs -f"
}

# ---------------------------------------------------------------- the tunnel's edge

setup_edge() {
  bold "The tunnel's edge: stations that open no port on their router are reached through it"
  note "Stations dial out to it over QUIC; presenters' browsers connect to it and are passed on to"
  note "their station, still encrypted (it never sees a page, a sign-in or a voice)."
  note "It needs a UDP port for stations and a TCP port for presenters, forwarded straight to it."
  load_old .env
  load_old deploy/edge/.env
  need_docker

  ask_domain ROOT_DOMAIN "Domain (as on the platform)" "$(old ROOT_DOMAIN)"
  ask_required EDGE_API_BASE "The platform's API" "$(old EDGE_API_BASE "$(old API_BASE "https://api.$ROOT_DOMAIN")")"
  EDGE_API_BASE=${EDGE_API_BASE%/}
  # The token is read, not asked for, when it is already here: this machine's own earlier
  # answer (deploy/edge/.env), or the platform's .env when both run from this checkout.
  local from=""
  if grep -qs '^EDGE_TOKEN=..*' deploy/edge/.env; then from=deploy/edge/.env
  elif grep -qs '^EDGE_TOKEN=..*' .env; then from=.env
  fi
  if [ -n "$from" ]; then
    EDGE_TOKEN=$(old EDGE_TOKEN)
    note "Using the EDGE_TOKEN saved in $from."
  else
    note "EDGE_TOKEN comes from the platform's .env (./setup.sh platform printed it)."
    ask_secret EDGE_TOKEN "EDGE_TOKEN"
  fi
  # Its ports are the platform's (EDGE_HOST's port, EDGE_PORTS): the edge asks for them as it
  # starts, so they are never set here and can never differ from what stations are told.
  local udp="" tcp=""

  bold "Testing it with the platform"
  if ! command -v curl >/dev/null 2>&1; then
    warn "curl is not installed, so the token and the API were not tested."
  else
    local code
    while :; do
      # Asking about a station that does not exist: 200 means the token is right.
      code=$(curl -s -o /dev/null -m 10 -w '%{http_code}' -X POST "$EDGE_API_BASE/internal/edge/auth" \
        -H "Authorization: Bearer $EDGE_TOKEN" -H 'Content-Type: application/json' -d '{"token":"setup-check"}' 2>/dev/null || true)
      [ "$code" = 401 ] || break
      # Refused (a saved token that has since changed on the platform, or a mistyped one): ask.
      warn "The platform refused this EDGE_TOKEN. Copy EDGE_TOKEN from the platform's .env again;"
      warn "if it is right there, start the platform again (./setup.sh platform) so it reads it."
      [ "$INPUT_ENDED" = 1 ] && fail "No other EDGE_TOKEN to try."
      ask_secret EDGE_TOKEN "EDGE_TOKEN"
    done
    case "$code" in
      200) good "The platform's API accepts this EDGE_TOKEN." ;;
      404) fail "The platform's API does not know the edge yet: update the platform (git pull, ./setup.sh platform) and try again." ;;
      000|"") fail "Could not reach $EDGE_API_BASE from here. Check the address and that this machine can reach the internet." ;;
      *) fail "The platform's API answered $code. Check its logs: docker compose logs api" ;;
    esac
    local config
    config=$(curl -s -m 10 -H "Authorization: Bearer $EDGE_TOKEN" "$EDGE_API_BASE/internal/edge/config" 2>/dev/null || true)
    # Spaces or none after ":" and ",": any JSON writer's way.
    udp=$(printf '%s' "$config" | tr -d ' ' | grep -o '"quic_port":[0-9]*' | cut -d: -f2 || true)
    tcp=$(printf '%s' "$config" | tr -d ' ' | grep -o '"ports":\[[0-9,]*\]' | grep -o '[0-9][0-9,]*' || true)
    if [ -n "$udp" ] && [ -n "$tcp" ]; then
      good "The platform says: UDP $udp for stations, TCP ${tcp//,/, } for presenters (change them there: ./setup.sh platform)."
    else
      fail "The platform's API does not tell the edge its ports yet: update the platform (git pull, ./setup.sh platform) and try again."
    fi
    code=$(curl -s -o /dev/null -m 10 -w '%{http_code}' -H "Authorization: Bearer $EDGE_TOKEN" "$EDGE_API_BASE/internal/edge-cert" 2>/dev/null || true)
    case "$code" in
      200) good "edge.$ROOT_DOMAIN's certificate is ready." ;;
      404) warn "edge.$ROOT_DOMAIN's certificate is not issued yet: the edge waits for it and starts by itself."
           note "The platform's worker issues it once EDGE_IP is set there and the DNS record below exists." ;;
      *) warn "Could not ask about the certificate (it answered $code)." ;;
    esac
  fi
  local here a
  here=$(public_ip)
  a=$(resolves_to "edge.$ROOT_DOMAIN" || true)
  if [ -z "$a" ]; then
    warn "edge.$ROOT_DOMAIN is not found yet: add an A record to this machine's public IP${here:+ ($here)}, DNS only."
  elif [ -n "$here" ] && [ "$a" != "$here" ]; then
    warn "edge.$ROOT_DOMAIN points at $a, but this machine is $here on the internet. Correct one of them."
  else
    good "edge.$ROOT_DOMAIN -> $a"
  fi

  # No EDGE_QUIC / EDGE_PUBLIC: an earlier run's are dropped, so the platform's ports rule.
  declare -gA ENV=(
    [ROOT_DOMAIN]=$ROOT_DOMAIN [EDGE_API_BASE]=$EDGE_API_BASE [EDGE_TOKEN]=$EDGE_TOKEN
  )
  ENV_ORDER=(ROOT_DOMAIN EDGE_API_BASE EDGE_TOKEN)
  write_env deploy/edge/.env

  bold "Starting"
  run docker compose -f deploy/edge/docker-compose.yml config --quiet
  run docker compose -f deploy/edge/docker-compose.yml up -d --build --force-recreate
  if [ "$DRY" = 0 ]; then
    note "Waiting for the edge to listen (it first waits for its certificate)..."
    local ok=0
    for _ in $(seq 1 20); do
      if docker compose -f deploy/edge/docker-compose.yml logs edge 2>/dev/null | grep -q "listening:"; then ok=1; break; fi
      sleep 3
    done
    if [ "$ok" = 1 ]; then
      good "The edge is listening."
    else
      warn "Not listening yet. Most often it is still waiting for its certificate; it starts by itself."
      note "Watch it: docker compose -f deploy/edge/docker-compose.yml logs -f"
    fi
  fi

  bold "Next"
  note "Forward on the router STRAIGHT to this machine (not through a reverse proxy: behind one,"
  note "every presenter would look like the proxy), and open on this machine's firewall:"
  if [ -n "$udp" ]; then
    note "  UDP $udp   stations dial in"
    note "  TCP ${tcp//,/, }   presenters"
  else
    note "  the UDP and TCP ports the platform names (./setup.sh platform shows them)"
  fi
  note "If you change them on the platform, the edge follows by itself within 5 minutes;"
  note "change the router's forwards to match."
  note "Stations need Nova 0.2.27 or later; they use the edge by themselves when they cannot"
  note "be reached directly (Settings > Remote access > How presenters reach this station)."
  note "Logs: docker compose -f deploy/edge/docker-compose.yml logs -f"
}

# ---------------------------------------------------------------- check

setup_check() {
  bold "Checking this platform's setup"
  [ -f .env ] || fail "There is no .env here yet: run ./setup.sh first."
  load_old .env
  ROOT_DOMAIN=$(old ROOT_DOMAIN); DNS_PROVIDER=$(old DNS_PROVIDER cloudflare)
  CLOUDFLARE_API_TOKEN=$(old CLOUDFLARE_API_TOKEN); CLOUDFLARE_ZONE_ID=$(old CLOUDFLARE_ZONE_ID)
  local key a name code

  bold "Settings (.env)"
  for key in ROOT_DOMAIN DATABASE_URL POSTGRES_PASSWORD SESSION_SECRET TURN_SHARED_SECRET ACME_EMAIL; do
    [ -n "$(old "$key")" ] && [ "$(old "$key")" != change-me ] || bad "$key is not set."
  done
  [ "$PROBLEMS" = 0 ] && good "The values that must be set are set."
  [ -n "$ROOT_DOMAIN" ] || fail "Without ROOT_DOMAIN nothing else can be checked."
  if [ "$(old ACME_DIRECTORY_URL)" = "https://acme-v02.api.letsencrypt.org/directory" ]; then
    good "Certificates come from Let's Encrypt (production)."
  else
    warn "Certificates are test certificates (staging): browsers warn about them. Run ./setup.sh and choose production once a station works."
  fi
  [ -n "$(old SMTP_HOST "$(old SMTP_URL)")" ] && good "Email is sent through your SMTP server ($(old SMTP_HOST "your SMTP_URL")). Send a test from Admin > Settings > Email." || warn "No SMTP server: confirmation links are only written to the dashboard's log."
  [ -n "$(old ADMIN_EMAILS)" ] && good "Admins: $(old ADMIN_EMAILS)" || bad "ADMIN_EMAILS is empty: nobody becomes an admin."

  bold "DNS for station names"
  if [ "$DNS_PROVIDER" != cloudflare ]; then
    bad "DNS_PROVIDER is $DNS_PROVIDER: station names are not published. Run ./setup.sh and choose cloudflare ($CF_GUIDE)."
  elif ! command -v curl >/dev/null 2>&1; then
    warn "curl is not installed, so Cloudflare was not tested. The dashboard can: Admin > Setup."
  elif [ -z "$CLOUDFLARE_API_TOKEN" ] || [ -z "$CLOUDFLARE_ZONE_ID" ]; then
    bad "CLOUDFLARE_API_TOKEN or CLOUDFLARE_ZONE_ID is empty. Run ./setup.sh ($CF_GUIDE)."
  elif cf_verify; then
    :
  else
    PROBLEMS=$((PROBLEMS + 1))
  fi

  bold "The platform's own addresses"
  for name in "api.$ROOT_DOMAIN" "app.$ROOT_DOMAIN" "$(old TURN_HOST "turn.$ROOT_DOMAIN")"; do
    a=$(resolves_to "$name" || true)
    if [ -n "$a" ]; then
      good "$name -> $a   (check that this is the right machine's public address)"
    else
      bad "$name is not found. Add an A record for it, DNS only ($CF_GUIDE, step 6)."
    fi
  done

  if [ -n "$(old EDGE_IP)" ]; then
    bold "The tunnel's edge"
    a=$(resolves_to "edge.$ROOT_DOMAIN" || true)
    if [ -z "$a" ]; then
      bad "edge.$ROOT_DOMAIN is not found. Add an A record to $(old EDGE_IP), DNS only."
    elif [ "$a" != "$(old EDGE_IP)" ]; then
      bad "edge.$ROOT_DOMAIN points at $a, but EDGE_IP is $(old EDGE_IP)."
    else
      good "edge.$ROOT_DOMAIN -> $a"
    fi
    [ -n "$(old EDGE_TOKEN)" ] || bad "EDGE_TOKEN is empty: run ./setup.sh platform again."
    local edge_tcp
    edge_tcp=$(old EDGE_PORTS 443,25433); edge_tcp=${edge_tcp%%,*}
    if command -v timeout >/dev/null 2>&1; then
      if timeout 5 bash -c "</dev/tcp/$(old EDGE_IP)/$edge_tcp" 2>/dev/null; then
        # Only that something takes that port there; ./setup.sh edge on that machine checks the edge itself.
        good "$(old EDGE_IP) takes connections on TCP $edge_tcp (the edge's own check: ./setup.sh edge there)."
      else
        bad "Nothing answers on $(old EDGE_IP) TCP $edge_tcp: is the edge running (./setup.sh edge there) and the port forwarded to it?"
      fi
    fi
  fi

  bold "Containers"
  local compose=(docker compose -f docker-compose.yml) want=(postgres api dashboard worker) running svc
  if [ -f docker-compose.proxy.yml ]; then compose+=(-f docker-compose.proxy.yml); else want+=(caddy); fi
  if ! command -v docker >/dev/null 2>&1 || ! docker info >/dev/null 2>&1; then
    warn "Docker is not available to this user, so the containers were not checked."
  else
    running=$("${compose[@]}" ps --services --status running 2>/dev/null || true)
    for svc in "${want[@]}"; do
      printf '%s\n' "$running" | grep -qx "$svc" && good "$svc is running." || bad "$svc is not running: ${compose[*]} logs $svc"
    done
    if printf '%s\n' "$running" | grep -qx api; then
      if "${compose[@]}" exec -T api node -e "fetch('http://127.0.0.1:'+(process.env.API_PORT||8080)+'/healthz').then(r=>process.exit(r.ok?0:1),()=>process.exit(1))" >/dev/null 2>&1; then
        good "The API answers on this machine."
      else
        bad "The API does not answer: ${compose[*]} logs api migrate"
      fi
      bold "The audio relay"
      note "Tried as a presenter and a station would use it, from this machine:"
      local relay line said=0
      relay=$("${compose[@]}" exec -T api node dist/main.js turn-check 2>&1 || true)
      while IFS= read -r line; do
        case "$line" in
          "ok "*) good "${line#ok }"; said=1 ;;
          "bad "*) bad "${line#bad }"; said=1 ;;
        esac
      done <<< "$relay"
      # An older image, or settings it could not read: its own words.
      [ "$said" = 1 ] || bad "The relay could not be tested (${relay:-no answer}). After an update: ./setup.sh platform."
      if [ -n "$(old EDGE_IP)" ]; then
        local edge_cert
        edge_cert=$("${compose[@]}" exec -T postgres psql -U nova -d nova -tAc \
          "SELECT CASE WHEN cert_pem IS NOT NULL THEN 'issued, until ' || to_char(expires_at, 'YYYY-MM-DD') ELSE coalesce('failed: ' || error, 'not yet') END FROM platform_certs WHERE name = 'edge'" 2>/dev/null || true)
        case "$edge_cert" in
          issued*) good "edge.$ROOT_DOMAIN's certificate: $edge_cert" ;;
          failed*) bad "edge.$ROOT_DOMAIN's certificate $edge_cert" ;;
          *) warn "edge.$ROOT_DOMAIN's certificate is not issued yet (the worker tries every 6 hours; restart it to try now)." ;;
        esac
        if [ -n "$("${compose[@]}" exec -T postgres psql -U nova -d nova -tAc "SELECT 1 FROM subdomains WHERE label = 'edge'" 2>/dev/null || true)" ]; then
          bad "A station is called \"edge\": rename it (Admin > Stations); the edge needs that name."
        fi
      fi
    fi
  fi

  bold "From the internet"
  if command -v curl >/dev/null 2>&1; then
    for name in "api.$ROOT_DOMAIN" "app.$ROOT_DOMAIN"; do
      code=$(curl -s -o /dev/null -m 10 -w '%{http_code}' "https://$name/healthz" 2>/dev/null || true)
      [ "$code" = 200 ] && good "https://$name answers." || bad "https://$name does not answer ($([ "${code:-000}" = 000 ] && echo "no reply" || echo "it said $code")). Check its DNS record, ports 80/443 and the proxy in front."
    done
  else
    warn "curl is not installed, so this was not checked."
  fi

  if [ "$PROBLEMS" = 0 ]; then
    bold "All good."
  else
    bold "$PROBLEMS thing(s) to fix: see the red lines above."
    exit 1
  fi
}

# ---------------------------------------------------------------- start

if [ -z "$MODE" ]; then
  bold "What should this machine run?"
  note "platform: the API, dashboard, worker and database"
  note "turn:     the audio relay (needs its own public address)"
  note "edge:     the tunnel's edge, for stations that open no port (its own public address)"
  note "both:     everything on one machine with a public address"
  note "check:    change nothing; test a setup that is already there"
  choose MODE "Set up" platform platform turn edge both check
fi
[ "$DRY" = 1 ] && note "(dry run: settings files are written, nothing is started)"
case "$MODE" in
  platform) setup_platform ;;
  turn) setup_turn ;;
  edge) setup_edge ;;
  both) setup_platform; OLD=(); setup_turn ;;
  check) setup_check ;;
esac
cd "$HERE"
