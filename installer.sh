#!/usr/bin/env bash
# Coffer setup. Generated setup.sh embeds the files below; edit installer.sh.
#   Admin, once:  sudo bash setup.sh server [--url https://pool.example.com --org ORG --team TEAM]
#   No GitHub:    sudo bash setup.sh server --local --url https://pool.example.com
#   With HTTPS:   sudo bash setup.sh server --local --url https://pool.example.com --https
#   OAuth: sudo bash setup.sh server --url URL --github-client-id ID --allow 1234,5678
#   Engineer:     bash setup.sh client https://pool.example.com [--codex] [--statusline] [--worker]
set -eu

ROOT=${COFFER_ROOT:-}          # tests install under a scratch root
PREFIX=$ROOT/opt/coffer
ETC=$ROOT/etc/coffer
UNIT_DIR=$ROOT/etc/systemd/system
STATE=$ROOT/var/lib/coffer
SVC=coffer
CADDY_DIR=$ROOT/etc/caddy
CADDY_MARK='# Managed by coffer setup.sh; rerun setup.sh to change, edits here are replaced.'

die() { printf 'setup.sh: %s\n' "$*" >&2; exit 1; }

usage() {
  cat <<USAGE
Admin:     sudo bash setup.sh server [--url https://POOL] [--org GITHUB_ORG] [--team SLUG | --all-members]
           (prompts for missing values, then prints a one-time code for https://POOL/setup)
Local:     sudo bash setup.sh server --local --url https://POOL
           (usernames and passwords, invite links from the admin; no GitHub or email)
HTTPS:     add --https to any server command to install Caddy for automatic certificates
           (needs DNS for POOL pointing here and ports 80 and 443 free); --no-https skips the offer
OAuth:     sudo bash setup.sh server --url https://POOL --github-client-id ID --allow GITHUB_ID,...
           (secret from COFFER_GITHUB_CLIENT_SECRET or a prompt; kept on rerun)
Engineer:  bash setup.sh client https://POOL [--codex] [--statusline] [--worker]
USAGE
}

install_server() {
  url="" client_id="" allow="" org="" team="" access="" port=8795 mode="" https=""
  while [ $# -gt 0 ]; do
    case $1 in
      --local) mode=local; shift ;;
      --url) url=${2-}; shift 2 ;;
      --org) org=${2-}; shift 2 ;;
      --team) [ -z "$access" ] || die "Choose one access policy."
              team=${2-}; access=team; shift 2 ;;
      --all-members) [ -z "$access" ] || die "Choose one access policy."
                     access=all; shift ;;
      --github-client-id) client_id=${2-}; shift 2 ;;
      --allow) allow=${2-}; shift 2 ;;
      --port) port=${2-}; shift 2 ;;
      --https) https=1; shift ;;
      --no-https) https=0; shift ;;
      *) die "Unexpected argument: $1" ;;
    esac
  done
  if [ "$mode" = local ]; then
    [ -z "$client_id$allow$org$access" ] || die "--local takes no GitHub options."
  elif [ -n "$client_id$allow" ]; then
    mode=oauth
  elif [ -z "$org$access" ] && grep -qx 'COFFER_AUTH=local' "$ETC/server.env" 2>/dev/null; then
    mode=local  # rerun of a local install
  elif [ -z "$org$access" ] && [ ! -f "$ETC/server.env" ] && [ -t 0 ]; then
    printf 'Sign-in: 1) local accounts with invite links (no GitHub)  2) GitHub organization [1]: ' >&2
    IFS= read -r choice
    case $choice in
      "" | 1) mode=local ;;
      2) mode=app ;;
      *) die "Enter 1 or 2." ;;
    esac
  else
    mode=app
  fi
  if [ -z "$url" ] && [ -t 0 ]; then
    printf 'Public HTTPS URL (e.g. https://pool.example.com): ' >&2
    IFS= read -r url
  fi
  if [ "$mode" = app ] && [ -z "$org" ] && [ -t 0 ]; then
    printf 'GitHub organization login: ' >&2
    IFS= read -r org
  fi
  case $url in https://*) ;; *) die "--url must be the https:// address your proxy serves." ;; esac
  case $url in *\?*|*\#*|*@*) die "--url must be a plain base URL." ;; esac
  if [ "$mode" = local ]; then
    :
  elif [ "$mode" = oauth ]; then
    [ -z "$access" ] || die "Team access requires GitHub App mode."
    [ -z "$org" ] || die "--org replaces --github-client-id and --allow; use one or the other."
    printf '%s' "$allow" | grep -Eq '^[0-9]+(,[0-9]+)*$' ||
      die "--allow takes numeric GitHub user IDs, e.g. 1234,5678 (see https://api.github.com/users/NAME)."
    printf '%s' "$client_id" | grep -Eq '^[A-Za-z0-9._-]+$' || die "--github-client-id is required."
  else
    printf '%s' "$org" | grep -Eq '^[A-Za-z0-9][A-Za-z0-9-]{0,38}$' ||
      die "--org must be your GitHub organization login."
    if [ -z "$access" ] && [ -t 0 ]; then
      printf 'GitHub team slug (includes child teams), or * for everyone in %s: ' "$org" >&2
      IFS= read -r team
      if [ "$team" = '*' ]; then access=all; team=""; else access=team; fi
    fi
    case $access in
      team) [[ "$team" =~ ^[a-zA-Z0-9][a-zA-Z0-9_-]{0,99}$ ]] || die "Enter the team slug from its GitHub URL." ;;
      all) ;;
      *) die "Choose --team SLUG or explicitly use --all-members." ;;
    esac
    command -v openssl >/dev/null || die "openssl required to sign GitHub App tokens."
  fi
  case $port in *[!0-9]*|"") die "--port must be a number." ;; esac
  [[ "$port" =~ ^[1-9][0-9]{0,4}$ ]] && [ "$port" -le 65535 ] || die "Use a port between 1 and 65535."
  if [ -z "$https" ]; then
    if [ -f "$CADDY_DIR/Caddyfile" ] && grep -qxF "$CADDY_MARK" "$CADDY_DIR/Caddyfile"; then
      https=1  # rerun of an install that set up HTTPS
    elif [ -t 0 ]; then
      printf 'Set up automatic HTTPS with Caddy on this machine (DNS must point here, ports 80/443 free)? [y/N]: ' >&2
      IFS= read -r answer
      case $answer in [yY]*) https=1 ;; *) https=0 ;; esac
    fi
  fi
  [ "$https" = 1 ] || https=""
  if [ -z "${COFFER_NO_SYSTEMD-}" ]; then
    [ "$(id -u)" = 0 ] || die "Run as root: sudo bash setup.sh server ..."
    command -v systemctl >/dev/null || die "systemd required."
  fi
  python3 -c 'import sys; sys.exit(sys.version_info < (3, 10))' || die "Python 3.10+ required."
  if [ -n "$https" ]; then https_preflight; fi  # every HTTPS check runs before anything changes

  if [ "$mode" = oauth ]; then
    secret=${COFFER_GITHUB_CLIENT_SECRET-}
    if [ -z "$secret" ] && [ -f "$ETC/server.env" ]; then
      secret=$(sed -n 's/^COFFER_GITHUB_CLIENT_SECRET=//p' "$ETC/server.env")
    fi
    if [ -z "$secret" ] && [ -t 0 ]; then
      printf 'GitHub OAuth client secret (not echoed): ' >&2
      IFS= read -rs secret; echo >&2
    fi
    printf '%s' "$secret" | grep -Eq '^[A-Za-z0-9._-]+$' || die "GitHub client secret missing or malformed."
  fi

  if [ -z "${COFFER_NO_SYSTEMD-}" ]; then
    getent passwd "$SVC" >/dev/null ||
      useradd --system --user-group --no-create-home --shell /usr/sbin/nologin "$SVC"
  fi
  src=${SELF_DIR:-$(cd "$(dirname "$0")" && pwd)}
  install -d -m 755 "$PREFIX" "$PREFIX/web" "$UNIT_DIR"
  install -d -m 750 "$ETC"
  install -d -m 700 "$STATE"
  (cd "$src" && install -m 644 server.py allocator.py usage.py reporter.py runner.py scheduler.py codex_probe.py LICENSE "$PREFIX/" &&
    install -m 644 web/index.html web/app.js web/app.css web/join.html web/join.js "$PREFIX/web/")
  install -m 644 "$src/coffer.service" "$UNIT_DIR/$SVC.service"
  tmp=$(mktemp "$ETC/.env.XXXXXX")
  chmod 640 "$tmp"
  {
    printf 'COFFER_PUBLIC_URL=%s\n' "${url%/}"
    if [ "$mode" = local ]; then
      printf 'COFFER_AUTH=local\n'
    elif [ "$mode" = oauth ]; then
      printf 'COFFER_GITHUB_CLIENT_ID=%s\n' "$client_id"
      printf 'COFFER_GITHUB_CLIENT_SECRET=%s\n' "$secret"
      printf 'COFFER_ALLOWED_GITHUB_IDS=%s\n' "$allow"
    else
      if [ "$access" = team ]; then printf 'COFFER_GITHUB_TEAM=%s\n' "$team"; fi
      printf 'COFFER_GITHUB_ORG=%s\n' "$org"
    fi
    printf 'COFFER_LISTEN=127.0.0.1:%s\n' "$port"
  } >"$tmp"
  mv -f "$tmp" "$ETC/server.env"
  setup_code=""
  if { [ "$mode" = app ] && [ ! -f "$STATE/github-app.json" ]; } ||
     { [ "$mode" = local ] && ! local_admin_exists; }; then
    # One-time proof for /setup. Only its hash is stored; the code goes to this terminal.
    setup_code=$(umask 077 && python3 -I -c '
import hashlib, json, os, secrets, sys, time
code = secrets.token_urlsafe(24)
tmp = sys.argv[1] + ".tmp"
with open(tmp, "w") as f:
    json.dump({"hash": hashlib.sha256(code.encode()).hexdigest(),
               "expires": int(time.time()) + 3600, "mode": sys.argv[2]}, f)
os.replace(tmp, sys.argv[1])
print(code)' "$STATE/bootstrap.json" "$mode")
  fi
  if [ -n "${COFFER_NO_SYSTEMD-}" ]; then
    echo "Files installed under ${ROOT:-/}; systemd skipped."
    if [ -n "$https" ]; then https_apply; fi
    report_next
    return
  fi
  chgrp "$SVC" "$ETC" "$ETC/server.env"
  chown -R "$SVC:$SVC" "$STATE"
  systemctl daemon-reload
  systemctl enable "$SVC.service" >/dev/null
  systemctl restart "$SVC.service"
  i=0
  until python3 -I -c 'import sys, urllib.request; urllib.request.urlopen(sys.argv[1], timeout=2)' \
      "http://127.0.0.1:$port/healthz" 2>/dev/null; do
    i=$((i + 1))
    [ "$i" -le 20 ] || die "$SVC did not answer on 127.0.0.1:$port. See: journalctl -u $SVC"
    sleep 0.5
  done
  if [ -n "$https" ]; then
    https_apply
  else
    echo "Running on 127.0.0.1:$port. Point your HTTPS proxy for ${url%/} at it."
  fi
  report_next
}

# Automatic HTTPS: Caddy terminates TLS for one hostname and proxies to the loopback
# listener. It only takes over a Caddyfile that is missing, the stock package default,
# or one this script wrote. No access log is configured, so request URLs are not logged.
https_host() {
  [[ "$url" != *[[:space:]]* ]] || die "Whitespace is not allowed in --url."
  hostport=${url#https://}
  hostport=${hostport%/}
  case $hostport in */*) die "--https needs a bare URL like https://pool.example.com (no path)." ;; esac
  host=$(printf '%s' "${hostport%:443}" | tr 'A-Z' 'a-z')
  case $host in *:*) die "--https serves port 443 only; drop the port from --url." ;; esac
  printf '%s' "$host" |
    grep -Eq '^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])?$' ||
    die "--https needs a public DNS hostname in --url, not an IP address: $host"
  case $host in *.localhost|*.local|*.internal|*.test|*.invalid|*.home.arpa)
    die "--https needs a public hostname; $host cannot get a public certificate." ;;
  esac
}

caddyfile_is_ours_or_stock() {
  f=$CADDY_DIR/Caddyfile
  [ -f "$f" ] || return 0
  grep -qxF "$CADDY_MARK" "$f" && return 0
  # The Debian/Ubuntu package default: ":80 { root * /usr/share/caddy  file_server }" plus comments.
  body=$(sed -e 's/#.*//' -e 's/[[:space:]]\{1,\}/ /g' -e 's/^ //' -e 's/ $//' "$f" | grep -v '^$' | tr '\n' '|')
  [ "$body" = ':80 {|root * /usr/share/caddy|file_server|}|' ]
}

https_preflight() {
  https_host
  url="https://$host"  # Match the canonical Origin browsers send.
  case $port in 80|443) die "--port $port collides with HTTPS; keep the default 8795." ;; esac
  addrs=$(getent ahosts "$host" 2>/dev/null | awk '{print $1}' | sort -u) || true
  [ -n "$addrs" ] || die "DNS for $host does not resolve yet. Point an A/AAAA record at this machine, then rerun."
  local_addrs=$(hostname -I 2>/dev/null || true)
  match=""
  for a in $addrs; do
    case " $local_addrs " in *" $a "*) match=1 ;; esac
  done
  if [ -z "$match" ]; then
    printf 'setup.sh: note: %s resolves to %s, which is not an address on this machine.\n' \
      "$host" "$(echo $addrs)" >&2
    printf 'setup.sh: that is normal behind cloud NAT; otherwise certificate issuance will fail.\n' >&2
  fi
  have_caddy=""
  if command -v caddy >/dev/null; then have_caddy=1; fi
  if [ -z "$have_caddy" ]; then
    command -v apt-get >/dev/null || die "--https installs Caddy with apt; install Caddy yourself on this system."
  fi
  caddyfile_is_ours_or_stock ||
    die "$CADDY_DIR/Caddyfile already serves other sites; not touching it. Add '$host { reverse_proxy 127.0.0.1:$port }' yourself, or rerun with --no-https."
  command -v ss >/dev/null || die "ss (iproute2) required to check ports 80 and 443."
  listeners=$(ss -Hltnp '( sport = :80 or sport = :443 )') || die "Could not check listeners on ports 80 and 443."
  others=$(printf '%s\n' "$listeners" | grep -v '"caddy"' || true)
  if [ -n "$others" ]; then
    die "Another program listens on port 80 or 443; not replacing it. Rerun with --no-https and use your existing proxy.
$others"
  fi
}

https_apply() {
  if ! command -v caddy >/dev/null; then
    echo "Installing Caddy from your apt sources..."
    DEBIAN_FRONTEND=noninteractive apt-get update -q >/dev/null ||
      die "apt-get update failed."
    DEBIAN_FRONTEND=noninteractive apt-get install -y -q caddy >/dev/null ||
      die "apt-get install caddy failed. Debian 12+ and Ubuntu 24.04+ ship it; on older releases add Caddy's apt repository (caddyserver.com/docs/install), then rerun."
    command -v caddy >/dev/null || die "caddy missing after install."
    # The package may have just written its default Caddyfile; it must still be the stock one.
    caddyfile_is_ours_or_stock || die "$CADDY_DIR/Caddyfile is not the package default; not touching it."
  fi
  install -d -m 755 "$CADDY_DIR"
  tmp=$(mktemp "$CADDY_DIR/.Caddyfile.XXXXXX")
  chmod 644 "$tmp"
  # Caddy error entries can contain OAuth callback query strings.
  printf '%s\n{\n\tlog default {\n\t\texclude http.log.error\n\t}\n}\n%s {\n\treverse_proxy 127.0.0.1:%s\n}\n' "$CADDY_MARK" "$host" "$port" >"$tmp"
  if ! caddy validate --adapter caddyfile --config "$tmp" >/dev/null 2>&1; then
    rm -f "$tmp"
    die "caddy rejected the generated config; $CADDY_DIR/Caddyfile left unchanged."
  fi
  mv -f "$tmp" "$CADDY_DIR/Caddyfile"
  systemctl enable caddy.service >/dev/null 2>&1 || die "Could not enable caddy.service."
  systemctl reload-or-restart caddy.service || die "Caddy did not start. See: journalctl -u caddy"
  echo "HTTPS: Caddy serves https://$host and proxies to 127.0.0.1:$port."
  echo "It gets and renews the certificate itself; the first request can take a few seconds."
  echo "Ports 80 and 443 must be reachable from the internet (check any cloud firewall)."
}

local_admin_exists() {
  python3 -I -c '
import pathlib, sqlite3, sys
try:
    db = sqlite3.connect(pathlib.Path(sys.argv[1]).as_uri() + "?mode=ro", uri=True)
    sys.exit(0 if db.execute("SELECT 1 FROM accounts WHERE admin = 1").fetchone() else 1)
except sqlite3.Error:
    sys.exit(1)' "$STATE/local.db"
}

report_next() {
  if [ "$mode" = app ]; then echo "Access: $org/${team:-all members}"; fi
  if [ "$mode" = local ]; then
    if [ -n "$setup_code" ]; then
      echo "Create the admin account: open ${url%/}/setup and enter this one-time code"
      echo "(valid 1 hour, works once; rerun this command for a new one):"
      echo "    $setup_code"
    else
      echo "Admin account exists; no setup code issued. Sign in at ${url%/} and open Admin to invite people."
    fi
  elif [ "$mode" = oauth ]; then
    echo "OAuth callback URL for the GitHub app: ${url%/}/oauth/callback"
  elif [ -n "$setup_code" ]; then
    echo "Connect GitHub: open ${url%/}/setup as an owner of $org and enter this one-time code"
    echo "(valid 1 hour, works once; rerun this command for a new one):"
    echo "    $setup_code"
  else
    echo "GitHub App already registered for $org. Install or reinstall it from ${url%/}/setup"
  fi
  echo "Engineers run: bash setup.sh client ${url%/}"
}

install_client() {
  url=${1-}
  [ -n "$url" ] || die "Usage: bash setup.sh client https://POOL [--codex] [--statusline] [--worker]"
  shift
  statusline="" codex="" worker=""
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --statusline) statusline=1 ;;
      --codex) codex=1 ;;
      --worker) worker=1 ;;
      *) die "Unexpected argument: $1" ;;
    esac
    shift
  done
  if [ -n "$codex" ]; then
    command -v codex >/dev/null || die "Install Codex CLI and sign in before using --codex."
  fi
  [ "$(id -u)" != 0 ] || die "Run the client install as yourself, not root."
  python3 -c 'import sys; sys.exit(sys.version_info < (3, 10))' || die "Python 3.10+ required."
  src=${SELF_DIR:-$(cd "$(dirname "$0")" && pwd)}
  share=${XDG_DATA_HOME:-$HOME/.local/share}/coffer
  bin=$HOME/.local/bin
  if [ -L "$bin/coffer" ] || { [ -e "$bin/coffer" ] && ! grep -qF "$share/reporter.py" "$bin/coffer"; }; then
    die "$bin/coffer already exists. Move it before installing Coffer."
  fi
  install -d -m 700 "$share"
  install -d -m 755 "$bin"
  install -m 644 "$src/reporter.py" "$src/allocator.py" "$src/runner.py" "$src/usage.py" "$src/codex_probe.py" "$src/scheduler.py" "$share/"
  printf '#!/bin/sh\nexec python3 -I -B "%s/reporter.py" "$@"\n' "$share" >"$bin/coffer"
  chmod 755 "$bin/coffer"
  echo "Installed $bin/coffer"
  "$bin/coffer" pair "$url"
  if [ -n "$statusline" ]; then
    COFFER_LAUNCHER="$bin/coffer" "$bin/coffer" install-statusline || true
  fi
  if [ -n "$codex" ]; then
    "$bin/coffer" install-codex ||
      die "Device paired. Fix the scheduler error above, then run $bin/coffer install-codex."
    echo "Save a Codex offer above 0% in your dashboard to start reporting."
  fi
  if [ -n "$worker" ]; then
    "$bin/coffer" install-worker ||
      die "Device paired. Fix the scheduler error above, then run $bin/coffer install-worker."
    echo "Pool worker enabled. It runs tasks while you offer capacity above your floor."
  fi
  case ":$PATH:" in *":$bin:"*) ;; *) echo "Add $bin to your PATH to run coffer directly." ;; esac
}

main() {
  case ${1-} in
    server) shift; install_server "$@" ;;
    client) shift; install_client "$@" ;;
    "" | -h | --help) usage ;;
    *) die "Unknown command: $1. Run: bash setup.sh --help" ;;
  esac
}
main "$@"
