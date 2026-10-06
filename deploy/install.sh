#!/usr/bin/env bash
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if [[ "${EUID}" -ne 0 ]]; then
  exec sudo -n "$0" "$@"
fi

cd "$PROJECT_DIR"
install -d -o 1000 -g 1000 -m 0750 data/manager
install -d -o 1001 -g 1000 -m 0750 data/ca
install -d -o 1001 -g 1000 -m 0770 run

if [[ ! -f .env ]]; then
  app_secret="$(openssl rand -hex 32)"
  setup_token="vps_setup_$(openssl rand -hex 24)"
  umask 077
  printf 'VPSMANAGER_BASE_URL=https://vps-auth.olivame.xyz\nVPSMANAGER_APP_SECRET=%s\nVPSMANAGER_SETUP_TOKEN=%s\nVPSMANAGER_CERT_TTL=8h\n' "$app_secret" "$setup_token" > .env
  chown root:root .env
  chmod 0600 .env
  echo "已生成 .env 和首次初始化令牌。"
fi

if [[ ! -f data/ca/ssh_user_ca ]]; then
  ssh-keygen -t ed25519 -f data/ca/ssh_user_ca -N '' -C 'vpsmanager user CA' >/dev/null
fi
chown 1001:1001 data/ca/ssh_user_ca
chmod 0600 data/ca/ssh_user_ca
chown 1000:1000 data/ca/ssh_user_ca.pub
chmod 0644 data/ca/ssh_user_ca.pub

install -d -o root -g root -m 0755 /var/lib/vpsmanager/downloads
for client in vps-linux-amd64 vps-darwin-arm64 vps-windows-amd64.exe; do
  if [[ -f "bin/$client" ]]; then
    install -o root -g root -m 0755 "bin/$client" "/var/lib/vpsmanager/downloads/$client"
  fi
done

docker compose -f docker-compose.yml up -d --build
install -o root -g root -m 0644 deploy/caddy/vps-auth.olivame.xyz.conf /etc/caddy/conf.d/vps-auth.olivame.xyz.conf
caddy validate --config /etc/caddy/Caddyfile
systemctl reload caddy

echo
echo "VPS Manager 已启动： https://vps-auth.olivame.xyz"
echo "查看初始化令牌："
echo "  sudo awk -F= '\$1 == \"VPSMANAGER_SETUP_TOKEN\" {print \$2}' $PROJECT_DIR/.env"
