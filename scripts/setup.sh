#!/bin/bash
# Zerkalo™ in Russia on Yandex Cloud (zerkalo-russia, Ubuntu 24.04): the web service (Cumulus ID Russia
# sign-in), the zerkalo engine and a local llama.cpp model server. No Claude: the anthropic SDK is never
# installed and the service refuses to start if a Claude key is set. People's runs stay under
# /var/lib/zerkalo. Re-runnable; run again to upgrade.
# Run from the PC with scripts/deploy.sh, which uploads the package (and the model once) and pipes
# site.env + this script here.
set -euo pipefail
: "${NAME:?}" "${HOST:?}" "${SOURCE_SHA:?}" "${CID_ISSUER:?}" "${LLAMA_BUILD:?}" "${MODEL_SHA256:?}" "${MODEL_ALIAS:?}"
log() { echo "[$NAME] $*"; }
PORT=7360
LLM_PORT=8081
PKG=/tmp/$NAME-$SOURCE_SHA.tgz
DATA=/var/lib/zerkalo

sudo DEBIAN_FRONTEND=noninteractive apt-get -qq update >/dev/null
sudo DEBIAN_FRONTEND=noninteractive apt-get -qq install -y nginx certbot python3-venv libgomp1 >/dev/null

id zerkalo >/dev/null 2>&1 || sudo useradd --system --home-dir "$DATA" --shell /usr/sbin/nologin zerkalo
id llama >/dev/null 2>&1 || sudo useradd --system --home-dir /var/lib/llama --shell /usr/sbin/nologin llama
sudo install -d -o zerkalo -g zerkalo -m 0700 "$DATA"
sudo install -d -o llama -g llama -m 0750 /var/lib/llama
sudo install -d -m 0700 /var/backups/zerkalo
sudo install -d -m 0755 /opt/zerkalo/releases /opt/llama /var/www/acme

# The model: moved into place once, only if its checksum is right.
if [ "$(sudo cat /var/lib/llama/model.sha256 2>/dev/null || true)" != "$MODEL_SHA256" ]; then
  test -f "${MODEL_PART:-/nonexistent}" || { echo "[$NAME] model upload missing: run scripts/deploy.sh" >&2; exit 1; }
  [ "$(sha256sum "$MODEL_PART" | cut -d' ' -f1)" = "$MODEL_SHA256" ] || { echo "[$NAME] model checksum mismatch" >&2; rm -f "$MODEL_PART"; exit 1; }
  sudo install -o llama -g llama -m 0640 "$MODEL_PART" /var/lib/llama/model.gguf
  echo "$MODEL_SHA256" | sudo tee /var/lib/llama/model.sha256 >/dev/null
  rm -f "$MODEL_PART"
fi
log "model $MODEL_ALIAS ($(sudo du -h /var/lib/llama/model.gguf | cut -f1))"

# Release: web service, zerkalo source, its own Python environment, llama.cpp. 3 kept.
REL=/opt/zerkalo/releases/$SOURCE_SHA
if ! sudo test -x "$REL/venv/bin/python"; then
  sudo test -f "$PKG" || { echo "[$NAME] $PKG is missing: run scripts/deploy.sh from the PC" >&2; exit 1; }
  sudo rm -rf "$REL.tmp" && sudo mkdir -p "$REL.tmp"
  sudo tar -xzf "$PKG" -C "$REL.tmp" --no-same-owner
  for f in server/app.py web/index.html zerkalo-src/zerkalo/cli.py llama.tgz; do
    sudo test -f "$REL.tmp/$f" || { echo "[$NAME] package has no $f" >&2; exit 1; }
  done
  sudo python3 -m venv "$REL.tmp/venv"
  sudo "$REL.tmp/venv/bin/pip" install -q --no-index --find-links "$REL.tmp/wheels" pydantic networkx pyyaml cryptography
  if sudo "$REL.tmp/venv/bin/python" -c 'import anthropic' 2>/dev/null; then echo "[$NAME] anthropic is installed" >&2; exit 1; fi
  sudo rm -rf "$REL.tmp/wheels"
  sudo chown -R root:root "$REL.tmp" && sudo chmod -R a+rX,go-w "$REL.tmp"
  sudo mv "$REL.tmp" "$REL"
fi
if ! sudo test -x "/opt/llama/$LLAMA_BUILD/llama-server"; then
  sudo rm -rf "/opt/llama/$LLAMA_BUILD.tmp" && sudo mkdir -p "/opt/llama/$LLAMA_BUILD.tmp"
  sudo tar -xzf "$REL/llama.tgz" -C "/opt/llama/$LLAMA_BUILD.tmp" --strip-components=1 --no-same-owner
  sudo chown -R root:root "/opt/llama/$LLAMA_BUILD.tmp" && sudo mv "/opt/llama/$LLAMA_BUILD.tmp" "/opt/llama/$LLAMA_BUILD"
fi
sudo ln -sfn "$REL" /opt/zerkalo/current
sudo ln -sfn "/opt/llama/$LLAMA_BUILD" /opt/llama/current
sudo rm -f "$PKG"
# shellcheck disable=SC2012
ls -1dt /opt/zerkalo/releases/*/ | tail -n +4 | xargs -r sudo rm -rf
log "release $SOURCE_SHA, llama.cpp $LLAMA_BUILD"

sudo tee /etc/systemd/system/llama.service >/dev/null <<UNIT
[Unit]
Description=llama.cpp model server for Zerkalo (Russia, loopback only)
After=network-online.target

[Service]
User=llama
Group=llama
WorkingDirectory=/opt/llama/current
Environment=LD_LIBRARY_PATH=/opt/llama/current
ExecStart=/opt/llama/current/llama-server -m /var/lib/llama/model.gguf --alias $MODEL_ALIAS --host 127.0.0.1 --port $LLM_PORT -c ${MODEL_CTX:-8192} -t ${MODEL_THREADS:-4} -np 1 --jinja --no-webui
Restart=always
RestartSec=3
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true

[Install]
WantedBy=multi-user.target
UNIT

sudo tee /etc/zerkalo.env >/dev/null <<ENV
HOST=127.0.0.1
PORT=$PORT
ZERKALO_DATA=$DATA
CID_ISSUER=$CID_ISSUER
ZERKALO_PYTHON=/opt/zerkalo/current/venv/bin/python
PYTHONPATH=/opt/zerkalo/current/zerkalo-src
ZERKALO_OPEN_WEIGHTS_URL=http://127.0.0.1:$LLM_PORT/v1
ZERKALO_MODEL=$MODEL_ALIAS
ZERKALO_CONCURRENCY=1
ZERKALO_DAILY_RUNS=${DAILY_RUNS:-5}
INF512_MASTER_KEY_PLACEHOLDER
ENV
# inf512-v1 master key for encryption at rest: generated once, kept out of git and out of
# this script's output. An existing key is never overwritten (it would orphan sealed runs).
if ! sudo grep -q '^INF512_MASTER_KEY=' /etc/zerkalo.env; then
  sudo sed -i "s|^INF512_MASTER_KEY_PLACEHOLDER.*|INF512_MASTER_KEY=$(python3 -c 'import secrets; print(secrets.token_hex(64))')|" /etc/zerkalo.env
else
  sudo sed -i '/^INF512_MASTER_KEY_PLACEHOLDER/d' /etc/zerkalo.env
fi
sudo chown root:root /etc/zerkalo.env && sudo chmod 640 /etc/zerkalo.env && sudo setfacl -m u:zerkalo:r-- /etc/zerkalo.env 2>/dev/null || true
if sudo grep -q '^ANTHROPIC' /etc/zerkalo.env; then echo "[$NAME] no Claude keys on the Russia server" >&2; exit 1; fi

sudo tee /etc/systemd/system/zerkalo.service >/dev/null <<UNIT
[Unit]
Description=Zerkalo web service (Russia)
After=network-online.target llama.service
Wants=llama.service

[Service]
User=zerkalo
Group=zerkalo
WorkingDirectory=/opt/zerkalo/current
EnvironmentFile=/etc/zerkalo.env
ExecStart=/opt/zerkalo/current/venv/bin/python server/app.py
Restart=always
RestartSec=2
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=$DATA
PrivateTmp=true

[Install]
WantedBy=multi-user.target
UNIT

# Nightly copy of people's runs (00:20 UTC, 7 kept, root-only); the 00:00 UTC disk snapshot also has them.
sudo tee /etc/systemd/system/zerkalo-backup.service >/dev/null <<'UNIT'
[Unit]
Description=Zerkalo (Russia) data copy

[Service]
Type=oneshot
ExecStart=/bin/sh -c 'f=/var/backups/zerkalo/zerkalo-$(date -u +%%Y%%m%%d).tgz; tar -czf "$f" -C /var/lib zerkalo && chmod 600 "$f"; find /var/backups/zerkalo -name "zerkalo-*.tgz" -mtime +7 -delete'
UNIT
sudo tee /etc/systemd/system/zerkalo-backup.timer >/dev/null <<'UNIT'
[Unit]
Description=Nightly Zerkalo (Russia) data copy

[Timer]
OnCalendar=*-*-* 00:20:00 UTC
Persistent=true

[Install]
WantedBy=timers.target
UNIT
sudo systemctl daemon-reload
sudo systemctl enable --now zerkalo-backup.timer >/dev/null 2>&1
sudo systemctl enable llama zerkalo >/dev/null 2>&1
sudo systemctl restart llama
for _ in $(seq 1 120); do curl -fsS -o /dev/null "http://127.0.0.1:$LLM_PORT/health" 2>/dev/null && break; sleep 2; done
log "model server: $(curl -s "http://127.0.0.1:$LLM_PORT/health")"
sudo systemctl restart zerkalo
for _ in $(seq 1 30); do curl -fsS -o /dev/null "http://127.0.0.1:$PORT/healthz" 2>/dev/null && break; sleep 1; done
log "healthz: $(curl -s "http://127.0.0.1:$PORT/healthz")"

MYIP=${SERVER_IP:-$(curl -fsS -m 5 -H 'Metadata-Flavor: Google' \
  http://169.254.169.254/computeMetadata/v1/instance/network-interfaces/0/access-configs/0/external-ip || true)}
CERT=/etc/letsencrypt/live/$HOST/fullchain.pem
write_http() {
  if sudo test -f "$CERT"; then
    sudo tee /etc/nginx/sites-available/default >/dev/null <<NGX
server {
    listen 80 default_server;
    listen [::]:80 default_server;
    server_name _;
    server_tokens off;
    location /.well-known/acme-challenge/ { root /var/www/acme; }
    location / { return 301 https://\$host\$request_uri; }
}
NGX
  else
    # Before the certificate: no sign-in tokens or people's scenarios over plain HTTP.
    sudo tee /etc/nginx/sites-available/default >/dev/null <<NGX
server {
    listen 80 default_server;
    listen [::]:80 default_server;
    server_name _;
    server_tokens off;
    location ^~ /.well-known/acme-challenge/ { root /var/www/acme; }
    location / { return 503 "HTTPS is not set up yet\n"; }
}
NGX
  fi
}
write_http
sudo nginx -t -q && sudo systemctl reload nginx

resolves() {
  for _ in 1 2 3 4 5; do
    [ -n "$MYIP" ] && [ "$(getent ahostsv4 "$HOST" | awk '{print $1; exit}')" = "$MYIP" ] && return 0
    sleep 3
  done
  return 1
}
if ! resolves; then
  log "DNS for $HOST does not point at ${MYIP:-this server} yet; HTTPS skipped (HTTP answers 503)"
  exit 0
fi
if ! sudo test -f "$CERT"; then
  sudo certbot certonly --webroot -w /var/www/acme -d "$HOST" --non-interactive --agree-tos \
    --register-unsafely-without-email --quiet
fi
sudo tee "/etc/nginx/sites-available/$NAME" >/dev/null <<NGX
server {
    listen 443 ssl http2;
    listen [::]:443 ssl http2;
    server_name $HOST;
    server_tokens off;
    ssl_certificate     $CERT;
    ssl_certificate_key /etc/letsencrypt/live/$HOST/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    client_max_body_size 128k;
    add_header Strict-Transport-Security "max-age=31536000" always;
    location / {
        proxy_pass http://127.0.0.1:$PORT;
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Forwarded-For \$remote_addr;
        proxy_set_header X-Forwarded-Proto \$scheme;
    }
}
NGX
sudo ln -sf "/etc/nginx/sites-available/$NAME" "/etc/nginx/sites-enabled/$NAME"
write_http
sudo nginx -t -q && sudo systemctl reload nginx
printf '#!/bin/sh\nsystemctl reload nginx\n' | sudo tee /etc/letsencrypt/renewal-hooks/deploy/reload-nginx.sh >/dev/null
sudo chmod +x /etc/letsencrypt/renewal-hooks/deploy/reload-nginx.sh
log "https healthz: $(curl -s -o /dev/null -w '%{http_code}' --resolve "$HOST:443:127.0.0.1" "https://$HOST/healthz")"
