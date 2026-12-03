#!/bin/bash
# Prepara la imagen base del sandbox. Corre UNA vez, como root, dentro de la VM
# y con red real (la imagen la armamos nosotros; aquí no entra código analizado).
set -euxo pipefail
export DEBIAN_FRONTEND=noninteractive

apt-get update
apt-get install -y --no-install-recommends \
  python3-pip python3-venv python3-dev build-essential git \
  strace nftables iproute2 ca-certificates curl

# Node LTS oficial (el nodejs de Debian 13 es el 20, sin soporte desde 2026-04 y
# demasiado viejo para muchos paquetes y servidores MCP actuales). Se verifica
# contra el SHASUMS256.txt de la misma versión.
NODE_LINE=latest-v24.x
NODE_URL=https://nodejs.org/dist/$NODE_LINE
curl -fsSL "$NODE_URL/SHASUMS256.txt" -o /tmp/node-sums.txt
NODE_TGZ=$(grep -oE 'node-v[0-9.]+-linux-x64\.tar\.gz$' /tmp/node-sums.txt | head -1)
curl -fsSL "$NODE_URL/$NODE_TGZ" -o "/tmp/$NODE_TGZ"
(cd /tmp && grep " $NODE_TGZ\$" node-sums.txt | sha256sum -c -)
tar -xzf "/tmp/$NODE_TGZ" -C /usr/local --strip-components=1 \
  --exclude=CHANGELOG.md --exclude=LICENSE --exclude=README.md
rm -f "/tmp/$NODE_TGZ" /tmp/node-sums.txt
node --version
npm --version

# Usuario sin privilegios que ejecuta el repo analizado.
id runner >/dev/null 2>&1 || useradd -m -s /bin/bash runner
gpasswd -d runner sudo 2>/dev/null || true
chmod 700 /home/sandbox

# Sumidero + reglas.
install -d -m 755 /opt/jinnexguard
install -m 644 /tmp/jg/sinkhole.py /tmp/jg/rules.nft /opt/jinnexguard/
install -m 644 /tmp/jg/jinnexguard-sinkhole.service /etc/systemd/system/
install -d -m 700 /var/log/jinnexguard
systemctl daemon-reload
systemctl enable jinnexguard-sinkhole.service

# DNS: el sumidero es el único resolvedor (resolved habla por varlink con
# nss-resolve y la regla de UDP 53 no lo vería).
systemctl disable --now systemd-resolved.service 2>/dev/null || true
sed -i -E 's/^hosts:.*/hosts: files dns/' /etc/nsswitch.conf
rm -f /etc/resolv.conf
printf 'nameserver 127.0.0.1\noptions timeout:2 attempts:1\n' > /etc/resolv.conf

# Nombre fijo y resoluble sin DNS (si no, sudo pregunta al sumidero).
hostnamectl set-hostname sandbox
grep -q ' sandbox$' /etc/hosts || echo '127.0.1.1 sandbox' >> /etc/hosts
# Nada del sistema debe hablar con la red durante un análisis.
systemctl disable --now systemd-timesyncd.service 2>/dev/null || true

# IPv6 fuera; nftables igual tira el IPv6 de runner por si acaso.
cat > /etc/sysctl.d/90-jinnexguard.conf <<'S'
net.ipv6.conf.all.disable_ipv6 = 1
net.ipv6.conf.default.disable_ipv6 = 1
S

# Arranque más rápido y sin sorpresas: cloud-init ya hizo su trabajo.
touch /etc/cloud/cloud-init.disabled
systemctl disable --now unattended-upgrades.service apt-daily.timer apt-daily-upgrade.timer 2>/dev/null || true

apt-get clean
rm -rf /var/lib/apt/lists/* /tmp/jg
fstrim -av || true
