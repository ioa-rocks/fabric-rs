FROM ubuntu:24.04
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends unattended-upgrades ca-certificates systemd cpio iproute2 && rm /etc/apt/sources.list.d/ubuntu.sources /usr/sbin/policy-rc.d && rm -r /var/lib/apt/lists/* && useradd -m fabric
