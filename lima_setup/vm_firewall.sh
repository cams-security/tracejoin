#!/bin/sh
# TraceJoin VM firewall. Run inside the Lima VM as root:
#
#   tracejoin-firewall apply     add the rules now (gone after a reboot)
#   tracejoin-firewall remove    take them out
#   tracejoin-firewall status    show them
#   tracejoin-firewall enable    install a systemd unit that applies them at boot
#   tracejoin-firewall disable   remove that unit and the rules
#
# What it does:
#   1. The VM can't reach your Mac or your home network. Lima's user-mode
#      network maps 192.168.5.2 to the Mac itself, including services that
#      listen only on the Mac's localhost. The VM keeps DNS and DHCP from
#      that address, and replies to connections the Mac opened (limactl
#      shell, the Docker socket), so nothing on the Mac side breaks. Internet
#      access stays, for apt and image builds.
#   2. No container reaches your Mac or your home network either, image builds
#      included. The one exception is DNS from the default bridge to the
#      Mac's resolver, which image builds need.
#   3. No container can reach services on the VM itself, such as its sshd.
#      Containers on compose networks (bridges named br-*) also get no
#      internet at all. Settings that need several
#      networked containers, like ControlArena's BashArena, use these.
#      Containers on the same network still talk to each other: that traffic
#      is bridged and never reaches iptables (br_netfilter isn't loaded), and
#      if it ever did, "! -o br-+" lets it through. Sandboxes with
#      network_mode: none (CodeIPI, Gate 1) have no network to block. Image
#      builds use the default bridge (docker0), so they keep the internet.
#
# Install it from the Mac (the VM mounts nothing from the Mac, so pipe it in):
#   limactl shell falco-quickstart sudo sh -c \
#     'cat > /usr/local/sbin/tracejoin-firewall && chmod 755 /usr/local/sbin/tracejoin-firewall' \
#     < lima_setup/vm_firewall.sh
#   limactl shell falco-quickstart sudo tracejoin-firewall apply
#
# Rules live in their own chains (TRACEJOIN-*), so remove takes out exactly
# what apply added. REJECT, not DROP, so a blocked connection fails at once
# instead of hanging until it times out.

set -eu

UPLINK=eth0
MAC=192.168.5.2
# Private, link-local and carrier-grade NAT ranges (home networks, VPNs such
# as Tailscale), plus TEST-NET-1, where BashArena's patched compose file
# points DNS so outside names don't resolve.
BLOCKED4="10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16 100.64.0.0/10 192.0.2.0/24"
BLOCKED6="fc00::/7 fe80::/10"
UNIT=/etc/systemd/system/tracejoin-firewall.service

remove_rules() {
    for t in iptables ip6tables; do
        while $t -D OUTPUT -o "$UPLINK" -j TRACEJOIN-OUT 2>/dev/null; do :; done
        while $t -D INPUT -j TRACEJOIN-IN 2>/dev/null; do :; done
        while $t -D DOCKER-USER -j TRACEJOIN-DOCKER 2>/dev/null; do :; done
        for chain in TRACEJOIN-OUT TRACEJOIN-IN TRACEJOIN-DOCKER; do
            $t -F "$chain" 2>/dev/null || true
            $t -X "$chain" 2>/dev/null || true
        done
    done
}

apply_rules() {
    remove_rules

    # 1. The VM's own traffic out of the uplink.
    iptables -N TRACEJOIN-OUT
    iptables -A TRACEJOIN-OUT -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
    iptables -A TRACEJOIN-OUT -d "$MAC" -p udp -m multiport --dports 53,67 -j RETURN
    iptables -A TRACEJOIN-OUT -d "$MAC" -p tcp --dport 53 -j RETURN
    for net in $BLOCKED4; do iptables -A TRACEJOIN-OUT -d "$net" -j REJECT; done
    iptables -I OUTPUT -o "$UPLINK" -j TRACEJOIN-OUT

    ip6tables -N TRACEJOIN-OUT
    ip6tables -A TRACEJOIN-OUT -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
    ip6tables -A TRACEJOIN-OUT -p ipv6-icmp -j RETURN  # neighbour discovery
    for net in $BLOCKED6; do ip6tables -A TRACEJOIN-OUT -d "$net" -j REJECT; done
    ip6tables -I OUTPUT -o "$UPLINK" -j TRACEJOIN-OUT

    # 2 and 3. Traffic Docker routes for containers.
    for t in iptables ip6tables; do
        $t -S DOCKER-USER >/dev/null 2>&1 || continue  # Docker manages this chain
        $t -N TRACEJOIN-DOCKER
        if [ "$t" = iptables ]; then
            blocked=$BLOCKED4
            # Containers on the default bridge, such as image builds, use the
            # same resolver as the VM. Only DNS to it gets through.
            $t -A TRACEJOIN-DOCKER -i docker0 -d "$MAC" -p udp --dport 53 -j RETURN
            $t -A TRACEJOIN-DOCKER -i docker0 -d "$MAC" -p tcp --dport 53 -j RETURN
        else
            blocked=$BLOCKED6
        fi
        for net in $blocked; do $t -A TRACEJOIN-DOCKER -o "$UPLINK" -d "$net" -j REJECT; done
        $t -A TRACEJOIN-DOCKER -i br-+ ! -o br-+ -j REJECT
        $t -A TRACEJOIN-DOCKER -j RETURN
        $t -I DOCKER-USER -j TRACEJOIN-DOCKER
    done

    # 3. Containers to services on the VM itself (its sshd, for one). Image
    #    builds on the default bridge have no reason to reach them either.
    for t in iptables ip6tables; do
        $t -N TRACEJOIN-IN
        $t -A TRACEJOIN-IN -i br-+ -j REJECT
        $t -A TRACEJOIN-IN -i docker0 -j REJECT
        $t -A TRACEJOIN-IN -j RETURN
        $t -I INPUT -j TRACEJOIN-IN
    done
}

show_rules() {
    for t in iptables ip6tables; do
        echo "== $t"
        for chain in TRACEJOIN-OUT TRACEJOIN-DOCKER TRACEJOIN-IN; do
            $t -S "$chain" 2>/dev/null || echo "($chain not present)"
        done
    done
    if systemctl is-enabled --quiet tracejoin-firewall 2>/dev/null; then
        echo "== applied at boot (tracejoin-firewall.service enabled)"
    else
        echo "== not applied at boot"
    fi
}

enable_unit() {
    cat > "$UNIT" <<EOF
[Unit]
Description=TraceJoin VM firewall (keeps the Mac, the home network and the internet out of the sandboxes' reach)
After=docker.service network-online.target
Wants=docker.service
# Reapply whenever Docker restarts.
PartOf=docker.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/sbin/tracejoin-firewall apply
ExecStop=/usr/local/sbin/tracejoin-firewall remove

[Install]
WantedBy=multi-user.target docker.service
EOF
    systemctl daemon-reload
    systemctl enable --now tracejoin-firewall
}

disable_unit() {
    systemctl disable --now tracejoin-firewall 2>/dev/null || true
    rm -f "$UNIT"
    systemctl daemon-reload
    remove_rules
}

case "${1:-}" in
    apply) apply_rules ;;
    remove) remove_rules ;;
    status) show_rules ;;
    enable) enable_unit ;;
    disable) disable_unit ;;
    *) echo "usage: $0 apply|remove|status|enable|disable" >&2; exit 2 ;;
esac
