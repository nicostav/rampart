# RouterOS v7 export - HQ (synthetic dual-stack test data, hand-written from the CLI reference, not a device export)
/system identity
set name=MT-HQ
/interface list
add name=LAN
add name=WAN
/interface list member
add list=LAN interface=bridge-lan
add list=WAN interface=ether1-wan
/ip address
add address=10.10.0.1/24 interface=bridge-lan comment="LAN subnet"
add address=203.0.113.10/24 interface=ether1-wan comment="WAN uplink"
/ipv6 address
add address=2001:db8:10::1/64 interface=bridge-lan advertise=yes comment="LAN prefix"
add address=2001:db8:ffff::2/64 interface=ether1-wan comment="WAN uplink v6"
/ipv6 route
add dst-address=::/0 gateway=2001:db8:ffff::1
/ip pool
add name=dhcp-lan ranges=10.10.0.100-10.10.0.200
/ip firewall address-list
add list=LAN-NETS address=10.10.0.0/24
add list=REMOTE-NETS address=10.20.0.0/16 comment="Branch site"
/ipv6 firewall address-list
add list=LAN-NETS address=2001:db8:10::/64
add list=REMOTE-NETS address=2001:db8:20::/48 comment="Branch site v6"
/ip ipsec proposal
add name=prop-a auth-algorithms=sha256 enc-algorithms=aes-256-cbc
/ip ipsec peer
add name=peer-branch address=198.51.100.20/32 exchange-mode=ike2 local-address=203.0.113.10
/ip ipsec policy
add dst-address=10.20.0.0/16 src-address=10.10.0.0/24 peer=peer-branch tunnel=yes group=branch comment="to Branch"
add dst-address=2001:db8:20::/48 src-address=2001:db8:10::/64 peer=peer-branch tunnel=yes group=branch comment="to Branch v6"
/ip firewall nat
add chain=srcnat out-interface-list=WAN action=masquerade comment="Internet NAT"
/ip firewall filter
add chain=forward in-interface-list=LAN out-interface-list=WAN action=accept comment="LAN to Internet" log=no
add chain=forward in-interface-list=LAN src-address-list=LAN-NETS dst-address-list=REMOTE-NETS action=accept comment="LAN to Branch via VPN" log=yes
add chain=forward in-interface-list=WAN dst-address-list=LAN-NETS action=drop comment="Block unsolicited WAN" log=yes
add chain=forward action=accept protocol=tcp dst-port=443 comment="HTTPS out"
add chain=forward action=drop comment="default drop"
/ipv6 firewall filter
add chain=forward connection-state=established,related action=accept comment="accept established v6"
add chain=forward in-interface-list=LAN out-interface-list=WAN action=accept comment="LAN to Internet v6"
add chain=forward in-interface-list=LAN src-address-list=LAN-NETS dst-address-list=REMOTE-NETS action=accept comment="LAN to Branch via VPN v6" log=yes
add chain=forward in-interface-list=WAN dst-address-list=LAN-NETS action=drop comment="Block unsolicited WAN v6" log=yes
add chain=forward in-interface-list=WAN action=accept protocol=tcp dst-port=443 comment="HTTPS in v6"
add chain=input action=accept protocol=icmpv6 comment="ICMPv6"
add chain=forward action=drop comment="default drop v6"
