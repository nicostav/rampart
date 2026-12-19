# RouterOS v7 export - Branch (synthetic dual-stack test data, hand-written from the CLI reference, not a device export)
/system identity
set name=MT-Branch
/interface list
add name=LAN
add name=WAN
/interface list member
add list=LAN interface=bridge-lan
add list=WAN interface=ether2-wan
/ip address
add address=10.20.0.1/16 interface=bridge-lan comment="LAN subnet"
add address=198.51.100.20/24 interface=ether2-wan comment="WAN uplink"
/ipv6 address
add address=2001:db8:20:1::1/64 interface=bridge-lan comment="LAN prefix"
add address=2001:db8:ffff::3/64 interface=ether2-wan comment="WAN uplink v6"
/ipv6 route
add dst-address=::/0 gateway=2001:db8:ffff::1
/ip firewall address-list
add list=LAN-NETS address=10.20.0.0/16
add list=REMOTE-NETS address=10.10.0.0/24 comment="HQ site"
/ipv6 firewall address-list
add list=LAN-NETS address=2001:db8:20::/48
add list=REMOTE-NETS address=2001:db8:10::/64 comment="HQ site v6"
/ip ipsec peer
add name=peer-hq address=203.0.113.10/32 exchange-mode=ike2 local-address=198.51.100.20
/ip ipsec policy
add dst-address=10.10.0.0/24 src-address=10.20.0.0/16 peer=peer-hq tunnel=yes group=hq comment="to HQ"
add dst-address=2001:db8:10::/64 src-address=2001:db8:20::/48 peer=peer-hq tunnel=yes group=hq comment="to HQ v6"
/ip firewall nat
add chain=srcnat out-interface-list=WAN action=masquerade comment="Internet NAT"
/ip firewall filter
add chain=forward in-interface-list=LAN out-interface-list=WAN action=accept comment="LAN to Internet"
add chain=forward in-interface-list=LAN src-address-list=LAN-NETS dst-address-list=REMOTE-NETS action=accept comment="LAN to HQ via VPN" log=yes
add chain=forward action=drop comment="default drop"
/ipv6 firewall filter
add chain=forward in-interface-list=LAN out-interface-list=WAN action=accept comment="LAN to Internet v6"
add chain=forward in-interface-list=LAN src-address-list=LAN-NETS dst-address-list=REMOTE-NETS action=accept comment="LAN to HQ via VPN v6" log=yes
add chain=forward action=drop comment="default drop v6"
