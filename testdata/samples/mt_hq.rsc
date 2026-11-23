# RouterOS v7 export - HQ (synthetic test data)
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
/ip pool
add name=dhcp-lan ranges=10.10.0.100-10.10.0.200
/ip firewall address-list
add list=LAN-NETS address=10.10.0.0/24
add list=REMOTE-NETS address=10.20.0.0/16 comment="Branch site"
/ip ipsec proposal
add name=prop-a auth-algorithms=sha256 enc-algorithms=aes-256-cbc
/ip ipsec peer
add name=peer-branch address=198.51.100.20/32 exchange-mode=ike2 local-address=203.0.113.10
/ip ipsec policy
add dst-address=10.20.0.0/16 src-address=10.10.0.0/24 peer=peer-branch tunnel=yes group=branch comment="to Branch"
/ip firewall nat
add chain=srcnat out-interface-list=WAN action=masquerade comment="Internet NAT"
/ip firewall filter
add chain=forward in-interface-list=LAN out-interface-list=WAN action=accept comment="LAN to Internet" log=no
add chain=forward in-interface-list=LAN src-address-list=LAN-NETS dst-address-list=REMOTE-NETS action=accept comment="LAN to Branch via VPN" log=yes
add chain=forward in-interface-list=WAN dst-address-list=LAN-NETS action=drop comment="Block unsolicited WAN" log=yes
add chain=forward action=accept protocol=tcp dst-port=443 comment="HTTPS out"
add chain=forward action=drop comment="default drop"
