# 2000-01-01 00:00:00 by RouterOS 7.24.8
#
/interface ethernet
set [ find default-name=ether1 ] disable-running-check=no
set [ find default-name=ether2 ] disable-running-check=no
set [ find default-name=ether3 ] disable-running-check=no
/interface vlan
add interface=ether3 name=dmz-v120 vlan-id=120
add interface=ether3 name=lan-v110 vlan-id=110
add interface=ether3 name=pdlan-v130 vlan-id=130
/interface list
add name=wan
add name=lan
add name=dmz
add name=guest
add name=pdlan
/ip ipsec profile
add dh-group=modp2048 enc-algorithm=aes-256 hash-algorithm=sha256 name=site-b
add dh-group=modp1024 enc-algorithm=3des name=site-c-weak
/ip ipsec peer
add address=203.0.113.20/32 name=site-c-weak profile=site-c-weak
add address=198.51.100.3/32 exchange-mode=ike2 name=site-b profile=site-b
/ip ipsec proposal
add auth-algorithms=sha256 enc-algorithms=aes-256-cbc name=site-b pfs-group=\
    modp2048
add enc-algorithms=3des name=site-c-weak pfs-group=none
/ipv6 pool
add name=pd prefix=2001:db8:100::/48 prefix-length=56
/interface list member
add interface=ether2 list=wan
add interface=lan-v110 list=lan
add interface=dmz-v120 list=dmz
add interface=pdlan-v130 list=pdlan
/ip address
add address=198.51.100.2/24 interface=ether2 network=198.51.100.0
add address=10.10.10.1/24 interface=lan-v110 network=10.10.10.0
add address=10.10.20.1/24 interface=dmz-v120 network=10.10.20.0
add address=10.10.30.1/24 interface=pdlan-v130 network=10.10.30.0
/ip dhcp-client
/ip dns
set allow-remote-requests=yes
/ip firewall address-list
add address=10.10.10.0/24 list=lan-net
add address=10.10.20.0/24 list=dmz-net
add address=10.10.20.10 list=web-srv
add address=10.10.20.11 list=dns-srv
add address=10.10.10.100-10.10.10.200 list=dhcp-range
add address=192.0.2.0/24 list=remote-net
add address=10.10.10.50 list=old-printer
add address=10.10.20.99 list=spare-host
add address=10.10.20.10 list=dup-web
add address=10.10.20.10 list=servers
add address=10.10.20.11 list=servers
add address=10.10.20.99 list=unused-grp
/ip firewall filter
add action=accept chain=input comment="input established" connection-state=\
    established,related,untracked
add action=drop chain=input comment="input invalid" connection-state=invalid
add action=accept chain=input comment="input icmp" protocol=icmp
add action=accept chain=input comment="input ike" dst-port=500,4500 \
    in-interface-list=wan protocol=udp
add action=accept chain=input comment="input esp" in-interface-list=wan \
    protocol=ipsec-esp
add action=drop chain=input comment="input drop wan" in-interface-list=wan
add action=accept chain=forward comment="forward established" \
    connection-state=established,related,untracked
add action=drop chain=forward comment="forward invalid" connection-state=\
    invalid
add action=accept chain=forward comment="forward ipsec in" ipsec-policy=\
    in,ipsec
add action=accept chain=forward comment="forward ipsec out" ipsec-policy=\
    out,ipsec
add action=accept chain=forward comment=lan-to-dmz-web dst-address-list=\
    web-srv dst-port=443 in-interface-list=lan log=yes out-interface-list=dmz \
    protocol=tcp src-address-list=lan-net
add action=accept chain=forward comment=lan-to-dns dst-address-list=dns-srv \
    dst-port=53 in-interface-list=lan log=yes out-interface-list=dmz \
    protocol=udp src-address-list=lan-net
add action=accept chain=forward comment=lan-to-dmz-all dst-address-list=\
    servers in-interface-list=lan log=yes out-interface-list=dmz \
    src-address-list=lan-net
add action=accept chain=forward comment=lan-to-dns-dup dst-address-list=\
    dns-srv dst-port=53 in-interface-list=lan log=yes out-interface-list=dmz \
    protocol=udp src-address-list=lan-net
add action=accept chain=forward comment=wan-any-any in-interface-list=wan \
    log=yes out-interface-list=lan
add action=accept chain=forward comment=wan-to-web dst-address-list=web-srv \
    dst-port=443 in-interface-list=wan log=yes out-interface-list=dmz \
    protocol=tcp
add action=accept chain=forward comment=wan-ssh-in dst-address-list=web-srv \
    dst-port=22 in-interface-list=wan log=yes out-interface-list=dmz \
    protocol=tcp
add action=accept chain=forward comment=lan-to-wan in-interface-list=lan \
    out-interface-list=wan src-address-list=lan-net
add action=accept chain=forward comment=lan-telnet-dmz dst-address-list=\
    web-srv dst-port=23 in-interface-list=lan log=yes out-interface-list=dmz \
    protocol=tcp src-address-list=lan-net
add action=accept chain=forward comment=lan-high-ports dst-address-list=\
    web-srv dst-port=20000-45000 in-interface-list=lan log=yes \
    out-interface-list=dmz protocol=tcp src-address-list=lan-net
add action=accept chain=forward comment=lan-ssh-old disabled=yes \
    dst-address-list=dns-srv dst-port=22 in-interface-list=lan log=yes \
    out-interface-list=dmz protocol=tcp src-address-list=lan-net
add action=accept chain=forward dst-address-list=dns-srv dst-port=443 \
    in-interface-list=lan log=yes out-interface-list=dmz protocol=tcp \
    src-address-list=lan-net
add action=drop chain=forward comment="default drop"
/ip firewall nat
add action=masquerade chain=srcnat comment="nat to wan" ipsec-policy=out,none \
    out-interface-list=wan
add action=dst-nat chain=dstnat comment=telnet-forward dst-port=23 \
    in-interface-list=wan protocol=tcp to-addresses=10.10.20.10 to-ports=23
add action=dst-nat chain=dstnat comment=all-ports-fwd in-interface-list=wan \
    src-address-list=remote-net to-addresses=10.10.20.11
add action=dst-nat chain=dstnat comment=https-forward dst-port=443 \
    in-interface-list=wan protocol=tcp to-addresses=10.10.20.10 to-ports=443
/ip ipsec identity
add peer=site-b
add peer=site-c-weak
/ip ipsec policy
add dst-address=192.0.2.0/24 peer=site-b proposal=site-b src-address=\
    10.10.10.0/24 tunnel=yes
add dst-address=2001:db8:1:10::/64 peer=site-b proposal=site-b src-address=\
    2001:db8:0:10::/64 tunnel=yes
add dst-address=192.0.2.0/24 peer=site-c-weak proposal=site-c-weak \
    src-address=10.10.10.0/24 tunnel=yes
/ip route
add comment="tunnel remote" dst-address=192.0.2.0/24 gateway=ether2
/ipv6 route
add comment="tunnel remote" dst-address=2001:db8:1:10::/64 gateway=ether2
/ip service
set ftp disabled=yes
set www-ssl disabled=no
set api disabled=yes
/ipv6 address
add address=2001:db8:0:ff::2 interface=ether2
add address=2001:db8:0:10::1 interface=lan-v110
add address=2001:db8:0:20::1 interface=dmz-v120
add from-pool=pd interface=pdlan-v130
/ipv6 dhcp-client
add interface=ether2 pool-name=pd request=prefix
/ipv6 firewall address-list
add address=2001:db8:100::/48 list=pd-net6
add address=2001:db8:0:10::/64 list=lan-net6
add address=2001:db8:0:20::/64 list=dmz-net6
add address=2001:db8:1:10::/64 list=remote-net6
/ipv6 firewall filter
add action=accept chain=input comment="input established" connection-state=\
    established,related,untracked
add action=drop chain=input comment="input invalid" connection-state=invalid
add action=accept chain=input comment="input icmp" protocol=icmpv6
add action=accept chain=input comment="input ike" dst-port=500,4500 \
    in-interface-list=wan protocol=udp
add action=accept chain=input comment="input esp" in-interface-list=wan \
    protocol=ipsec-esp
add action=drop chain=input comment="input drop wan" in-interface-list=wan
add action=accept chain=forward comment="forward established" \
    connection-state=established,related,untracked
add action=drop chain=forward comment="forward invalid" connection-state=\
    invalid
add action=accept chain=forward comment="forward ipsec in" ipsec-policy=\
    in,ipsec
add action=accept chain=forward comment="forward ipsec out" ipsec-policy=\
    out,ipsec
add action=accept chain=forward comment=wan-to-web6 dst-address-list=dmz-net6 \
    dst-port=443 in-interface-list=wan log=yes out-interface-list=dmz \
    protocol=tcp
add action=accept chain=forward comment=pdlan-v6-out dst-port=443 \
    in-interface-list=pdlan log=yes out-interface-list=wan protocol=tcp \
    src-address-list=pd-net6
add action=drop chain=forward comment="default drop"
/ipv6 nd
add interface=pdlan-v130
/snmp
set enabled=yes
/system identity
set name=mt-lab-a
/system keymat-provider
add disabled=yes key-size=0 name=default qkd-cache-size=0 qkd-certificate=*0 \
    type=qkd
