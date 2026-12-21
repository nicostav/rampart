# 2000-01-01 00:00:00 by RouterOS 7.24.8
#
/interface ethernet
set [ find default-name=ether1 ] disable-running-check=no
set [ find default-name=ether2 ] disable-running-check=no
set [ find default-name=ether3 ] disable-running-check=no
/interface list
add name=wan
/ip ipsec profile
add dh-group=modp2048 enc-algorithm=aes-256 hash-algorithm=sha256 name=site-b
/ip ipsec peer
add address=198.51.100.2/32 exchange-mode=ike2 name=site-b profile=site-b
/ip ipsec proposal
add auth-algorithms=sha256 enc-algorithms=aes-256-cbc name=site-b pfs-group=\
    modp2048
/interface list member
add interface=ether2 list=wan
/ip address
add address=198.51.100.3/24 interface=ether2 network=198.51.100.0
add address=192.0.2.1/24 interface=ether3 network=192.0.2.0
/ip dhcp-client
/ip firewall filter
add action=accept chain=input comment="input established" connection-state=\
    established,related,untracked
add action=accept chain=input comment="input icmp" protocol=icmp
add action=accept chain=input comment="input ike" dst-port=500,4500 \
    in-interface-list=wan protocol=udp
add action=accept chain=input comment="input esp" in-interface-list=wan \
    protocol=ipsec-esp
add action=drop chain=input comment="input drop wan" in-interface-list=wan
add action=accept chain=forward comment="forward established" \
    connection-state=established,related,untracked
add action=accept chain=forward comment="forward ipsec in" ipsec-policy=\
    in,ipsec
add action=accept chain=forward comment="forward ipsec out" ipsec-policy=\
    out,ipsec
add action=drop chain=forward comment="default drop"
/ip ipsec identity
add peer=site-b
/ip ipsec policy
add dst-address=10.10.10.0/24 peer=site-b proposal=site-b src-address=\
    192.0.2.0/24 tunnel=yes
add dst-address=2001:db8:0:10::/64 peer=site-b proposal=site-b src-address=\
    2001:db8:1:10::/64 tunnel=yes
/ip route
add comment="tunnel remote" dst-address=10.10.10.0/24 gateway=ether2
/ipv6 route
add comment="tunnel remote" dst-address=2001:db8:0:10::/64 gateway=ether2
/ipv6 address
add address=2001:db8:1:10::1 interface=ether3
/ipv6 firewall filter
add action=accept chain=input comment="input established" connection-state=\
    established,related,untracked
add action=accept chain=input comment="input icmp" protocol=icmpv6
add action=accept chain=input comment="input ike" dst-port=500,4500 \
    in-interface-list=wan protocol=udp
add action=accept chain=input comment="input esp" in-interface-list=wan \
    protocol=ipsec-esp
add action=drop chain=input comment="input drop wan" in-interface-list=wan
add action=accept chain=forward comment="forward established" \
    connection-state=established,related,untracked
add action=accept chain=forward comment="forward ipsec in" ipsec-policy=\
    in,ipsec
add action=accept chain=forward comment="forward ipsec out" ipsec-policy=\
    out,ipsec
add action=drop chain=forward comment="default drop"
/system identity
set name=mt-lab-b
/system keymat-provider
add disabled=yes key-size=0 name=default qkd-cache-size=0 qkd-certificate=*0 \
    type=qkd
