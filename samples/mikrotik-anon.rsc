# 2026-11-23 11:58:24 by RouterOS 7.25
# software id = MOCK-1234
#
# model = MOCK-LAB-1
# serial number = LAB000000001
/interface list
add comment="Zone - WAN" name=WAN
add comment="Zone - Clients" name=CLIENT
add comment="Zone - DMZ" name=DMZ
add comment="Zone - Server" name=SRV
add comment="Zone - Crypto" name=CRYPTO
add comment="Zone - Pentest" name=PENTEST
add comment="Zone - VPN" name=VPN
add comment="Zone - REVPROXY" name=REVPROXY
add comment="Zone - STORAGE" name=STORAGE
/ip neighbor discovery-settings
set discover-interface-list=none lldp-med-net-policy-vlan=1
/ipv6 settings
set accept-redirects=no accept-router-advertisements=no allow-fast-path=no \
    disable-ipv6=yes forward=no
/ip dhcp-server network
add address=10.0.10.0/24 comment=SRV dns-server=10.0.10.1 gateway=10.0.10.1 \
    netmask=24
add address=10.0.20.0/24 comment=CLIENT dns-server=10.0.20.1 gateway=\
    10.0.20.1 netmask=24
add address=10.0.30.0/24 comment=DMZ dns-server=10.0.30.1 gateway=10.0.30.1 \
    netmask=24
add address=10.0.40.0/24 comment=PENTEST dns-server=10.0.40.1 gateway=\
    10.0.40.1 netmask=24
add address=10.0.50.0/24 comment=SERVICES dns-server=10.0.50.1 gateway=\
    10.0.50.1 netmask=24
add address=10.99.50.0/24 comment=CRYPTO dns-server=10.99.50.1 gateway=\
    10.99.50.1 netmask=24
add address=192.168.88.0/24 comment=defconf dns-server=192.168.88.1 gateway=\
    192.168.88.1
/ip dns static
add address=10.0.20.252 name=server01.internal type=A
add address=10.0.20.130 name=mobile01.internal type=A
add address=10.0.20.100 name=AP-01.internal type=A
add address=10.0.50.5 name=node01.internal type=A
add address=10.0.20.99 name=laptop01.internal type=A
add address=10.0.20.98 name=mobile02.internal type=A
add address=10.0.30.51 name=nas02.internal type=A
add address=10.0.20.49 name=laptop02.internal type=A
add address=10.0.10.52 name=docs.internal type=A
add address=10.0.30.52 name=ci.internal type=A
add address=10.0.10.50 name=pki.internal type=A
add address=10.0.10.99 name=log.internal type=A
add address=10.0.40.103 name=pentest01.internal type=A
add address=10.0.20.47 name=laptop03.internal type=A
add address=10.0.20.124 name=mobile03.internal type=A
add address=10.0.10.40 name=hypervisor.internal type=A
add address=10.0.20.233 name=desktop01.internal type=A
add address=10.0.20.120 name=server02.internal type=A
add address=10.0.20.45 name=switch01.internal type=A
add address=10.0.20.44 name=router01.internal type=A
add address=10.0.20.44 name=ap02.internal type=A
add address=10.0.20.43 name=iot01.internal type=A
add address=10.0.20.148 name=printer01.internal type=A
add address=10.0.20.40 name=laptop04.internal type=A
add address=10.0.10.51 name=server03.internal type=A
add address=10.0.10.51 name=ipam.internal type=A
add address=10.0.40.102 name=desktop02.internal type=A
/ip firewall address-list
add address=10.0.30.50 comment="NAS 01" list=nas01.internal
add address=10.0.30.51 comment="NAS 02" list=nas02.internal
add address=10.0.10.53 comment="Syslog Server" list=logserver.internal
add address=10.0.20.50 comment=Solar list=solar.internal
add address=10.0.10.40 comment="Hypervisor" list=hypervisor.internal
add address=10.0.10.53 comment="Backup Server" list=backup.internal
add address=10.0.10.54 comment="DNS Server" list=dns.internal
add address=10.0.30.50 comment=nas01.internal list=List_Storage
add address=10.0.30.51 comment=nas02.internal list=List_Storage
add address=10.0.0.0/8 comment=RFC1918-A list=RFC1918
add address=172.16.0.0/12 comment=RFC1918-B list=RFC1918
add address=192.168.0.0/16 comment=RFC1918-C list=RFC1918
add address=10.0.30.50 comment="Notes Server" disabled=yes list=\
    notes.localdomain
add address=10.0.10.55 comment="Chat Server" disabled=yes list=\
    chat.localdomain
add address=10.0.10.50 comment="PKI Server" list=pki.internal
add address=10.0.10.52 comment="Document Management Server" list=docs.internal
add address=archive.example.org list=os-updates
add address=security.example.org list=os-updates
add address=registry-1.example.com list=registry
add address=auth.example.com list=registry
add address=production.example-cdn.com list=registry
add address=packages.example.com list=registry
add address=packages.ca-tools.example.com list=ca-tools
add address=packages.example-python.org list=pip
add address=files.example-python.org list=pip
add address=ipam.internal list=ipam.internal
add address=api.ipam.example.com list=ipam_internet
add address=10.0.30.52 list=ci.internal
/ip pool
add name=default-dhcp ranges=192.168.88.10-192.168.88.254
add name=Pool_Srv_10.0.10.0/24 ranges=10.0.10.10-10.0.10.254
add name=Pool_Client_10.0.20.0/24 ranges=10.0.20.10-10.0.20.254
add name=Pool_DMZ_10.0.30.0/24 ranges=10.0.30.10-10.0.30.254
add name=Pool_Pentest_10.0.40.0/24 ranges=10.0.40.10-10.0.40.254
add name=Pool_Services_10.0.50.0/24 ranges=10.0.50.10-10.0.50.254
add name=Pool_Crypto_10.99.50.0/29 ranges=10.99.50.3-10.99.50.6
add name=Pool_RevProxy_172.16.10.0/24 ranges=172.16.10.10-172.16.10.254
add name=Pool_Storage_10.0.60.0/24 ranges=10.0.60.10-10.0.60.254
/ip service webserver
set crl-plain=no graphs-plain=no index-plain=no rest-plain=no scep-plain=no \
    webfig-plain=no
/ip ssh
set host-key-type=rsa known-hosts-validation=no
/ip reverse-proxy
add certificate=ci-cert comment="CI Server" ip-address=10.0.30.52 port=8888 \
    sni=ci.example.com
add certificate="nas02-cert" comment="NAS Cloud Old" ip-address=10.0.30.51 \
    port=10029 sni=nas02.ddns.example.com
add certificate="nas-cloud-cert" comment="NAS Cloud" ip-address=10.0.30.51 \
    port=10029 sni=cloud.nas02.example.com
/ip service
set ftp disabled=yes
set telnet disabled=yes
set ssh port=222
set www-ssl certificate="Router Internal CA Prod" disabled=no port=444
set winbox disabled=yes
set api disabled=yes
set api-ssl disabled=yes
/ipv6 firewall address-list
add address=::/128 comment="defconf: unspecified address" list=bad_ipv6
add address=::1/128 comment="defconf: lo" list=bad_ipv6
add address=fec0::/10 comment="defconf: site-local" list=bad_ipv6
add address=::ffff:0.0.0.0/96 comment="defconf: ipv4-mapped" list=bad_ipv6
add address=::/96 comment="defconf: ipv4 compat" list=bad_ipv6
add address=100::/64 comment="defconf: discard only " list=bad_ipv6
add address=2001:db8::/32 comment="defconf: documentation" list=bad_ipv6
add address=2001:10::/28 comment="defconf: ORCHID" list=bad_ipv6
add address=3ffe::/16 comment="defconf: 6bone" list=bad_ipv6
/interface bridge
add admin-mac=02:00:00:00:00:0F auto-mac=no comment=defconf name=bridge
add comment="Bridge for vlans" name=bridge1 vlan-filtering=yes
/interface ethernet
set [ find default-name=ether3 ] comment=ether3 l2mtu=1514 name=\
    "Node01 eth3"
set [ find default-name=ether6 ] comment=ether6 l2mtu=1514 name=\
    "Solar eth6"
set [ find default-name=ether2 ] comment=ether2 l2mtu=1514 name=\
    "Server eth2"
set [ find default-name=ether5 ] comment=ether5 l2mtu=1514 name=\
    "Switch-Room eth5" poe-out=off
set [ find default-name=ether1 ] comment=ether1 l2mtu=1514 name=\
    "NAS01 eth1"
set [ find default-name=sfp-sfpplus1 ] comment=sfp-sfpplus1 l2mtu=1514 name=\
    WAN-SFP
set [ find default-name=ether4 ] comment=ether4 l2mtu=1514 name=\
    "Wifi AP eth4"
set [ find default-name=ether7 ] comment=ether7 l2mtu=1514 name=eth7
set [ find default-name=ether8 ] comment=ether8 l2mtu=1514 name=eth8
/interface wireguard
add comment="Wireguard for Clients" listen-port=51820 mtu=1420 name=\
    wireguard-client
/interface vlan
add comment=Srv_10.0.10.0/24 interface=bridge1 name=vlan10 vlan-id=10
add comment=Client_10.0.20.0/24 interface=bridge1 name=vlan20 vlan-id=20
add comment=DMZ_10.0.30.0/24 interface=bridge1 name=vlan30 vlan-id=30
add comment=Pentest_10.0.40.0/24 interface=bridge1 name=vlan40 vlan-id=40
add comment=Services_10.0.50.0/24 interface=bridge1 name=vlan50 vlan-id=50
add comment=Storage_10.0.60.0/24 interface=bridge1 name=vlan60 vlan-id=60
add comment=Crypto_10.99.50.0/29 interface=bridge1 name=vlan99 vlan-id=99
/disk settings
set auto-media-interface=bridge auto-media-sharing=yes auto-smb-sharing=yes
/ip smb
set enabled=no
/interface list member
add interface=WAN-SFP list=WAN
add interface=vlan20 list=CLIENT
add interface=vlan10 list=SRV
add interface=vlan30 list=DMZ
add interface=vlan99 list=CRYPTO
add interface=vlan40 list=PENTEST
add interface=wireguard-client list=VPN
add interface=vlan60 list=STORAGE
/interface wireguard peers
add allowed-address=10.0.200.5/32 client-address=10.0.200.5/32 client-dns=\
    10.0.200.1 client-endpoint=vpn.example.com !client-listen-port \
    endpoint-address=10.0.200.1 endpoint-port=51820 interface=\
    wireguard-client name=mobile01 public-key=\
    "TW9ja1dnUHViS2V5MDAwMU1vY2tXZ1B1YktleTAwMDE="
add allowed-address=10.0.200.4/32 client-address=10.0.200.4/32 client-dns=\
    10.0.200.1 client-endpoint=vpn.example.com !client-listen-port \
    endpoint-address=10.0.200.1 endpoint-port=51820 interface=\
    wireguard-client name=server01 public-key=\
    "TW9ja1dnUHViS2V5MDAwMk1vY2tXZ1B1YktleTAwMDI="
/ip address
add address=192.168.88.1/24 comment=defconf interface=bridge network=\
    192.168.88.0
add address=10.0.10.1/24 comment="Srv - Gateway" interface=vlan10 network=\
    10.0.10.0
add address=10.0.20.1/24 comment="Client - Gateway" interface=vlan20 network=\
    10.0.20.0
add address=10.0.30.1/24 comment="DMZ - Gateway" interface=vlan30 network=\
    10.0.30.0
add address=10.0.40.1/24 comment="Pentest - Gateway" interface=vlan40 \
    network=10.0.40.0
add address=10.0.50.1/24 comment="Services - Gateway" interface=vlan50 \
    network=10.0.50.0
add address=10.99.50.1/29 comment="Crypto - Gateway" interface=vlan99 \
    network=10.99.50.0
add address=10.0.200.1/24 comment="Wireguard Network" interface=\
    wireguard-client network=10.0.200.0
add address=10.0.60.1/24 comment="Storage - Gateway" interface=vlan60 \
    network=10.0.60.0
/ip dhcp-client
add comment=WAN default-route-tables=main interface=WAN-SFP name=\
    "WAN Interface sfpplus1"
/ip dhcp-server
add address-pool=default-dhcp interface=bridge name=defconf
add address-pool=Pool_Srv_10.0.10.0/24 bootp-support=none interface=vlan10 \
    lease-script=dns-dhcp lease-time=1d name=DHCP_Srv_10.0.10.0/24
add address-pool=Pool_Client_10.0.20.0/24 interface=vlan20 lease-script=\
    dns-dhcp lease-time=1d name=DHCP_Client_10.0.20.0/24
add address-pool=Pool_Crypto_10.99.50.0/29 interface=vlan99 lease-script=\
    dns-dhcp lease-time=1d name=DHCP_Crypto_10.99.50.0/29
add address-pool=Pool_DMZ_10.0.30.0/24 interface=vlan30 lease-script=dns-dhcp \
    lease-time=1d name=DHCP_DMZ_10.0.30.0/24
add address-pool=Pool_Pentest_10.0.40.0/24 interface=vlan40 lease-script=\
    dns-dhcp lease-time=1d name=DHCP_Pentest_10.0.40.0/24
add address-pool=Pool_Services_10.0.50.0/24 interface=vlan50 lease-script=\
    dns-dhcp lease-time=1d name=DHCP_Services_10.0.50.0/24
add address-pool=Pool_Storage_10.0.60.0/24 interface=vlan60 name=\
    DHCP_Storage_10.0.60.0/24
/ip dhcp-server lease
add address=10.0.20.50 comment=Solar mac-address=02:00:00:00:00:01 server=\
    DHCP_Client_10.0.20.0/24
add address=10.0.30.51 comment=nas02 mac-address=02:00:00:00:00:02 server=\
    DHCP_DMZ_10.0.30.0/24
add address=10.0.30.50 comment=nas01 mac-address=02:00:00:00:00:03 server=\
    DHCP_DMZ_10.0.30.0/24
add address=10.0.50.5 comment=node01 mac-address=02:00:00:00:00:04 server=\
    DHCP_Crypto_10.99.50.0/29
add address=10.0.10.50 comment="PKI CA" mac-address=02:00:00:00:00:05 server=\
    DHCP_Srv_10.0.10.0/24
add address=10.0.30.52 comment="CI Server" mac-address=02:00:00:00:00:06 \
    server=DHCP_DMZ_10.0.30.0/24
add address=10.0.10.52 client-id=\
    ff:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00 comment=\
    "Document Server" mac-address=02:00:00:00:00:07 server=\
    DHCP_Srv_10.0.10.0/24
add address=10.0.20.45 client-id=1:02:00:00:00:00:08 mac-address=\
    02:00:00:00:00:08 server=DHCP_Client_10.0.20.0/24
add address=10.0.20.44 client-id=1:02:00:00:00:00:09 mac-address=\
    02:00:00:00:00:09 server=DHCP_Client_10.0.20.0/24
add address=10.0.10.51 comment=ipam mac-address=02:00:00:00:00:0A server=\
    DHCP_Srv_10.0.10.0/24
/ip dns
set allow-remote-requests=yes
/ip firewall filter
add action=accept chain=input comment=\
    "defconf: accept established,related,untracked" connection-state=\
    established,related,untracked
add action=accept chain=input comment=\
    "defconf: accept to local loopback (for CAPsMAN)" dst-address=127.0.0.1
add action=accept chain=forward comment="ACCEPT Return Traffic" \
    connection-state=established,related
add action=drop chain=forward comment="DROP Invalid Traffic" \
    connection-state=invalid
add action=accept chain=input comment="WAN - Allow Reverse Proxy Port" \
    dst-port=80,443 in-interface-list=WAN log-prefix=WAN-INGRESS protocol=tcp
add action=accept chain=input comment="WAN - Allow Wireguard Connection" \
    dst-port=51820 in-interface-list=WAN log-prefix=WAN-INGRESS protocol=udp
add action=drop chain=input comment="WAN - Drop Rest" in-interface-list=WAN \
    log-prefix=WAN-INGRESS-DROP
add action=accept chain=input comment="FW - accept ICMP" in-interface-list=\
    !WAN protocol=icmp
add action=accept chain=input comment="FW - DHCP and Services" dst-port=\
    53,67,68,123 in-interface-list=!WAN protocol=udp
add action=accept chain=input comment="FW - Allow Management from VPN" \
    dst-port=222,444 in-interface-list=VPN protocol=tcp
add action=drop chain=input comment="FW - Drop All Not Client" \
    in-interface-list=!CLIENT
add action=accept chain=forward comment="MIXED - ICMP Everywhere" \
    in-interface-list=!WAN log-prefix=ICMP protocol=icmp
add action=accept chain=forward comment="SRV - Backup to Storage" \
    dst-address-list=nas01.internal dst-port=2049 in-interface-list=SRV \
    out-interface-list=DMZ protocol=tcp src-address-list=backup.internal
add action=accept chain=forward comment="SRV - OS Updates" \
    dst-address-list=os-updates in-interface-list=SRV out-interface-list=\
    WAN protocol=tcp
add action=accept chain=forward comment="SRV - Registry Required" \
    dst-address-list=registry in-interface-list=SRV out-interface-list=WAN \
    protocol=tcp
add action=accept chain=forward comment="SRV - CA Tools Required" \
    dst-address-list=ca-tools in-interface-list=SRV out-interface-list=WAN
add action=accept chain=forward comment="SRV - Python Pip" dst-address-list=\
    pip in-interface-list=SRV out-interface-list=WAN
add action=accept chain=forward comment="SRV - IPAM to Internet" \
    dst-address-list=ipam_internet in-interface-list=SRV \
    out-interface-list=WAN src-address-list=ipam.internal
add action=drop chain=forward comment="SRV - Drop Rest" in-interface-list=SRV \
    log=yes
add action=accept chain=forward comment="DMZ - Storage to Syslog" \
    dst-address-list=logserver.internal dst-port=5140 in-interface-list=DMZ \
    out-interface-list=SRV protocol=udp src-address-list=List_Storage
add action=accept chain=forward comment="DMZ - To DNS" dst-port=67 \
    in-interface-list=DMZ protocol=udp
add action=accept chain=forward comment="DMZ - Storage to Internet" \
    in-interface-list=DMZ out-interface-list=WAN protocol=tcp \
    src-address-list=List_Storage
add action=accept chain=forward comment="DMZ - CI to Internet" \
    in-interface-list=DMZ out-interface-list=WAN protocol=tcp \
    src-address-list=ci.internal
add action=drop chain=forward comment="DMZ - Drop Rest" in-interface-list=DMZ \
    log=yes
add action=accept chain=forward comment="CLIENT - Allow to Storage" dst-port=\
    5011,6002,6690,8001 in-interface-list=CLIENT log=yes log-prefix=NAS \
    out-interface-list=DMZ protocol=tcp
add action=accept chain=forward comment="CLIENT - SSH to Server" dst-port=22 \
    in-interface-list=CLIENT out-interface-list=SRV protocol=tcp
add action=accept chain=forward comment="CLIENT - SSH to DMZ" dst-port=22 \
    in-interface-list=CLIENT out-interface-list=DMZ protocol=tcp
add action=accept chain=forward comment="CLIENT - Hypervisor Access" \
    dst-address-list=hypervisor.internal dst-port=8006,8007 \
    in-interface-list=CLIENT out-interface-list=SRV protocol=tcp
add action=accept chain=forward comment="CLIENT - SSH to Crypto" dst-port=22 \
    in-interface-list=CLIENT out-interface-list=CRYPTO protocol=tcp
add action=accept chain=forward comment="CLIENT - PKI Access" \
    dst-address-list=pki.internal dst-port=80,443,9000 in-interface-list=\
    CLIENT out-interface-list=SRV protocol=tcp
add action=accept chain=forward comment="CLIENT - Document Server Access" \
    dst-address-list=docs.internal dst-port=443 in-interface-list=CLIENT \
    out-interface-list=SRV protocol=tcp
add action=accept chain=forward comment="CLIENT - IPAM Access" \
    dst-address-list=ipam.internal in-interface-list=CLIENT \
    out-interface-list=SRV protocol=tcp
add action=accept chain=forward comment="CLIENT - Storage MGMT Access" \
    dst-address-list=List_Storage dst-port=5011,6002 in-interface-list=CLIENT \
    out-interface-list=DMZ protocol=tcp
add action=accept chain=input comment="CLIENT - FW MGMT Access" \
    in-interface-list=CLIENT
add action=accept chain=forward comment="CLIENT - Internet Access" \
    in-interface-list=CLIENT out-interface-list=WAN
add action=drop chain=forward comment="CLIENT - Drop Rest" in-interface-list=\
    CLIENT
add action=accept chain=forward comment="PENTEST - Internet Access" \
    in-interface-list=PENTEST out-interface-list=WAN
add action=drop chain=forward comment="PENTEST - Drop Rest" \
    in-interface-list=PENTEST log=yes
add action=accept chain=forward comment="STORAGE - Internet Access" \
    in-interface-list=STORAGE out-interface-list=WAN
add action=drop chain=forward comment="STORAGE - Drop Rest" \
    in-interface-list=STORAGE log=yes
add action=accept chain=forward comment="VPN - SSH to SRV" dst-port=22 \
    in-interface-list=VPN out-interface-list=SRV protocol=tcp
add action=accept chain=forward comment="VPN - To SRV" in-interface-list=VPN \
    out-interface-list=SRV
add action=accept chain=forward comment="VPN - To DMZ" in-interface-list=VPN \
    out-interface-list=DMZ
add action=accept chain=forward comment="VPN - VPN to Internet" \
    in-interface-list=VPN out-interface-list=WAN protocol=tcp
add action=drop chain=forward comment="VPN - Drop Rest" in-interface-list=VPN
add action=accept chain=forward comment=\
    "defconf: accept established,related, untracked" connection-state=\
    established,related,untracked
add action=drop chain=input comment="defconf: drop invalid" connection-state=\
    invalid log=yes
add action=drop chain=forward comment="defconf: drop invalid" \
    connection-state=invalid
/ip firewall nat
add action=masquerade chain=srcnat comment=masquerade ipsec-policy=out,none \
    out-interface=WAN-SFP
add action=masquerade chain=srcnat comment="Reverse Proxy to SRV" disabled=yes \
    dst-address-list=10.0.10.0/24 src-address-list=reverseproxy.localdomain
add action=masquerade chain=srcnat comment="Reverse Proxy to DMZ" disabled=yes \
    dst-address-list=10.0.30.0/24 src-address-list=reverseproxy.localdomain
/ip firewall raw
add action=drop chain=prerouting comment=\
    "CVE-2026-98432: drop IPv4 TCP with IP options" disabled=yes \
    ipv4-options=any log=yes log-prefix=CVE-2026-98432
/ip upnp
set show-dummy-rule=no
/ipv6 firewall filter
add action=accept chain=input comment=\
    "defconf: accept established,related,untracked" connection-state=\
    established,related,untracked
add action=drop chain=input comment="defconf: drop invalid" connection-state=\
    invalid
add action=accept chain=input comment="defconf: accept ICMPv6" protocol=\
    icmpv6
add action=accept chain=input comment="defconf: accept UDP traceroute" \
    dst-port=33434-33534 protocol=udp
add action=accept chain=input comment=\
    "defconf: accept DHCPv6-Client prefix delegation." dst-port=546 protocol=\
    udp src-address=fe80::/10
add action=accept chain=input comment="defconf: accept IKE" dst-port=500,4500 \
    protocol=udp
add action=accept chain=input comment="defconf: accept ipsec AH" protocol=\
    ipsec-ah
add action=accept chain=input comment="defconf: accept ipsec ESP" protocol=\
    ipsec-esp
add action=accept chain=input comment=\
    "defconf: accept all that matches ipsec policy" ipsec-policy=in,ipsec
add action=drop chain=input comment=\
    "defconf: drop everything else not coming from LAN" in-interface-list=\
    !CLIENT
add action=fasttrack-connection chain=forward comment="defconf: fasttrack6" \
    connection-state=established,related
add action=accept chain=forward comment=\
    "defconf: accept established,related,untracked" connection-state=\
    established,related,untracked
add action=drop chain=forward comment="defconf: drop invalid" \
    connection-state=invalid
add action=drop chain=forward comment=\
    "defconf: drop packets with bad src ipv6" src-address-list=bad_ipv6
add action=drop chain=forward comment=\
    "defconf: drop packets with bad dst ipv6" dst-address-list=bad_ipv6
add action=drop chain=forward comment="defconf: rfc4890 drop hop-limit=1" \
    hop-limit=equal:1 protocol=icmpv6
add action=accept chain=forward comment="defconf: accept ICMPv6" protocol=\
    icmpv6
add action=accept chain=forward comment="defconf: accept HIP" protocol=139
add action=accept chain=forward comment="defconf: accept IKE" dst-port=\
    500,4500 protocol=udp
add action=accept chain=forward comment="defconf: accept ipsec AH" protocol=\
    ipsec-ah
add action=accept chain=forward comment="defconf: accept ipsec ESP" protocol=\
    ipsec-esp
add action=accept chain=forward comment=\
    "defconf: accept all that matches ipsec policy" ipsec-policy=in,ipsec
add action=drop chain=forward comment=\
    "defconf: drop everything else not coming from LAN" in-interface-list=\
    !CLIENT
/system clock
set time-zone-name=UTC
/system identity
set name=router
/system ntp client
set enabled=yes
/system ntp server
set enabled=yes
/system ntp client servers
add address=pool.ntp.org
/system script
add dont-require-permissions=no name=dns-dhcp owner=admin policy=\
    ftp,reboot,read,write,policy,test,password,sniff,sensitive,romon source=":\
    local domain;\
    \n:local hostname;\
    \n:local recordExists;\
    \n\
    \n:set domain \"internal\";\
    \n:set hostname \"\$\"lease-hostname\".\$domain\";\
    \n:set recordExists [:len [/ip dns static find name=\$hostname]];\
    \n\
    \n:log info \"fqdn: \$hostname\"\
    \n:log info \"ip: \$leaseActIP\";\
    \n:log info \"registering: \$leaseBound\";\
    \n:log info \"matching records: \$recordExists\";\
    \n\
    \n:if (1 = \$leaseBound && 0 = \$recordExists) do={\
    \n    /ip dns static add name=\$hostname address=\$leaseActIP;\
    \n}\
    \n\
    \n:if (1 = \$leaseBound && 0 = \$recordExists) do={\
    \n    /ip dns static set [find name=\$hostname] address=\$leaseActIP;\
    \n}"
/system logging
add topics=rproxy
add topics=rproxy,debug
/tool bandwidth-server
set enabled=no
/tool mac-server
set allowed-interface-list=none
/tool mac-server mac-winbox
set allowed-interface-list=none
/tool mac-server ping
set enabled=no
/tool sniffer
set file-limit=5000KiB file-name=rproxy.pcap filter-ip-address=10.0.30.51/32
/interface bridge port
add bridge=bridge1 frame-types=admit-only-untagged-and-priority-tagged \
    interface="NAS01 eth1" pvid=30
add bridge=bridge1 frame-types=admit-only-vlan-tagged interface=\
    "Server eth2" pvid=10
add bridge=bridge1 frame-types=admit-only-untagged-and-priority-tagged \
    interface="Node01 eth3" pvid=99
add bridge=bridge1 frame-types=admit-only-untagged-and-priority-tagged \
    interface="Wifi AP eth4" pvid=20
add bridge=bridge1 interface="Switch-Room eth5" pvid=20
add bridge=bridge1 frame-types=admit-only-untagged-and-priority-tagged \
    interface="Solar eth6" pvid=20
add bridge=bridge1 frame-types=admit-only-untagged-and-priority-tagged \
    interface=eth7 pvid=20
add bridge=bridge1 frame-types=admit-only-untagged-and-priority-tagged \
    interface=eth8 pvid=20
/interface bridge vlan
add bridge=bridge1 comment="trunk sw01" tagged="bridge1,Switch-Room eth5" \
    vlan-ids=20
add bridge=bridge1 comment="trunk sw01" tagged="bridge1,Switch-Room eth5" \
    vlan-ids=40
add bridge=bridge1 comment="trunk server" tagged="Server eth2,bridge1" \
    vlan-ids=10
add bridge=bridge1 comment="trunk server" disabled=yes tagged="Server eth2" \
    vlan-ids=1600
add bridge=bridge1 comment="trunk server" tagged="Server eth2,bridge1" \
    vlan-ids=30