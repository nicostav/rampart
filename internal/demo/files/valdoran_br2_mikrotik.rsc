# 2026-11-28 09:14:02 by RouterOS 7.16.1
# software id = 7QXK-2B9M
#
# model = RB5009UG+S+
# Valdoran Freight AG - Branch 2
# serial number = HGA09XXXXXX
/interface bridge
add admin-mac=48:A9:8A:00:00:01 auto-mac=no comment=defconf name=br-lan vlan-filtering=yes
/interface vlan
add interface=br-lan name=vl99-mgmt vlan-id=99
add interface=br-lan name=vl5-servers vlan-id=5
add interface=br-lan name=vl10-users vlan-id=10
add interface=br-lan name=vl20-pos vlan-id=20
add interface=br-lan name=vl30-voip vlan-id=30
add interface=br-lan name=vl40-printers vlan-id=40
add interface=br-lan name=vl50-cctv vlan-id=50
add interface=br-lan name=vl130-guest vlan-id=130
/interface list
add comment=defconf name=WAN
add comment=defconf name=LAN
add name=Z_MGMT
add name=Z_SERVERS
add name=Z_USERS
add name=Z_POS
add name=Z_VOIP
add name=Z_PRINTERS
add name=Z_CCTV
add name=Z_GUEST
add include=Z_USERS,Z_MGMT name=Z_TRUSTED comment="trusted = users + mgmt"
/ip ipsec profile
set [ find default=yes ] dpd-interval=2m dpd-maximum-failures=5
add dh-group=modp2048 enc-algorithm=aes-256 hash-algorithm=sha256 lifetime=8h name=prof-hq
add dh-group=modp1024 enc-algorithm=3des hash-algorithm=sha1 lifetime=1d name=prof-br1-legacy
/ip ipsec peer
add address=203.0.113.10/32 exchange-mode=ike2 name=peer-hq profile=prof-hq
add address=198.51.100.20/32 exchange-mode=main name=peer-br1 profile=prof-br1-legacy
/ip ipsec proposal
set [ find default=yes ] enc-algorithms=aes-256-cbc,aes-128-cbc,3des
add auth-algorithms=sha256 enc-algorithms=aes-256-cbc name=prop-hq pfs-group=modp2048
add auth-algorithms=sha1 enc-algorithms=3des name=prop-br1-legacy pfs-group=none
/interface bridge port
add bridge=br-lan interface=ether2 frame-types=admit-only-vlan-tagged
add bridge=br-lan interface=ether3 frame-types=admit-only-vlan-tagged
add bridge=br-lan interface=ether4 pvid=10
add bridge=br-lan interface=ether5 pvid=20
add bridge=br-lan interface=ether8 pvid=99 comment="mgmt port"
/interface bridge vlan
add bridge=br-lan tagged=br-lan,ether2,ether3 vlan-ids=99
add bridge=br-lan tagged=br-lan,ether2,ether3 vlan-ids=5
add bridge=br-lan tagged=br-lan,ether2,ether3 vlan-ids=10
add bridge=br-lan tagged=br-lan,ether2,ether3 vlan-ids=20
add bridge=br-lan tagged=br-lan,ether2,ether3 vlan-ids=30
add bridge=br-lan tagged=br-lan,ether2,ether3 vlan-ids=40
add bridge=br-lan tagged=br-lan,ether2,ether3 vlan-ids=50
add bridge=br-lan tagged=br-lan,ether2,ether3 vlan-ids=130
/interface list member
add interface=ether1 list=WAN
add interface=vl99-mgmt list=LAN
add interface=vl99-mgmt list=Z_MGMT
add interface=vl5-servers list=LAN
add interface=vl5-servers list=Z_SERVERS
add interface=vl10-users list=LAN
add interface=vl10-users list=Z_USERS
add interface=vl20-pos list=LAN
add interface=vl20-pos list=Z_POS
add interface=vl30-voip list=LAN
add interface=vl30-voip list=Z_VOIP
add interface=vl40-printers list=LAN
add interface=vl40-printers list=Z_PRINTERS
add interface=vl50-cctv list=LAN
add interface=vl50-cctv list=Z_CCTV
add interface=vl130-guest list=LAN
add interface=vl130-guest list=Z_GUEST
/ip address
add address=192.0.2.30/29 interface=ether1 network=192.0.2.24
add address=10.30.0.1/24 interface=vl99-mgmt network=10.30.0.0
add address=10.30.5.1/24 interface=vl5-servers network=10.30.5.0
add address=10.30.10.1/24 interface=vl10-users network=10.30.10.0
add address=10.30.20.1/24 interface=vl20-pos network=10.30.20.0
add address=10.30.30.1/24 interface=vl30-voip network=10.30.30.0
add address=10.30.40.1/24 interface=vl40-printers network=10.30.40.0
add address=10.30.50.1/24 interface=vl50-cctv network=10.30.50.0
add address=192.168.130.1/24 interface=vl130-guest network=192.168.130.0
/ip dns
set allow-remote-requests=yes servers=10.10.10.11,10.10.10.12
/ip firewall address-list
add address=10.10.0.0/16 list=HQ_NET comment="HQ internal"
add address=172.16.0.0/16 list=HQ_DMZ comment="HQ DMZ"
add address=10.10.10.11 list=HQ_DC
add address=10.10.10.12 list=HQ_DC
add address=10.10.10.11 list=AD_SERVERS comment="dup of HQ_DC"
add address=10.10.10.12 list=AD_SERVERS comment="dup of HQ_DC"
add address=10.10.11.11 list=HQ_FILE
add address=10.10.11.13 list=HQ_FILE
add address=10.10.15.11 list=HQ_EXCH
add address=10.10.15.12 list=HQ_EXCH
add address=172.16.40.10 list=HQ_PROXY
add address=172.16.40.11 list=HQ_PROXY
add address=10.10.27.10 list=HQ_PAY_GW comment="PCI payment gateway"
add address=172.16.10.10 list=HQ_WEBSHOP comment="webshop backend (DMZ)"
add address=10.10.0.10 list=HQ_JUMP
add address=10.10.0.11 list=HQ_JUMP
add address=10.10.19.11 list=HQ_MON
add address=10.10.19.12 list=HQ_MON
add address=10.10.20.11 list=HQ_SIEM
add address=10.10.20.20 list=HQ_SIEM
add address=10.10.17.11 list=HQ_PRINT
add address=10.10.60.0/23 list=HQ_VOIP
add address=10.10.60.10 list=HQ_PBX
add address=10.10.12.20 list=HQ_NVR
add address=10.10.48.0/24 list=HQ_SUPPORT
add address=10.10.40.0/24 list=HQ_IT
add address=10.20.0.0/16 list=BR1_NET
add address=10.20.20.11 list=BR1_FILE
add address=10.20.30.0/24 list=BR1_VOIP
add address=10.20.0.0/24 list=BR1_MGMT
add address=203.0.113.10 list=VPN_PEERS
add address=198.51.100.20 list=VPN_PEERS
add address=198.51.100.50 list=SIP_TRUNK comment="SIP provider"
add address=5.8.0.0/19 list=GEO_BLOCK comment="imported by script geo-update.rsc 2025-06-01"
add address=31.13.144.0/21 list=GEO_BLOCK comment="imported by script geo-update.rsc 2025-06-01"
add address=175.45.176.0/22 list=GEO_BLOCK comment="imported by script geo-update.rsc 2025-06-01"
add address=0.0.0.0/8 list=BOGONS
add address=127.0.0.0/8 list=BOGONS
add address=169.254.0.0/16 list=BOGONS
add address=224.0.0.0/4 list=BOGONS
add address=240.0.0.0/4 list=BOGONS
add address=203.0.113.99 list=OLD_VENDOR comment="vendor remote access - contract ended"
add address=10.30.0.0/16 list=LOCAL_NETS
add address=192.168.130.0/24 list=LOCAL_NETS
add address=203.0.113.77 list=port_scanners timeout=2w comment="dynamic"
/ip firewall filter
add action=accept chain=input comment="defconf: accept est,rel,untracked" connection-state=established,related,untracked
add action=drop chain=input comment="defconf: drop invalid" connection-state=invalid
add action=accept chain=input comment="defconf: accept ICMP" protocol=icmp
add action=accept chain=input comment="IKE" dst-port=500,4500 protocol=udp src-address-list=VPN_PEERS
add action=accept chain=input comment="ESP" protocol=ipsec-esp src-address-list=VPN_PEERS
add action=accept chain=input comment="mgmt vlan admin" dst-port=22,8291 in-interface-list=Z_MGMT protocol=tcp
add action=accept chain=input comment="Winbox from anywhere - vendor support" dst-port=8291 in-interface-list=WAN protocol=tcp
add action=accept chain=input comment="HQ jump hosts" dst-port=22,23,443,8291 ipsec-policy=in,ipsec protocol=tcp src-address-list=HQ_JUMP
add action=accept chain=input comment="SNMP HQ" dst-port=161 ipsec-policy=in,ipsec protocol=udp src-address-list=HQ_MON
add action=accept chain=input comment="DNS" dst-port=53 in-interface-list=LAN protocol=udp
add action=accept chain=input comment="DHCP" dst-port=67 in-interface-list=LAN protocol=udp
add action=drop chain=input comment="drop all else" log=yes log-prefix=IN-DROP
add action=accept chain=input comment="webfig for staff" dst-port=80 in-interface-list=LAN protocol=tcp
add action=fasttrack-connection chain=forward comment="defconf: fasttrack" connection-state=established,related hw-offload=yes
add action=accept chain=forward comment="defconf: accept est,rel,untracked" connection-state=established,related,untracked
add action=drop chain=forward comment="defconf: drop invalid" connection-state=invalid
add action=drop chain=forward comment="geo block" in-interface-list=WAN src-address-list=GEO_BLOCK
add action=drop chain=forward comment="bogons" disabled=yes in-interface-list=WAN src-address-list=BOGONS
add action=accept chain=forward comment="users AD tcp" dst-address-list=HQ_DC dst-port=53,88,135,389,445,464,636,3268,3269,49152-65535 in-interface-list=Z_USERS ipsec-policy=out,ipsec out-interface-list=WAN protocol=tcp
add action=accept chain=forward comment="users AD udp" dst-address-list=HQ_DC dst-port=53,88,123,389,464 in-interface-list=Z_USERS ipsec-policy=out,ipsec out-interface-list=WAN protocol=udp
add action=accept chain=forward comment="users SMB HQ" dst-address-list=HQ_FILE dst-port=445 in-interface-list=Z_USERS ipsec-policy=out,ipsec out-interface-list=WAN protocol=tcp
add action=accept chain=forward comment="users mail" dst-address-list=HQ_EXCH dst-port=443,993,587 in-interface-list=Z_USERS ipsec-policy=out,ipsec out-interface-list=WAN protocol=tcp
add action=accept chain=forward comment="users proxy" dst-address-list=HQ_PROXY dst-port=8080 in-interface-list=Z_USERS ipsec-policy=out,ipsec out-interface-list=WAN protocol=tcp
add action=accept chain=forward comment="users print" dst-port=9100,631 in-interface-list=Z_USERS out-interface-list=Z_PRINTERS protocol=tcp
add action=accept chain=forward comment="users NAS" dst-port=445,5000-5001 in-interface-list=Z_USERS out-interface-list=Z_SERVERS protocol=tcp
add action=accept chain=forward comment="users BR1 file" dst-address-list=BR1_FILE dst-port=445 in-interface-list=Z_USERS ipsec-policy=out,ipsec out-interface-list=WAN protocol=tcp
add action=accept chain=forward comment="users internet" dst-port=80,443 in-interface-list=Z_USERS ipsec-policy=out,none out-interface-list=WAN protocol=tcp
add action=accept chain=forward comment="POS payment" dst-address-list=HQ_PAY_GW dst-port=443 in-interface-list=Z_POS ipsec-policy=out,ipsec out-interface-list=WAN protocol=tcp
add action=accept chain=forward comment="POS webshop stock" dst-address-list=HQ_WEBSHOP dst-port=443 in-interface-list=Z_POS ipsec-policy=out,ipsec out-interface-list=WAN protocol=tcp
add action=accept chain=forward comment="POS terminal updates" in-interface-list=Z_POS out-interface-list=WAN
add action=accept chain=forward comment="voip HQ any" dst-address-list=HQ_VOIP in-interface-list=Z_VOIP ipsec-policy=out,ipsec out-interface-list=WAN
add action=accept chain=forward comment="voip BR1 any" dst-address-list=BR1_VOIP in-interface-list=Z_VOIP ipsec-policy=out,ipsec out-interface-list=WAN
add action=accept chain=forward comment="SIP trunk" dst-address-list=SIP_TRUNK dst-port=5060,10000-20000 in-interface-list=Z_VOIP protocol=udp
add action=accept chain=forward comment="cams to HQ NVR" dst-address-list=HQ_NVR dst-port=554 in-interface-list=Z_CCTV ipsec-policy=out,ipsec out-interface-list=WAN protocol=tcp
add action=accept chain=forward comment="cams cloud" disabled=yes in-interface-list=Z_CCTV out-interface-list=WAN
add action=accept chain=forward comment="syslog HQ" dst-address-list=HQ_SIEM dst-port=514 in-interface-list=Z_SERVERS ipsec-policy=out,ipsec out-interface-list=WAN protocol=udp
add action=accept chain=forward comment="servers AD" dst-address-list=HQ_DC dst-port=53,88,135,389,445,464,636,3268,3269,49152-65535 in-interface-list=Z_SERVERS ipsec-policy=out,ipsec out-interface-list=WAN protocol=tcp
add action=accept chain=forward comment="NAS cloud sync" dst-port=443 in-interface-list=Z_SERVERS ipsec-policy=out,none out-interface-list=WAN protocol=tcp
add action=drop chain=forward comment="guest isolate" dst-address=10.0.0.0/8 in-interface-list=Z_GUEST log=yes
add action=accept chain=forward comment="guest internet" in-interface-list=Z_GUEST out-interface-list=WAN
add action=accept chain=forward comment="mgmt any" in-interface-list=Z_MGMT
add action=accept chain=forward comment="trusted to mgmt" in-interface-list=Z_TRUSTED out-interface-list=Z_MGMT
add action=accept chain=forward comment="HQ jump to mgmt" dst-port=22,23,443,8291 in-interface-list=WAN ipsec-policy=in,ipsec out-interface-list=Z_MGMT protocol=tcp src-address-list=HQ_JUMP
add action=accept chain=forward comment="HQ mon icmp" in-interface-list=WAN ipsec-policy=in,ipsec protocol=icmp src-address-list=HQ_MON
add action=accept chain=forward comment="HQ mon snmp" dst-port=161 in-interface-list=WAN ipsec-policy=in,ipsec protocol=udp src-address-list=HQ_MON
add action=accept chain=forward comment="HQ print" dst-port=9100 in-interface-list=WAN ipsec-policy=in,ipsec out-interface-list=Z_PRINTERS protocol=tcp src-address-list=HQ_PRINT
add action=accept chain=forward comment="HQ voip any" in-interface-list=WAN ipsec-policy=in,ipsec out-interface-list=Z_VOIP src-address-list=HQ_VOIP
add action=accept chain=forward comment="BR1 voip any" in-interface-list=WAN ipsec-policy=in,ipsec out-interface-list=Z_VOIP src-address-list=BR1_VOIP
add action=accept chain=forward comment="HQ support RDP/VNC" dst-port=3389,5900-5901 in-interface-list=WAN ipsec-policy=in,ipsec out-interface-list=Z_USERS protocol=tcp src-address-list=HQ_SUPPORT
add action=accept chain=forward comment="HQ to branch servers" in-interface-list=WAN ipsec-policy=in,ipsec out-interface-list=Z_SERVERS src-address-list=HQ_NET
add action=accept chain=forward comment="BR1 admins" dst-port=22 in-interface-list=WAN ipsec-policy=in,ipsec out-interface-list=Z_MGMT protocol=tcp src-address-list=BR1_MGMT
add action=drop chain=forward comment="drop rest from VPN" in-interface-list=WAN ipsec-policy=in,ipsec log=yes log-prefix=VPN-DROP
add action=drop chain=forward comment="defconf: drop WAN not dstnat" connection-nat-state=!dstnat connection-state=new in-interface-list=WAN
add action=accept chain=forward comment="users SMB HQ (copy)" dst-address-list=HQ_FILE dst-port=445 in-interface-list=Z_USERS ipsec-policy=out,ipsec out-interface-list=WAN protocol=tcp
add action=drop chain=forward comment="drop all" log=yes log-prefix=FWD-DROP
/ip firewall nat
add action=accept chain=srcnat comment="no-NAT IPsec HQ" dst-address-list=HQ_NET src-address=10.30.0.0/16
add action=accept chain=srcnat comment="no-NAT IPsec BR1" dst-address-list=BR1_NET src-address=10.30.0.0/16
add action=masquerade chain=srcnat comment="defconf: masquerade" out-interface-list=WAN
add action=dst-nat chain=dstnat comment="NAS web for owner" dst-port=8080 in-interface-list=WAN protocol=tcp to-addresses=10.30.5.20 to-ports=80
/ip firewall raw
add action=drop chain=prerouting in-interface-list=WAN src-address-list=BOGONS comment="raw bogons"
add action=drop chain=prerouting in-interface-list=WAN src-address-list=port_scanners
/ip ipsec identity
add peer=peer-hq secret="demo-psk-hq-br2-7c6b5a4d3e2f"
add peer=peer-br1 secret="Welcome123!"
/ip ipsec policy
set 0 disabled=yes
add dst-address=10.10.0.0/16 peer=peer-hq proposal=prop-hq src-address=10.30.0.0/16 tunnel=yes
add dst-address=10.20.0.0/16 peer=peer-br1 proposal=prop-br1-legacy src-address=10.30.0.0/16 tunnel=yes
/ip route
add disabled=no dst-address=0.0.0.0/0 gateway=192.0.2.25 routing-table=main
/ip service
set telnet disabled=no
set ftp disabled=yes
set www disabled=no
set api disabled=no
set api-ssl disabled=yes
/snmp community
set [ find default=yes ] addresses=0.0.0.0/0 name=public
/snmp
set enabled=yes contact="noc@valdoran.example" location="Valdoran Freight AG, Branch 2"
/system identity
set name=vf-br2-fw01
/system ntp client
set enabled=yes
/system ntp client servers
add address=10.10.10.11
/tool mac-server
set allowed-interface-list=all
/tool mac-server mac-winbox
set allowed-interface-list=all
