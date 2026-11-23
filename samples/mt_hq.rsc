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

# --- many zones (layout stress test for the zone map) ---
/interface list
add name=DMZ
add name=VOICE
add name=IOT
add name=MGMT
add name=SERVERS
add name=GUEST
add name=LAB
add name=STORAGE
add name=CAMERAS
add name=PRINTERS
add name=VLAN10
add name=VLAN11
add name=VLAN12
/interface list member
add list=DMZ interface=ether3-dmz
add list=VOICE interface=ether4-voice
add list=IOT interface=ether5-iot
add list=MGMT interface=ether6-mgmt
add list=SERVERS interface=bridge-servers
add list=GUEST interface=bridge-guest
add list=LAB interface=bridge-lab
add list=STORAGE interface=bridge-storage
add list=CAMERAS interface=bridge-cameras
add list=PRINTERS interface=bridge-printers
add list=VLAN10 interface=vlan10
add list=VLAN11 interface=vlan11
add list=VLAN12 interface=vlan12
/ip address
add address=10.10.10.1/24 interface=ether3-dmz comment="DMZ subnet"
add address=10.10.20.1/24 interface=ether4-voice comment="VOICE subnet"
add address=10.10.30.1/24 interface=ether5-iot comment="IOT subnet"
add address=10.10.40.1/24 interface=ether6-mgmt comment="MGMT subnet"
add address=10.10.50.1/24 interface=bridge-servers comment="SERVERS subnet"
add address=10.10.60.1/24 interface=bridge-guest comment="GUEST subnet"
add address=10.10.70.1/24 interface=bridge-lab comment="LAB subnet"
add address=10.10.80.1/24 interface=bridge-storage comment="STORAGE subnet"
add address=10.10.90.1/24 interface=bridge-cameras comment="CAMERAS subnet"
add address=10.10.95.1/24 interface=bridge-printers comment="PRINTERS subnet"
add address=10.30.10.1/24 interface=vlan10 comment="VLAN10 subnet"
add address=10.30.11.1/24 interface=vlan11 comment="VLAN11 subnet"
add address=10.30.12.1/24 interface=vlan12 comment="VLAN12 subnet"
/ip firewall address-list
add list=DMZ-NETS address=10.10.10.0/24
add list=VOICE-NETS address=10.10.20.0/24
add list=IOT-NETS address=10.10.30.0/24
add list=MGMT-NETS address=10.10.40.0/24
add list=SERVERS-NETS address=10.10.50.0/24
add list=GUEST-NETS address=10.10.60.0/24
add list=LAB-NETS address=10.10.70.0/24
add list=STORAGE-NETS address=10.10.80.0/24
add list=CAMERAS-NETS address=10.10.90.0/24
add list=PRINTERS-NETS address=10.10.95.0/24
add list=VLAN10-NETS address=10.30.10.0/24
add list=VLAN11-NETS address=10.30.11.0/24
add list=VLAN12-NETS address=10.30.12.0/24
/ip firewall filter
add chain=forward in-interface-list=DMZ out-interface-list=WAN action=accept comment="DMZ to Internet"
add chain=forward in-interface-list=VOICE out-interface-list=WAN action=accept comment="VOICE to Internet"
add chain=forward in-interface-list=IOT out-interface-list=WAN action=drop comment="IOT no Internet"
add chain=forward in-interface-list=MGMT out-interface-list=WAN action=accept comment="MGMT to Internet"
add chain=forward in-interface-list=SERVERS out-interface-list=WAN action=accept comment="SERVERS to Internet"
add chain=forward in-interface-list=GUEST out-interface-list=WAN action=accept comment="GUEST to Internet"
add chain=forward in-interface-list=LAB out-interface-list=WAN action=accept comment="LAB to Internet"
add chain=forward in-interface-list=STORAGE out-interface-list=WAN action=accept comment="STORAGE to Internet"
add chain=forward in-interface-list=CAMERAS out-interface-list=WAN action=drop comment="CAMERAS no Internet"
add chain=forward in-interface-list=PRINTERS out-interface-list=WAN action=accept comment="PRINTERS to Internet"
add chain=forward in-interface-list=VLAN10 out-interface-list=WAN action=accept comment="VLAN10 to Internet"
add chain=forward in-interface-list=VLAN11 out-interface-list=WAN action=accept comment="VLAN11 to Internet"
add chain=forward in-interface-list=VLAN12 out-interface-list=WAN action=accept comment="VLAN12 to Internet"
add chain=forward in-interface-list=LAN out-interface-list=SERVERS action=accept comment="LAN to SERVERS"
add chain=forward in-interface-list=LAN out-interface-list=DMZ action=accept comment="LAN to DMZ"
add chain=forward in-interface-list=DMZ out-interface-list=SERVERS action=accept comment="DMZ to SERVERS"
add chain=forward in-interface-list=MGMT out-interface-list=SERVERS action=accept comment="MGMT to SERVERS"
add chain=forward in-interface-list=GUEST out-interface-list=PRINTERS action=accept comment="GUEST to PRINTERS"
add chain=forward in-interface-list=SERVERS out-interface-list=STORAGE action=accept comment="SERVERS to STORAGE"
