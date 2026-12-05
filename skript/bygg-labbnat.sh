#!/bin/bash
# Bygger labbnätet i Linux network namespaces: klient1, angripare,
# server och router, kopplade med två bryggor (switch1 och switch2).
# Alla kort får fasta MAC-adresser enligt mönstret 02:00:00:00:NN:HH.
# Riv nätet med riv-labbnat.sh.

set -e

# skapa klient1
sudo ip netns add klient1

# skapa switch1
sudo ip link add switch1 type bridge
# slå på switch1
sudo ip link set switch1 up

# skapa ett veth-pair åt klient och switch1 (kabel med två ändar)
sudo ip link add k1-eth0 type veth peer name k1-kabel
# stoppa in ände k1-eth0 i klient1
sudo ip link set k1-eth0 netns klient1
# stoppa in ände k1-kabel i switch1
sudo ip link set k1-kabel master switch1
# slå på k1-kabel
sudo ip link set k1-kabel up

# ge klient1 en statisk IP-adress på k1-eth0
sudo ip netns exec klient1 ip a add 10.0.1.10/24 dev k1-eth0
# ge klient1 en statisk MAC-adress på k1-eth0
sudo ip netns exec klient1 ip link set k1-eth0 address 02:00:00:00:01:10
# slå på k1-eth0 via klient1
sudo ip netns exec klient1 ip link set k1-eth0 up
# slå på loopback-adressen för klient1
sudo ip netns exec klient1 ip link set lo up

# skapa angripare
sudo ip netns add angripare

# skapa ett veth-pair för angripare och switch1 (kabel med två ändar)
sudo ip link add ang-eth0 type veth peer name ang-kabel
# stoppa in ände ang-eth0 i angripare
sudo ip link set ang-eth0 netns angripare
# stoppa in ände ang-kabel i switch1
sudo ip link set ang-kabel master switch1
# slå på ang-kabel
sudo ip link set ang-kabel up

# ge angripare en statisk IP-adress på ang-eth0
sudo ip netns exec angripare ip a add 10.0.1.66/24 dev ang-eth0
# ge angripare en statisk MAC-adress på ang-eth0
sudo ip netns exec angripare ip link set ang-eth0 address 02:00:00:00:01:66
# slå på ang-eth0 via angripare
sudo ip netns exec angripare ip link set ang-eth0 up
# slå på loopback-adressen för angripare
sudo ip netns exec angripare ip link set lo up

# skapa server
sudo ip netns add server

# skapa switch2
sudo ip link add switch2 type bridge
# slå på switch2
sudo ip link set switch2 up

# skapa ett veth-pair för server och switch2 (kabel med två ändar)
sudo ip link add ser-eth0 type veth peer name ser-kabel
# stoppa in ände ser-eth0 i server
sudo ip link set ser-eth0 netns server
# stoppa in ände ser-kabel i switch2
sudo ip link set ser-kabel master switch2
# slå på ser-kabel
sudo ip link set ser-kabel up

# ge server en statisk IP-adress på ser-eth0
sudo ip netns exec server ip a add 10.0.2.10/24 dev ser-eth0
# ge server en statisk MAC-adress på ser-eth0
sudo ip netns exec server ip link set ser-eth0 address 02:00:00:00:02:10
# slå på ser-eth0 via server
sudo ip netns exec server ip link set ser-eth0 up
# slå på loopback-adressen för server
sudo ip netns exec server ip link set lo up

# skapa router
sudo ip netns add router

# skapa veth-pair-1 för router och switch1 (kabel med två ändar)
sudo ip link add r-eth1 type veth peer name r-kabel1
# skapa veth-pair-2 för router och switch2 (kabel med två ändar)
sudo ip link add r-eth2 type veth peer name r-kabel2
# stoppa in ände r-eth1 i router
sudo ip link set r-eth1 netns router
# stoppa in ände r-eth2 i router
sudo ip link set r-eth2 netns router
# stoppa in ände r-kabel1 i switch1
sudo ip link set r-kabel1 master switch1
# stoppa in ände r-kabel2 i switch2
sudo ip link set r-kabel2 master switch2
# slå på r-kabel1
sudo ip link set r-kabel1 up
# slå på r-kabel2
sudo ip link set r-kabel2 up

# ge router en statisk IP-adress på r-eth1
sudo ip netns exec router ip a add 10.0.1.1/24 dev r-eth1
# ge router en statisk MAC-adress på r-eth1
sudo ip netns exec router ip link set r-eth1 address 02:00:00:00:01:01
# ge router en statisk IP-adress på r-eth2
sudo ip netns exec router ip a add 10.0.2.1/24 dev r-eth2
# ge router en statisk MAC-adress på r-eth2
sudo ip netns exec router ip link set r-eth2 address 02:00:00:00:02:01
# slå på r-eth1 via router
sudo ip netns exec router ip link set r-eth1 up
# slå på r-eth2 via router
sudo ip netns exec router ip link set r-eth2 up
# slå på loopback-adressen för router
sudo ip netns exec router ip link set lo up

# ge klient1 en standardgateway till IP-adressen på r-eth1
sudo ip netns exec klient1 ip route add default via 10.0.1.1
# ge angripare en standardgateway till IP-adressen på r-eth1
sudo ip netns exec angripare ip route add default via 10.0.1.1
# ge server en standardgateway till IP-adressen på r-eth2
sudo ip netns exec server ip route add default via 10.0.2.1

# slå på forwarding på router
sudo ip netns exec router sysctl -w net.ipv4.ip_forward=1
