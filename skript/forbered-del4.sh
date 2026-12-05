#!/bin/bash
# Lägger in en nft-regel i klient1 som kastar utgående RST, så att kärnan
# inte avbryter TCP-anslutningar som Scapy öppnar i handskakning.py.
# Körs en gång efter varje bygge av labbnätet.
sudo ip netns exec klient1 nft add table inet labb
sudo ip netns exec klient1 nft add chain inet labb ut '{ type filter hook output priority 0; }'
sudo ip netns exec klient1 nft add rule inet labb ut tcp flags \& rst == rst drop
