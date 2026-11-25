#!/bin/bash


sudo ip netns exec klient1 nft add table inet labb
sudo ip netns exec klient1 nft add chain inet labb ut '{ type filter hook output priority 0; }'
sudo ip netns exec klient1 nft add rule inet labb ut tcp flags \& rst == rst drop

