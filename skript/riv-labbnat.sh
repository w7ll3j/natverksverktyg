#!/bin/bash
# River labbnätet som byggs av bygg-labbnat.sh: tar bort alla
# namespaces och båda bryggorna.

# ta bort de fyra namespacen
sudo ip netns del klient1 2>/dev/null
sudo ip netns del angripare 2>/dev/null
sudo ip netns del server 2>/dev/null
sudo ip netns del router 2>/dev/null

# ta bort de två bryggorna
sudo ip link del switch1 2>/dev/null
sudo ip link del switch2 2>/dev/null
