#!/bin/bash
# Author: The Exegol Project

source common.sh

function install_network_apt_tools() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing network apt tools"
    export DEBIAN_FRONTEND=noninteractive
    fapt wireshark tshark hping3 masscan netdiscover tcpdump iptables traceroute dns2tcp freerdp3-x11 \
    rdesktop xtightvncviewer hydra mariadb-client redis-tools mitmproxy fping
    # FreeRDP 3 ships xfreerdp3; keep the historical xfreerdp name for history/docs.
    ln -sf /usr/bin/xfreerdp3 /usr/bin/xfreerdp

    add-history wireshark
    add-history tshark
    add-history hping3
    add-history masscan
    add-history netdiscover
    add-history tcpdump
    add-history iptables
    add-history traceroute
    add-history rdesktop
    add-history hydra
    add-history mariadb
    add-history xfreerdp
    add-history mitmproxy
    add-history fping

    add-test-command "wireshark --help"                             # Wireshark packet sniffer
    add-test-command "tshark --version"                             # Tshark packet sniffer
    add-test-command "hping3 --version"                             # Discovery tool
    add-test-command "masscan --version|& grep 'Masscan version'"   # Port scanner
    add-test-command "netdiscover -h |& grep 'Usage: netdiscover'"  # Active/passive address reconnaissance tool
    add-test-command "tcpdump --version"                            # Capture TCP traffic
    add-test-command "iptables --version"                           # iptables for the win
    add-test-command "traceroute --help"                            # ping ping
    add-test-command "dns2tcpc|& grep 'Usage : dns2tcpc'"           # TCP tunnel over DNS
    add-test-command "rdesktop|& grep 'Usage: rdesktop'"
    add-test-command "hydra -h |& grep 'more command line options'" # Login scanner
    add-test-command "mariadb --version"                            # Mariadb client
    add-test-command "redis-cli --version"                          # Redis protocol
    add-test-command "mitmproxy --version"                          # MITMProxy
    add-test-command "fping --help"                                 # fping
    add-test-command "xfreerdp --version"                           # FreeRDP 3 (xfreerdp3 symlink)
    

    local version
    version="$(apt_version wireshark)"
    add-to-list "wireshark,${version},https://github.com/wireshark/wireshark,Wireshark is a network protocol analyzer that lets you see what’s happening on your network at a microscopic level."
    version="$(apt_version tshark)"
    add-to-list "tshark,${version},https://github.com/wireshark/wireshark,TShark is a terminal version of Wireshark."
    version="$(apt_version hping3)"
    add-to-list "hping3,${version},https://github.com/antirez/hping,A network tool able to send custom TCP/IP packets"
    version="$(apt_version masscan)"
    add-to-list "masscan,${version},https://github.com/robertdavidgraham/masscan,Masscan is an Internet-scale port scanner"
    version="$(apt_version netdiscover)"
    add-to-list "netdiscover,${version},https://github.com/netdiscover-scanner/netdiscover,netdiscover is an active/passive address reconnaissance tool"
    version="$(apt_version tcpdump)"
    add-to-list "tcpdump,${version},https://github.com/the-tcpdump-group/tcpdump,a powerful command-line packet analyzer for Unix-like systems"
    version="$(apt_version iptables)"
    add-to-list "iptables,${version},https://linux.die.net/man/8/iptables,Userspace command line tool for configuring kernel firewall"
    version="$(apt_version traceroute)"
    add-to-list "traceroute,${version},https://github.com/iputils/iputils,Traceroute is a command which can show you the path a packet of information takes from your computer to one you specify."
    version="$(apt_version dns2tcp)"
    add-to-list "dns2tcp,${version},https://github.com/alex-sector/dns2tcp,dns2tcp is a tool for relaying TCP connections over DNS."
    version="$(apt_version freerdp3-x11)"
    add-to-list "freerdp3-x11,${version},https://github.com/FreeRDP/FreeRDP,FreeRDP is a free implementation of the Remote Desktop Protocol (RDP) released under the Apache license."
    version="$(cli_version tshark --version)"
    add-to-list "rdesktop,${version},https://github.com/rdesktop/rdesktop,rdesktop is a client for Remote Desktop Protocol (RDP) used in a number of Microsoft products including Windows NT Terminal Server / Windows 2000 Server / Windows XP and Windows 2003 Server."
    version="$(cli_version tshark --version)"
    add-to-list "xtightvncviewer,${version},https://www.commandlinux.com/man-page/man1/xtightvncviewer.1.html,xtightvncviewer is an open source VNC client software."
    version="$(cli_version tshark --version)"
    add-to-list "hydra,${version},https://github.com/vanhauser-thc/thc-hydra,Hydra is a parallelized login cracker which supports numerous protocols to attack."
    add-suggestions "hydra,medusa"
    version="$(cli_version tshark --version)"
    add-to-list "mariadb-client,${version},https://github.com/MariaDB/server,MariaDB is a community-developed fork of the MySQL relational database management system. The mariadb-client package includes command-line utilities for interacting with a MariaDB server."
    version="$(cli_version tshark --version)"
    add-to-list "redis-tools,${version},https://github.com/antirez/redis-tools,redis-tools is a collection of Redis client utilities including redis-cli and redis-benchmark."
    version="$(cli_version tshark --version)"
    add-to-list "mitmproxy,${version},https://github.com/mitmproxy/mitmproxy,mitmproxy is an interactive SSL/TLS-capable intercepting proxy with a console interface for HTTP/1 HTTP/2 and WebSockets."
    version="$(cli_version tshark --version)"
    add-to-list "fping,${version},https://github.com/schweikert/fping,fping is a program to send ICMP echo probes to network hosts similar to ping but much better performing when pinging multiple hosts."
}

function install_proxychains() {
    colorecho "Installing proxychains"
    git -C /opt/tools/ clone --depth 1 https://github.com/rofl0r/proxychains-ng
    cd /opt/tools/proxychains-ng || exit
    ./configure --prefix=/usr --sysconfdir=/etc
    make -j
    make install clean
    # Add proxyresolv to PATH (needed with 'proxy_dns_old' config)
    ln -s /opt/tools/proxychains-ng/src/proxyresolv /usr/bin/proxyresolv
    make install-config
    cp -v /root/sources/assets/proxychains/proxychains.conf /etc/proxychains.conf
    add-aliases proxychains
    add-history proxychains
    add-test-command "proxychains4 echo test"
    add-test-command "proxyresolv"
    local version
    version="$(git_version /opt/tools/proxychains-ng)"
    add-to-list "proxychains,${version},https://github.com/rofl0r/proxychains,Proxy chains - redirect connections through proxy servers."
}

function install_remmina() {
    colorecho "Installing remmina"
    # CODE-CHECK-WHITELIST=add-aliases,add-history
    fapt remmina remmina-plugin-rdp remmina-plugin-secret
    # remmina-plugin-spice need build ?
    # https://gitlab.com/Remmina/Remmina/-/wikis/Compilation/Compile-on-Debian-10-Buster

    # Create default remmina config
    mkdir -p /root/.config/remmina
    # Use the same keymap for RDP than the local client
    echo "[remmina_pref]
rdp_use_client_keymap=1" > /root/.config/remmina/remmina.pref

    add-test-command "remmina --help"
    local version
    version="$(apt_version remmina)"
    add-to-list "remmina,${version},https://github.com/FreeRDP/Remmina,Remote desktop client."
}

function install_nmap() {
    colorecho "Installing nmap"
    # echo 'deb http://deb.debian.org/debian bullseye-backports main' > /etc/apt/sources.list.d/backports.list
    # nmap in main repo is a latest version
    # apt-get update
    fapt nmap
    add-aliases nmap
    add-history nmap
    add-test-command "nmap --version"
    local version
    version="$(apt_version nmap)"
    add-to-list "nmap,${version},https://nmap.org,The Network Mapper - a powerful network discovery and security auditing tool"
}

function install_nmap-parse-output() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing nmap-parse-output"
    fapt xsltproc
    git -C /opt/tools/ clone --depth 1 https://github.com/ernw/nmap-parse-output
    ln -s /opt/tools/nmap-parse-output/nmap-parse-output /opt/tools/bin/nmap-parse-output
    add-history nmap-parse-output
    # nmap-parse-output always exits with 1 if no argument is passed
    add-test-command "nmap-parse-output |& grep -E '^\[v.+\]'"
    local version
    version="$(git_version /opt/tools/nmap-parse-output)"
    add-to-list "nmap-parse-ouptut,${version},https://github.com/ernw/nmap-parse-output,Converts/manipulates/extracts data from a Nmap scan output."
}

function install_udpx(){
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Install udpx"
    go install -v github.com/nullt3r/udpx/cmd/udpx@latest
    asdf reshim golang
    add-history udpx
    add-test-command "udpx --help"
    local version
    version="$(go_version udpx)"
    add-to-list "udpx,${version},https://github.com/nullt3r/udpx, Fast and lightweight - UDPX is a single-packet UDP scanner written in Go that supports the discovery of over 45 services with the ability to add custom ones."
}

function install_autorecon() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing autorecon"
    git -C /opt/tools/ clone --depth 1 https://gitlab.com/kalilinux/packages/oscanner.git
    ln -sv /opt/tools/oscanner/debian/helper-script/oscanner /usr/bin/oscanner
    git -C /opt/tools clone --depth 1 https://gitlab.com/kalilinux/packages/tnscmd10g.git
    ln -sv /opt/tools/tnscmd10g/tnscmd10g /usr/bin/tnscmd10g
    fapt dnsrecon
    install_wkhtmltopdf
    pipx install --system-site-packages git+https://github.com/Tib3rius/AutoRecon
    add-history autorecon
    # test below cannot work because test runner cannot have a valid display
    # add-test-command "autorecon --version"
    add-test-command "autorecon --help"
    local version
    version="$(pipx_version AutoRecon)"
    add-to-list "autorecon,${version},https://github.com/Tib3rius/AutoRecon,Multi-threaded network reconnaissance tool which performs automated enumeration of services."
}

function install_dnschef() {
    colorecho "Installing DNSChef"
    git -C /opt/tools/ clone --depth 1 https://github.com/iphelix/dnschef
    cd /opt/tools/dnschef || exit
    python3 -m venv --system-site-packages ./venv
    source ./venv/bin/activate
    pip3 install -r requirements.txt
    deactivate
    add-aliases dnschef
    add-history dnschef
    add-test-command "dnschef.py --help"
    local version
    version="$(git_version /opt/tools/dnschef)"
    add-to-list "dnschef,${version},https://github.com/iphelix/dnschef,Tool for DNS MITM attacks"
}

function install_divideandscan() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing DivideAndScan"
    pipx install --system-site-packages git+https://github.com/snovvcrash/DivideAndScan
    add-history divideandscan
    add-test-command "divideandscan --help"
    local version
    version="$(pipx_version DivideAndScan)"
    add-to-list "divideandscan,${version},https://github.com/snovvcrash/divideandscan,Split a full port scan into smaller targeted Nmap runs"
}

function install_chisel() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing chisel"
    go install -v github.com/jpillora/chisel@latest
    asdf reshim golang
    # TODO: add windows pre-compiled binaries in /opt/ressources/windows ?
    add-history chisel
    add-test-command "chisel --help"
    local version
    version="$(go_version chisel)"
    add-to-list "chisel,${version},https://github.com/jpillora/chisel,Go based TCP tunnel with authentication and encryption support"
}

function install_penelope() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing Penelope"
    pipx install --system-site-packages git+https://github.com/brightio/penelope.git
    add-history penelope 
    add-test-command "which penelope"
    local version
    version="$(pipx_version penelope.git)"
    add-to-list "penelope,${version},https://github.com/brightio/penelope,Penelope is a shell handler designed to be easy to use and intended to replace netcat when exploiting RCE vulnerabilities."
}

function install_sshuttle() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing sshtuttle"
    pipx install --system-site-packages git+https://github.com/sshuttle/sshuttle.git
    add-history sshuttle
    add-test-command "sshuttle --version"
    local version
    version="$(pipx_version sshuttle.git)"
    add-to-list "sshuttle,${version},https://github.com/sshuttle/sshuttle,Transparent proxy server that tunnels traffic through an SSH server"
}

function install_eaphammer() {
    colorecho "Installing eaphammer"
    git -C /opt/tools clone --depth 1 https://github.com/s0lst1c3/eaphammer.git
    cd /opt/tools/eaphammer || exit
    fapt apache2 dnsmasq libssl-dev libnfnetlink-dev libnl-3-dev libnl-genl-3-dev libcurl4-openssl-dev zlib1g-dev libpcap-dev
    python3 -m venv --system-site-packages ./venv
    # Build hostapd-eaphammer shared lib (libhostapd-eaphammer.so), normally done by kali-setup
    cd /opt/tools/eaphammer/local/hostapd-eaphammer/hostapd || exit
    cp defconfig .config
    make -j"$(nproc)" hostapd-eaphammer_lib
    cd /opt/tools/eaphammer || exit
    # Upstream compiles OpenSSL 1.1.1a only to use its CLI for dhparam, system openssl is enough
    mkdir -p local/openssl/local/bin
    ln -sf "$(which openssl)" local/openssl/local/bin/openssl
    openssl dhparam -out certs/dh 2048
    source ./venv/bin/activate
    # FIXME: pyOpenSSL 26.3.0 removed crypto.X509Req, still used by cert_wizard/cert_utils.py
    sed -i 's/^pyOpenSSL$/pyOpenSSL<26.3.0/' pip.req
    pip3 install -r pip.req
    deactivate
    add-aliases eaphammer
    add-history eaphammer
    add-test-command "eaphammer -h"
    local version
    version="$(git_version /opt/tools/eaphammer)"
    add-to-list "eaphammer,${version},https://github.com/s0lst1c3/eaphammer,EAPHammer is a toolkit for performing targeted evil twin attacks against WPA2-Enterprise networks."
}

function install_fierce() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing fierce"
    pipx install --system-site-packages git+https://github.com/mschwager/fierce
    add-history fierce
    add-test-command "fierce --help"
    local version
    version="$(pipx_version fierce)"
    add-to-list "fierce,${version},https://github.com/mschwager/fierce,A DNS reconnaissance tool for locating non-contiguous IP space"
}

function install_dnsx() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing dnsx"
    go install -v github.com/projectdiscovery/dnsx/cmd/dnsx@latest
    asdf reshim golang
    add-history dnsx
    add-test-command "dnsx --help"
    local version
    version="$(go_version dnsx)"
    add-to-list "dnsx,${version},https://github.com/projectdiscovery/dnsx,A tool for DNS reconnaissance that can help identify subdomains and other related domains."
}

function install_massdns() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing massdns"
    git -C /opt/tools clone --depth 1 https://github.com/blechschmidt/massdns.git
    cd /opt/tools/massdns || exit
    make
    ln -s /opt/tools/massdns/bin/massdns /opt/tools/bin/massdns
    add-history massdns
    add-test-command "massdns --help"
    local version
    version="$(git_version /opt/tools/massdns)"
    add-to-list "massdns,${version},https://github.com/blechschmidt/massdns,MassDNS is a simple high-performance DNS stub resolver targeting those who seek to resolve a massive amount of domain names in the order of millions or even billions."
}

function install_shuffledns() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing shuffledns"
    go install -v github.com/projectdiscovery/shuffledns/cmd/shuffledns@latest
    asdf reshim golang
    add-history shuffledns
    add-test-command "shuffledns --help"
    local version
    version="$(go_version shuffledns)"
    add-to-list "shuffledns,${version},https://github.com/projectdiscovery/shuffledns,A fast and customizable DNS resolver that can be used for subdomain enumeration and other tasks."
}

function install_tailscale() {
    colorecho "Installing tailscale"
    wget -O /tmp/tailscale.gpg.armored https://pkgs.tailscale.com/stable/ubuntu/focal.gpg
    # doing wget, gpg, chmod, to avoid the warning of apt-key being deprecated
    gpg --dearmor --output /etc/apt/trusted.gpg.d/tailscale.gpg /tmp/tailscale.gpg.armored
    chmod 644 /etc/apt/trusted.gpg.d/tailscale.gpg
    wget -O /etc/apt/sources.list.d/tailscale.list https://pkgs.tailscale.com/stable/ubuntu/focal.list
    apt-get update
    fapt tailscale
    add-aliases tailscale
    add-history tailscale
    add-test-command "tailscale --help"
    local version
    version="$(apt_version tailscale)"
    add-to-list "tailscale,${version},https://github.com/tailscale/tailscale,A secure and easy-to-use VPN alternative that is designed for teams and businesses."
}

function install_ligolo-ng() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing ligolo-ng"
    if [[ $(uname -m) = 'x86_64' ]]
    then
        local arch="amd64"
    elif [[ $(uname -m) = 'aarch64' ]]
    then
        local arch="arm64"
    else
        criticalecho-noexit "This installation function doesn't support architecture $(uname -m)" && return
    fi

    local ligolo_url
    ligolo_url=$(curl --location --silent "https://api.github.com/repos/nicocha30/ligolo-ng/releases/latest" | grep 'browser_download_url.*ligolo-ng_proxy.*linux.*'"$arch"'.*tar.gz"' | grep -o 'https://[^"]*')
    curl --location -o /tmp/ligolo.tar.gz "$ligolo_url"
    tar -xf /tmp/ligolo.tar.gz --directory /tmp
    mv /tmp/proxy /opt/tools/bin/ligolo-ng
    add-history ligolo-ng
    add-test-command "ligolo-ng --help"
    local version
    version="$(github_release_version nicocha30/ligolo-ng)"
    add-to-list "ligolo-ng,${version},https://github.com/nicocha30/ligolo-ng,An advanced yet simple tunneling tool that uses a TUN interface."
}

function install_rustscan() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing RustScan"
    cargo binstall -y rustscan
    add-history rustscan
    add-test-command "rustscan --help"
    local version
    version="$(cargo_version rustscan)"
    add-to-list "rustscan,${version},https://github.com/RustScan/RustScan,The Modern Port Scanner"
}

function install_legba() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing legba"
    fapt libsmbclient-dev libsmbclient
    git -C /opt/tools/ clone --depth 1 https://github.com/evilsocket/legba
    cd /opt/tools/legba || exit
    cargo build --release
    # Clean dependencies used to build the binary
    rm -rf target/release/{deps,build,.fingerprint}
    ln -s /opt/tools/legba/target/release/legba /opt/tools/bin/legba
    add-history legba
    add-test-command "legba --help"
    local version
    version="$(git_version /opt/tools/legba)"
    add-to-list "legba,${version},https://github.com/evilsocket/legba,a multiprotocol credentials bruteforcer / password sprayer and enumerator built with Rust"
}

function install_ssh-audit() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing ssh-audit"
    pipx install --system-site-packages git+https://github.com/jtesta/ssh-audit
    add-history ssh-audit
    add-test-command "ssh-audit --help"
    local version
    version="$(pipx_version ssh-audit)"
    add-to-list "ssh-audit,${version},https://github.com/jtesta/ssh-audit,ssh-audit is a tool to test SSH server configuration for best practices."
}

function install_sharker() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing sharker"
    pipx install --system-site-packages git+https://github.com/synacktiv/sharker.git
    add-history sharker
    add-test-command "sharker --help"
    local version
    version="$(pipx_version sharker.git)"
    add-to-list "sharker,${version},https://github.com/synacktiv/sharker,A fast and reliable network capture analyzer"
}

function install_ligolo-mp() {
    # CODE-CHECK-WHITELIST=add-aliases,add-history
    colorecho "Installing Ligolo-MP"
    if [[ $(uname -m) = 'x86_64' ]]
    then
        local arch="amd64"
    elif [[ $(uname -m) = 'aarch64' ]]
    then
        local arch="arm64"
    else
        criticalecho-noexit "This installation function doesn't support architecture $(uname -m)" && return
    fi
    local URL
    URL=$(curl --location --silent "https://api.github.com/repos/ttpreport/ligolo-mp/releases/latest" | grep 'browser_download_url.*ligolo-mp_linux.*'"$arch"'"' | grep -o 'https://[^"]*')
    curl --location -o /tmp/ligolo-mp "$URL"
    chmod +x /tmp/ligolo-mp
    mv "/tmp/ligolo-mp" "/opt/tools/bin/ligolo-mp"
    add-test-command "ligolo-mp --help"
    add-to-list "ligolo-mp,https://github.com/ttpreport/ligolo-mp,Ligolo-MP is an advanced version of Ligolo-ng with client-server architecture to enable pentesters to play with multiple concurrent tunnels collaboratively"
}

# Package dedicated to network pentest tools
function package_network() {
    set_env
    local start_time
    local end_time
    start_time=$(date +%s)
    install_network_apt_tools
    install_proxychains             # Network tool
    install_remmina                 # Remote desktop client
    install_nmap-parse-output       # Parse nmap XML files
    install_nmap                    # Port scanner
    install_udpx
    install_autorecon               # External recon tool
    install_dnschef                 # Python DNS server
    install_divideandscan           # Python project to automate port scanning routine
    install_chisel                  # Fast TCP/UDP tunnel over HTTP
    install_sshuttle                # Transparent proxy over SSH
    install_eaphammer               # EAPHammer is a toolkit for performing targeted evil twin attacks against WPA2-Enterprise networks.
    install_fierce
    # install_odat                  # Oracle Database Attacking Tool, FIXME
    install_dnsx                    # Fast and multi-purpose DNS toolkit
    install_massdns                 # Install massdns as a requirement for shuffledns
    install_shuffledns              # Wrapper around massdns to enumerate valid subdomains
    install_tailscale               # Zero config VPN for building secure networks
    install_ligolo-ng               # Tunneling tool that uses a TUN interface
    install_rustscan
    install_legba                   # Login Scanner
    install_ssh-audit               # SSH server audit
    install_penelope                # Shell handler
    install_sharker                 # A simple, reliable and reasonably fast network capture analyzer.
    install_ligolo-mp               # Advanced Ligolo-NG fork with TUI and multiplayer capabilities
    post_install
    end_time=$(date +%s)
    local elapsed_time=$((end_time - start_time))
    colorecho "Package network completed in $elapsed_time seconds."
}
