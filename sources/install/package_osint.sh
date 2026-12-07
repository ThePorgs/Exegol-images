#!/bin/bash
# Author: The Exegol Project

source common.sh

function configure_tor() {
    echo 'SOCKSPort 127.0.0.1:9050' >> /etc/tor/torrc
}

function install_osint_apt_tools() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing OSINT apt tools"
    fapt exiftool exifprobe dnsenum tor whois

    add-history exiftool
    add-history exifprobe
    add-history dnsenum
    add-history tor
    add-history whois

    add-test-command "wget -O /tmp/duck.png https://play-lh.googleusercontent.com/A6y8kFPu6iiFg7RSkGxyNspjOBmeaD3oAOip5dqQvXASnZp-Vg65jigJJLHr5mOEOryx && exiftool /tmp/duck.png && rm /tmp/duck.png" # For read exif information
    add-test-command "exifprobe -V; exifprobe -V |& grep 'Hubert Figuiere'"             # Probe and report structure and metadata content of camera image files
    add-test-command "dnsenum --help; dnsenum --help |& grep 'Print this help message'" # DNSEnum is a command-line tool that automatically identifies basic DNS records
    add-test-command "tor --help"                                                # Tor proxy
    add-test-command "whois --help"                                                     # See information about a specific domain name or IP address

    local version
    version="$(apt_version exiftool)"
    add-to-list "exiftool,${version},https://github.com/exiftool/exiftool,ExifTool is a Perl library and command-line tool for reading / writing and editing meta information in image / audio and video files."
    version="$(apt_version exifprobe)"
    add-to-list "exifprobe,${version},https://github.com/hfiguiere/exifprobe,Exifprobe is a command-line tool to parse EXIF data from image files."
    version="$(apt_version dnsenum)"
    add-to-list "dnsenum,${version},https://github.com/fwaeytens/dnsenum,dnsenum is a tool for enumerating DNS information about a domain."
    version="$(apt_version tor)"
    add-to-list "tor,${version},https://github.com/torproject/tor,Anonymity tool that can help protect your privacy and online identity by routing your traffic through a network of servers."
    version="$(apt_version whois)"
    add-to-list "whois,${version},https://packages.debian.org/sid/whois,See information about a specific domain name or IP address."
}

function install_youtubedl() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing youtube-dl"
    pipx install --system-site-packages youtube-dl
    add-history youtube-dl
    add-test-command "youtube-dl --version"
    local version
    version="$(pipx_version youtube-dl)"
    add-to-list "youtubedl,${version},https://github.com/ytdl-org/youtube-dl,Download videos from YouTube and other sites."
}

function install_sublist3r() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing Sublist3r"
    pipx install --system-site-packages git+https://github.com/aboul3la/Sublist3r
    add-history sublist3r
    add-test-command "sublist3r --help"
    local version
    version="$(pipx_version Sublist3r)"
    add-to-list "sublist3r,${version},https://github.com/aboul3la/Sublist3r,a Python tool designed to enumerate subdomains of websites."
}

function install_assetfinder() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing assetfinder"
    go install -v github.com/tomnomnom/assetfinder@latest
    asdf reshim golang
    add-history assetfinder
    add-test-command "assetfinder --help"
    local version
    version="$(go_version assetfinder)"
    add-to-list "assetfinder,${version},https://github.com/tomnomnom/assetfinder,Tool to find subdomains and IP addresses associated with a domain."
}

function install_subfinder() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing subfinder"
    go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
    asdf reshim golang
    add-history subfinder
    add-test-command "subfinder -version"
    local version
    version="$(go_version subfinder)"
    add-to-list "subfinder,${version},https://github.com/projectdiscovery/subfinder,Tool to find subdomains associated with a domain."
}

function install_findomain() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing findomain"
    if [[ $(uname -m) = 'x86_64' ]]
    then
        wget -O /tmp/findomain.zip "https://github.com/findomain/findomain/releases/latest/download/findomain-linux.zip"
    elif [[ $(uname -m) = 'aarch64' ]]
    then
        wget -O /tmp/findomain.zip "https://github.com/findomain/findomain/releases/latest/download/findomain-aarch64.zip"
    else
        criticalecho-noexit "This installation function doesn't support architecture $(uname -m)" && return
    fi
    unzip -d /opt/tools/bin/ /tmp/findomain.zip
    chmod +x /opt/tools/bin/findomain
    rm /tmp/findomain.zip
    add-history findomain
    add-test-command "findomain --version"
    local version
    version="$(cli_version findomain --version)"
    add-to-list "findomain,${version},https://github.com/findomain/findomain,The fastest and cross-platform subdomain enumerator."
}

function install_holehe() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing holehe"
    pipx install --system-site-packages holehe
    add-history holehe
    add-test-command "holehe --help"
    local version
    version="$(pipx_version holehe)"
    add-to-list "holehe,${version},https://github.com/megadose/holehe,mail osint tool finding out if it is used on websites."
}

function install_theharvester() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing theHarvester"
    pipx install --python 3.14 --system-site-packages git+https://github.com/laramies/theHarvester
    add-history theharvester
    add-test-command "theHarvester --help"
    local version
    version="$(pipx_version theHarvester)"
    add-to-list "theharvester,${version},https://github.com/laramies/theHarvester,Tool for gathering e-mail accounts / subdomain names / virtual host / open ports / banners / and employee names from different public sources"
}

function install_h8mail() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing h8mail"
    pipx install --system-site-packages h8mail
    add-history h8mail
    add-test-command "h8mail --help"
    local version
    version="$(pipx_version h8mail)"
    add-to-list "h8mail,${version},https://github.com/khast3x/h8mail,Email OSINT and breach hunting."
}

function install_pwnedornot() {
    colorecho "Installing pwnedornot"
    git -C /opt/tools/ clone --depth 1 https://github.com/thewhiteh4t/pwnedOrNot
    cd /opt/tools/pwnedOrNot || exit
    python3 -m venv --system-site-packages ./venv
    source ./venv/bin/activate
    pip3 install requests html2text
    deactivate
    mkdir -p "$HOME/.config/pwnedornot"
    cp config.json "$HOME/.config/pwnedornot/config.json"
    add-aliases pwnedornot
    add-history pwnedornot
    add-test-command "pwnedornot.py --help"
    local version
    version="$(git_version /opt/tools/pwnedOrNot)"
    add-to-list "pwnedornot,${version},https://github.com/thewhiteh4t/pwnedOrNot,Look up passwords leaked for a compromised email address."
}

function install_leaker() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing leaker"
    asdf set golang 1.26.1
    go install -trimpath -ldflags="-s -w" -v github.com/vflame6/leaker@latest
    asdf reshim golang
    add-history leaker
    add-test-command "leaker --help"
    local version
    version="$(go_version leaker)"
    add-to-list "leaker,${version},https://github.com/vflame6/leaker,Passive credential leak enumeration across multiple leak databases by email or username or domain or keyword or phone."
}

function install_phoneinfoga() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing phoneinfoga"
    if [[ $(uname -m) = 'x86_64' ]]
    then
        wget -O /tmp/phoneinfoga.tar.gz "https://github.com/sundowndev/phoneinfoga/releases/latest/download/phoneinfoga_Linux_x86_64.tar.gz"
    elif [[ $(uname -m) = 'aarch64' ]]
    then
        wget -O /tmp/phoneinfoga.tar.gz "https://github.com/sundowndev/phoneinfoga/releases/latest/download/phoneinfoga_Linux_arm64.tar.gz"
    else
        criticalecho-noexit "This installation function doesn't support architecture $(uname -m)" && return
    fi
    tar xfv /tmp/phoneinfoga.tar.gz -C /opt/tools/bin/
    rm /tmp/phoneinfoga.tar.gz
    add-history phoneinfoga
    add-test-command "phoneinfoga help"
    local version
    version="$(cli_version phoneinfoga --version)"
    add-to-list "phoneinfoga,${version},https://github.com/sundowndev/PhoneInfoga,Information gathering & OSINT framework for phone numbers."
}

function install_maigret() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing maigret"
    pipx install --system-site-packages git+https://github.com/soxoj/maigret.git
    add-history maigret
    add-test-command "maigret --help"
    local version
    version="$(pipx_version maigret.git)"
    add-to-list "maigret,${version},https://github.com/soxoj/maigret,Collect a dossier on a username across thousands of websites"
    add-suggestions "maigret,osrframework-cli,usufy"
}

function install_linkedin2username() {
    colorecho "Installing linkedin2username"
    git -C /opt/tools/ clone --depth 1 https://github.com/initstring/linkedin2username
    cd /opt/tools/linkedin2username || exit
    python3 -m venv --system-site-packages ./venv
    source ./venv/bin/activate
    pip3 install .
    deactivate
    add-aliases linkedin2username
    add-history linkedin2username
    add-test-command "linkedin2username.py --help"
    local version
    version="$(git_version /opt/tools/linkedin2username)"
    add-to-list "linkedin2username,${version},https://github.com/initstring/linkedin2username,Generate a list of LinkedIn usernames from a company name."
}

function install_toutatis() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing toutatis"
    pipx install --system-site-packages git+https://github.com/megadose/toutatis
    add-history toutatis
    add-test-command "toutatis --help"
    local version
    version="$(pipx_version toutatis)"
    add-to-list "toutatis,${version},https://github.com/megadose/Toutatis,Toutatis is a tool that allows you to extract information from instagrams accounts such as e-mails / phone numbers and more."
}

function install_waybackurls() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing waybackurls"
    go install -v github.com/tomnomnom/waybackurls@latest
    asdf reshim golang
    add-history waybackurls
    add-test-command "waybackurls -h"
    local version
    version="$(go_version waybackurls)"
    add-to-list "waybackurls,${version},https://github.com/tomnomnom/waybackurls,Fetch all the URLs that the Wayback Machine knows about for a domain."
}

function install_carbon14() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing Carbon14"
    pipx install Carbon14
    add-history carbon14
    add-test-command "carbon14 --help"
    local version
    version="$(pipx_version Carbon14)"
    add-to-list "carbon14,${version},https://github.com/Lazza/carbon14,OSINT tool for estimating when a web page was written."
}

function install_photon() {
    colorecho "Installing photon"
    git -C /opt/tools/ clone --depth 1 https://github.com/s0md3v/photon
    cd /opt/tools/photon || exit
    python3 -m venv --system-site-packages ./venv
    source ./venv/bin/activate
    pip3 install -r requirements.txt
    deactivate
    add-aliases photon
    add-history photon
    add-test-command "photon.py --help"
    local version
    version="$(git_version /opt/tools/photon)"
    add-to-list "photon,${version},https://github.com/s0md3v/Photon,a fast web crawler which extracts URLs / files / intel & endpoints from a target."
}

function install_ipinfo() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing ipinfo"

    go install -v github.com/ipinfo/cli/ipinfo@latest
    asdf reshim golang

    add-history ipinfo
    add-test-command "ipinfo 127.0.0.1"
    local version
    version="$(go_version ipinfo)"
    add-to-list "ipinfo,${version},https://github.com/ipinfo/cli,Get information about an IP address or hostname."
}

function install_constellation() {
    # CODE-CHECK-WHITELIST=add-aliases,add-test-command
    colorecho "Installing constellation"
    if [[ $(uname -m) = 'x86_64' ]]
    then
        wget -O /tmp/constellation.tar.gz https://github.com/constellation-app/constellation/releases/download/v2.1.1/constellation-linux-v2.1.1.tar.gz
        tar xvf /tmp/constellation.tar.gz -C /opt/tools/
        rm /tmp/constellation.tar.gz
        ln -s /opt/tools/constellation/bin/constellation /opt/tools/bin/constellation
    else
        criticalecho-noexit "This installation function doesn't support architecture $(uname -m)" && return
    fi
    # TODO ARM64 install
    # TODO add-test-command
    add-history constellation
    local version
    version="$(cli_version constellation --version)"
    add-to-list "constellation,${version},https://github.com/constellation-app/Constellation,Graph tool for visualising and exploring OSINT data."
}

function install_maltego() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing Maltego"
    wget https://downloads.maltego.com/maltego-v4/linux/Maltego.v4.14.0.deb -O /tmp/maltego.deb
    dpkg -i /tmp/maltego.deb
    add-history maltego
    add-test-command "file /usr/share/maltego/bin/maltego"
    local version
    version="$(cli_version maltego --version)"
    add-to-list "maltego,${version},https://www.paterva.com/web7/downloads.php,A tool used for open-source intelligence and forensics"
}

function install_spiderfoot() {
    colorecho "Installing Spiderfoot"
    git -C /opt/tools/ clone --depth 1 https://github.com/smicallef/spiderfoot
    cd /opt/tools/spiderfoot || exit
    python3 -m venv --system-site-packages ./venv
    source ./venv/bin/activate
    pip3 install -r requirements.txt
    deactivate
    add-aliases spiderfoot
    add-history spiderfoot
    add-test-command "spiderfoot --help"
    add-test-command "spiderfoot-cli --help"
    local version
    version="$(git_version /opt/tools/spiderfoot)"
    add-to-list "spiderfoot,${version},https://github.com/smicallef/spiderfoot,A reconnaissance tool that automatically queries over 100 public data sources"
}

function install_finalrecon() {
    colorecho "Installing FinalRecon"
    git -C /opt/tools/ clone --depth 1 https://github.com/thewhiteh4t/FinalRecon
    cd /opt/tools/FinalRecon || exit
    python3 -m venv --system-site-packages ./venv
    source ./venv/bin/activate
    pip3 install -r requirements.txt
    # https://github.com/ThePorgs/Exegol-images/issues/372
    pip3 install aiodns
    deactivate
    add-aliases finalrecon
    add-history finalrecon
    add-test-command "finalrecon.py --help"
    local version
    version="$(git_version /opt/tools/FinalRecon)"
    add-to-list "finalrecon,${version},https://github.com/thewhiteh4t/FinalRecon,A web reconnaissance tool that gathers information about web pages"
}

function install_pwndb() {
    colorecho "Installing pwndb"
    git -C /opt/tools/ clone --depth 1 https://github.com/davidtavarez/pwndb.git
    cd /opt/tools/pwndb || exit
    python3 -m venv --system-site-packages ./venv
    source ./venv/bin/activate
    pip3 install -r requirements.txt
    pip3 install -U pysocks
    deactivate
    add-aliases pwndb
    add-history pwndb
    add-test-command "pwndb.py --help"
    local version
    version="$(git_version /opt/tools/pwndb)"
    add-to-list "pwndb,${version},https://github.com/davidtavarez/pwndb,A command-line tool for searching the pwndb database of compromised credentials."
}

function install_githubemail() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing github-email"
    # TODO: npm venv
    npm install --global github-email
    add-history github-email
    add-test-command "github-email whatever"
    local version
    version="$(cli_version githubemail --version)"
    add-to-list "githubemail,${version},https://github.com/paulirish/github-email,a command-line tool to retrieve a user's email from Github."
}

function install_recondog() {
    colorecho "Installing ReconDog"
    git -C /opt/tools/ clone --depth 1 https://github.com/s0md3v/ReconDog
    cd /opt/tools/ReconDog/ || exit
    python3 -m venv --system-site-packages ./venv
    source ./venv/bin/activate
    pip3 install -r requirements.txt
    deactivate
    add-aliases recondog
    add-history recondog
    add-test-command "recondog --help"
    local version
    version="$(git_version /opt/tools/ReconDog)"
    add-to-list "recondog,${version},https://github.com/s0md3v/ReconDog,a reconnaissance tool for performing information gathering on a target."
}

function install_gron() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing gron"
    go install -v github.com/tomnomnom/gron@latest
    asdf reshim golang
    add-history gron
    add-test-command "gron --help"
    local version
    version="$(go_version gron)"
    add-to-list "gron,${version},https://github.com/tomnomnom/gron,Make JSON greppable!"
}

function install_ignorant() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing ignorant"
    pipx install --system-site-packages git+https://github.com/megadose/ignorant
    add-history ignorant
    add-test-command "ignorant --help"
    local version
    version="$(pipx_version ignorant)"
    add-to-list "ignorant,${version},https://github.com/megadose/ignorant,holehe but for phone numbers."
}

function install_trevorspray() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing trevorspray"
    git -C /opt/tools/ clone --depth 1 https://github.com/blacklanternsecurity/TREVORspray
    cd /opt/tools/TREVORspray || exit
    # https://github.com/blacklanternsecurity/TREVORspray/pull/27
    sed -i "s/1.0.5/1.0.4/" pyproject.toml
    pipx install --system-site-packages .
    add-history trevorspray
    add-test-command "trevorspray --help"
    local version
    version="$(git_version /opt/tools/TREVORspray)"
    add-to-list "trevorspray,${version},https://github.com/blacklanternsecurity/TREVORspray,TREVORspray is a modular password sprayer with threading SSH proxying loot modules / and more"
}

function install_gitfive() {
    # CODE-CHECK-WHITELIST=add-aliases,add-history
    # GitFive only works with Python 3.10+.
    colorecho "Installing GitFive"
    pipx install --system-site-packages git+https://github.com/mxrch/GitFive
    add-test-command "gitfive --help"
    local version
    version="$(pipx_version GitFive)"
    add-to-list "GitFive,${version},https://github.com/mxrch/GitFive,GitFive is an OSINT tool to investigate GitHub profiles."
}

function install_geopincer() {
    colorecho "Installing GeoPincer"
    git -C /opt/tools clone --depth 1 https://github.com/tloja/GeoPincer.git
    cd /opt/tools/GeoPincer || exit
    sed -i "s#regions.txt#/opt/tools/GeoPincer/regions.txt##" GeoPincer.py
    python3 -m venv --system-site-packages ./venv
    source ./venv/bin/activate
    pip3 install -r requirements.txt
    deactivate
    add-aliases geopincer
    add-history geopincer
    add-test-command "geopincer.py --help"
    local version
    version="$(git_version /opt/tools/GeoPincer)"
    add-to-list "GeoPincer,${version},https://github.com/tloja/GeoPincer,GeoPincer is a script that leverages OpenStreetMap's Overpass API in order to search for locations."
}

function install_yalis() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing Yalis"
    git -C /tmp clone --depth 1 https://github.com/EatonChips/yalis
    cd /tmp/yalis || exit
    go build .
    mv ./yalis /opt/tools/bin/
    add-history yalis
    add-test-command 'yalis --help|& grep "Usage of yalis"'
    local version
    version="$(git_version /tmp/yalis)"
    add-to-list "Yalis,${version},https://github.com/EatonChips/yalis,Yet Another LinkedIn Scraper"
}

function install_murmurhash() {
    colorecho "Installing MurMurHash"
    git -C /opt/tools clone --depth 1 https://github.com/QU35T-code/MurMurHash
    cd /opt/tools/MurMurHash || exit
    python3 -m venv --system-site-packages ./venv
    source ./venv/bin/activate
    pip3 install -r requirements.txt
    deactivate
    add-aliases MurMurHash
    add-history MurMurHash
    add-test-command "MurMurHash.py"
    local version
    version="$(git_version /opt/tools/MurMurHash)"
    add-to-list "MurMurHash,${version},https://github.com/QU35T-code/MurMurHash,This little tool is to calculate a MurmurHash value of a favicon to hunt phishing websites on the Shodan platform."
}

function install_blackbird() {
    colorecho "Installing Blackbird"
    git -C /opt/tools clone --depth 1 https://github.com/p1ngul1n0/blackbird
    cd /opt/tools/blackbird || exit
    sed -i "s#data.json#/opt/tools/blackbird/data.json#" blackbird.py
    sed -i "s#useragents.txt#/opt/tools/blackbird/useragents.txt#" blackbird.py
    python3.11 -m venv --system-site-packages ./venv
    source ./venv/bin/activate
    pip3 install -r requirements.txt
    deactivate
    add-aliases blackbird
    add-history blackbird
    add-test-command "blackbird.py --help"
    local version
    version="$(git_version /opt/tools/blackbird)"
    add-to-list "Blackbird,${version},https://github.com/p1ngul1n0/blackbird,An OSINT tool to search fast for accounts by username across 581 sites."
}

function install_sherlock() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing Sherlock"
    pipx install --system-site-packages sherlock-project
    add-history sherlock
    add-test-command "sherlock --help"
    local version
    version="$(pipx_version sherlock-project)"
    add-to-list "Sherlock,${version},https://github.com/sherlock-project/sherlock,Hunt down social media accounts by username across social networks."
}

function install_censys() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing Censys"
    pipx install --system-site-packages censys
    add-history censys
    add-test-command "censys --help"
    local version
    version="$(pipx_version censys)"
    add-to-list "Censys,${version},https://github.com/censys/censys-python,An easy-to-use and lightweight API wrapper for Censys APIs"
}

function install_gomapenum() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing GoMapEnum"
    git -C /tmp clone --depth 1 https://github.com/nodauf/GoMapEnum
    cd /tmp/GoMapEnum/src || exit
    go build .
    mv ./src /opt/tools/bin/gomapenum
    add-history gomapenum
    add-test-command "gomapenum --help"
    local version
    version="$(git_version /tmp/GoMapEnum)"
    add-to-list "GoMapEnum,${version},https://github.com/nodauf/GoMapEnum,Enumerate users and spray passwords against Azure ADFS OWA O365 and Teams."
}

function install_pymeta() {
  # CODE-CHECK-WHITELIST=add-aliases
  colorecho "Installing pymeta"
  fapt exiftool
  git -C /opt/tools clone --depth 1 https://github.com/m8sec/pymeta
  cd /opt/tools/pymeta || exit
  python3 -m venv --system-site-packages ./venv
  source ./venv/bin/activate
  pip3 install .
  pip3 install -r requirements.txt
  deactivate
  ln -v -s /opt/tools/pymeta/venv/bin/pymeta /opt/tools/bin/
  add-history pymeta
  add-test-command "pymeta -h"
  local version
  version="$(git_version /opt/tools/pymeta)"
  add-to-list "pymeta,${version},https://github.com/m8sec/pymeta,Download public documents and extract metadata such as usernames and software"
}

function install_recon_ng() {
    # CODE-CHECK-WHITELIST=add-history
    colorecho "Installing Recon-ng"
    git -C /opt/tools clone --depth 1 https://github.com/lanmaster53/recon-ng.git
    cd /opt/tools/recon-ng || exit
    python3 -m venv --system-site-packages ./venv
    source ./venv/bin/activate
    pip3 install -r REQUIREMENTS
    pip3 install shodan censys beautifulsoup4 olefile pypdf3 lxml # Modules dependencies: https://github.com/lanmaster53/recon-ng-marketplace/blob/master/modules.yml
    deactivate
    add-aliases recon-ng
    add-test-command "recon-ng --help"
    local version
    version="$(git_version /opt/tools/recon-ng)"
    add-to-list "recon-ng,${version},https://github.com/lanmaster53/recon-ng,External recon tool."
}

function install_instaloader() {
    # CODE-CHECK-WHITELIST=add-aliases,add-history
    colorecho "Installing Instaloader"
    pipx install --system-site-packages instaloader
    add-test-command "instaloader --help"
    local version
    version="$(pipx_version instaloader)"
    add-to-list "Instaloader,${version},https://github.com/instaloader/instaloader,Download content/captions/metadata from Instagram"
}

function install_ghunt() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing GHunt"
    pipx install --system-site-packages ghunt
    add-history ghunt
    add-test-command "ghunt --help"
    local version
    version="$(pipx_version ghunt)"
    add-to-list "GHunt,${version},https://github.com/mxrch/GHunt,Investigate Google Accounts with emails"
}

function install_zehef() {
    # CODE-CHECK-WHITELIST=add-history
    colorecho "Installing Zehef"
    git -C /opt/tools clone --depth 1 https://github.com/N0rz3/Zehef
    cd /opt/tools/Zehef || exit
    python3 -m venv --system-site-packages ./venv
    source ./venv/bin/activate
    pip3 install -r requirements.txt
    deactivate
    add-aliases zehef
    add-test-command "zehef.py --help"
    local version
    version="$(git_version /opt/tools/Zehef)"
    add-to-list "Zehef,${version},https://github.com/N0rz3/Zehef,Zehef is an osint tool to track emails"
}

function install_metagoofil() {
    # CODE-CHECK-WHITELIST=add-history
    colorecho "Installing Metagoofil"
    # Upstream v1.5.0 does not parse on Python 3 (https://github.com/opsdisk/metagoofil/issues/56).
    # Clone the fork branch until https://github.com/opsdisk/metagoofil/pull/57 is merged.
    # When merged, remove the temp_fix_limit block and uncomment the clone below.
    local temp_fix_limit="2027-03-21"
    if check_temp_fix_expiry "$temp_fix_limit"; then
        git -C /opt/tools clone --depth 1 --branch fix-python3-except-parentheses https://github.com/ShutdownRepo/metagoofil
    fi
    #git -C /opt/tools clone --depth 1 https://github.com/opsdisk/metagoofil
    cd /opt/tools/metagoofil || exit
    python3 -m venv --system-site-packages ./venv
    source ./venv/bin/activate
    pip3 install -r requirements.txt
    deactivate
    add-aliases metagoofil
    add-test-command "metagoofil.py --help"
    local version
    version="$(git_version /opt/tools/metagoofil)"
    add-to-list "Metagoofil,${version},https://github.com/opsdisk/metagoofil,Metagoofil is a tool for gathering metadata of a website"
}

# Package dedicated to osint, recon and passive tools
function package_osint() {
    set_env
    local start_time
    local end_time
    start_time=$(date +%s)
    install_osint_apt_tools
    install_youtubedl               # Command-line program to download videos from YouTube.com and other video sites
    install_sublist3r               # Fast subdomains enumeration tool
    install_assetfinder             # Find domains and subdomains potentially related to a given domain
    install_subfinder               # Subfinder is a subdomain discovery tool that discovers valid subdomains for websites
    install_findomain               # Findomain Monitoring Service use OWASP Amass, Sublist3r, Assetfinder and Subfinder
    install_holehe                  # Check if the mail is used on different sites
    install_theharvester            # Gather emails, subdomains, hosts, employee names, open ports and banners
    install_h8mail                  # Email OSINT & Password breach hunting tool
    install_pwnedornot              # OSINT Tool for Finding Passwords of Compromised Email Addresses
    install_leaker                  # Passive credential leak enumeration across multiple leak databases
    install_ghunt                   # Investigate Google Accounts with emails
    install_phoneinfoga             # Advanced information gathering & OSINT framework for phone numbers
    install_maigret                 # Search pseudos and information about users on many platforms
    install_linkedin2username       # Generate username lists for companies on LinkedIn
    install_toutatis                # Toutatis is a tool that allows you to extract information from instagrams accounts
    install_waybackurls             # Website history
    install_carbon14                # OSINT tool for estimating when a web page was written
    install_photon                  # Incredibly fast crawler designed for OSINT.
    install_ipinfo                  # Get information about an IP address using command line with ipinfo.io
    install_constellation           # A graph-focused data visualisation and interactive analysis application.
    install_maltego                 # Maltego is a software used for open-source intelligence and forensics
    install_spiderfoot              # SpiderFoot automates OSINT collection
    install_finalrecon              # A fast and simple python script for web reconnaissance
    # install_torbrowser            # Tor browser FIXME: Github project ?
    # configure_tor
    install_pwndb					# No need to say more, no ? Be responsible with this tool please !
    install_githubemail             # Retrieve a GitHub user's email even if it's not public
    install_recondog                # Informations gathering tool
    install_gron                    # JSON parser
    install_ignorant                # holehe but for phone numbers
    install_trevorspray             # modular password sprayer with threading, SSH proxying, loot modules, and more!
    # install_gitfive               # TODO : only works with python3.10+
    install_geopincer               # GeoPincer is a script that leverages OpenStreetMap's Overpass API in order to search for locations
    install_yalis                   # Yet Another LinkedIn Scraper
    install_murmurhash              # Little tool is to calculate a MurmurHash value
    install_blackbird               # OSINT tool to search fast for accounts by username
    install_sherlock                # Hunt down social media accounts by username across social networks
    install_censys                  # An easy-to-use and lightweight API wrapper for Censys APIs
    install_gomapenum               # Nothing new but existing techniques are brought together in one tool.
    install_recon_ng                # External recon tool
    install_pymeta                  # Google and Bing scraping osint tool
    install_instaloader             # Download content/captions/metadata from Instagram
    install_zehef                   # OSINT tool to track emails
    install_metagoofil              # Search Google and download specific file types
    post_install
    end_time=$(date +%s)
    local elapsed_time=$((end_time - start_time))
    colorecho "Package osint completed in $elapsed_time seconds."
}
