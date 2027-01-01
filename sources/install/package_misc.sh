#!/bin/bash
# Author: The Exegol Project

source common.sh

function install_misc_apt_tools() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing misc apt tools"
    fapt rlwrap imagemagick ascii rsync yq xq keepassxc

    add-history rlwrap
    add-history imagemagick
    add-history rsync
    add-history keepassxc

    add-test-command "rlwrap --version"                            # Reverse shell utility
    add-test-command "convert -version"                            # Copy, modify, and distribute image
    add-test-command "rsync -h"                                    # File synchronization tool for efficiently copying and updating data between local or remote locations.
    add-test-command "keepassxc-cli --help"                            # Cross-platform password manager

    local version
    version="$(apt_version rlwrap)"
    add-to-list "rlwrap,${version},https://github.com/hanslub42/rlwrap,rlwrap is a small utility that wraps input and output streams of executables / making it possible to edit and re-run input history"
    version="$(apt_version imagemagick)"
    add-to-list "imagemagick,${version},https://github.com/ImageMagick/ImageMagick,ImageMagick is a free and open-source image manipulation tool used to create / edit / compose / or convert bitmap images."
    version="$(apt_version rsync)"
    add-to-list "rsync,${version},https://packages.debian.org/sid/rsync,File synchronization tool for efficiently copying and updating data between local or remote locations"
    version="$(apt_version keepassxc)"
    add-to-list "keepassxc,${version},https://github.com/keepassxreboot/keepassxc,Cross-platform password manager"
}

function install_goshs() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing goshs"
    go install -v github.com/patrickhener/goshs@latest
    asdf reshim golang
    add-history goshs
    add-test-command "goshs -v"
    local version
    version="$(go_version goshs)"
    add-to-list "goshs,${version},https://github.com/patrickhener/goshs,Goshs is a replacement for Python's SimpleHTTPServer. It allows uploading and downloading via HTTP/S with either self-signed certificate or user provided certificate and you can use HTTP basic auth."
}

function install_shellerator() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing shellerator"
    pipx install --system-site-packages git+https://github.com/ShutdownRepo/shellerator
    add-history shellerator
    add-test-command "shellerator --help"
    local version
    version="$(pipx_version shellerator)"
    add-to-list "shellerator,${version},https://github.com/ShutdownRepo/Shellerator,Generate bind and reverse shell one-liners in several languages"
}

function install_uberfile() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing uberfile"
    pipx install --system-site-packages git+https://github.com/ShutdownRepo/uberfile
    add-history uberfile
    add-test-command "uberfile --help"
    local version
    version="$(pipx_version uberfile)"
    add-to-list "uberfile,${version},https://github.com/ShutdownRepo/Uberfile,Uberfile is a simple command-line tool aimed to help pentesters quickly generate file downloader one-liners in multiple contexts (wget / curl / powershell / certutil...). This project code is based on my other similar project for one-liner reverseshell generation Shellerator."
}

function install_aliasr() {
    colorecho "Installing aliasr"
    pipx install --system-site-packages git+https://github.com/Mojo8898/aliasr
    add-aliases aliasr
    add-history aliasr
    add-test-command "aliasr --help"
    local version
    version="$(pipx_version aliasr)"
    add-to-list "aliasr,${version},https://github.com/Mojo8898/aliasr,Aliasr is a modern and feature-rich TUI launcher for penetration testing commands inspired by Arsenal but with significantly improved functionality."
    add-suggestions "aliasr,arsenal"
}

function install_whatportis() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing whatportis"
    pipx install --system-site-packages whatportis
    # TODO : FIX : "port": port[1] if port[1] else "---",list index out of range - cli.py
    # echo y | whatportis --update
    add-history whatportis
    add-test-command "whatportis --version"
    local version
    version="$(pipx_version whatportis)"
    add-to-list "whatportis,${version},https://github.com/ncrocfer/whatportis,Command-line tool to lookup port information"
}

function install_searchsploit() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing searchsploit"
    if [[ ! -d "/opt/tools/exploitdb" ]]
    then
        git -C /opt/tools/ clone --depth 1 https://gitlab.com/exploit-database/exploitdb
        add-history searchsploit
        add-test-command "searchsploit --help; searchsploit --help |& grep 'You can use any number of search terms'"
        local version
        version="$(git_version /opt/tools/exploitdb)"
        add-to-list "searchsploit,${version},https://gitlab.com/exploit-database/exploitdb,A command line search tool for Exploit-DB"
    else
        colorecho "Searchsploit is already installed"
    fi
    ln -sf /opt/tools/exploitdb/searchsploit /opt/tools/bin/searchsploit
    cp -n /opt/tools/exploitdb/.searchsploit_rc ~/
    sed -i 's/\(.*[pP]aper.*\)/#\1/' ~/.searchsploit_rc
    sed -i 's/opt\/exploitdb/opt\/tools\/exploitdb/' ~/.searchsploit_rc
}

function install_triliumnext() {
    colorecho "Installing TriliumNext"
    local arch tag url version
    if [[ $(uname -m) = 'x86_64' ]]
    then
        arch="x64"
    elif [[ $(uname -m) = 'aarch64' ]]
    then
        arch="arm64"
    else
        criticalecho-noexit "This installation function doesn't support architecture $(uname -m)" && return
    fi
    # Upstream is now the TriliumNext/Trilium pnpm monorepo (Node 24), too heavy to build here.
    # Each release ships a self-contained server archive (bundled Node.js + prebuilt better-sqlite3).
    # The redirect of /releases/latest is used instead of the GitHub API, which is rate limited in CI.
    url=$(curl --location --silent --output /dev/null --write-out "%{url_effective}" https://github.com/TriliumNext/Trilium/releases/latest)
    tag=${url##*/}
    if [[ ! "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]
    then
        criticalecho "Could not resolve the latest TriliumNext release (got '${tag}')"
    fi
    mkdir -p /opt/tools/triliumnext
    wget "https://github.com/TriliumNext/Trilium/releases/download/${tag}/TriliumNotes-Server-${tag}-linux-${arch}.tar.xz" -O /tmp/triliumnext.tar.xz
    # the archive contains a single top directory named after the version, which is dropped
    tar -xf /tmp/triliumnext.tar.xz -C /opt/tools/triliumnext --strip-components=1
    rm -f /tmp/triliumnext.tar.xz
    mkdir /opt/tools/triliumnext/data
    # config.ini contains the exposition port and host
    cp -v /root/sources/assets/triliumnext/config.ini /opt/tools/triliumnext/data/config.ini
    cp -v /root/sources/assets/triliumnext/triliumnext-manager.sh /opt/tools/triliumnext/triliumnext-manager.sh
    chmod +x /opt/tools/triliumnext/triliumnext-manager.sh
    /opt/tools/triliumnext/triliumnext-manager.sh start
    /opt/tools/triliumnext/triliumnext-manager.sh configure
    /opt/tools/triliumnext/triliumnext-manager.sh stop
    add-aliases triliumnext
    add-history triliumnext
    add-test-command "triliumnext-test"
    version="$(normalize_version "$tag")"
    add-to-list "TriliumNext,${version},https://github.com/TriliumNext/Trilium,Personal knowledge management system (successor to Trilium)."
}

function install_ngrok() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing ngrok"
    if [[ $(uname -m) = 'x86_64' ]]
    then
        wget -O /tmp/ngrok.tgz https://bin.equinox.io/c/bNyj1mQVY4c/ngrok-v3-stable-linux-amd64.tgz
    elif [[ $(uname -m) = 'aarch64' ]]
    then
        wget -O /tmp/ngrok.tgz https://bin.equinox.io/c/bNyj1mQVY4c/ngrok-v3-stable-linux-arm64.tgz
    elif [[ $(uname -m) = 'armv7l' ]]
    then
        wget -O /tmp/ngrok.tgz https://bin.equinox.io/c/bNyj1mQVY4c/ngrok-v3-stable-linux-arm.tgz
    else
        criticalecho-noexit "This installation function doesn't support architecture $(uname -m)" && return
    fi
    tar xvzf /tmp/ngrok.tgz -C /opt/tools/bin
    add-history ngrok
    add-test-command "ngrok version"
    local version
    version="$(cli_version ngrok version)"
    add-to-list "ngrok,${version},https://github.com/inconshreveable/ngrok,Expose a local server behind a NAT or firewall to the internet"
}

function install_objectwalker() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing objectwalker"
    pipx install --system-site-packages git+https://github.com/p0dalirius/objectwalker
    add-history objectwalker
    add-test-command "objectwalker --help"
    local version
    version="$(pipx_version objectwalker)"
    add-to-list "objectwalker,${version},https://github.com/p0dalirius/objectwalker,A python module to explore the object tree to extract paths to interesting objects in memory."
}

function install_tig() {
    # CODE-CHECK-WHITELIST=add-aliases,add-history
    colorecho "Installing tig"
    git -C /tmp clone --depth 1 https://github.com/jonas/tig.git
    cd /tmp/tig || exit
    make -j
    make install bindir=/opt/tools/bin sysconfdir=/etc
    # Need add-history ?
    add-test-command "tig --help"
    local version
    version="$(cli_version tig --version)"
    add-to-list "tig,${version},https://github.com/jonas/tig,Tig is an ncurses-based text-mode interface for git."
}

function install_yt-dlp() {
    # CODE-CHECK-WHITELIST=add-aliases,add-history
    colorecho "Installing yt-dlp"
    pipx install --system-site-packages git+https://github.com/yt-dlp/yt-dlp
    add-test-command "yt-dlp --help"
    local version
    version="$(pipx_version yt-dlp)"
    add-to-list "yt-dlp,${version},https://github.com/yt-dlp/yt-dlp,A youtube-dl fork with additional features and fixes"
}

function install_cyberchef() {
    # CODE-CHECK-WHITELIST=add-aliases,add-history
    colorecho "Installing CyberChef"
    local last_release
    last_release=$(curl --location --silent "https://api.github.com/repos/gchq/CyberChef/releases/latest"|grep browser_download_url|awk '{print $2}'|tr -d '"')
    echo "$last_release"
    if [[ -z "$last_release" ]]; then
        criticalecho-noexit "Latest release not found" && return
    fi
    mkdir -p /opt/tools/CyberChef
    wget "$last_release" -O /tmp/CyberChef.zip
    unzip -o /tmp/CyberChef.zip -d /opt/tools/CyberChef/
    rm /tmp/CyberChef.zip
    mv /opt/tools/CyberChef/CyberChef_*.html /opt/tools/CyberChef/CyberChef.html
    # Apply dark theme
    sed -i 's/theme:"classic"/theme:"dark"/' /opt/tools/CyberChef/assets/main.js
    add-test-command "file /opt/tools/CyberChef/CyberChef.html"
    local version
    version="$(cli_version CyberChef --version)"
    add-to-list "CyberChef,${version},https://github.com/gchq/CyberChef/,The Cyber Swiss Army Knife"
}

function install_creds() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing creds"
    pipx install --system-site-packages git+https://github.com/ihebski/DefaultCreds-cheat-sheet
    add-history creds
    add-test-command "creds update"
    local version
    version="$(pipx_version DefaultCreds-cheat-sheet)"
    add-to-list "creds,${version},https://github.com/ihebski/DefaultCreds-cheat-sheet,One place for all the default credentials to assist pentesters during an engagement. This document has several products default login/password gathered from multiple sources."
}

function install_uploader() {
    colorecho "Installing Uploader"
    git -C /opt/tools/ clone --depth 1 https://github.com/Frozenka/uploader.git
    cd /opt/tools/uploader || exit
    python3 -m venv --system-site-packages ./venv
    source ./venv/bin/activate
    pip install -r requirements.txt
    deactivate
    add-aliases uploader
    add-history uploader
    add-test-command "uploader --help"
    local version
    version="$(git_version /opt/tools/uploader)"
    add-to-list "uploader,${version},https://github.com/Frozenka/uploader,Tool for quickly downloading files to a remote machine based on the target operating system"
}

function install_wesng() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing wesng"
    pipx install --system-site-packages git+https://github.com/bitsadmin/wesng
    add-history wesng
    add-test-command "wes --help"
    local version
    version="$(pipx_version wesng)"
    add-to-list "wesng,${version},https://github.com/bitsadmin/wesng,WES-NG is a tool based on the output of Windows's systeminfo utility which provides the list of vulnerabilities the OS is vulnerable to including any exploits for these vulnerabilities."
}

function install_glow() {
    # CODE-CHECK-WHITELIST=add-aliases,add-history
    local url
    local version
    colorecho "Installing glow"
    url=$(curl --location --silent --output /dev/null --write-out "%{url_effective}" https://github.com/charmbracelet/glow/releases/latest)
    version=${url##*v}
    wget "https://github.com/charmbracelet/glow/releases/download/v${version}/glow_${version}_Linux_x86_64.tar.gz" -O /tmp/glow.tar.gz
    tar -xvf /tmp/glow.tar.gz
    cp "glow_${version}_Linux_x86_64/glow" "/opt/tools/bin"
    rm -f /tmp/glow.tar.gz
    rm -rf "/tmp/glow_${version}_Linux_x86_64/"
    add-test-command "glow --help"
    version="$(cli_version glow --version)"
    add-to-list "glow,${version},https://github.com/charmbracelet/glow,glow is a tool to render Markdown inside the terminal."
}

function install_thr() {
    # CODE-CHECK-WHITELIST=add-aliases,add-history
    colorecho "Installing thr"
    git -C /opt/tools/ clone --depth 1 https://github.com/The-Hacker-Recipes/The-Hacker-Recipes.git
    add-test-command "ls /opt/tools/The-Hacker-Recipes/"
    local version
    version="$(cli_version thr --version)"
    add-to-list "thr,${version},https://www.thehacker.recipes/,THR (The Hacker Recipes) is aimed at providing technical guides on various hacking topics."
}

function install_dtrx() {
    # CODE-CHECK-WHITELIST=add-aliases,add-history
    colorecho "Installing dtrx"
    pipx install --system-site-packages dtrx
    add-test-command "dtrx --help"
    local version
    version="$(pipx_version dtrx)"
    add-to-list "dtrx,${version},https://github.com/dtrx-py/dtrx,Do The Right eXtraction - don't remember what set of tar flags or where to pipe the output to extract it? no worries!"
}
function install_nfsshell() {
    # CODE-CHECK-WHITELIST=add-aliases,add-history
    colorecho "Installing nfsshell"
    fapt libtirpc-dev
    git -C /tmp clone --depth 1 https://github.com/Supermathie/nfsshell.git
    cd /tmp/nfsshell || exit
    make -j
    mv nfsshell /opt/tools/bin/
    add-test-command "nfsshell --help |& grep Usage"
    local version
    version="$(git_version /tmp/nfsshell)"
    add-to-list "nfsshell,${version},https://github.com/Supermathie/nfsshell,NFSShell is a tool for interacting with NFS shares without mounting them."
}

function install_vnc-decrypt() {
    # CODE-CHECK-WHITELIST=add-aliases,add-history,add-to-list
    colorecho "Installing vnc-decrypt"
    cp /root/sources/assets/vnc-decrypt/vnc-decrypt /opt/tools/bin/vnc-decrypt
    chmod +x /opt/tools/bin/vnc-decrypt
    add-test-command "vnc-decrypt dbd83cfd727a1458 | grep 'password'"
    add-to-list "vnc-decrypt,,,Decrypts VNC passwords from config files using the UltraVNC default key or a custom DES key."
}

function install_pyclishot() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing pyclishot"
    pipx install --system-site-packages git+https://github.com/mpgn/pyclishot
    add-history pyclishot
    add-test-command "pyclishot -h"
    local version
    version="$(pipx_version pyclishot)"
    add-to-list "pyclishot,${version},https://github.com/mpgn/pyclishot,Clean screenshots of real terminal output in one command."
}

# Package dedicated to offensive miscellaneous tools
function package_misc() {
    set_env
    local start_time
    local end_time
    start_time=$(date +%s)
    install_misc_apt_tools
    install_goshs           # Web uploader/downloader page
    install_searchsploit    # Exploitdb local search engine
    install_shellerator     # Reverse shell generator
    install_uberfile        # file uploader/downloader commands generator
    install_aliasr          # Cheatsheets tool
    install_triliumnext     # notes taking tool
    install_ngrok           # expose a local development server to the Internet
    install_whatportis      # Search default port number
    install_objectwalker    # Python module to explore the object tree to extract paths to interesting objects in memory
    install_tig             # ncurses-based text-mode interface for git
    install_yt-dlp          # A youtube-dl fork with additional features and fixes
    install_cyberchef       # A web based toolbox
    install_creds           # A default credentials vault
    install_uploader        # uploader for fast file upload
    install_wesng           # Search Windows vulnerability via systeminfo
    install_glow            # Render markdown file inside the terminal
    install_thr             # https://www.thehacker.recipes/
    install_dtrx            # Intelligent archive extractor
    install_nfsshell        # NFS share interaction tool
    install_vnc-decrypt
    install_pyclishot
    post_install
    end_time=$(date +%s)
    local elapsed_time=$((end_time - start_time))
    colorecho "Package misc completed in $elapsed_time seconds."
}
