#!/bin/bash
# Author: The Exegol Project

source common.sh

function update() {
    colorecho "Updating, upgrading, cleaning"
    echo 'debconf debconf/frontend select Noninteractive' | debconf-set-selections
    apt-get -y update && apt-get -y install apt-utils dialog && apt-get -y upgrade && apt-get -y autoremove && apt-get clean
}

function install_exegol-history() {
    colorecho "Installing Exegol-history"
    git -C /opt/tools/ clone --depth 1 https://github.com/ThePorgs/Exegol-history
    cd /opt/tools/Exegol-history || exit
    pipx install --system-site-packages /opt/tools/Exegol-history
    add-aliases exegol-history
    add-history exegol-history
    add-test-command "exh -h"
    local version
    version="$(git_version /opt/tools/Exegol-history)"
    add-to-list "exegol-history,${version},https://github.com/ThePorgs/Exegol-history,Credentials management for Exegol"
}

function install_rust_cargo() {
    # CODE-CHECK-WHITELIST=add-aliases,add-to-list,add-history
    colorecho "Installing rustc, cargo, rustup"
    # splitting curl | sh to avoid having additional logs put in curl output being executed because of catch_and_retry
    curl https://sh.rustup.rs -sSf -o /tmp/rustup.sh
    sh /tmp/rustup.sh -y
    source "$HOME/.cargo/env"
    rustup component remove rust-docs
    # Fast rust crate installation helper
    curl -L --proto '=https' --tlsv1.2 -sSf https://raw.githubusercontent.com/cargo-bins/cargo-binstall/main/install-from-binstall-release.sh -o /tmp/install-from-binstall-release.sh
    sh /tmp/install-from-binstall-release.sh
    add-test-command "cargo --version"
}

function filesystem() {
    colorecho "Preparing filesystem"
    mkdir -p /opt/tools/bin/ /data/ /var/log/exegol /.exegol/ /opt/rules/ /opt/lists
    touch /.exegol/unit_tests_all_commands.txt
    touch /.exegol/unit_tests_gui_commands.txt
    touch /.exegol/installed_tools.csv
    echo "Tool,Version,Link,Description" >> /.exegol/installed_tools.csv
}

function install_go() {
    # CODE-CHECK-WHITELIST=add-aliases,add-to-list,add-history
    colorecho "Installing go (Golang)"
    asdf plugin add golang https://github.com/asdf-community/asdf-golang.git
    # 1.26.1 needed for ruler, BloodHound-CE, GoExec, s3scanner, bettercap
    asdf install golang 1.26.1
    # 1.23.0 needed for subzy
    asdf install golang 1.23.0
    # Default GO version: 1.22.2
    asdf install golang 1.22.2
    asdf set --home golang 1.22.2 1.23.0 1.26.1
    add-test-command "go version"
}

function deploy_exegol() {
    colorecho "Installing Exegol things"
    # Moving exegol files to /
    # It's copied and not moved for caching and updating purposes (reusing exegol_base to create exegol_base)
    # mkdir -p /opt/packages
    # chown -Rv _apt:root /opt/packages
    rm -rf /.exegol || true
    cp -R /root/sources/assets/exegol /.exegol
    cp -v /root/sources/assets/shells/history.d/_init ~/.zsh_history
    cp -v /root/sources/assets/shells/aliases.d/_init /opt/.exegol_aliases
    # Moving supported custom configurations in /opt
    mv /.exegol/skel/supported_setups.md /opt/
    mkdir -p /var/log/exegol
    # Setup perms
    chown -R root:root /.exegol
    chmod 500 /.exegol/*.sh
    find /.exegol/skel/ -type f -exec chmod 660 {} \;
}

function install_locales() {
    # CODE-CHECK-WHITELIST=add-aliases,add-history,add-test-command,add-to-list
    colorecho "Installing locales"
    fapt locales
    sed -i -e 's/# en_US.UTF-8 UTF-8/en_US.UTF-8 UTF-8/' /etc/locale.gen
    locale-gen
    export LC_ALL=en_US.UTF-8
    export LANG=en_US.UTF-8
    export LANGUAGE=en_US.UTF-8
}

function install_pyenv() {
    # CODE-CHECK-WHITELIST=add-aliases,add-history,add-to-list
    colorecho "Installing pyenv"
    fapt git curl build-essential
    curl -o /tmp/pyenv.run https://pyenv.run
    bash /tmp/pyenv.run
    set_python_env
    local v
    colorecho "Installing python2 (latest)"
    fapt libssl-dev zlib1g-dev libbz2-dev libreadline-dev libsqlite3-dev libncurses-dev libffi-dev liblzma-dev
    # Don't think it's needed, but if something fails, use command below
    # apt install xz-utils tk-dev
    for v in $PYTHON_VERSIONS; do
        colorecho "Installing python${v}"
        pyenv install "$v"
    done
    # allowing python2, python3, python3.10, python3.11, python3.13 and python3.14 to be found
    #  --> python points to python3
    #  --> python3 points to python3.11
    #  --> python3.13 points to 3.13
    #  --> python3.10 points to 3.10
    #  --> python3.14 points to 3.14
    #  --> python2 points to latest python2
    # shellcheck disable=SC2086
    pyenv global $PYTHON_VERSIONS
    add-test-command "python --version"
    add-test-command "pip --version"
    add-test-command "python3 --version"
    add-test-command "pip3 --version"
    for v in $PYTHON_VERSIONS; do
        add-test-command "python${v} --version"
        add-test-command "pip${v} --version"
    done
    fapt python3-venv
    add-test-command "python3 -m venv -h"
}

function install_firefox() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing firefox"
    fapt firefox-esr
    mkdir /opt/tools/firefox
    mv /root/sources/assets/firefox/* /opt/tools/firefox/
    pip3 install -r /opt/tools/firefox/requirements.txt
    python3 /opt/tools/firefox/generate_policy.py
    add-history firefox
    add-test-command "cat /usr/lib/firefox-esr/distribution/policies.json|grep 'Exegol'"
    add-test-command "firefox --version"
    local version
    version="$(apt_version firefox-esr)"
    add-to-list "firefox,${version},https://www.mozilla.org,A web browser"
}

function install_rvm() {
    # CODE-CHECK-WHITELIST=add-aliases,add-history,add-to-list
    colorecho "Installing rvm"
    # allow to fetch keys when behind a firewall (https://serverfault.com/questions/168826/how-to-install-gpg-keys-from-behind-a-firewall)
    gpg --keyserver hkp://keyserver.ubuntu.com:80 --recv-keys 409B6B1796C275462A1703113804BB82D39DC0E3 7D2BAF1CF37B13E2069D6956105BD0E739499BDB
    # kill all gpg processes
    # make sure gpgconf exists
    if command -v gpgconf > /dev/null; then
        gpgconf --kill all
    else
        :  # Do nothing, and return true
    fi
    # splitting curl | bash to avoid having additional logs put in curl output being executed because of catch_and_retry
    curl -sSL https://get.rvm.io -o /tmp/rvm.sh
    bash /tmp/rvm.sh --ruby="3.2.2" stable
    source /usr/local/rvm/scripts/rvm
    #rvm autolibs read-fail
    # https://github.com/rvm/rvm/issues/5597
    local temp_fix_limit="2027-03-21"
    if check_temp_fix_expiry "$temp_fix_limit"; then
      rvm autolibs enable
    fi
    #rvm autolibs read-fail
    rvm rvmrc warning ignore allGemfiles
    rvm use 3.2.2@default
    rvm install ruby-3.3.8  # needed by metasploit-framework
    rvm get head
    rvm cleanup all
    gem update
    add-test-command "rvm --version"
}

function install_fzf() {
    # CODE-CHECK-WHITELIST=add-history
    colorecho "Installing fzf"
    git -C /opt/tools clone --depth 1 https://github.com/junegunn/fzf.git
    yes|/opt/tools/fzf/install
    add-aliases fzf
    add-test-command "source ~/.fzf.zsh && fzf-wordlists --help"
    add-test-command "source ~/.fzf.zsh && fzf --help"
    local version
    version="$(git_version /opt/tools/fzf)"
    add-to-list "fzf,${version},https://github.com/junegunn/fzf,🌸 A command-line fuzzy finder"
}

function install_ohmyzsh() {
    # CODE-CHECK-WHITELIST=add-aliases,add-history,add-test-command,add-to-list
    if [[ -d "/root/.oh-my-zsh" ]]; then
        return
    fi
    colorecho "Installing oh-my-zsh, config, history, aliases"
    # splitting wget and sh to avoid having additional logs put in curl output being executed because of catch_and_retry
    wget -O /tmp/ohmyzsh.sh https://raw.githubusercontent.com/ohmyzsh/ohmyzsh/master/tools/install.sh
    catch_and_retry sh /tmp/ohmyzsh.sh
    cp -v /root/sources/assets/shells/zshrc ~/.zshrc
    git -C ~/.oh-my-zsh/custom/plugins/ clone --depth 1 https://github.com/zsh-users/zsh-autosuggestions
    git -C ~/.oh-my-zsh/custom/plugins/ clone --depth 1 https://github.com/zsh-users/zsh-syntax-highlighting
    git -C ~/.oh-my-zsh/custom/plugins/ clone --depth 1 https://github.com/zsh-users/zsh-completions
    git -C ~/.oh-my-zsh/custom/plugins/ clone --depth 1 https://github.com/agkozak/zsh-z
    git -C ~/.oh-my-zsh/custom/plugins/ clone --depth 1 https://github.com/lukechilds/zsh-nvm
    zsh -c "source ~/.oh-my-zsh/custom/plugins/zsh-nvm/zsh-nvm.plugin.zsh" # this is needed to start an instance of zsh to have the plugin set up
}

function install_pipx() {
    # CODE-CHECK-WHITELIST=add-aliases,add-history,add-to-list
    colorecho "Installing pipx"
    pip3 install pipx
    pipx ensurepath
    add-test-command "pipx --version"
}

function install_pyftpdlib() {
    colorecho "Installing pyftpdlib"
    pip3 install pyftpdlib
    add-aliases pyftpdlib
    add-history pyftpdlib
    add-test-command "python3 -c 'import pyftpdlib'"
    local version
    version="$(cli_version pyftpdlib --version)"
    add-to-list "pyftpdlib,${version},https://github.com/giampaolo/pyftpdlib/,Extremely fast and scalable Python FTP server library"
}

function install_yarn() {
    # CODE-CHECK-WHITELIST=add-aliases,add-history
    colorecho "Installing yarn / corepack"
    npm install --global corepack
    corepack prepare yarn@stable --activate
    add-test-command "yarn --help"
    local version
    version="$(cli_version yarn --version)"
    add-to-list "yarn,${version},https://yarnpkg.com/,Yarn is a package manager that doubles down as project manager."
}

function install_ultimate_vimrc() {
    # CODE-CHECK-WHITELIST=add-aliases,add-history,add-test-command,add-to-list
    if [[ -d "/root/.vim_runtime" ]]; then
        return
    fi
    colorecho "Installing The Ultimate vimrc"
    git clone --depth 1 https://github.com/amix/vimrc.git ~/.vim_runtime
    sh ~/.vim_runtime/install_awesome_vimrc.sh
}

function install_neovim() {
    colorecho "Installing neovim/nvim"
    # CODE-CHECK-WHITELIST=add-aliases,add-history
    local nvim_arch
    if [[ $(uname -m) = 'x86_64' ]]
    then
        nvim_arch="x86_64"
    elif [[ $(uname -m) = 'aarch64' ]]
    then
        nvim_arch="arm64"
    else
        criticalecho-noexit "This installation function doesn't support architecture $(uname -m)" && return
    fi
    curl --location --output nvim.appimage "https://github.com/neovim/neovim/releases/latest/download/nvim-linux-${nvim_arch}.appimage"
    chmod u+x nvim.appimage
    ./nvim.appimage --appimage-extract
    mkdir /opt/tools/nvim
    cp -Rv squashfs-root/usr/* /opt/tools/nvim
    rm -rf squashfs-root nvim.appimage
    ln -v -s /opt/tools/nvim/bin/nvim /opt/tools/bin/nvim
    add-test-command "nvim --version"
    local version
    version="$(cli_version nvim --version)"
    add-to-list "neovim,${version},https://neovim.io/,hyperextensible Vim-based text editor"
}

function install_mdcat() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing mdcat"
    source "$HOME/.cargo/env"
    cargo install mdcat --locked
    add-history mdcat
    add-test-command "mdcat --version"
    local version
    version="$(go_version mdcat)"
    add-to-list "mdcat,${version},https://github.com/swsnr/mdcat,Fancy cat for Markdown"
}

function install_gf() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing gf"
    # A wrapper around grep, to help you grep for things
    go install -v github.com/tomnomnom/gf@latest
    asdf reshim golang
    # Enable autocompletion
    {
      # adding new-line
      echo ''
      echo '# Enable gf autocompletion'
      cat "$(sh -c "go env GOPATH")"/pkg/mod/github.com/tomnomnom/gf@*/gf-completion.zsh
    } >> ~/.zshrc
    cp -R "$(sh -c "go env GOPATH")"/pkg/mod/github.com/tomnomnom/gf@*/examples ~/.gf
    # Add patterns from 1ndianl33t
    git -C /opt/tools/ clone --depth 1 https://github.com/1ndianl33t/Gf-Patterns
    cp -R /opt/tools/Gf-Patterns/*.json ~/.gf
    # Remove repo to save space
    rm -r /opt/tools/Gf-Patterns
    add-history gf
    add-test-command "gf --list"
    add-test-command "ls ~/.gf |& grep 'redirect.json'"
    local version
    version="$(go_version gf)"
    add-to-list "gf,${version},https://github.com/tomnomnom/gf,A wrapper around grep to avoid typing common patterns"
}

function install_java11() {
    # CODE-CHECK-WHITELIST=add-history,add-aliases,add-to-list
    colorecho "Installing java 11"
    local ARCH
    if [[ $(uname -m) = 'x86_64' ]]
    then
        ARCH="x64"

    elif [[ $(uname -m) = 'aarch64' ]]
    then
        ARCH="aarch64"
    else
        criticalecho-noexit "This installation function doesn't support architecture $(uname -m)" && return
    fi
    local URL
    curl --location --silent --output /tmp/openjdk11.json "https://api.github.com/repos/adoptium/temurin11-binaries/releases"
    URL=$(grep 'browser_download_url.*jdk_'"$ARCH"'_linux.*tar.gz"' /tmp/openjdk11.json | grep -o 'https://[^"]*' | sort | tail -n1)
    if [[ -z "$URL" ]]; then
        cat /tmp/openjdk11.json
    fi
    rm /tmp/openjdk11.json
    curl --location --output /tmp/openjdk11-jdk.tar.gz "$URL"
    tar -xzf /tmp/openjdk11-jdk.tar.gz --directory /tmp
    rm /tmp/openjdk11-jdk.tar.gz
    mkdir -p "/usr/lib/jvm"
    mv /tmp/jdk-11* /usr/lib/jvm/java-11-openjdk
    for x in /usr/lib/jvm/java-11-openjdk/bin/*; do
      BIN_NAME=$(echo "$x" | rev | cut -d '/' -f1 | rev)
      update-alternatives --install "/usr/bin/$BIN_NAME" "$BIN_NAME" "$x" 11;
    done
    ln -s -v /usr/lib/jvm/java-11-openjdk/bin/java /usr/bin/java11
    add-test-command "/usr/lib/jvm/java-11-openjdk/bin/java --version"
    add-test-command "java11 --version"
}

function install_java17() {
    # CODE-CHECK-WHITELIST=add-history,add-aliases,add-to-list
    colorecho "Installing java 17"
    local ARCH
    if [[ $(uname -m) = 'x86_64' ]]
    then
        ARCH="x64"
    elif [[ $(uname -m) = 'aarch64' ]]
    then
        ARCH="aarch64"
    else
        criticalecho-noexit "This installation function doesn't support architecture $(uname -m)" && return
    fi
    local URL
    curl --location --silent --output /tmp/openjdk17.json "https://api.github.com/repos/adoptium/temurin17-binaries/releases"
    URL=$(grep 'browser_download_url.*jdk_'"$ARCH"'_linux.*tar.gz"' /tmp/openjdk17.json | grep -o 'https://[^"]*' | sort | tail -n1)
    if [[ -z "$URL" ]]; then
        cat /tmp/openjdk17.json
    fi
    rm /tmp/openjdk17.json
    curl --location --output /tmp/openjdk17-jdk.tar.gz "$URL"
    tar -xzf /tmp/openjdk17-jdk.tar.gz --directory /tmp
    rm /tmp/openjdk17-jdk.tar.gz
    mkdir -p "/usr/lib/jvm"
    mv /tmp/jdk-17* /usr/lib/jvm/java-17-openjdk
    for x in /usr/lib/jvm/java-17-openjdk/bin/*; do
      BIN_NAME=$(echo "$x" | rev | cut -d '/' -f1 | rev)
      update-alternatives --install "/usr/bin/$BIN_NAME" "$BIN_NAME" "$x" 17;
    done
    ln -s -v /usr/lib/jvm/java-17-openjdk/bin/java /usr/bin/java17
    add-test-command "/usr/lib/jvm/java-17-openjdk/bin/java --version"
    add-test-command "java17 --version"
}

function install_java21() {
    # CODE-CHECK-WHITELIST=add-history,add-aliases,add-to-list
    colorecho "Installing java 21"
    if [[ $(uname -m) = 'x86_64' ]]
    then
        wget -O /tmp/openjdk21-jdk.tar.gz "https://download.java.net/java/GA/jdk21.0.2/f2283984656d49d69e91c558476027ac/13/GPL/openjdk-21.0.2_linux-x64_bin.tar.gz"

    elif [[ $(uname -m) = 'aarch64' ]]
    then
        wget -O /tmp/openjdk21-jdk.tar.gz "https://download.java.net/java/GA/jdk21.0.2/f2283984656d49d69e91c558476027ac/13/GPL/openjdk-21.0.2_linux-aarch64_bin.tar.gz"
    else
        criticalecho-noexit "This installation function doesn't support architecture $(uname -m)" && return
    fi
    tar -xzf /tmp/openjdk21-jdk.tar.gz --directory /tmp
    mkdir -p "/usr/lib/jvm"
    mv /tmp/jdk-21* /usr/lib/jvm/java-21-openjdk
    for x in /usr/lib/jvm/java-21-openjdk/bin/*; do
      BIN_NAME=$(echo "$x" | rev | cut -d '/' -f1 | rev)
      update-alternatives --install "/usr/bin/$BIN_NAME" "$BIN_NAME" "$x" 21;
    done
    fix_ownership /usr/lib/jvm/java-21-openjdk/
    ln -s -v /usr/lib/jvm/java-21-openjdk/bin/java /usr/bin/java21
    add-test-command "/usr/lib/jvm/java-21-openjdk/bin/java --version"
    add-test-command "java21 --version"
}

function install_java24() {
    # CODE-CHECK-WHITELIST=add-history,add-aliases,add-to-list
    colorecho "Installing java 24"
    if [[ $(uname -m) = 'x86_64' ]]
    then
        wget -O /tmp/openjdk24-jdk.tar.gz "https://download.java.net/java/GA/jdk24/1f9ff9062db4449d8ca828c504ffae90/36/GPL/openjdk-24_linux-x64_bin.tar.gz"

    elif [[ $(uname -m) = 'aarch64' ]]
    then
        wget -O /tmp/openjdk24-jdk.tar.gz "https://download.java.net/java/GA/jdk24/1f9ff9062db4449d8ca828c504ffae90/36/GPL/openjdk-24_linux-aarch64_bin.tar.gz"
    else
        criticalecho-noexit "This installation function doesn't support architecture $(uname -m)" && return
    fi
    tar -xzf /tmp/openjdk24-jdk.tar.gz --directory /tmp
    mkdir -p "/usr/lib/jvm"
    mv /tmp/jdk-24* /usr/lib/jvm/java-24-openjdk
    for x in /usr/lib/jvm/java-24-openjdk/bin/*; do
      BIN_NAME=$(echo "$x" | rev | cut -d '/' -f1 | rev)
      update-alternatives --install "/usr/bin/$BIN_NAME" "$BIN_NAME" "$x" 24;
    done
    ln -s -v /usr/lib/jvm/java-24-openjdk/bin/java /usr/bin/java24
    add-test-command "/usr/lib/jvm/java-24-openjdk/bin/java --version"
    add-test-command "java24 --version"
}

function install_java25() {
    # CODE-CHECK-WHITELIST=add-history,add-aliases,add-to-list
    # Required by Ghidra 12.2+ (application.java.min=25). Keep default java on 17.
    colorecho "Installing java 25"
    if [[ $(uname -m) = 'x86_64' ]]
    then
        wget -O /tmp/openjdk25-jdk.tar.gz "https://download.java.net/java/GA/jdk25/bd75d5f9689641da8e1daabeccb5528b/36/GPL/openjdk-25_linux-x64_bin.tar.gz"
    elif [[ $(uname -m) = 'aarch64' ]]
    then
        wget -O /tmp/openjdk25-jdk.tar.gz "https://download.java.net/java/GA/jdk25/bd75d5f9689641da8e1daabeccb5528b/36/GPL/openjdk-25_linux-aarch64_bin.tar.gz"
    else
        criticalecho-noexit "This installation function doesn't support architecture $(uname -m)" && return
    fi
    tar -xzf /tmp/openjdk25-jdk.tar.gz --directory /tmp
    rm /tmp/openjdk25-jdk.tar.gz
    mkdir -p "/usr/lib/jvm"
    mv /tmp/jdk-25* /usr/lib/jvm/java-25-openjdk
    for x in /usr/lib/jvm/java-25-openjdk/bin/*; do
      BIN_NAME=$(echo "$x" | rev | cut -d '/' -f1 | rev)
      update-alternatives --install "/usr/bin/$BIN_NAME" "$BIN_NAME" "$x" 25;
    done
    ln -s -v /usr/lib/jvm/java-25-openjdk/bin/java /usr/bin/java25
    add-test-command "/usr/lib/jvm/java-25-openjdk/bin/java --version"
    add-test-command "java25 --version"
}

function add_debian_repository_components() {
    # add non-free non-free-firmware contrib repository
    # adding at the end of the line start with Components of the repository to add
    colorecho "add non-free non-free-firmware contrib repository"
    local source_file="/etc/apt/sources.list.d/debian.sources"
    local out_file="/etc/apt/sources.list.d/debian2.sources"

    while IFS= read -r line; do
      if [[ "$line" == "Components"* ]]; then
        echo "${line} non-free non-free-firmware contrib" >> "$out_file"
      else
        echo "$line" >> "$out_file"
      fi
    done < "$source_file"
    mv "$out_file" "$source_file"
}

function install_asdf() {
    # CODE-CHECK-WHITELIST=add-aliases,add-history
    colorecho "Installing asdf"
    local URL
    # v0.20.1 published with no linux tarballs (immutable release, empty assets).
    # Revert when latest ships amd64/arm64 tar.gz again: restore the API grep below.
    local temp_fix_limit="2027-03-21"
    if check_temp_fix_expiry "$temp_fix_limit"; then
      if [[ $(uname -m) = 'x86_64' ]]; then
        URL="https://github.com/asdf-vm/asdf/releases/download/v0.20.0/asdf-v0.20.0-linux-amd64.tar.gz"
      elif [[ $(uname -m) = 'aarch64' ]]; then
        URL="https://github.com/asdf-vm/asdf/releases/download/v0.20.0/asdf-v0.20.0-linux-arm64.tar.gz"
      else
        criticalecho-noexit "This installation function doesn't support architecture $(uname -m)" && return
      fi
    fi
    # curl --location --silent --output /tmp/asdf-release.json "https://api.github.com/repos/asdf-vm/asdf/releases/latest"
    # if [[ $(uname -m) = 'x86_64' ]]; then
    #     URL=$(grep 'browser_download_url.*asdf.*linux-amd64.tar.gz"' /tmp/asdf-release.json | grep -o 'https://[^"]*')
    # elif [[ $(uname -m) = 'aarch64' ]]; then
    #     URL=$(grep 'browser_download_url.*asdf.*linux-arm64.tar.gz"' /tmp/asdf-release.json | grep -o 'https://[^"]*')
    # else
    #     criticalecho-noexit "This installation function doesn't support architecture $(uname -m)" && return
    # fi
    # if [[ -z "$URL" ]]; then
    #     cat /tmp/asdf-release.json
    # fi
    # rm /tmp/asdf-release.json
    curl --location --output /tmp/asdf.tar.gz "$URL"
    tar -xf /tmp/asdf.tar.gz --directory /tmp
    rm /tmp/asdf.tar.gz
    mv /tmp/asdf /opt/tools/bin/asdf
    set_bin_path
    set_asdf_env
    # asdf completions
    mkdir -p "${ASDF_DATA_DIR:-$HOME/.asdf}/completions"
    asdf completion zsh > "${ASDF_DATA_DIR:-$HOME/.asdf}/completions/_asdf"
    add-test-command "asdf version"
    local version
    version="$(cli_version asdf version)"
    add-to-list "asdf,${version},https://github.com/asdf-vm/asdf,Extendable version manager with support for ruby python go etc"
}

function install_openvpn() {
  # CODE-CHECK-WHITELIST=add-aliases,add-history
  colorecho "Installing OpenVPN"
  fapt openvpn openresolv

  # Fixing openresolv to update /etc/resolv.conf without resolvectl daemon (with a fallback if no DNS server are supplied)
  LINE=$(($(grep -n 'up)' /etc/openvpn/update-resolv-conf | cut -d ':' -f1) +1))
  sed -i "${LINE}"'i cp /etc/resolv.conf /etc/resolv.conf.backup' /etc/openvpn/update-resolv-conf

  LINE=$(($(grep -n 'resolvconf -a' /etc/openvpn/update-resolv-conf | cut -d ':' -f1) +1))
  # shellcheck disable=SC2016
  sed -i "${LINE}"'i [ "$((resolvconf -l "tun*" 2>/dev/null || resolvconf -l "tap*") | grep -vE "^(\s*|#.*)$")" ] && /sbin/resolvconf -u || cp /etc/resolv.conf.backup /etc/resolv.conf' /etc/openvpn/update-resolv-conf
  ((LINE++))
  sed -i "${LINE}"'i rm /etc/resolv.conf.backup' /etc/openvpn/update-resolv-conf

  LINE=$(($(grep -n 'down)' /etc/openvpn/update-resolv-conf | cut -d ':' -f1) +1))
  sed -i "${LINE}"'i cp /etc/resolv.conf /etc/resolv.conf.backup' /etc/openvpn/update-resolv-conf

  LINE=$(($(grep -n 'resolvconf -d' /etc/openvpn/update-resolv-conf | cut -d ':' -f1) +1))
  # shellcheck disable=SC2016
  sed -i "${LINE}"'i [ "$((resolvconf -l "tun*" 2>/dev/null || resolvconf -l "tap*") | grep -vE "^(\s*|#.*)$")" ] && /sbin/resolvconf -u || cp /etc/resolv.conf.backup /etc/resolv.conf' /etc/openvpn/update-resolv-conf
  ((LINE++))
  sed -i "${LINE}"'i rm /etc/resolv.conf.backup' /etc/openvpn/update-resolv-conf

  add-test-command "openvpn --version"
  local version
  version="$(cli_version openvpn --version)"
  add-to-list "OpenVPN,${version},https://openvpn.net/,Open-source VPN that tunnels network traffic over TLS"
}

function install_wireguard() {
  # CODE-CHECK-WHITELIST=add-aliases,add-history
  colorecho "Installing WireGuard"
  fapt wireguard

  # If the script does NOT already contain the src_valid_mark check, apply the patch  (for older version)
  # shellcheck disable=SC2016
  if ! grep -qF '$(sysctl -n net.ipv4.conf.all.src_valid_mark) -ne 1' "$(which wg-quick)"; then
    # shellcheck disable=SC2016
    sed -i 's/\[\[ \$proto == -4 \]\] && cmd sysctl -q net\.ipv4\.conf\.all\.src_valid_mark=1/[[ $proto == -4 ]] \&\& [[ $(sysctl -n net.ipv4.conf.all.src_valid_mark) -ne 1 ]] \&\& cmd sysctl -q net.ipv4.conf.all.src_valid_mark=1/' "$(which wg-quick)"
  fi
  add-test-command "wg-quick -h"
  local version
  version="$(apt_version wireguard)"
  add-to-list "wireguard,${version},https://www.wireguard.com,WireGuard is an extremely simple yet fast and modern VPN that utilizes state-of-the-art cryptography"
}

function install_asciinema() {
    # CODE-CHECK-WHITELIST=add-aliases,add-history
    colorecho "Installing asciinema (cargo, pinned)"
    local temp_fix_limit="2027-03-21"
    if check_temp_fix_expiry "$temp_fix_limit"; then
      # pin for shell-logging (`asciinema rec --stdin --command`); do not float to latest
      # crates.io newest is 3.2.0. GitHub has v3.2.1 but it is not published to crates.io.
      cargo install --root /usr/local/ --bin asciinema --locked --version 3.2.0 asciinema
    fi
    #cargo install --root /usr/local/ --bin asciinema --locked asciinema
    add-test-command "asciinema --version"
    local version
    version="$(go_version asciinema)"
    add-to-list "asciinema,${version},https://github.com/asciinema/asciinema,Terminal session recorder"
}

function install_yq_go() {
  # CODE-CHECK-WHITELIST=add-aliases,add-history
  colorecho "Installing yq-go"
  local VERSION=v4.48.1
  local PLATFORM=linux_amd64
  wget "https://github.com/mikefarah/yq/releases/download/${VERSION}/yq_${PLATFORM}" -O /opt/tools/bin/yq-go
  chmod +x /opt/tools/bin/yq-go
  add-to-list "yq-go,https://github.com/mikefarah/yq,A lightweight and portable command-line YAML JSON INI and XML processor."
}

# Package dedicated to the basic things the env needs
function package_base() {
    local start_time
    local end_time
    start_time=$(date +%s)
    update
    colorecho "Installing apt-fast for faster dep installs"
    apt-get install -y curl sudo wget
    # Sudo keep EXEGOL specific environment variables
    echo 'Defaults env_keep += "EXEGOL_*"' > /etc/sudoers.d/exegol_env
    # splitting curl | bash to avoid having additional logs put in curl output being executed because of catch_and_retry
    curl -sL https://git.io/vokNn -o /tmp/apt-fast-install.sh
    bash /tmp/apt-fast-install.sh
    deploy_exegol
    add_debian_repository_components
    cp -v /root/sources/assets/apt/sources.list.d/* /etc/apt/sources.list.d/
    cp -v /root/sources/assets/apt/preferences.d/* /etc/apt/preferences.d/
    apt-get update
    colorecho "Starting main programs install"
    fapt man git gh glab subversion lsb-release pciutils pkg-config zip unzip kmod gnupg2 wget \
    libffi-dev zsh npm gem automake autoconf make cmake time gcc g++ file lsof \
    less x11-apps net-tools vim nano jq iputils-ping iproute2 tidy plocate libtool \
    dos2unix ftp sshpass telnet nfs-common ncat netcat-traditional socat rdate putty \
    screen p7zip-full p7zip-rar unrar xz-utils xsltproc parallel tree ruby ruby-dev ruby-full bundler \
    nim/sid perl libwww-perl \
    logrotate tmux bat libxml2-utils virtualenv chromium libsasl2-dev \
    libldap2-dev libssl-dev isc-dhcp-client sqlite3 dnsutils samba ssh snmp faketime php \
    python3 python3-dev grc emacs-nox xsel xclip wl-clipboard xxd libnss3-tools htop ripgrep pv
    apt-mark hold tzdata  # Prevent apt upgrade error when timezone sharing is enable

    filesystem
    install_locales
    cp -v /root/sources/assets/shells/exegol_shells_rc /opt/.exegol_shells_rc
    cp -v /root/sources/assets/shells/exegol_command_not_found.sh /opt/.exegol_command_not_found.sh
    cp -v /root/sources/assets/shells/bashrc ~/.bashrc
    # Add /etc/zsh.d directory to import dynamically any script after /etc/zsh/zshrc
    mkdir /etc/zsh.d && echo "test -d /etc/zsh.d && for f in \$(find -L /etc/zsh.d -maxdepth 1 -type f | sort); do source \$f; done" >> /etc/zsh/zshrc
    # Add /etc/bash.d directory to import dynamically any script after /etc/bash.bashrc
    mkdir /etc/bash.d && echo "test -d /etc/bash.d && for f in \$(find -L /etc/bash.d -maxdepth 1 -type f | sort); do source \$f; done" >> /etc/bash.bashrc

    install_asdf

    # setup Python environment
    # the order matters (if 2 is before 3, `python` will point to Python 2)
    #  --> 3.14 required by Empire
    PYTHON_VERSIONS="3.11 3.13 3.14 3.10 2"
    install_pyenv
    pip2 install --no-cache-dir virtualenv
    local v
    for v in $PYTHON_VERSIONS; do
        # shellcheck disable=SC2086
        pip${v} install --upgrade pip
        # shellcheck disable=SC2086
        pip${v} install wheel
    done
    install_pipx

    # change default shell
    chsh -s /bin/zsh

    add-history sshpass
    add-history dnsutils
    add-history samba
    add-history ssh
    add-history snmp
    add-history faketime
    add-history ftp

    add-aliases php
    add-aliases python3
    add-aliases grc
    add-aliases emacs-nox
    add-aliases xsel
    add-aliases wl-clipboard
    add-test-command "xsel --version"
    add-test-command "xclip -version"
    add-test-command "wl-copy --version"
    local version
    version="$(pipx_version tldr)"
    add-to-list "xsel,${version},https://github.com/kfish/xsel,Command-line X11 selection and clipboard utility"
    version="$(pipx_version tldr)"
    add-to-list "xclip,${version},https://github.com/astrand/xclip,Command-line X11 clipboard interface"
    version="$(pipx_version tldr)"
    add-to-list "wl-clipboard,${version},https://github.com/bugaevc/wl-clipboard,Command-line Wayland clipboard utilities (wl-copy / wl-paste)"

    # Rust, Cargo, rvm
    install_rust_cargo
    install_rvm                                         # Ruby Version Manager

    # java11 / java17 / java21 / java25, with java17 as default
    # java11: neo4j / legacy aliases; java21: Burp; java25: Ghidra 12.2+
    install_java11
    install_java17
    install_java21
    #install_java24  # Ready to be install when needed as replacement of java21 ?
    install_java25
    update-alternatives --set java /usr/lib/jvm/java-17-openjdk/bin/java    # Set the default openjdk version to 17
    find /usr/lib/jvm -name 'src.zip' -delete                               # Remove leftover JDK source archives

    install_go                                          # Golang language
    install_ohmyzsh                                     # Awesome shell
    install_fzf                                         # Fuzzy finder
    add-history curl
    install_yarn
    install_pyftpdlib
    install_ultimate_vimrc                              # Make vim usable OOFB
    install_neovim
    install_mdcat                                       # cat markdown files
    add-aliases bat
    add-test-command "bat --version"
    DEBIAN_FRONTEND=noninteractive fapt macchanger      # Macchanger
    install_gf                                          # wrapper around grep
    install_openvpn
    install_wireguard
    install_firefox
    install_asciinema

    cp -v /root/sources/assets/grc/grc.conf /etc/grc.conf # grc

    # logrotate
    mv /root/sources/assets/logrotate/* /etc/logrotate.d/
    chmod 644 /etc/logrotate.d/*

    # tmux
    cp -v /root/sources/assets/shells/tmux.conf ~/.tmux.conf
    touch ~/.hushlogin

    # NVM (install in context)
    zsh -c "source ~/.zshrc && nvm install node && nvm use default"

    # Set Global config path to vendor
    # All programs using bundle will store their deps in vendor/
    bundle config path vendor/

    # OpenSSL activate legacy support
    cat /root/sources/assets/patches/openssl.patch >> /etc/ssl/openssl.cnf
    add-test-command "echo -n '1337' | openssl dgst -md4"
    add-test-command "python3 -c 'import hashlib;print(hashlib.new(\"md4\", \"1337\".encode()).digest())'"

    # Global python dependencies
    pip3 install -r /root/sources/assets/python/requirements.txt

    install_exegol-history

    # TLDR
    pipx install --system-site-packages tldr
    /root/.local/bin/tldr -u

    post_install
    end_time=$(date +%s)
    local elapsed_time=$((end_time - start_time))
    colorecho "Package base completed in $elapsed_time seconds."
}
