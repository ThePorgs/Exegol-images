#!/bin/bash
# Author: The Exegol Project

source common.sh

function install_ad_apt_tools() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing AD apt tools"
    fapt samdump2 smbclient onesixtyone nbtscan ldap-utils krb5-user

    add-history samdump2
    add-history smbclient
    add-history onesixtyone
    add-history nbtscan
    add-history ldapsearch
    add-history kerberos

    add-test-command "samdump2 -h|& grep 'enable debugging'"        # Dumps Windows 2k/NT/XP/Vista password hashes
    add-test-command "smbclient --help"                             # Small dynamic library that allows iOS apps to access SMB/CIFS file servers
    add-test-command "onesixtyone 127.0.0.1 public"                 # SNMP scanning
    add-test-command "nbtscan 127.0.0.1"                            # NetBIOS scanning tool
    add-test-command "ldapsearch --help|& grep 'Search options'"    # Perform queries on a LDAP server
    add-test-command "klist -V"

    local version
    version="$(apt_version samdump2)"
    add-to-list "samdump2,${version},https://github.com/azan121468/SAMdump2,A tool to dump Windows NT/2k/XP/Vista password hashes from SAM files"
    version="$(apt_version smbclient)"
    add-to-list "smbclient,${version},https://github.com/samba-team/samba,SMBclient is a command-line utility that allows you to access Windows shared resources"
    version="$(apt_version onesixtyone)"
    add-to-list "onesixtyone,${version},https://github.com/trailofbits/onesixtyone,onesixtyone is an SNMP scanner which utilizes a sweep technique to achieve very high performance."
    version="$(apt_version nbtscan)"
    add-to-list "nbtscan,${version},https://github.com/charlesroelli/nbtscan,NBTscan is a program for scanning IP networks for NetBIOS name information."
    version="$(cli_version klist -V)"
    add-to-list "ldapsearch,${version},https://wiki.debian.org/LDAP/LDAPUtils,Search for and display entries (ldap)"
}

function install_asrepcatcher() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing ASRepCatcher"
    pipx install --system-site-packages git+https://github.com/Yaxxine7/ASRepCatcher
    add-history asrepcatcher
    add-test-command "ASRepCatcher --help"
    local version
    version="$(pipx_version ASRepCatcher)"
    add-to-list "asrepcatcher,${version},https://github.com/Yaxxine7/ASRepCatcher,Make your VLAN ASREProastable."
}

function install_pretender() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing Pretender"
    go install -v github.com/RedTeamPentesting/pretender@latest
    asdf reshim golang
    add-history pretender
    add-test-command "pretender --help |& grep pretender"
    local version
    version="$(go_version pretender)"
    add-to-list "pretender,${version},https://github.com/RedTeamPentesting/pretender,an mitm tool for helping with relay attacks."
}

function install_responder() {
    colorecho "Installing Responder"
    git -C /opt/tools/ clone --depth 1 https://github.com/lgandx/Responder
    cd /opt/tools/Responder || exit
    fapt gcc-mingw-w64-x86-64
    python3 -m venv --system-site-packages ./venv
    source ./venv/bin/activate
    pip3 install -r requirements.txt
    # following requirements needed by MultiRelay.py
    pip3 install pycryptodomex six
    deactivate
    sed -i 's/ Random/ 1122334455667788/g' /opt/tools/Responder/Responder.conf
    sed -i 's/files\/AccessDenied.html/\/opt\/tools\/Responder\/files\/AccessDenied.html/g' /opt/tools/Responder/Responder.conf
    sed -i 's/files\/BindShell.exe/\/opt\/tools\/Responder\/files\/BindShell.exe/g' /opt/tools/Responder/Responder.conf
    sed -i 's/certs\/responder.crt/\/opt\/tools\/Responder\/certs\/responder.crt/g' /opt/tools/Responder/Responder.conf
    sed -i 's/certs\/responder.key/\/opt\/tools\/Responder\/certs\/responder.key/g' /opt/tools/Responder/Responder.conf
    x86_64-w64-mingw32-gcc /opt/tools/Responder/tools/MultiRelay/bin/Runas.c -o /opt/tools/Responder/tools/MultiRelay/bin/Runas.exe -municode -lwtsapi32 -luserenv
    x86_64-w64-mingw32-gcc /opt/tools/Responder/tools/MultiRelay/bin/Syssvc.c -o /opt/tools/Responder/tools/MultiRelay/bin/Syssvc.exe -municode
    /opt/tools/Responder/certs/gen-self-signed-cert.sh
    add-aliases responder
    add-history responder
    add-test-command "Responder.py --version"
    add-test-command "RunFinger.py --help"
    add-test-command "MultiRelay.py --help"
    local version
    version="$(git_version /opt/tools/Responder)"
    add-to-list "responder,${version},https://github.com/lgandx/Responder,a LLMNR / NBT-NS and MDNS poisoner."
}

function install_sprayhound() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing sprayhound"
    pipx install --system-site-packages git+https://github.com/Hackndo/sprayhound
    add-history sprayhound
    add-test-command "sprayhound --help"
    local version
    version="$(pipx_version sprayhound)"
    add-to-list "sprayhound,${version},https://github.com/Hackndo/Sprayhound,Active Directory password audit tool."
}

function install_smartbrute() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing smartbrute"
    pipx install --system-site-packages git+https://github.com/ShutdownRepo/smartbrute
    add-history smartbrute
    add-test-command "smartbrute --help"
    local version
    version="$(pipx_version smartbrute)"
    add-to-list "smartbrute,${version},https://github.com/ShutdownRepo/SmartBrute,The smart password spraying and bruteforcing tool for Active Directory Domain Services."
}

function install_ldapdomaindump() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing ldapdomaindump"
    # Remove --system-site-packages because the ldapdomaindump package conflicts with the base package
    pipx install --system-site-packages git+https://github.com/dirkjanm/ldapdomaindump
    add-history ldapdomaindump
    add-test-command "ldapdomaindump --help"
    local version
    version="$(pipx_version ldapdomaindump)"
    add-to-list "ldapdomaindump,${version},https://github.com/dirkjanm/ldapdomaindump,A tool for dumping domain data from an LDAP service"
}

function install_adwsdomaindump() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing adwsdomaindump"
    pipx install --system-site-packages git+https://github.com/mverschu/adwsdomaindump
    add-history adwsdomaindump
    add-test-command "adwsdomaindump --help"
    local version
    version="$(pipx_version adwsdomaindump)"
    add-to-list "adwsdomaindump,${version},https://github.com/mverschu/adwsdomaindump,A tool for dumping domain data via ADWS for evasion purposes."
}

function install_bloodhound-py() {
    colorecho "Installing and Python ingestor for BloodHound"
    pipx install --system-site-packages git+https://github.com/fox-it/BloodHound.py
    add-aliases bloodhound-py
    add-history bloodhound-py
    add-test-command "bloodhound.py --help"
    local version
    version="$(pipx_version bloodhound)"
    add-to-list "bloodhound.py,${version},https://github.com/fox-it/BloodHound.py,BloodHound ingestor in Python."
}


function install_bloodhound-ce-py() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing and Python ingestor for BloodHound-CE"
    git -C /opt/tools/ clone --branch bloodhound-ce --depth 1 https://github.com/dirkjanm/BloodHound.py BloodHound-CE.py
    cd /opt/tools/BloodHound-CE.py || exit
    python3 -m venv --system-site-packages ./venv
    source ./venv/bin/activate
    pip3 install .
    deactivate
    ln -v -s /opt/tools/BloodHound-CE.py/venv/bin/bloodhound-ce-python /opt/tools/bin/bloodhound-ce.py
    add-history bloodhound-ce-py
    add-test-command "bloodhound-ce.py --help"
    local version
    version="$(git_version /opt/tools/BloodHound-CE.py)"
    add-to-list "bloodhound-ce.py,${version},https://github.com/fox-it/BloodHound.py,BloodHound-CE ingestor in Python."
}

function install_bloodhound() {
    colorecho "Installing BloodHound from sources"
    git -C /opt/tools/ clone --depth 1 https://github.com/BloodHoundAD/BloodHound/
    mv /opt/tools/BloodHound /opt/tools/BloodHound4
    zsh -c "source ~/.zshrc && cd /opt/tools/BloodHound4 && nvm install 16.13.0 && nvm use 16.13.0 && npm install -g electron-packager && npm install && npm run build:linux && nvm use default"
    if [[ $(uname -m) = 'x86_64' ]]
    then
        ln -s /opt/tools/BloodHound4/BloodHound-linux-x64/BloodHound /opt/tools/BloodHound4/BloodHound
    elif [[ $(uname -m) = 'aarch64' ]]
    then
        fapt libgbm1
        ln -s /opt/tools/BloodHound4/BloodHound-linux-arm64/BloodHound /opt/tools/BloodHound4/BloodHound
    elif [[ $(uname -m) = 'armv7l' ]]
    then
        fapt libgbm1
        ln -s /opt/tools/BloodHound4/BloodHound-linux-armv7l/BloodHound /opt/tools/BloodHound4/BloodHound
    else
        criticalecho-noexit "This installation function doesn't support architecture $(uname -m)" && return
    fi
    mkdir -p ~/.config/bloodhound
    cp -v /root/sources/assets/bloodhound/config.json ~/.config/bloodhound/config.json
    cp -v /root/sources/assets/bloodhound/customqueries.json ~/.config/bloodhound/customqueries.json
    case "$(uname -m)" in x86_64) bh_arch=x64;; aarch64) bh_arch=arm64;; armv7l) bh_arch=armv7l;; esac
    find /opt/tools/BloodHound4 -maxdepth 1 -name 'BloodHound-linux-*' ! -name "BloodHound-linux-${bh_arch}" -exec rm -rf {} +
    rm -rf /opt/tools/BloodHound4/node_modules
    zsh -c "source ~/.zshrc && nvm uninstall 16.13.0"
    add-aliases bloodhound
    add-history bloodhound
    add-test-command "ldd /opt/tools/BloodHound4/BloodHound"
    local version
    version="$(git_version /opt/tools/BloodHound4)"
    add-to-list "bloodhound,${version},https://github.com/BloodHoundAD/BloodHound,Active Directory security tool for reconnaissance and attacking AD environments."
}

function install_bloodhound-ce() {
    # CODE-CHECK-WHITELIST=add-aliases,add-history
    colorecho "Installing BloodHound-CE"

    # Ingestors: bloodhound-ce requires the ingestors to be in a specific directory and checks that when starting, they need to be downloaded here
    local bloodhoundce_path="/opt/tools/BloodHound-CE/"
    local sharphound_path="${bloodhoundce_path}/collectors/sharphound/"
    local azurehound_path="${bloodhoundce_path}/collectors/azurehound/"
    mkdir -p "${bloodhoundce_path}"
    mkdir -p "${sharphound_path}"
    mkdir -p "${azurehound_path}"

    local curl_tempfile
    curl_tempfile=$(mktemp)
    [[ -f "${curl_tempfile}" ]] || exit

    # Installing & Configuring the database
    fapt postgresql postgresql-client

    # only expose postgresql on localhost
    local pg_conf
    pg_conf=$(echo /etc/postgresql/*/main/postgresql.conf)
    sed -i 's/#listen_addresse/listen_addresse/' "$pg_conf"
    service postgresql start

    # avoid permissions issues when impersonating postgres
    cd /tmp || exit
    sudo -u postgres psql -c "CREATE USER bloodhound WITH PASSWORD 'exegol4thewin';"
    sudo -u postgres psql -c "CREATE DATABASE bloodhound;"
    sudo -u postgres psql -c "ALTER DATABASE bloodhound OWNER TO bloodhound;"
    service postgresql stop

    # Build BloodHound-CE
    local latestRelease
    # Had to output into a tempfile as the Exegol's wrapper for curl breaks stdout
    curl --location --silent "https://api.github.com/repos/SpecterOps/BloodHound/releases" -o "${curl_tempfile}"
    latestRelease=$(jq --raw-output 'first(.[] | select(.tag_name | contains("-rc") | not) | .tag_name)' "${curl_tempfile}")
    git -C "${bloodhoundce_path}" clone --depth 1 --branch "${latestRelease}" "https://github.com/SpecterOps/BloodHound.git" src
    cd "${bloodhoundce_path}/src/" || exit

    # Reference: https://github.com/SpecterOps/BloodHound/blob/main/dockerfiles/bloodhound.Dockerfile
    # BloodHound workspaces expect globalThis.crypto during build (Node >=19).
    source ~/.nvm/nvm.sh
    nvm install 20
    nvm use 20
    yarn install
    yarn build
    mkdir -p ./cmd/api/src/api/static/assets
    cp -r ./cmd/ui/dist/. ./cmd/api/src/api/static/assets

    # Build the API
    asdf set golang 1.26.1

    # PostgreSQL 15 rejects inline `STORAGE MAIN` in BHCE SQL migrations (still present in v9.7.1 init.sql).
    # Patch all embedded migration SQL files before go build. See upstream-issues/bloodhound-ce-storage-main.md
    # Revert when upstream removes STORAGE MAIN from migrations:
    #   remove the temp_fix_limit block below and keep only the go build step.
    local temp_fix_limit="2027-03-21"
    if check_temp_fix_expiry "$temp_fix_limit"; then
        find ./cmd/api/src/database/migration/migrations -name '*.sql' -exec sed -i 's/[[:space:]]*STORAGE MAIN//' {} +
    fi

    # Stamp binary version from the cloned release tag (was hardcoded 8.0.1).
    # Same approach as upstream dockerfiles/bloodhound.Dockerfile (ldflag-builder).
    local bh_version="${latestRelease#v}"
    local bh_major bh_minor bh_patch
    IFS=. read -r bh_major bh_minor bh_patch <<< "${bh_version}"
    local version_pkg="github.com/specterops/bloodhound/cmd/api/src/version"
    go build -C cmd/api/src -o "${bloodhoundce_path}/bloodhound" \
        -ldflags "-X '${version_pkg}.majorVersion=${bh_major}' -X '${version_pkg}.minorVersion=${bh_minor}' -X '${version_pkg}.patchVersion=${bh_patch}'" \
        github.com/specterops/bloodhound/cmd/api/src/cmd/bhapi

    # Force remove go and yarn cache that are not stored in standard locations
    rm -rf "${bloodhoundce_path}/src/cache" "${bloodhoundce_path}/src/.yarn/cache"

    ## SharpHound
    local sharphound_url
    local sharphound_name
    local sharphound_name_lowercase
    curl --location --silent "https://api.github.com/repos/BloodHoundAD/SharpHound/releases/latest" -o "${curl_tempfile}"
    sharphound_url=$(jq --raw-output '.assets[].browser_download_url | select(contains("debug") | not) | select(contains("sha256") | not)' "${curl_tempfile}")
    sharphound_name=$(jq --raw-output '.assets[].name | select(contains("debug") | not) | select(contains("sha256") | not)' "${curl_tempfile}")
    # lowercase fix: https://github.com/ThePorgs/Exegol-images/pull/405
    sharphound_name_lowercase=$(jq --raw-output '.assets[].name | ascii_downcase | select(contains("debug") | not) | select(contains("sha256") | not)' "${curl_tempfile}")
    wget --directory-prefix "${sharphound_path}" "${sharphound_url}"
    if [[ ! -f "${sharphound_path}/${sharphound_name}" ]]; then
        echo "Error: SharpHound file '${sharphound_name}' was not downloaded successfully to '${sharphound_path}'."
        exit 1
    fi
    mv "${sharphound_path}/${sharphound_name}" "${sharphound_path}/${sharphound_name_lowercase}"
    # Unlike Azurehound, upstream does not provide a sha256 file to check the integrity
    sha256sum "${sharphound_path}/${sharphound_name_lowercase}" > "${sharphound_path}/${sharphound_name_lowercase}.sha256"

    ## AzureHound
    local azurehound_url_amd64
    local azurehound_url_amd64_sha256
    local azurehound_url_arm64
    local azurehound_url_arm64_sha256
    local azurehound_version
    curl --location --silent "https://api.github.com/repos/BloodHoundAD/AzureHound/releases/latest" -o "${curl_tempfile}"
    azurehound_version=$(jq --raw-output '.tag_name' "${curl_tempfile}")
    azurehound_url_amd64=$(jq --raw-output '.assets[].browser_download_url | select (endswith("_linux_amd64.zip"))' "${curl_tempfile}")
    azurehound_url_amd64_sha256=$(jq --raw-output '.assets[].browser_download_url | select (endswith("_linux_amd64.zip.sha256"))' "${curl_tempfile}")
    azurehound_url_arm64=$(jq --raw-output '.assets[].browser_download_url | select (endswith("_linux_arm64.zip"))' "${curl_tempfile}")
    azurehound_url_arm64_sha256=$(jq --raw-output '.assets[].browser_download_url | select (endswith("_linux_arm64.zip.sha256"))' "${curl_tempfile}")
    rm "${curl_tempfile}"
    wget --directory-prefix "${azurehound_path}" "${azurehound_url_amd64}"
    # Extract filename from URL for AMD64
    local azurehound_amd64_filename
    azurehound_amd64_filename=$(basename "${azurehound_url_amd64}")
    wget --directory-prefix "${azurehound_path}" "${azurehound_url_amd64_sha256}"
    [[ -f "${azurehound_path}/${azurehound_amd64_filename}" ]] || exit
    [[ -f "${azurehound_path}/${azurehound_amd64_filename}.sha256" ]] || exit

    # Extract filename from URL for ARM64
    local azurehound_arm64_filename
    azurehound_arm64_filename=$(basename "${azurehound_url_arm64}")
    wget --directory-prefix "${azurehound_path}" "${azurehound_url_arm64}"
    wget --directory-prefix "${azurehound_path}" "${azurehound_url_arm64_sha256}"
    [[ -f "${azurehound_path}/${azurehound_arm64_filename}" ]] || exit
    [[ -f "${azurehound_path}/${azurehound_arm64_filename}.sha256" ]] || exit
    (cd "${azurehound_path}"; sha256sum --check --warn ./*.sha256) || exit
    7z a -tzip -mx9 "${azurehound_path}/azurehound-${azurehound_version}.zip" "${azurehound_path}/azurehound-*"
    # Upstream does not provide a sha256 file for the archive to check the integrity
    sha256sum "${azurehound_path}/azurehound-${azurehound_version}.zip" > "${azurehound_path}/azurehound-${azurehound_version}.zip.sha256"

    # Files and directories
    # work directory required by bloodhound
    mkdir -p "${bloodhoundce_path}/work"
    cp -v /root/sources/assets/bloodhound-ce/bloodhound-ce /opt/tools/bin/
    cp -v /root/sources/assets/bloodhound-ce/bloodhound-ce-reset /opt/tools/bin/
    cp -v /root/sources/assets/bloodhound-ce/bloodhound-ce-stop /opt/tools/bin/
    chmod +x /opt/tools/bin/bloodhound-ce*

    # Configuration
    cp -v /root/sources/assets/bloodhound-ce/bloodhound.config.json "${bloodhoundce_path}"

    rm -r "${bloodhoundce_path}/src"

    # the following test command probably needs to be changed. No idea how we can make sure bloodhound-ce works as intended.
    add-test-command "/opt/tools/BloodHound-CE/bloodhound --version |& grep 'Bloodhound API Version: v'"
    add-test-command "service postgresql start && sleep 5 && PGPASSWORD=exegol4thewin psql -U bloodhound -d bloodhound -h localhost -c '\l' && service postgresql stop"
    local version
    version="$(normalize_version "${latestRelease}")"
    add-to-list "BloodHound-CE,${version},https://github.com/SpecterOps/BloodHound,Active Directory security tool for reconnaissance and attacking AD environments (Community Edition)"
}

function install_cypheroth() {
    colorecho "Installing cypheroth"
    git -C /opt/tools/ clone --depth 1 https://github.com/seajaysec/cypheroth
    add-aliases cypheroth
    add-history cypheroth
    add-test-command "cypheroth.sh --help|& grep 'Example with Defaults:'"
    local version
    version="$(git_version /opt/tools/cypheroth)"
    add-to-list "cyperoth,${version},https://github.com/seajaysec/cypheroth,Automated extensible toolset that runs cypher queries against Bloodhound's Neo4j backend and saves output to spreadsheets."
}

function install_mitm6_pip() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing mitm6 with pip"
    pipx install --system-site-packages mitm6
    add-history mitm6
    add-test-command "mitm6 --help"
    local version
    version="$(pipx_version mitm6)"
    add-to-list "mitm6,${version},https://github.com/fox-it/mitm6,Tool to conduct a man-in-the-middle attack against IPv6 protocols."
}

function install_impacket() {
    colorecho "Installing Impacket scripts (Exegol fork)"
    pipx install --system-site-packages git+https://github.com/ThePorgs/impacket
    # Pycryptodome because: https://github.com/fortra/impacket/issues/1634
    pipx inject impacket chardet pycryptodome
    cp -v /root/sources/assets/grc/conf.ntlmrelayx /usr/share/grc/conf.ntlmrelayx
    cp -v /root/sources/assets/grc/conf.secretsdump /usr/share/grc/conf.secretsdump
    cp -v /root/sources/assets/grc/conf.getgpppassword /usr/share/grc/conf.getgpppassword
    cp -v /root/sources/assets/grc/conf.rbcd /usr/share/grc/conf.rbcd
    cp -v /root/sources/assets/grc/conf.describeTicket /usr/share/grc/conf.describeTicket
    cp -v /root/sources/assets/grc/conf.raiseChild /usr/share/grc/conf.raiseChild
    add-aliases impacket
    add-history impacket
    # making sure we have the right mention of the fork
    add-test-command "ntlmrelayx.py --help |& grep 'Impacket (Exegol fork)'"
    add-test-command "ntlmrelayx.py --help"
    add-test-command "secretsdump.py --help"
    add-test-command "Get-GPPPassword.py --help"
    add-test-command "getST.py --help |& grep 'u2u'"
    add-test-command "ticketer.py --help |& grep impersonate"
    add-test-command "ticketer.py --help |& grep hours"
    add-test-command "ticketer.py --help |& grep extra-pac"
    add-test-command "dacledit.py --help"
    add-test-command "describeTicket.py --help"
    local version
    version="$(pipx_version impacket)"
    add-to-list "impacket,${version},https://github.com/ThePorgs/impacket,Set of tools for working with network protocols (ThePorgs version)."
}

function install_impacket_og() {
    # CODE-CHECK-WHITELIST=add-history
    colorecho "Installing Impacket scripts (original)"
    git -C /opt/tools/ clone --depth 1 https://github.com/fortra/impacket impacket-og
    cd /opt/tools/impacket-og || exit
    python3 -m venv --system-site-packages ./venv
    source ./venv/bin/activate
    pip3 install .
    pip3 install chardet pycryptodome # simply replicating what we do in install_impacket(), not 100% sure this is needed
    deactivate

    # Generate aliases dynamically for all impacket-og scripts
    colorecho "Generating aliases for impacket-og scripts..."
    alias_file="/opt/.exegol_aliases"
    impacket_og_dir="/opt/tools/impacket-og"
    examples_dir="${impacket_og_dir}/examples"
    venv_python="${impacket_og_dir}/venv/bin/python3"

    # aliases for scripts in the examples directory
    if [ -d "$examples_dir" ]; then
        while read -r script_path; do
            script_name="$(basename "$script_path")"
            alias_name="${script_name%.py}-og.py"
            echo "alias ${alias_name}=\"${venv_python} ${script_path}\"" >> "$alias_file"
        done < <(find "$examples_dir" -maxdepth 1 -type f -name '*.py' | sort)
    fi

    add-aliases impacket-og
    add-test-command "ntlmrelayx-og.py --help"
    add-test-command "secretsdump-og.py --help"
    local version
    version="$(git_version /opt/tools/impacket)"
    add-to-list "impacket,${version},https://github.com/fortra/impacket,Set of tools for working with network protocols (original version)."
}

function install_pykek() {
    colorecho "Installing Python Kernel Exploit Kit (pykek) for MS14-068"
    git -C /opt/tools/ clone --depth 1 https://github.com/preempt/pykek
    add-aliases pykek
    add-history pykek
    add-test-command "ms14-068.py |& grep '<clearPassword>'"
    local version
    version="$(git_version /opt/tools/pykek)"
    add-to-list "pykek,${version},https://github.com/preempt/pykek,PyKEK (Python Kerberos Exploitation Kit) a python library to manipulate KRB5-related data."
}

function install_lsassy() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing lsassy"
    pipx install --system-site-packages lsassy
    add-history lsassy
    add-test-command "lsassy --version"
    local version
    version="$(pipx_version lsassy)"
    add-to-list "lsassy,${version},https://github.com/Hackndo/lsassy,Windows secrets and passwords extraction tool."
}

function install_privexchange() {
    colorecho "Installing privexchange"
    git -C /opt/tools/ clone --depth 1 https://github.com/dirkjanm/PrivExchange
    cd /opt/tools/PrivExchange || exit
    python3 -m venv --system-site-packages ./venv
    source ./venv/bin/activate
    pip3 install impacket
    deactivate
    add-aliases privexchange
    add-history privexchange
    add-test-command "privexchange.py --help"
    local version
    version="$(git_version /opt/tools/PrivExchange)"
    add-to-list "privexchange,${version},https://github.com/dirkjanm/PrivExchange,a tool to perform attacks against Microsoft Exchange server using NTLM relay techniques"
}

function install_ruler() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Downloading ruler and form templates from source..."
    asdf set golang 1.26.1
    go install -v github.com/sensepost/ruler@latest
    asdf reshim golang
    add-history ruler
    add-test-command "ruler --version"
    local version
    version="$(go_version ruler)"
    add-to-list "ruler,${version},https://github.com/sensepost/ruler,Outlook Rules exploitation framework."
}

function install_upx() {
    # CODE-CHECK-WHITELIST=add-aliases,add-history
    colorecho "Installing upx"
    if [[ $(uname -m) = 'x86_64' ]]
    then
        local arch="amd64"

    elif [[ $(uname -m) = 'aarch64' ]]
    then
        local arch="arm64"
    else
        criticalecho-noexit "This installation function doesn't support architecture $(uname -m)" && return
    fi
    local upx_url
    upx_url=$(curl --location --silent "https://api.github.com/repos/upx/upx/releases/latest" | grep 'browser_download_url.*upx.*'"$arch"'.*tar.xz"' | grep -o 'https://[^"]*')
    curl --location -o /tmp/upx.tar.xz "$upx_url"
    tar -xf /tmp/upx.tar.xz --directory /tmp
    rm /tmp/upx.tar.xz
    mv /tmp/upx* /opt/tools/upx
    ln -v -s /opt/tools/upx/upx /opt/tools/bin/upx
    ln -v -s upx /opt/tools/bin/upx-ucl
    add-test-command "upx --help"
    local version
    version="$(cli_version upx --version)"
    add-to-list "upx,${version},https://github.com/upx/upx,UPX is an advanced executable packer"
}

function install_darkarmour() {
    colorecho "Installing darkarmour"
    fapt mingw-w64-tools mingw-w64-common g++-mingw-w64 gcc-mingw-w64 osslsigncode
    install_upx
    git -C /opt/tools/ clone --depth 1 https://github.com/bats3c/darkarmour
    add-aliases darkarmour
    add-history darkarmour
    add-test-command "darkarmour.py --help"
    local version
    version="$(git_version /opt/tools/darkarmour)"
    add-to-list "darkarmour,${version},https://github.com/bats3c/darkarmour,Obfuscate Windows payloads to evade antivirus"
}

function install_amber() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing amber"
    # Installing keystone requirement
    git -C /opt/tools/ clone --depth 1 https://github.com/EgeBalci/keystone
    cd /opt/tools/keystone || exit
    mkdir build && cd build || exit
    ../make-lib.sh
    cmake -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=OFF -DLLVM_TARGETS_TO_BUILD="AArch64;X86" -G "Unix Makefiles" ..
    make -j
    make install && ldconfig
    # Installing amber
    go install -v github.com/EgeBalci/amber@latest
    asdf reshim golang
    add-history amber
    add-test-command "amber --help"
    local version
    version="$(go_version amber)"
    add-to-list "amber,${version},https://github.com/EgeBalci/amber,Pack a Windows executable into position-independent shellcode"
}

function install_powershell() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing powershell"
    if /opt/tools/bin/powershell -Version; then
      colorecho "powershell seems already installed, skipping..."
      return
    else
      if [[ $(uname -m) = 'x86_64' ]]
      then
          curl -L -o /tmp/powershell.tar.gz https://github.com/PowerShell/PowerShell/releases/download/v7.3.4/powershell-7.3.4-linux-x64.tar.gz
      elif [[ $(uname -m) = 'aarch64' ]]
      then
          curl -L -o /tmp/powershell.tar.gz https://github.com/PowerShell/PowerShell/releases/download/v7.3.4/powershell-7.3.4-linux-arm64.tar.gz
      elif [[ $(uname -m) = 'armv7l' ]]
      then
          curl -L -o /tmp/powershell.tar.gz https://github.com/PowerShell/PowerShell/releases/download/v7.3.4/powershell-7.3.4-linux-arm32.tar.gz
      else
          criticalecho-noexit "This installation function doesn't support architecture $(uname -m)" && return
      fi
      mkdir -v -p /opt/tools/powershell/7
      tar xvfz /tmp/powershell.tar.gz -C /opt/tools/powershell/7
      chmod -v +x /opt/tools/powershell/7/pwsh
      rm -v /tmp/powershell.tar.gz
      ln -v -s /opt/tools/powershell/7/pwsh /opt/tools/bin/pwsh
      ln -v -s /opt/tools/powershell/7/pwsh /opt/tools/bin/powershell
      add-history powershell
      add-test-command "powershell -Version"
      local version
      version="$(cli_version powershell -Version)"
      add-to-list "powershell,${version},https://github.com/PowerShell/PowerShell,a command-line shell and scripting language designed for system administration and automation"
    fi
}

function install_krbrelayx() {
    colorecho "Installing krbrelayx"
    git -C /opt/tools/ clone --depth 1 https://github.com/dirkjanm/krbrelayx
    cd /opt/tools/krbrelayx || exit
    python3 -m venv --system-site-packages ./venv
    source ./venv/bin/activate
    # addspn.py imports ldap3_ad_auth. That package needs impacket>=0.13.1.
    pip3 install dnspython ldap3 impacket dsinternals ldap3-ad-auth
    deactivate
    cp -v /root/sources/assets/grc/conf.krbrelayx /usr/share/grc/conf.krbrelayx
    add-aliases krbrelayx
    add-history krbrelayx
    add-test-command "krbrelayx.py --help"
    add-test-command "addspn.py --help"
    add-test-command "printerbug.py --help"
    local version
    version="$(git_version /opt/tools/krbrelayx)"
    add-to-list "krbrelayx,${version},https://github.com/dirkjanm/krbrelayx,a tool for performing Kerberos relay attacks"
}

function install_evilwinrm() {
    colorecho "Installing evil-winrm"
    rvm use 3.2.2@evil-winrm --create
    gem install evil-winrm
    rvm use 3.2.2@default
    add-aliases evil-winrm
    add-history evil-winrm
    add-test-command "evil-winrm --help"
    local version
    version="$(gem_version evil-winrm)"
    add-to-list "evilwinrm,${version},https://github.com/Hackplayers/evil-winrm,Tool to connect to a remote Windows system with WinRM."
}

function install_pypykatz() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing pypykatz"
    # without following fix, tool raises "oscrypto.errors.LibraryNotFoundError: Error detecting the version of libcrypto"
    # see https://github.com/wbond/oscrypto/issues/78 - still open as of 2026-09-21, no PyPI release after 1.3.0
    local temp_fix_limit="2027-03-21"
    if check_temp_fix_expiry "$temp_fix_limit"; then
      git -C /opt/tools/ clone --depth 1 https://github.com/skelsec/pypykatz
      cd /opt/tools/pypykatz || exit
      python3 -m venv --system-site-packages ./venv
      source ./venv/bin/activate
      pip3 install .
      pip3 install --force oscrypto@git+https://github.com/wbond/oscrypto.git
      ln -v -s /opt/tools/pypykatz/venv/bin/pypykatz /opt/tools/bin/pypykatz
      deactivate
    fi
    # pipx install --system-site-packages pypykatz
    add-history pypykatz
    add-test-command "pypykatz version"
    add-test-command "pypykatz crypto nt 'exegol4thewin'"
    local version
    version="$(git_version /opt/tools/pypykatz)"
    add-to-list "pypykatz,${version},https://github.com/skelsec/pypykatz,a Python library for mimikatz-like functionality"
    add-suggestions "pypykatz,mimikatz"
}

function install_krbjack() {
    # CODE-CHECK-WHITELIST=add-aliases,add-history
    colorecho "Installing krbjack"
    pipx install --system-site-packages krbjack
    add-test-command "krbjack --help"
    local version
    version="$(pipx_version krbjack)"
    add-to-list "krbjack,${version},https://github.com/almandin/krbjack,A Kerberos AP-REQ hijacking tool with DNS unsecure updates abuse."
}

function install_enyx() {
    colorecho "Installing enyx"
    git -C /opt/tools/ clone --depth 1 https://github.com/trickster0/Enyx
    add-aliases enyx
    add-history enyx
    add-test-command "enyx.py"
    local version
    version="$(git_version /opt/tools/Enyx)"
    add-to-list "enyx,${version},https://github.com/trickster0/enyx,Enumerate SNMP services over IPv6."
}

function install_enum4linux-ng() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing enum4linux-ng"
    pipx install --system-site-packages git+https://github.com/cddmp/enum4linux-ng
    add-history enum4linux-ng
    add-test-command "enum4linux-ng --help"
    local version
    version="$(pipx_version enum4linux-ng)"
    add-to-list "enum4linux-ng,${version},https://github.com/cddmp/enum4linux-ng,Tool for enumerating information from Windows and Samba systems."
    add-suggestions "enum4linux-ng,enum4linux"
}

function install_zerologon() {
    colorecho "Pulling CVE-2020-1472 exploit and scan scripts"
    mkdir /opt/tools/zerologon
    cd /opt/tools/zerologon || exit
    python3 -m venv --system-site-packages ./venv
    source ./venv/bin/activate
    pip3 install impacket
    deactivate
    git -C /opt/tools/zerologon clone --depth 1 https://github.com/SecuraBV/CVE-2020-1472 zerologon-scan
    git -C /opt/tools/zerologon clone --depth 1 https://github.com/dirkjanm/CVE-2020-1472 zerologon-exploit
    add-aliases zerologon
    add-history zerologon
    add-test-command "zerologon-scan.py |& grep Usage"
    local version
    version="$(git_version /opt/tools/zerologon)"
    add-to-list "zerologon,${version},https://github.com/SecuraBV/CVE-2020-1472,Exploit for the Zerologon vulnerability (CVE-2020-1472)."
}

function install_libmspack() {
    colorecho "Installing libmspack"
    git -C /opt/tools/ clone --depth 1 https://github.com/kyz/libmspack.git
    cd /opt/tools/libmspack/libmspack || exit
    ./rebuild.sh
    ./configure
    make
    add-aliases libmspack
    add-history libmspack
    add-test-command "oabextract"
    local version
    version="$(git_version /opt/tools/libmspack)"
    add-to-list "libmspack,${version},https://github.com/kyz/libmspack,C library for Microsoft compression formats."
}

function install_windapsearch-go() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing Go windapsearch"
    # Install mage dependency
    git -C /opt/tools/ clone --depth 1 https://github.com/magefile/mage
    cd /opt/tools/mage || exit
    go run bootstrap.go
    asdf reshim golang
    # Install windapsearch tool
    git -C /opt/tools/ clone --depth 1 https://github.com/ropnop/go-windapsearch
    cd /opt/tools/go-windapsearch || exit
    mage build
    ln -v -s /opt/tools/go-windapsearch/windapsearch /opt/tools/bin/windapsearch
    add-history windapsearch
    add-test-command "windapsearch --version"
    local version
    version="$(cli_version windapsearch --version)"
    add-to-list "windapsearch-go,${version},https://github.com/ropnop/go-windapsearch/,Active Directory enumeration tool."
}

function install_oaburl() {
    colorecho "Downloading oaburl.py"
    mkdir /opt/tools/OABUrl
    wget -O /opt/tools/OABUrl/oaburl.py "https://gist.githubusercontent.com/snovvcrash/4e76aaf2a8750922f546eed81aa51438/raw/96ec2f68a905eed4d519d9734e62edba96fd15ff/oaburl.py"
    cd /opt/tools/OABUrl/ || exit
    python3 -m venv --system-site-packages ./venv
    source ./venv/bin/activate
    pip3 install requests
    deactivate
    add-aliases oaburl
    add-history oaburl
    add-test-command "oaburl.py --help"
    local version
    version="$(cli_version oaburl --version)"
    add-to-list "oaburl,${version},https://gist.githubusercontent.com/snovvcrash/4e76aaf2a8750922f546eed81aa51438/raw/96ec2f68a905eed4d519d9734e62edba96fd15ff/oaburl.py,Retrieve the Exchange Offline Address Book URL from a server."
}

function install_lnkup() {
    colorecho "Installing LNKUp"
    git -C /opt/tools/ clone --depth 1 https://github.com/Plazmaz/LNKUp
    cd /opt/tools/LNKUp || exit
    virtualenv --python python2 ./venv
    source ./venv/bin/activate
    pip2 install -r requirements.txt
    deactivate
    add-aliases lnkup
    add-history lnkup
    add-test-command "lnk-generate.py --help"
    local version
    version="$(git_version /opt/tools/LNKUp)"
    add-to-list "lnkup,${version},https://github.com/Plazmaz/lnkUp,This tool will allow you to generate LNK payloads. Upon rendering or being run they will exfiltrate data."
}

function install_polenum() {
    colorecho "Installing polenum"
    git -C /opt/tools/ clone --depth 1 https://github.com/Wh1t3Fox/polenum
    cd /opt/tools/polenum || exit
    python3 -m venv --system-site-packages ./venv
    source ./venv/bin/activate
    pip3 install impacket
    deactivate
    add-aliases polenum
    add-history polenum
    add-test-command "polenum.py --help"
    local version
    version="$(git_version /opt/tools/polenum)"
    add-to-list "polenum,${version},https://github.com/Wh1t3Fox/polenum,Polenum is a Python script which uses the Impacket library to extract user information through the SMB protocol."
}

function install_smbmap() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing smbmap"
    git -C /opt/tools clone --depth 1 https://github.com/ShawnDEvans/smbmap
    cd /opt/tools/smbmap || exit
    pipx install --system-site-packages .
    add-history smbmap
    add-test-command "smbmap --help"
    local version
    version="$(git_version /opt/tools/smbmap)"
    add-to-list "smbmap,${version},https://github.com/ShawnDEvans/smbmap,A tool to enumerate SMB shares and check for null sessions"
}

function install_pth-tools() {
    colorecho "Installing pth-tools"
    if [[ $(uname -m) = 'x86_64' ]]
    then
        fapt libreadline8t64 libreadline-dev
        git -C /opt/tools clone --depth 1 https://github.com/byt3bl33d3r/pth-toolkit
        ln -s /usr/lib/x86_64-linux-gnu/libreadline.so /opt/tools/pth-toolkit/lib/libreadline.so.6
        add-aliases pth-tools
        add-history pth-tools
        add-test-command "pth-net --version"
        add-test-command "pth-rpcclient --version"
        add-test-command "pth-smbclient --version"
        add-test-command "pth-smbget --version"
        add-test-command "pth-winexe --help"
        add-test-command "pth-wmic --help"
        add-test-command "pth-wmis --help"
        local version
        version="$(pipx_version smtp-user-enum)"
        add-to-list "pth-tools,${version},https://github.com/byt3bl33d3r/pth-toolkit,A toolkit to perform pass-the-hash attacks"
    elif [[ $(uname -m) = 'aarch64' ]]
    then
        criticalecho-noexit "This installation function doesn't support architecture $(uname -m)" && return
    fi
}

function install_smtp-user-enum() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing smtp-user-enum"
    pipx install --system-site-packages smtp-user-enum
    add-history smtp-user-enum
    add-test-command "smtp-user-enum --help"
    local version
    version="$(pipx_version smtp-user-enum)"
    add-to-list "smtp-user-enum,${version},https://github.com/pentestmonkey/smtp-user-enum,A tool to enumerate email addresses via SMTP"
}

function install_gpp-decrypt() {
    colorecho "Installing gpp-decrypt"
    git -C /opt/tools/ clone --depth 1 https://github.com/t0thkr1s/gpp-decrypt
    cd /opt/tools/gpp-decrypt || exit
    python3 -m venv --system-site-packages ./venv
    source ./venv/bin/activate
    pip3 install pycryptodome colorama
    deactivate
    add-aliases gpp-decrypt
    add-history gpp-decrypt
    add-test-command "gpp-decrypt.py -f /opt/tools/gpp-decrypt/groups.xml"
    local version
    version="$(git_version /opt/tools/gpp-decrypt)"
    add-to-list "gpp-decrypt,${version},https://github.com/t0thkr1s/gpp-decrypt,A tool to decrypt Group Policy Preferences passwords"
}

function install_ntlmv1-multi() {
    colorecho "Installing ntlmv1 multi tool"
    git -C /opt/tools clone --depth 1 https://github.com/evilmog/ntlmv1-multi
    cd /opt/tools/ntlmv1-multi || exit
    python3 -m venv --system-site-packages ./venv
    source ./venv/bin/activate
    pip3 install pycryptodome
    deactivate
    add-aliases ntlmv1-multi
    add-history ntlmv1-multi
    add-test-command "ntlmv1-multi.py --ntlmv1 SV01$::DOMAIN.LOCAL:AD1235DEAC142CD5FC2D123ADCF51A111ADF45C2345ADCF5:AD1235DEAC142CD5FC2D123ADCF51A111ADF45C2345ADCF5:1122334455667788"
    local version
    version="$(git_version /opt/tools/ntlmv1-multi)"
    add-to-list "ntlmv1-multi,${version},https://github.com/evilmog/ntlmv1-multi,Convert NTLMv1 responses into formats accepted by hashcat and crack.sh."
    # exit the ntlmv1-multi workdir, since it sets the python version to 3.14 and could mess up later installs
    cd || exit
}

function install_hashonymize() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing hashonymizer"
    pipx install --system-site-packages git+https://github.com/ShutdownRepo/hashonymize
    add-history hashonymize
    add-test-command "hashonymize --help"
    local version
    version="$(pipx_version hashonymize)"
    add-to-list "hashonymize,${version},https://github.com/ShutdownRepo/hashonymize,This small tool is aimed at anonymizing hashes files for offline but online cracking like Google Collab for instance (see https://github.com/ShutdownRepo/google-colab-hashcat)."
}

function install_gosecretsdump() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing gosecretsdump"
    go install -v github.com/C-Sto/gosecretsdump@latest
    asdf reshim golang
    add-history gosecretsdump
    add-test-command "gosecretsdump -version"
    local version
    version="$(go_version gosecretsdump)"
    add-to-list "gosecretsdump,${version},https://github.com/c-sto/gosecretsdump,Dump NTDS hashes and registry secrets in the style of secretsdump"
}

function install_adidnsdump() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing adidnsdump"
    pipx install --system-site-packages git+https://github.com/dirkjanm/adidnsdump
    add-history adidnsdump
    add-test-command "adidnsdump --help"
    local version
    version="$(pipx_version adidnsdump)"
    add-to-list "adidnsdump,${version},https://github.com/dirkjanm/adidnsdump,Active Directory Integrated DNS dump utility"
}

function install_pygpoabuse() {
    colorecho "Installing pyGPOabuse"
    git -C /opt/tools/ clone --depth 1 https://github.com/Hackndo/pyGPOAbuse
    cd /opt/tools/pyGPOAbuse || exit
    python3 -m venv --system-site-packages ./venv
    source ./venv/bin/activate
    pip3 install -r requirements.txt
    # without following fix, tool raises "oscrypto.errors.LibraryNotFoundError: Error detecting the version of libcrypto"
    # see https://github.com/wbond/oscrypto/issues/78 - still open as of 2026-09-21, no PyPI release after 1.3.0
    local temp_fix_limit="2027-03-21"
    if check_temp_fix_expiry "$temp_fix_limit"; then
      pip3 install --force oscrypto@git+https://github.com/wbond/oscrypto.git
    fi
    deactivate
    add-aliases pygpoabuse
    add-history pygpoabuse
    add-test-command "pygpoabuse.py --help"
    local version
    version="$(git_version /opt/tools/pyGPOAbuse)"
    add-to-list "pygpoabuse,${version},https://github.com/Hackndo/pyGPOAbuse,A tool for abusing GPO permissions to escalate privileges"
}

function install_bloodhound-import() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing bloodhound-import"
    pipx install --system-site-packages bloodhound-import
    add-history bloodhound-import
    add-test-command "bloodhound-import --help"
    local version
    version="$(pipx_version bloodhound-import)"
    add-to-list "bloodhound-import,${version},https://github.com/fox-it/bloodhound-import,Import BloodHound collector data into a Neo4j database"
}

function install_bloodhound-quickwin() {
    colorecho "Installing bloodhound-quickwin"
    git -C /opt/tools/ clone --depth 1 https://github.com/kaluche/bloodhound-quickwin
    cd /opt/tools/bloodhound-quickwin || exit
    python3 -m venv --system-site-packages ./venv
    source ./venv/bin/activate
    pip3 install -r requirements.txt
    deactivate
    add-aliases bloodhound-quickwin
    add-history bloodhound-quickwin
    add-test-command "bloodhound-quickwin --help"
    local version
    version="$(git_version /opt/tools/bloodhound-quickwin)"
    add-to-list "bloodhound-quickwin,${version},https://github.com/kaluche/bloodhound-quickwin,Print quick wins from a BloodHound Neo4j database"
}

function install_ldapsearch-ad() {
    colorecho "Installing ldapsearch-ad"
    git -C /opt/tools/ clone --depth 1 https://github.com/yaap7/ldapsearch-ad
    cd /opt/tools/ldapsearch-ad || exit
    python3 -m venv --system-site-packages ./venv
    source ./venv/bin/activate
    pip3 install -r requirements.txt
    deactivate
    add-aliases ldapsearch-ad
    add-history ldapsearch-ad
    add-test-command "ldapsearch-ad.py --version"
    local version
    version="$(git_version /opt/tools/ldapsearch-ad)"
    add-to-list "ldapsearch-ad,${version},https://github.com/yaap7/ldapsearch-ad,LDAP search utility with AD support"
}

function install_petitpotam() {
    colorecho "Installing PetitPotam"
    git -C /opt/tools/ clone --depth 1 https://github.com/ly4k/PetitPotam
    cd /opt/tools/PetitPotam || exit
    python3 -m venv --system-site-packages ./venv
    source ./venv/bin/activate
    pip3 install impacket
    deactivate
    mv /opt/tools/PetitPotam /opt/tools/PetitPotam_alt
    git -C /opt/tools/ clone --depth 1 https://github.com/topotam/PetitPotam
    cd /opt/tools/PetitPotam || exit
    python3 -m venv --system-site-packages ./venv
    source ./venv/bin/activate
    pip3 install impacket
    deactivate
    add-aliases petitpotam
    add-history petitpotam
    add-test-command "petitpotam.py --help"
    local version
    version="$(git_version /opt/tools/PetitPotam)"
    add-to-list "petitpotam,${version},https://github.com/topotam/PetitPotam,Coerce Windows hosts to authenticate via the MS-EFSRPC protocol"
}

function install_dfscoerce() {
    colorecho "Installing DfsCoerce"
    git -C /opt/tools/ clone --depth 1 https://github.com/Wh04m1001/DFSCoerce
    cd /opt/tools/DFSCoerce || exit
    python3 -m venv --system-site-packages ./venv
    source ./venv/bin/activate
    pip3 install impacket
    deactivate
    add-aliases dfscoerce
    add-history dfscoerce
    add-test-command "dfscoerce.py --help"
    local version
    version="$(git_version /opt/tools/DFSCoerce)"
    add-to-list "dfscoerce,${version},https://github.com/Wh04m1001/dfscoerce,DFS-R target coercion tool"
}

function install_coercer() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing Coercer"
    pipx install --system-site-packages git+https://github.com/p0dalirius/Coercer
    add-history coercer
    add-test-command "coercer --help"
    local version
    version="$(pipx_version Coercer)"
    add-to-list "coercer,${version},https://github.com/p0dalirius/coercer,Coerce Windows servers to authenticate to an attacker through many RPC methods"
}

function install_pkinittools() {
    colorecho "Installing PKINITtools"
    git -C /opt/tools/ clone --depth 1 https://github.com/dirkjanm/PKINITtools
    cd /opt/tools/PKINITtools || exit
    python3 -m venv --system-site-packages ./venv
    source ./venv/bin/activate
    pip3 install -r requirements.txt
    # without following fix, tool raises "oscrypto.errors.LibraryNotFoundError: Error detecting the version of libcrypto"
    # see https://github.com/wbond/oscrypto/issues/78 - still open as of 2026-09-21, no PyPI release after 1.3.0
    local temp_fix_limit="2027-03-21"
    if check_temp_fix_expiry "$temp_fix_limit"; then
      pip3 install --force oscrypto@git+https://github.com/wbond/oscrypto.git
    fi
    deactivate
    add-aliases pkinittools
    add-history pkinittools
    add-test-command "gettgtpkinit.py --help"
    local version
    version="$(git_version /opt/tools/PKINITtools)"
    add-to-list "pkinittools,${version},https://github.com/dirkjanm/PKINITtools,Pkinit support tools"
}

function install_pywhisker() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing pyWhisker"
    pipx install --system-site-packages git+https://github.com/ShutdownRepo/pywhisker
    add-history pywhisker
    add-test-command "pywhisker --help"
    local version
    version="$(pipx_version pywhisker)"
    add-to-list "pywhisker,${version},https://github.com/ShutdownRepo/pywhisker,PyWhisker is a Python equivalent of the original Whisker made by Elad Shamir and written in C#. This tool allows users to manipulate the msDS-KeyCredentialLink attribute of a target user/computer to obtain full control over that object. It's based on Impacket and on a Python equivalent of Michael Grafnetter's DSInternals called PyDSInternals made by podalirius."
}

function install_manspider() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing Manspider"
    # pipx install --system-site-packages git+https://github.com/blacklanternsecurity/MANSPIDER  # uncomment when issue is fixed
    # hatchling rejects the BLS impacket git dependency unless direct references are allowed.
    # https://github.com/blacklanternsecurity/MANSPIDER/issues/129
    # When fixed, remove the temp_fix_limit block and restore the pipx install above.
    local temp_fix_limit="2027-03-21"
    if check_temp_fix_expiry "$temp_fix_limit"; then
        git -C /tmp clone --depth 1 https://github.com/blacklanternsecurity/MANSPIDER
        if ! grep -q 'allow-direct-references' /tmp/MANSPIDER/pyproject.toml; then
            printf '\n[tool.hatch.metadata]\nallow-direct-references = true\n' >> /tmp/MANSPIDER/pyproject.toml
        fi
        pipx install --system-site-packages /tmp/MANSPIDER
        rm -rf /tmp/MANSPIDER
    fi
    add-history manspider
    add-test-command "manspider --help"
    local version
    version="$(pipx_version man-spider)"
    add-to-list "manspider,${version},https://github.com/blacklanternsecurity/MANSPIDER,Manspider will crawl every share on every target system. If provided creds don't work it will fall back to 'guest' then to a null session."
}

function install_targetedKerberoast() {
    colorecho "Installing targetedKerberoast"
    git -C /opt/tools/ clone --depth 1 https://github.com/ShutdownRepo/targetedKerberoast
    cd /opt/tools/targetedKerberoast || exit
    python3 -m venv --system-site-packages ./venv
    source ./venv/bin/activate
    pip3 install -r requirements.txt
    deactivate
    add-aliases targetedkerberoast
    add-history targetedkerberoast
    add-test-command "targetedKerberoast.py --help"
    local version
    version="$(git_version /opt/tools/targetedKerberoast)"
    add-to-list "targetedKerberoast,${version},https://github.com/ShutdownRepo/targetedKerberoast,Kerberoasting against specific accounts"
}

function install_pcredz() {
    colorecho "Installing PCredz"
    fapt libpcap-dev
    git -C /opt/tools/ clone --depth 1 https://github.com/lgandx/PCredz
    cd /opt/tools/PCredz || exit
    python3 -m venv --system-site-packages ./venv
    source ./venv/bin/activate
    pip3 install Cython python-libpcap pcapy-ng
    deactivate
    add-aliases pcredz
    add-history pcredz
    add-test-command "PCredz --help"
    local version
    version="$(git_version /opt/tools/PCredz)"
    add-to-list "pcredz,${version},https://github.com/lgandx/PCredz,Extract credentials from a packet capture or a live network interface"
}

function install_pywsus() {
    colorecho "Installing pywsus"
    git -C /opt/tools/ clone --depth 1 https://github.com/GoSecure/pywsus
    cd /opt/tools/pywsus || exit
    python3 -m venv --system-site-packages ./venv
    source ./venv/bin/activate
    pip3 install -r requirements.txt
    deactivate
    add-aliases pywsus
    add-history pywsus
    add-test-command "pywsus.py --help"
    local version
    version="$(git_version /opt/tools/pywsus)"
    add-to-list "pywsus,${version},https://github.com/GoSecure/pywsus,Offensive WSUS server for pushing updates to Windows clients"
}

function install_donpapi() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing DonPAPI"
    fapt swig
    pipx install --system-site-packages git+https://github.com/login-securite/DonPAPI
    add-history donpapi
    add-test-command "DonPAPI --help"
    local version
    version="$(pipx_version DonPAPI)"
    add-to-list "donpapi,${version},https://github.com/login-securite/DonPAPI,Dumping revelant information on compromised targets without AV detection"
}

function install_webclientservicescanner() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing webclientservicescanner"
    pipx install --system-site-packages git+https://github.com/Hackndo/WebclientServiceScanner
    add-history webclientservicescanner
    add-test-command "webclientservicescanner --help"
    local version
    version="$(pipx_version webclientservicescanner)"
    add-to-list "webclientservicescanner,${version},https://github.com/Hackndo/webclientservicescanner,Find hosts where the WebClient service is running"
}

function install_certipy() {
    colorecho "Installing Certipy"
    git -C /opt/tools/ clone --depth 1 https://github.com/ly4k/Certipy
    cd /opt/tools/Certipy || exit
    python3.13 -m venv --system-site-packages ./venv
    source ./venv/bin/activate
    pip3 install .
    deactivate
    add-aliases certipy
    add-history certipy
    add-test-command "certipy --version"
    local version
    version="$(git_version /opt/tools/Certipy)"
    add-to-list "certipy,${version},https://github.com/ly4k/Certipy,Enumerate and abuse Active Directory Certificate Services"
}

function install_shadowcoerce() {
    colorecho "Installing ShadowCoerce PoC"
    git -C /opt/tools/ clone --depth 1 https://github.com/ShutdownRepo/ShadowCoerce
    cd /opt/tools/ShadowCoerce || exit
    python3 -m venv --system-site-packages ./venv
    source ./venv/bin/activate
    pip3 install impacket
    deactivate
    add-aliases shadowcoerce
    add-history shadowcoerce
    add-test-command "shadowcoerce.py --help"
    local version
    version="$(git_version /opt/tools/ShadowCoerce)"
    add-to-list "shadowcoerce,${version},https://github.com/ShutdownRepo/shadowcoerce,Coerce a Windows host to authenticate via the MS-FSRVP protocol."
}

function install_gmsadumper() {
    colorecho "Installing gMSADumper"
    git -C /opt/tools/ clone --depth 1 https://github.com/micahvandeusen/gMSADumper
    cd /opt/tools/gMSADumper || exit
    python3 -m venv --system-site-packages ./venv
    source ./venv/bin/activate
    pip3 install -r requirements.txt
    deactivate
    add-aliases gmsadumper
    add-history gmsadumper
    add-test-command "gMSADumper.py --help"
    local version
    version="$(git_version /opt/tools/gMSADumper)"
    add-to-list "gmsadumper,${version},https://github.com/micahvandeusen/gMSADumper,Read Group Managed Service Account password blobs the current user can access."
}

function install_pylaps() {
    colorecho "Installing pyLAPS"
    git -C /opt/tools/ clone --depth 1 https://github.com/p0dalirius/pyLAPS
    cd /opt/tools/pyLAPS || exit
    python3 -m venv --system-site-packages ./venv
    source ./venv/bin/activate
    pip3 install impacket
    deactivate
    add-aliases pylaps
    add-history pylaps
    add-test-command "pyLAPS.py --help"
    local version
    version="$(git_version /opt/tools/pyLAPS)"
    add-to-list "pylaps,${version},https://github.com/p0dalirius/pylaps,Read and write LAPS passwords stored in Active Directory."
}

function install_pyfinduncommonshares() {
    colorecho "Installing pyFindUncommonShares"
    git -C /opt/tools/ clone --depth 1 https://github.com/p0dalirius/pyFindUncommonShares
    cd /opt/tools/pyFindUncommonShares/ || exit
    python3 -m venv --system-site-packages ./venv
    source ./venv/bin/activate
    pip3 install -r requirements.txt
    deactivate
    add-aliases finduncommonshares
    add-history finduncommonshares
    add-test-command "FindUncommonShares.py --help"
    local version
    version="$(git_version /opt/tools/pyFindUncommonShares)"
    add-to-list "pyFindUncommonShares,${version},https://github.com/p0dalirius/pyFindUncommonShares,Script that can help identify shares that are not commonly found on a Windows system."
}

function install_goldencopy() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing GoldenCopy"
    pipx install --system-site-packages GoldenCopy
    add-history goldencopy
    add-test-command "goldencopy --help"
    local version
    version="$(pipx_version GoldenCopy)"
    add-to-list "goldencopy,${version},https://github.com/Dramelac/GoldenCopy,Copy the properties and groups of a user from neo4j (bloodhound) to create an identical golden ticket"
}

function install_crackhound() {
    colorecho "Installing CrackHound"
    git -C /opt/tools/ clone --depth 1 https://github.com/trustedsec/CrackHound
    cd /opt/tools/CrackHound || exit
    python3 -m venv --system-site-packages ./venv
    source ./venv/bin/activate
    pip3 install -r requirements.txt
    deactivate
    add-aliases crackhound
    add-history crackhound
    add-test-command "crackhound.py --help"
    local version
    version="$(git_version /opt/tools/CrackHound)"
    add-to-list "crackhound,${version},https://github.com/trustedsec/crackhound,Load cracked plaintext passwords into a BloodHound Neo4j database"
}

function install_kerbrute() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing Kerbrute"
    go install -v github.com/ropnop/kerbrute@latest
    asdf reshim golang
    add-history kerbrute
    add-test-command "kerbrute --help"
    local version
    version="$(go_version kerbrute)"
    add-to-list "kerbrute,${version},https://github.com/ropnop/kerbrute,A tool to perform Kerberos pre-auth bruteforcing"
}

function install_ldapnomnom() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing ldapnomnom"
    asdf set golang 1.23.0
    go install -v github.com/lkarlslund/ldapnomnom@latest
    asdf reshim golang
    add-history ldapnomnom
    add-test-command "ldapnomnom --help"
    local version
    version="$(go_version ldapnomnom)"
    add-to-list "ldapnomnom,${version},https://github.com/lkarlslund/ldapnomnom,High-speed Active Directory username enumeration through TCP LDAP Ping requests."
}

function install_cldap_ping() {
    # CODE-CHECK-WHITELIST=add-aliases,add-to-list
    colorecho "Installing cldap_ping"
    wget -O /opt/tools/bin/cldap_ping.py https://raw.githubusercontent.com/4ndr3w6/cldap_ping/main/cldap_ping.py
    chmod +x /opt/tools/bin/cldap_ping.py
    add-history cldap_ping
    add-test-command "cldap_ping.py --help"
    add-to-list "cldap_ping,,https://github.com/4ndr3w6/cldap_ping,Active Directory username enumeration through UDP CLDAP Ping requests."
}

function install_ldeep() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing ldeep"
    fapt libkrb5-dev krb5-config
    pipx install --system-site-packages ldeep
    add-history ldeep
    add-test-command "ldeep --help"
    local version
    version="$(pipx_version ldeep)"
    add-to-list "ldeep,${version},https://github.com/franc-pentest/ldeep,LDAP enumeration utility for Active Directory."
}

function install_rusthound() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing RustHound"
    fapt gcc clang libclang-dev libgssapi-krb5-2 libkrb5-dev libsasl2-modules-gssapi-mit musl-tools gcc-mingw-w64-x86-64
    # cargo install rusthound (crates.io 1.1.69) resolves/locks time 0.3.30, which
    # fails on modern rustc: E0282 in time-0.3.30/src/format_description/parse/*.rs.
    # Clone upstream, bump the transitive time crate, install from path.
    # Wait for fix: https://github.com/NH-RED-TEAM/RustHound/issues/40
    # When fixed: remove the temp_fix_limit block and restore `cargo install rusthound`.
    local temp_fix_limit="2027-03-21"
    if check_temp_fix_expiry "$temp_fix_limit"; then
      git -C /tmp clone --depth 1 https://github.com/NH-RED-TEAM/RustHound.git
      cd /tmp/RustHound || exit
      cargo update -p time
      cargo install --path .
      # Must leave before rm: a deleted cwd breaks later steps (getcwd).
      cd /tmp || exit
      rm -rf /tmp/RustHound
    fi
    add-history rusthound
    add-test-command "rusthound --help"
    local version
    version="$(go_version rusthound)"
    add-to-list "rusthound,${version},https://github.com/NH-RED-TEAM/RustHound,BloodHound ingestor in Rust."
}

function install_rusthound-ce() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing RustHound for BloodHound-CE"
    fapt gcc clang libclang-dev libgssapi-krb5-2 libkrb5-dev libsasl2-modules-gssapi-mit musl-tools gcc-mingw-w64-x86-64
    cargo install rusthound-ce
    add-history rusthound-ce
    add-test-command "rusthound-ce --help"
    local version
    version="$(go_version rusthound-ce)"
    add-to-list "rusthound-ce,${version},https://github.com/g0h4n/RustHound-CE,BloodHound-CE ingestor in Rust."
}

function install_certsync() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing certsync"
    pipx install --system-site-packages git+https://github.com/zblurx/certsync
    add-history certsync
    add-test-command "certsync --help"
    local version
    version="$(pipx_version certsync)"
    add-to-list "certsync,${version},https://github.com/zblurx/certsync,Dump NT hashes from a domain controller with a golden certificate."
}

function install_keepwn() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing KeePwn"
    pipx install --system-site-packages git+https://github.com/Orange-Cyberdefense/KeePwn
    add-history keepwn
    add-test-command "KeePwn --help"
    local version
    version="$(pipx_version KeePwn)"
    add-to-list "KeePwn,${version},https://github.com/Orange-Cyberdefense/KeePwn,Find KeePass installations and extract secrets from them."
}

function install_pre2k() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing pre2k"
    pipx install --system-site-packages git+https://github.com/garrettfoster13/pre2k
    add-history pre2k
    add-test-command "pre2k --help"
    local version
    version="$(pipx_version pre2k)"
    add-to-list "pre2k,${version},https://github.com/garrettfoster13/pre2k,Find pre-Windows 2000 computer accounts that still use their default password."
}

function install_msprobe() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing msprobe"
    pipx install --system-site-packages git+https://github.com/puzzlepeaches/msprobe
    add-history msprobe
    add-test-command "msprobe --help"
    local version
    version="$(pipx_version msprobe)"
    add-to-list "msprobe,${version},https://github.com/puzzlepeaches/msprobe,Find on-prem Microsoft services to target for password spraying and enumeration."
}

function install_masky() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing masky"
    pipx install --system-site-packages git+https://github.com/Z4kSec/Masky
    add-history masky
    add-test-command "masky --help"
    local version
    version="$(pipx_version Masky)"
    add-to-list "masky,${version},https://github.com/Z4kSec/Masky,Masky is a python library providing an alternative way to remotely dump domain users' credentials thanks to an ADCS. A command line tool has been built on top of this library in order to easily gather PFX or NT hashes and TGT on a larger scope"
}

function install_roastinthemiddle() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing roastinthemiddle"
    pipx install --system-site-packages git+https://github.com/Tw1sm/RITM
    add-history roastinthemiddle
    add-test-command "roastinthemiddle --help"
    local version
    version="$(pipx_version RITM)"
    add-to-list "roastinthemiddle,${version},https://github.com/Tw1sm/RITM,Intercept Kerberos traffic and downgrade it to crackable RC4 hashes."
}

function install_relayinformer() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing RelayInformer"
    git -C /opt/tools/ clone --depth 1 https://github.com/zyn3rgy/RelayInformer
    rm -rf /opt/tools/RelayInformer/BOF
    cd /opt/tools/RelayInformer/Python || exit
    python3 -m venv --system-site-packages ./venv
    # Reuse the existing original Impacket installation instead of installing RelayInformer's pinned copy
    relayinformer_site_packages="$(./venv/bin/python3 -c 'import sysconfig; print(sysconfig.get_path("purelib"))')"
    /opt/tools/impacket-og/venv/bin/python3 -c 'import site; print(site.getsitepackages()[0])' > "${relayinformer_site_packages}/impacket-og.pth"
    source ./venv/bin/activate
    pip3 install --no-cache-dir --no-deps .
    pip3 install --no-cache-dir typer msldap requests-ntlm
    # without following fix, tool raises "oscrypto.errors.LibraryNotFoundError: Error detecting the version of libcrypto"
    # see https://github.com/wbond/oscrypto/issues/78 - still open as of 2026-09-21, no PyPI release after 1.3.0
    local temp_fix_limit="2027-03-21"
    if check_temp_fix_expiry "$temp_fix_limit"; then
        pip3 install --no-cache-dir --force-reinstall \
            "oscrypto @ git+https://github.com/wbond/oscrypto.git@d5f3437ed24257895ae1edd9e503cfb352e635a8"
    fi
    pip3 uninstall -y pip setuptools wheel
    deactivate
    find ./venv -type d -name '__pycache__' -prune -exec rm -rf {} +
    ln -v -s /opt/tools/RelayInformer/Python/venv/bin/relayinformer /opt/tools/bin/relayinformer
    cd || exit
    add-history relayinformer
    add-test-command "relayinformer --help"
    local version
    version="$(git_version /opt/tools/RelayInformer)"
    add-to-list "RelayInformer,${version},https://github.com/zyn3rgy/RelayInformer,Determine EPA enforcement levels of popular NTLM relay targets from a Linux host."
    add-suggestions "relayinformer,LdapRelayScan.py"
    add-test-command "bash -c 'source /opt/.exegol_command_not_found.sh && exegol_missing_command_hint LdapRelayScan.py' 2>&1 | grep -q relayinformer"
}

function install_relayking() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing RelayKing-Depth"
    git -C /opt/tools/ clone --depth 1 https://github.com/depthsecurity/RelayKing-Depth
    cd RelayKing-Depth/ || exit
    python3 -m venv --system-site-packages ./venv
    source ./venv/bin/activate
    pip3 install -r requirements.txt
    deactivate
    add-history relayking
    add-test-command "relayking --help"
    local version
    version="$(git_version /opt/tools/relayking)"
    add-to-list "RelayKing-Depth,${version},https://github.com/depthsecurity/RelayKing-Depth,Identify relay targets."
}

function install_wsuks() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing wsuks"
    fapt python3-nftables nftables
    git -C /opt/tools/ clone --depth 1 https://github.com/NeffIsBack/wsuks
    rm -rf /opt/tools/wsuks/media
    cd /opt/tools/wsuks || exit
    python3 -m venv --system-site-packages ./venv
    wsuks_site_packages="$(./venv/bin/python3 -c 'import sysconfig; print(sysconfig.get_path("purelib"))')"
    # Reuse original Impacket; wsuks declares <0.13 but this layout deliberately uses the image's version.
    /opt/tools/impacket-og/venv/bin/python3 -c 'import site; print(site.getsitepackages()[0])' > "${wsuks_site_packages}/impacket-og.pth"
    # Expose only Debian's nftables package to pyenv, including its schema.json resource.
    ln -v -s "$(/usr/bin/python3 -c 'import nftables; from pathlib import Path; print(Path(nftables.__file__).parent)')" "${wsuks_site_packages}/nftables"
    source ./venv/bin/activate
    pip3 install --no-cache-dir --no-deps .
    pip3 install --no-cache-dir \
        'scapy>=2.6.1,<3' 'termcolor>=2.4,<3' 'bs4>=0.0.2,<0.0.3' \
        'lxml>=6,<7' 'netifaces>=0.11,<0.12' 'registrypol>=1,<2' jsonschema
    pip3 uninstall -y pip setuptools wheel
    deactivate
    find ./venv -type d -name '__pycache__' -prune -exec rm -rf {} +
    ln -v -s /opt/tools/wsuks/venv/bin/wsuks /opt/tools/bin/wsuks
    cd || exit
    add-history wsuks
    # Plain --help can raise an argparse AssertionError when usage wraps on Python 3.11; serve-only help works.
    add-test-command "wsuks --serve-only --help"
    add-test-command "wsuks --version"
    add-test-command "/opt/tools/wsuks/venv/bin/python3 -c 'from nftables import Nftables; assert Nftables().json_validate({\"nftables\": []})'"
    add-test-command "/opt/tools/wsuks/venv/bin/python3 -c 'import impacket; from pathlib import Path; assert Path(impacket.__file__).resolve().is_relative_to(Path(\"/opt/tools/impacket-og\"))'"
    local version
    version="$(git_version /opt/tools/wsuks)"
    add-to-list "wsuks,${version},https://github.com/NeffIsBack/wsuks,Automates WSUS discovery and HTTP or HTTPS update interception."
}

function install_PassTheCert() {
    colorecho "Installing PassTheCert"
    git -C /opt/tools/ clone --depth 1 https://github.com/AlmondOffSec/PassTheCert
    cd /opt/tools/PassTheCert/Python/ || exit
    python3 -m venv --system-site-packages ./venv
    source ./venv/bin/activate
    pip3 install impacket
    deactivate
    add-aliases PassTheCert
    add-history PassTheCert
    add-test-command "passthecert.py --help"
    local version
    version="$(git_version /opt/tools/PassTheCert)"
    add-to-list "PassTheCert,${version},https://github.com/AlmondOffSec/PassTheCert,Authenticate to LDAP and other Windows services with a client certificate."
}

function install_bqm() {
    colorecho "Installing BQM"
    rvm use 3.2.2@bqm --create
    gem install bqm --no-wrapper
    rvm use 3.2.2@default
    add-aliases bqm
    add-history bqm
    add-test-command "bqm --help"
    local version
    version="$(gem_version bqm)"
    add-to-list "bqm,${version},https://github.com/Acceis/bqm,Tool to deduplicate custom BloodHound queries from different datasets and merge them in one file."
}

function install_neo4j() {
    colorecho "Installing neo4j"
    wget -O /tmp/neo4j.gpg.armored https://debian.neo4j.com/neotechnology.gpg.key
    # doing wget, gpg, chmod, to avoid the warning of apt-key being deprecated
    gpg --dearmor --output /etc/apt/trusted.gpg.d/neo4j.gpg /tmp/neo4j.gpg.armored
    chmod 644 /etc/apt/trusted.gpg.d/neo4j.gpg
    # TODO: temporary fix => rollback to 4.4 stable until perf issue is fix on neo4j 5.x
    #echo 'deb https://debian.neo4j.com stable latest' | tee /etc/apt/sources.list.d/neo4j.list
    echo 'deb https://debian.neo4j.com stable 4.4' | tee /etc/apt/sources.list.d/neo4j.list
    apt-get update
    fapt gnupg libgtk2.0-bin libcanberra-gtk3-module libx11-xcb1 libva-glx2 libgl1 libglx-mesa0 libgl1-mesa-dri libasound2t64 libxss1 neo4j
    # TODO: when temporary fix is not needed anymore add --> neo4j-admin dbms set-initial-password exegol4thewin
    # TODO: when temporary fix is not needed anymore remove following line
    neo4j-admin set-initial-password exegol4thewin
    mkdir -p /usr/share/neo4j/logs/
    touch /usr/share/neo4j/logs/neo4j.log

    # Install GDS plugin (required by autobloody)
    # Current neo4j 4.4.x is compatible with GDS 2.6.x, see <https://neo4j.com/docs/graph-data-science/current/installation/supported-neo4j-versions>
    wget https://graphdatascience.ninja/neo4j-graph-data-science-2.6.8.jar -P /var/lib/neo4j/plugins/
    # Config docs: <https://neo4j.com/docs/graph-data-science/current/installation/neo4j-server/>
    cat << 'EOF' | sudo tee -a /etc/neo4j/neo4j.conf > /dev/null
# --- GDS config for autobloody ---
dbms.security.procedures.unrestricted=gds.*
dbms.security.procedures.allowlist=gds.*
EOF

    add-aliases neo4j
    add-history neo4j
    add-test-command "neo4j version"
    local version
    version="$(apt_version neo4j)"
    add-to-list "neo4j,${version},https://github.com/neo4j/neo4j,Database."
}

function install_noPac() {
    colorecho "Installing noPac"
    git -C /opt/tools/ clone --depth 1 https://github.com/Ridter/noPac
    cd /opt/tools/noPac || exit
    python3 -m venv --system-site-packages ./venv
    source ./venv/bin/activate
    pip3 install -r requirements.txt
    deactivate
    add-aliases noPac
    add-history noPac
    add-test-command "noPac.py --help"
    local version
    version="$(git_version /opt/tools/noPac)"
    add-to-list "noPac,${version},https://github.com/Ridter/noPac,Exploiting CVE-2021-42278 and CVE-2021-42287 to impersonate DA from standard domain user."
}

function install_roadrecon() {
    # CODE-CHECK-WHITELIST=add-aliases,add-history
    colorecho "Installing roadrecon"
    pipx install --system-site-packages roadrecon
    add-test-command "roadrecon --help"
    add-test-command "roadrecon-gui --help"
    local version
    version="$(pipx_version roadrecon)"
    add-to-list "ROADrecon,${version},https://github.com/dirkjanm/ROADtools#roadrecon,Azure AD recon for red and blue."
}

function install_roadtx() {
    # CODE-CHECK-WHITELIST=add-aliases,add-history
    colorecho "Installing roadtx"
    pipx install --system-site-packages roadtx
    add-test-command "roadtx --help"
    local version
    version="$(pipx_version roadtx)"
    add-to-list "ROADtx,${version},https://github.com/dirkjanm/ROADtools#roadtools-token-exchange-roadtx,ROADtools Token eXchange."
}

function install_teamsphisher() {
    colorecho "Installing TeamsPhisher"
    git -C /opt/tools clone --depth 1 https://github.com/Octoberfest7/TeamsPhisher
    cd /opt/tools/TeamsPhisher || exit
    python3 -m venv --system-site-packages ./venv
    source ./venv/bin/activate
    pip3 install msal colorama requests
    deactivate
    add-aliases teamsphisher
    add-history teamsphisher
    add-test-command "teamsphisher.py --help"
    local version
    version="$(git_version /opt/tools/TeamsPhisher)"
    add-to-list "TeamsPhisher,${version},https://github.com/Octoberfest7/TeamsPhisher,TeamsPhisher is a Python3 program that facilitates the delivery of phishing messages and attachments to Microsoft Teams users whose organizations allow external communications."
}

function install_GPOddity() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing GPOddity"
    pipx install --system-site-packages git+https://github.com/synacktiv/GPOddity
    add-history GPOddity
    add-test-command "gpoddity --help"
    local version
    version="$(pipx_version GPOddity)"
    add-to-list "GPOddity,${version},https://github.com/synacktiv/GPOddity,Aiming at automating GPO attack vectors through NTLM relaying (and more)"
}

function install_gpoParser() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing gpoParser"
    pipx install --system-site-packages git+https://github.com/synacktiv/gpoParser
    add-history gpoParser
    add-test-command "gpoParser -h"
    local version
    version="$(pipx_version gpoParser)"
    add-to-list "gpoParser,${version},https://github.com/synacktiv/gpoParser,Tool designed to extract and analyze configurations applied through Group Policy Objects (GPOs) in an Active Directory environment."
}

function install_netexec() {
    colorecho "Installing netexec"
    git -C /opt/tools/ clone --depth 1 https://github.com/Pennyw0rth/NetExec
    pipx install --system-site-packages /opt/tools/NetExec/
    mkdir -p ~/.nxc
    [[ -f ~/.nxc/nxc.conf ]] && mv ~/.nxc/nxc.conf ~/.nxc/nxc.conf.bak
    cp -v /root/sources/assets/netexec/nxc.conf ~/.nxc/nxc.conf
    register-python-argcomplete nxc >> ~/.zshrc
    add-aliases netexec
    add-history netexec
    add-test-command "netexec --help"
    local version
    version="$(git_version /opt/tools/NetExec)"
    add-to-list "netexec,${version},https://github.com/Pennyw0rth/NetExec,Enumerate and attack network services. Successor to CrackMapExec."
    add-suggestions "netexec,crackmapexec,cme"
}

function install_extractbitlockerkeys() {
    colorecho "Installing ExtractBitlockerKeys"
    git -C /opt/tools/ clone --depth 1 https://github.com/p0dalirius/ExtractBitlockerKeys
    cd /opt/tools/ExtractBitlockerKeys || exit
    python3 -m venv --system-site-packages ./venv
    source ./venv/bin/activate
    pip3 install -r requirements.txt
    deactivate
    add-aliases extractbitlockerkeys
    add-history extractbitlockerkeys
    add-test-command "ExtractBitlockerKeys.py -h"
    local version
    version="$(git_version /opt/tools/ExtractBitlockerKeys)"
    add-to-list "ExtractBitlockerKeys,${version},https://github.com/p0dalirius/ExtractBitlockerKeys,A system administration or post-exploitation script to automatically extract the bitlocker recovery keys from a domain."
}

function install_LDAPWordlistHarvester() {
    colorecho "Installing LDAPWordlistHarvester"
    git -C /opt/tools/ clone --depth 1 https://github.com/p0dalirius/pyLDAPWordlistHarvester
    cd /opt/tools/pyLDAPWordlistHarvester || exit
    python3 -m venv --system-site-packages ./venv
    source ./venv/bin/activate
    pip3 install -r requirements.txt
    deactivate
    add-aliases LDAPWordlistHarvester
    add-history LDAPWordlistHarvester
    add-test-command "LDAPWordlistHarvester.py --help"
    local version
    version="$(git_version /opt/tools/pyLDAPWordlistHarvester)"
    add-to-list "LDAPWordlistHarvester,${version},https://github.com/p0dalirius/pyLDAPWordlistHarvester,Generate a wordlist from the information present in LDAP in order to crack passwords of domain accounts"
}

function install_pywerview() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing pywerview"
    pipx install --system-site-packages git+https://github.com/the-useless-one/pywerview
    add-history pywerview
    add-test-command "pywerview --help"
    local version
    version="$(pipx_version pywerview)"
    add-to-list "pywerview,${version},https://github.com/the-useless-one/pywerview,A (partial) Python rewriting of PowerSploit's PowerView."
}

function install_freeipscanner() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing freeipscanner"
    fapt arping
    wget -O /opt/tools/bin/freeipscanner.sh https://raw.githubusercontent.com/scrt/freeipscanner/master/freeipscanner.sh
    chmod +x /opt/tools/bin/freeipscanner.sh
    add-history freeipscanner
    add-test-command "freeipscanner.sh --help"
    local version
    version="$(cli_version freeipscanner --version)"
    add-to-list "freeipscanner,${version},https://github.com/scrt/freeipscanner,A simple bash script to enumerate stale ADIDNS entries"
}

function install_scrtdnsdump() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing scrtdnsdump"
    pipx install --system-site-packages git+https://github.com/scrt/scrtdnsdump
    add-history scrtdnsdump
    add-test-command "scrtdnsdump --help"
    local version
    version="$(pipx_version scrtdnsdump)"
    add-to-list "scrtdnsdump,${version},https://github.com/scrt/scrtdnsdump,Enumeration and exporting of all DNS records in the zone for recon purposes of internal networks"
}

function install_ntlm_theft() {
    colorecho "Installing ntlm_theft"
    git -C /opt/tools/ clone --depth 1 https://github.com/Greenwolf/ntlm_theft
    cd /opt/tools/ntlm_theft || exit
    python3 -m venv --system-site-packages ./venv
    source ./venv/bin/activate
    pip3 install xlsxwriter
    deactivate
    add-aliases ntlm_theft
    add-history ntlm_theft
    add-test-command "ntlm_theft.py --help"
    local version
    version="$(git_version /opt/tools/ntlm_theft)"
    add-to-list "ntlm_theft,${version},https://github.com/Greenwolf/ntlm_theft,A tool for generating multiple types of NTLMv2 hash theft files"
}

function install_abuseACL() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing abuseACL"
    pipx install --system-site-packages git+https://github.com/AetherBlack/abuseACL
    add-history abuseACL
    add-test-command "abuseACL --help"
    local version
    version="$(pipx_version abuseACL)"
    add-to-list "abuseACL,${version},https://github.com/AetherBlack/abuseACL,A python script to automatically list vulnerable Windows ACEs/ACLs."
}

function install_bloodyAD() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing bloodyAD"
    pipx install --system-site-packages git+https://github.com/CravateRouge/bloodyAD
    add-history bloodyAD
    add-test-command "bloodyAD --help"
    local version
    version="$(pipx_version bloodyAD)"
    add-to-list "bloodyAD,${version},https://github.com/CravateRouge/bloodyAD,bloodyAD is an Active Directory privilege escalation swiss army knife."
    add-suggestions "bloodyAD,aclpwn"
}

function install_autobloody() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing autobloody"
    pipx install --system-site-packages git+https://github.com/CravateRouge/autobloody
    add-history autobloody
    add-test-command "autobloody --help"
    local version
    version="$(pipx_version autobloody)"
    add-to-list "autobloody,${version},https://github.com/CravateRouge/autobloody,Automatically exploit Active Directory privilege escalation paths shown by BloodHound."
}

function install_dploot() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing dploot"
    pipx install --system-site-packages git+https://github.com/zblurx/dploot
    add-history dploot
    add-test-command "dploot --help"
    local version
    version="$(pipx_version dploot)"
    add-to-list "dploot,${version},https://github.com/zblurx/dploot,dploot is Python rewrite of SharpDPAPI written un C#."
}

function install_PXEThief() {
    colorecho "Installing PXEThief"
    git -C /opt/tools/ clone --depth 1 https://github.com/blurbdust/PXEThief.git
    cd /opt/tools/PXEThief || exit
    python3 -m venv --system-site-packages ./venv
    source ./venv/bin/activate
    pip3 install -r requirements.txt
    deactivate
    add-aliases pxethief
    add-history pxethief
    add-test-command "pxethief -h"
    local version
    version="$(git_version /opt/tools/PXEThief)"
    add-to-list "PXEThief,${version},https://github.com/blurbdust/PXEThief,PXEThief is a set of tooling that can extract passwords from the Operating System Deployment functionality in Microsoft Endpoint Configuration Manager"
}

function install_sccmhunter() {
    colorecho "Installing sccmhunter"
    git -C /opt/tools/ clone --depth 1 https://github.com/garrettfoster13/sccmhunter
    cd /opt/tools/sccmhunter || exit
    python3 -m venv --system-site-packages ./venv
    source ./venv/bin/activate
    pip3 install -r requirements.txt
    deactivate
    add-aliases sccmhunter
    add-history sccmhunter
    add-test-command "sccmhunter.py --help"
    local version
    version="$(git_version /opt/tools/sccmhunter)"
    add-to-list "sccmhunter,${version},https://github.com/garrettfoster13/sccmhunter,SCCMHunter is a post-ex tool built to streamline identifying profiling and attacking SCCM related assets in an Active Directory domain."
}

function install_sccmsecrets() {
    colorecho "Installing SCCMSecrets"
    git -C /opt/tools/ clone --depth 1 https://github.com/synacktiv/SCCMSecrets
    cd /opt/tools/SCCMSecrets || exit
    python3 -m venv --system-site-packages ./venv
    source ./venv/bin/activate
    pip3 install -r requirements.txt
    deactivate
    add-aliases sccmsecrets
    add-history sccmsecrets
    add-test-command "sccmsecrets.py policies --help"
    local version
    version="$(git_version /opt/tools/SCCMSecrets)"
    add-to-list "sccmsecrets,${version},https://github.com/synacktiv/SCCMSecrets,SCCMSecrets.py aims at exploiting SCCM policies distribution for credentials harvesting and initial access and lateral movement."
}

function install_sccmwtf() {
    # CODE-CHECK-WHITELIST=add-test-command
    colorecho "Installing sccmwtf"
    git -C /opt/tools/ clone --depth 1 https://github.com/xpn/sccmwtf
    cd /opt/tools/sccmwtf || exit
    python3 -m venv --system-site-packages ./venv
    source ./venv/bin/activate
    pip3 install -r requirements.txt
    deactivate
    add-aliases sccmwtf
    add-history sccmwtf
    local version
    version="$(git_version /opt/tools/sccmwtf)"
    add-to-list "sccmwtf,${version},https://github.com/xpn/sccmwtf,This code is designed for exploring SCCM in a lab."
}

function install_cmloot() {
    colorecho "Installing cmloot"
    git -C /opt/tools/ clone --depth 1 https://github.com/shelltrail/cmloot.git
    cd /opt/tools/cmloot || exit
    python3 -m venv --system-site-packages ./venv
    source ./venv/bin/activate
    pip3 install -r requirements.txt
    deactivate
    add-aliases cmloot
    add-history cmloot
    add-test-command "cmloot -h"
    local version
    version="$(git_version /opt/tools/cmloot)"
    add-to-list "cmloot,${version},https://github.com/shelltrail/cmloot,cmloot.py is built to aid penetration testers to search and find sensitive files in Configuration Manager's complex file share structure."
}

function install_smbclientng() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing smbclient-ng"
    pipx install --system-site-packages git+https://github.com/p0dalirius/smbclient-ng
    add-history smbclient-ng
    add-test-command "smbclientng --help"
    local version
    version="$(pipx_version smbclient-ng)"
    add-to-list "smbclient-ng,${version},https://github.com/p0dalirius/smbclient-ng,smbclient-ng is a fast and user friendly way to interact with SMB shares."
}

function install_conpass() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing conpass"
    pipx install --system-site-packages git+https://github.com/login-securite/conpass
    add-history conpass
    add-test-command "conpass --help"
    local version
    version="$(pipx_version conpass)"
    add-to-list "conpass,${version},https://github.com/login-securite/conpass,Python tool for continuous password spraying taking into account the password policy."
}

function install_adminer() {
    colorecho "Installing adminer"
    pipx install --system-site-packages git+https://github.com/Mazars-Tech/AD_Miner
    add-aliases adminer
    add-history adminer
    add-test-command "adminer --help"
    local version
    version="$(pipx_version ad-miner)"
    add-to-list "AD-miner,${version},https://github.com/Mazars-Tech/AD_Miner,Active Directory audit tool that leverages cypher queries."
}

function install_goexec() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing GoExec"
    asdf set golang 1.26.1
    CGO_ENABLED=0 go install -ldflags='-s -w' -v github.com/FalconOpsLLC/goexec@latest
    asdf reshim golang
    add-history goexec
    add-test-command "goexec --help"
    local version
    version="$(go_version goexec)"
    add-to-list "GoExec,${version},https://github.com/FalconOpsLLC/goexec,GoExec is a new take on some of the methods used to gain remote execution on Windows devices. GoExec implements a number of largely unrealized execution methods and provides significant OPSEC improvements overall"
}

function install_remotemonologue() {
    colorecho "Installing RemoteMonologue"
    git -C /opt/tools/ clone --depth 1 https://github.com/3lp4tr0n/RemoteMonologue
    cd /opt/tools/RemoteMonologue || exit
    python3 -m venv --system-site-packages ./venv
    source ./venv/bin/activate
    pip3 install impacket
    deactivate
    add-aliases remotemonologue
    add-history remotemonologue
    add-test-command "remotemonologue.py --help"
    local version
    version="$(git_version /opt/tools/RemoteMonologue)"
    add-to-list "RemoteMonologue,${version},https://github.com/3lp4tr0n/RemoteMonologue,A tool to coerce NTLM authentications via DCOM"
}

function install_godap() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing godap"
    go install -v github.com/Macmod/godap@latest
    asdf reshim golang
    add-history godap
    add-test-command "godap --help"
    local version
    version="$(go_version godap)"
    add-to-list "godap,${version},https://github.com/Macmod/godap,A complete TUI for LDAP."
}

function install_powerview() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing powerview.py"
    pipx install --system-site-packages git+https://github.com/aniqfakhrul/powerview.py
    add-history powerview.py
    add-test-command "powerview --help"
    local version
    version="$(pipx_version powerview.py)"
    add-to-list "Powerview.py,${version},https://github.com/aniqfakhrul/powerview.py,PowerView.py is an alternative for the awesome original PowerView.ps1 script."
}

function install_pysnaffler() {
    colorecho "Installing pysnaffler"
    git -C /opt/tools/ clone --depth 1 https://github.com/skelsec/pysnaffler
    cd /opt/tools/pysnaffler || exit
    python3.13 -m venv --system-site-packages ./venv
    source ./venv/bin/activate
    pip3 install .
    deactivate
    add-aliases pysnaffler
    add-history pysnaffler
    add-test-command "pysnaffler --help"
    local version
    version="$(git_version /opt/tools/pysnaffler)"
    add-to-list "pysnaffler,${version},https://github.com/skelsec/pysnaffler,Snaffler. But in python."
    add-suggestions "pysnaffler,snaffler"
    add-test-command "bash -c 'shopt -s expand_aliases; source /opt/.exegol_aliases && source /opt/.exegol_command_not_found.sh && exegol_missing_command_hint snaffler' 2>&1 | grep -q pysnaffler"
}

function install_snaffler-ng() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing snaffler-ng"
    pipx install --system-site-packages 'snaffler-ng[socks]'
    # pipx ships the console script as "snaffler". Keep that name free for the suggester.
    mv -v /root/.local/bin/snaffler /root/.local/bin/snaffler-ng
    add-history snaffler-ng
    add-test-command "snaffler-ng --help"
    add-test-command "bash -c '! command -v snaffler'"
    local version
    version="$(pipx_version 'snaffler-ng[socks]')"
    add-to-list "snaffler-ng,${version},https://github.com/totekuh/snaffler-ng,Python port of Snaffler using Impacket. Finds credentials and sensitive files on SMB shares."
    add-suggestions "snaffler-ng,snaffler"
    add-test-command "bash -c 'source /opt/.exegol_command_not_found.sh && exegol_missing_command_hint snaffler' 2>&1 | grep -q snaffler-ng"
}

function install_snafflepy() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing SnafflePy"
    # Upstream console script is "snaffler". Expose this one as snafflepy so that name stays free for the suggester.
    git -C /opt/tools/ clone --depth 1 https://github.com/S3cur3Th1sSh1t/SnafflePy
    cd /opt/tools/SnafflePy || exit
    python3 -m venv --system-site-packages ./venv
    source ./venv/bin/activate
    pip3 install .
    deactivate
    ln -sv /opt/tools/SnafflePy/venv/bin/snaffler /opt/tools/bin/snafflepy
    add-history snafflepy
    add-test-command "snafflepy --help"
    local version
    version="$(git_version /opt/tools/SnafflePy)"
    add-to-list "snafflepy,${version},https://github.com/S3cur3Th1sSh1t/SnafflePy,Python port of Snaffler with the upstream rules and an HTML report"
    add-suggestions "snafflepy,snaffler"
    add-test-command "bash -c 'source /opt/.exegol_command_not_found.sh && exegol_missing_command_hint snaffler' 2>&1 | grep -q snafflepy"
}

function install_pygoldengmsa() {
    colorecho "Installing pyGoldenGMSA"
    git -C /opt/tools/ clone --depth 1 https://github.com/felixbillieres/pyGoldenGMSA.git
    cd /opt/tools/pyGoldenGMSA || exit
    python3 -m venv --system-site-packages ./venv
    source ./venv/bin/activate
    pip3 install -r requirements.txt
    deactivate
    add-aliases pygoldengmsa
    add-history pygoldengmsa
    add-test-command "pyGoldenGMSA.py --help"
    local version
    version="$(git_version /opt/tools/pyGoldenGMSA)"
    add-to-list "pygoldengmsa,${version},https://github.com/felixbillieres/pyGoldenGMSA, Cross-platform Python implementation of the GoldenGMSA attack for exploiting Group Managed Service Accounts (gMSA) in Active Directory. "
}

function install_evil-winrm-py() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing evil-winrm-py"
    pipx install --system-site-package 'evil-winrm-py[kerberos]@git+https://github.com/adityatelange/evil-winrm-py'
    add-history evil-winrm-py
    add-test-command "evil-winrm-py --help"
    local version
    version="$(pipx_version evil-winrm-py)"
    add-to-list "evil-winrm-py,${version},https://github.com/adityatelange/evil-winrm-py,Evil-WinRM. But in python"
}

function install_keytabextract() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing keytabextract"
    wget -O /opt/tools/bin/keytabextract https://raw.githubusercontent.com/sosdave/KeyTabExtract/refs/heads/master/keytabextract.py
    chmod +x /opt/tools/bin/keytabextract
    add-history keytabextract
    add-test-command "keytabextract |& grep keytabextract"
    local version
    version="$(cli_version keytabextract --version)"
    add-to-list "keytabextract,${version},https://github.com/sosdave/KeyTabExtract,KeyTabExtract is a tool to extract valuable information from keytab files."
}

function install_daclsearch() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing daclsearch"
    pipx install --system-site-packages git+https://github.com/cogiceo/daclsearch
    add-history daclsearch
    add-test-command "daclsearch --help"
    local version
    version="$(pipx_version daclsearch)"
    add-to-list "daclsearch,${version},https://github.com/cogiceo/daclsearch,Exhaustive search and flexible filtering of Active Directory ACEs"
}

function install_bloodbash() {
    colorecho "Installing bloodbash"
    git -C /opt/tools/ clone --depth 1 https://github.com/dotnetrussell/bloodbash.git
    cd /opt/tools/bloodbash || exit
    python3 -m venv --system-site-packages ./venv/
    source ./venv/bin/activate
    pip3 install -r requirements.txt
    deactivate
    add-aliases bloodbash
    add-history bloodbash
    add-test-command "bloodbash.py --help"
    local version
    version="$(git_version /opt/tools/bloodbash)"
    add-to-list "bloodbash,${version},https://github.com/DotNetRussell/BloodBash,BloodBash is a powerful standalone BloodHound / SharpHound + AzureHound JSON analyzer written in Python"
}

function install_evenmonitor() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing evenmonitor"
    pipx install --python 3.13 --system-site-packages git+https://github.com/NeffIsBack/EVENmonitor
    add-history evenmonitor
    add-test-command "EVENmonitor --help"
    local version
    version="$(pipx_version EVENmonitor)"
    add-to-list "EVENmonitor,${version},https://github.com/NeffIsBack/EVENmonitor,Monitor the Windows Event Log with grep-like features or filtering for specific Event IDs "
}

function install_tdo_dump() {
    colorecho "Installing tdo_dump"
    git -C /opt/tools/ clone --depth 1 https://github.com/AlmondOffSec/tdo_dump
    cd /opt/tools/tdo_dump || exit
    python3 -m venv --system-site-packages ./venv
    source ./venv/bin/activate
    pip3 install git+https://github.com/ThePorgs/impacket pycryptodome
    deactivate
    cp -v /root/sources/assets/grc/conf.tdo_dump /usr/share/grc/conf.tdo_dump
    add-aliases tdo_dump
    add-history tdo_dump
    add-test-command "tdo_dump.py --help"
    local version
    version="$(git_version /opt/tools/tdo_dump)"
    add-to-list "tdo_dump,${version},https://github.com/AlmondOffSec/tdo_dump,Proof-of-Concept tool to dump trusted domain objects and extract trust credentials for lateral movement across domain boundaries"
}

function install_soapy() {
    # CODE-CHECK-WHITELIST=add-aliases
    colorecho "Installing SOAPy"
    pipx install --system-site-packages git+https://github.com/logangoins/SOAPy
    add-history SOAPy
    add-test-command "SOAPy --help"
    local version
    version="$(pipx_version SOAPy)"
    add-to-list "soapy,${version},https://github.com/logangoins/SOAPy,SOAPy is a Proof of Concept (PoC) utility for conducting offensive interaction with Active Directory Web Services (ADWS) through a SOCKS5 proxy."
}

# Package dedicated to internal Active Directory tools
function package_ad() {
    set_env
    local start_time
    local end_time
    start_time=$(date +%s)
    install_ad_apt_tools
    install_asrepcatcher            # Active Directory ASREP roasting tool that catches ASREP for users in the same VLAN whether they require pre-authentication or not
    install_pretender
    install_responder               # LLMNR, NBT-NS and MDNS poisoner
    install_ldapdomaindump
    install_adwsdomaindump
    install_sprayhound              # Password spraying tool
    install_smartbrute              # Password spraying tool
    install_bloodhound-py           # ingestor for legacy BloodHound
    install_bloodhound-ce-py        # ingestor for legacy BloodHound
    install_bloodhound
    install_cypheroth               # Bloodhound dependency
    # install_mitm6_sources         # Install mitm6 from sources
    install_mitm6_pip               # DNS server misconfiguration exploiter
    install_impacket                # Network protocols scripts
    install_pykek                   # AD vulnerability exploiter
    install_lsassy                  # Credentials extracter
    install_privexchange            # Exchange exploiter
    install_ruler                   # Exchange exploiter
    install_darkarmour              # Windows AV evasion
    install_amber                   # AV evasion
    install_powershell              # Windows Powershell for Linux
    install_krbrelayx               # Kerberos unconstrained delegation abuse toolkit
    install_evilwinrm               # WinRM shell
    install_pypykatz                # Mimikatz implementation in pure Python
    install_krbjack                 # KrbJack
    install_enyx                    # Hosts discovery
    install_enum4linux-ng           # Hosts enumeration
    install_zerologon               # Exploit for zerologon cve-2020-1472
    install_libmspack               # Library for some loosely related Microsoft compression format
    install_windapsearch-go         # Active Directory Domain enumeration through LDAP queries
    install_oaburl                  # Send request to the MS Exchange Autodiscover service
    install_lnkup
    install_polenum
    install_smbmap                  # Allows users to enumerate samba share drives across an entire domain
    install_pth-tools               # Pass the hash attack
    install_smtp-user-enum          # SMTP user enumeration via VRFY, EXPN and RCPT
    install_gpp-decrypt             # Decrypt a given GPP encrypted string
    install_ntlmv1-multi            # NTLMv1 multi tools: modifies NTLMv1/NTLMv1-ESS/MSCHAPv2
    install_hashonymize             # Anonymize NTDS, ASREProast, Kerberoast hashes for remote cracking
    install_gosecretsdump           # secretsdump in Go for heavy files
    install_adidnsdump              # enumerate DNS records in Domain or Forest DNS zones
    install_pygpoabuse
    install_bloodhound-import
    install_bloodhound-quickwin     # Python script to find quickwins from BH data in a neo4j db
    install_ldapsearch-ad           # Python script to find quickwins from basic ldap enum
    install_petitpotam              # Python script to coerce auth through MS-EFSR abuse
    install_dfscoerce               # Python script to coerce auth through NetrDfsRemoveStdRoot and NetrDfsAddStdRoot abuse
    install_coercer                 # Python script to coerce auth through multiple methods
    install_pkinittools             # Python scripts to use kerberos PKINIT to obtain TGT
    install_pywhisker               # Python script to manipulate msDS-KeyCredentialLink
    install_manspider               # Snaffler-like in Python
    install_targetedKerberoast
    install_pcredz
    install_pywsus
    install_donpapi
    install_webclientservicescanner
    install_certipy
    install_shadowcoerce
    install_gmsadumper
    install_pylaps
    install_pygoldengmsa
    install_pyfinduncommonshares
    install_goldencopy
    install_crackhound
    install_kerbrute                # Tool to enumerate and bruteforce AD accounts through kerberos pre-authentication
    install_ldapnomnom              # High-speed Active Directory username enumeration through TCP LDAP Ping requests
    install_cldap_ping              # Active Directory username enumeration through UDP CLDAP Ping requests
    install_ldeep
    install_rusthound
    install_rusthound-ce
    install_certsync
    install_keepwn
    install_pre2k
    install_msprobe
    install_masky
    install_roastinthemiddle
    install_PassTheCert
    install_bqm                    # Deduplicate custom BloudHound queries from different datasets and merge them in one customqueries.json file.
    install_neo4j                  # Bloodhound dependency
    install_noPac
    install_roadrecon              # Rogue Office 365 and Azure (active) Directory tools
    install_roadtx                 # ROADtools Token eXchange
    install_teamsphisher           # TeamsPhisher is a Python3 program that facilitates the delivery of phishing messages and attachments to Microsoft Teams users whose organizations allow external communications.
    install_GPOddity
    install_gpoParser              # GPO parser for Bloodhound
    install_netexec                # Crackmapexec repo
    install_extractbitlockerkeys   # Extract Bitlocker recovery keys from all the computers of the domain
    install_LDAPWordlistHarvester
    install_pywerview
    install_freeipscanner
    # install_scrtdnsdump          # This tool is a fork of adidnsdump (https://github.com/dirkjanm/adidnsdump). We are currently waiting to see if a PR will be made.
    install_bloodhound-ce          # AD (Community Edition) security tool for reconnaissance and attacking AD environments
    install_ntlm_theft
    install_abuseACL
    install_bloodyAD               # Active Directory privilege escalation swiss army knife.
    install_autobloody             # Automatically exploit Active Directory privilege escalation paths.
    install_dploot                 # Python rewrite of SharpDPAPI written un C#.
    install_PXEThief
    install_sccmhunter             # SCCMHunter is a post-ex tool built to streamline identifying, profiling, and attacking SCCM related assets in an Active Directory domain.
    install_sccmsecrets
    install_sccmwtf                # This code is designed for exploring SCCM in a lab.
    install_cmloot
    install_smbclientng
    install_conpass                # Python tool for continuous password spraying taking into account the password policy.
    install_adminer
    install_goexec                 # Go version of *exec (smb,dcom...) from impacket with stronger OPSEC
    install_remotemonologue        # A tool to coerce NTLM authentications via DCOM
    install_godap                  # A complete terminal user interface (TUI) for LDAP
    install_powerview              # Powerview Python implementation
    install_snafflepy              # Before the other Snaffler ports so `snaffler` suggests it first
    install_pysnaffler             # Snaffler, but in Python
    install_snaffler-ng            # Snaffler rules on SMB from Linux (Impacket)
    install_evil-winrm-py          # Evil-Winrm, but in Python
    install_keytabextract          # Extract valuable information from keytab files
    install_daclsearch             # Exhaustive search and flexible filtering of Active Directory ACEs
    install_impacket_og            # Impacket scripts (original version)
    install_relayinformer          # Determine EPA enforcement levels of popular NTLM relay targets
    install_relayking              # Identify relay targets
    install_wsuks                  # WSUS discovery and update interception
    install_bloodbash              # Bloodhound in terminal
    install_evenmonitor            # Monitor the Windows Event Log with grep-like features or filtering for specific Event IDs
    install_tdo_dump               # Dump trusted domain objects to extract trust credentials
    install_soapy
    post_install
    end_time=$(date +%s)
    local elapsed_time=$((end_time - start_time))
    colorecho "Package ad completed in $elapsed_time seconds."
}
