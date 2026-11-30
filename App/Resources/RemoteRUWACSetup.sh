# Invoked by bash on a saved Linux SSH endpoint after the operator opts in.
if [[ $# != 2 ]]; then
    echo 'RUWAC: invalid remote setup request.' >&2
    exit 2
fi
if [[ "$(uname -s)" != Linux ]]; then
    echo 'RUWAC: automatic remote CLI setup is available on Linux.' >&2
    exit 2
fi
binary=$1
updater=$2

copr='zvegelj/apps'
repo='copr:copr.fedorainfracloud.org:zvegelj:apps'
legacy_repo='copr:copr.fedorainfracloud.org:zvegelj:ruwac'
marker='/usr/share/ruwac/rpm-installation.json'

distribution_installed() {
    grep -qsF '"kind":"distribution"' "$marker"
}

copr_update() {
    command -v dnf >/dev/null 2>&1 && grep -qx 'ID=fedora' /etc/os-release || return 1
    local configured id status shared_enabled=0 legacy_enabled=0
    local -a fedora_repos=() packages=(ruwac)
    configured=$(dnf -q repolist --enabled) || { echo 'RUWAC: Fedora repository query failed.' >&2; return 2; }
    while read -r id _; do
        case "$id" in
            fedora|updates|rawhide) fedora_repos+=("--repo=$id") ;;
            "$repo") shared_enabled=1 ;;
            "$legacy_repo") legacy_enabled=1 ;;
        esac
    done <<< "$configured"
    if (( ${#fedora_repos[@]} == 0 )); then
        echo 'RUWAC: no supported Fedora dependency repository is enabled.' >&2
        return 2
    fi
    if (( ! shared_enabled )); then
        echo "Enabling Fedora COPR $copr for RUWAC (sudo may ask for your password)."
        { dnf copr --help >/dev/null 2>&1 || sudo dnf -y install "${fedora_repos[@]}" dnf5-plugins; } || return 2
        sudo dnf -y copr enable "$copr" || return 2
        sudo dnf config-manager setopt "$repo.metadata_expire=300" || return 2
    elif (( ! legacy_enabled )) && distribution_installed &&
        systemctl is-enabled --quiet ruwac-package-update.timer 2>/dev/null; then
        echo 'RUWAC: automatic package updates are enabled on this machine.'
        return 0
    fi
    # Keep a legacy installation usable until the shared repository supplies its update.
    local -a repositories=("--repo=$repo" "--setopt=$repo.skip_if_unavailable=0" "${fedora_repos[@]}")
    if rpm -q ruwac-desktop >/dev/null 2>&1; then packages+=(ruwac-desktop); fi

    if distribution_installed; then
        local state_dir='/usr/lib/sysimage/libdnf5'
        local package_state="$state_dir/packages.toml"
        local -a query=(dnf -q --refresh check-upgrade "--repo=$repo"
                        "--setopt=$repo.skip_if_unavailable=0" "${packages[@]}")
        # DNF5 may save system package state with root-only permissions.
        if [[ ( -d "$state_dir" && ! -x "$state_dir" ) || ( -e "$package_state" && ! -r "$package_state" ) ]]; then
            echo 'Checking the Fedora COPR package update as administrator (sudo may ask for your password).'
            query=(sudo "${query[@]}")
        fi
        "${query[@]}"
        status=$?
        case "$status" in
            0) echo 'RUWAC: COPR package is current.'; return 0 ;;
            100) ;;
            *) echo "RUWAC: COPR upgrade query failed (DNF exit $status)." >&2; return 2 ;;
        esac
        echo "Updating RUWAC from Fedora COPR $copr (sudo may ask for your password)."
        sudo dnf -y --refresh upgrade "${repositories[@]}" "${packages[@]}" || return 2
        return 0
    fi

    echo "Installing RUWAC from Fedora COPR $copr (sudo may ask for your password)."
    if rpm -q ruwac >/dev/null 2>&1; then
        sudo dnf -y --refresh upgrade "${repositories[@]}" "${packages[@]}" || return 2
        if ! distribution_installed; then
            sudo dnf -y reinstall "${repositories[@]}" "${packages[@]}" || return 2
        fi
    else
        sudo dnf -y --refresh install "${repositories[@]}" ruwac || return 2
    fi
    if ! distribution_installed; then
        echo 'RUWAC: the Fedora distribution installation marker is missing.' >&2
        return 2
    fi
    /usr/bin/ruwac update >/dev/null 2>&1
    return 0
}

if [[ "$binary" == ruwac || "$binary" == /usr/bin/ruwac ]]; then
    copr_update
    status=$?
    [[ "$status" == 1 ]] || exit "$status"
fi

missing=()
command -v python3 >/dev/null 2>&1 || missing+=(python3)
command -v gh >/dev/null 2>&1 || missing+=(gh)
if (( ${#missing[@]} > 0 )); then
    if command -v dnf >/dev/null 2>&1; then
        echo "Installing RUWAC dependencies: ${missing[*]} (sudo may ask for your password)."
        sudo dnf install -y "${missing[@]}" || exit 2
    else
        echo "RUWAC needs these packages on the remote host: ${missing[*]}." >&2
        exit 2
    fi
fi
exec python3 -c 'import base64, sys; exec(compile(base64.b64decode(sys.argv.pop(1), validate=True), "<ruwac-updater>", "exec"))' \
    "$updater" --remote-cli "$binary" --bootstrap --headless --prebuilt
