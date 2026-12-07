#!/bin/bash
# SPDX-License-Identifier: Apache-2.0

ov_secure_swap_verified() {
    local inventory
    inventory=$(ov_swap_inventory) || return 1
    jq -e 'type == "array" and all(.[]; .security == "protected")' <<< "$inventory" >/dev/null
}

ov_secure_swap_guard() {
    # Keep this descriptor for the lifetime of the worker. Undo must wait until
    # a successful unlock has created its kernel mapping and can be detected.
    ov_secure_swap_lock shared || return 1
    ov_secure_swap_verified
}

ov_secure_swap_module_package() {
    local kernel
    kernel=$(uname -r) || return 1
    [[ $kernel =~ ^[0-9][a-z0-9.+-]*$ ]] || return 1
    # The host's OS release and running kernel select an archive package.
    # Request parameters can never supply a package or repository name.
    # shellcheck source=/dev/null
    source /etc/os-release
    case "${ID:-}/${VERSION_ID:-}" in
        ubuntu/24.04) printf 'linux-modules-extra-%s\n' "$kernel" ;;
        ubuntu/26.04) printf 'linux-modules-%s\n' "$kernel" ;;
        *) return 1 ;;
    esac
}

ov_secure_swap_needed_packages() {
    local package
    if [[ -d /sys/module/zram ]] || modprobe --dry-run --quiet zram; then
        printf '[]\n'
    elif package=$(ov_secure_swap_module_package); then
        jq -cn --arg package "$package" '[$package]'
    else
        printf '[]\n'
    fi
}

ov_secure_swap_apt() (
    # Package hooks may start background processes. Only the worker owns
    # the machine-wide swap lock while APT installs kernel support.
    if [[ -n ${OV_SECURE_SWAP_FD:-} ]]; then exec {OV_SECURE_SWAP_FD}>&-; fi
    DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l apt-get -o DPkg::Lock::Timeout=60 "$@" >&2
)

ov_secure_swap_ensure_dependencies() {
    local package candidate
    if modprobe --quiet zram; then return 0; fi
    if modinfo zram >/dev/null 2>&1; then
        ov_fail unavailable_zram 'The kernel has the zram module but could not load it. Check the kernel log and retry.'
    fi
    package=$(ov_secure_swap_module_package) ||
        ov_fail unavailable_zram 'This running kernel lacks zram. Install its matching modules before enabling secure swap.'
    ov_progress dependencies "Installing the running kernel's zram support" 5
    candidate=$(apt-cache policy "$package" | awk '$1 == "Candidate:" {print $2}')
    if [[ -z $candidate || $candidate == '(none)' ]]; then
        ov_secure_swap_apt update ||
            ov_fail dependency_failed 'Ubuntu package indexes could not be refreshed. Check the configured repositories and retry.'
    fi
    ov_secure_swap_apt --yes --no-remove --no-install-recommends install "$package" ||
        ov_fail dependency_failed 'The matching Ubuntu kernel modules could not be installed. Check the repositories for the running kernel.'
    modprobe --quiet zram ||
        ov_fail unavailable_zram 'The running kernel still cannot load zram after installing its matching modules.'
}
