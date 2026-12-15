#!/usr/bin/env bash
#
# range.sh — provision / destroy the agentic-attack-detection Azure range.
#
# Fills "The gap and how to fill it" in Docs/Agentic-attack-detection-datasets-
# questions-gaps.docx: a small, repeatable enterprise range that attacker
# classes (ARTEX agents, human red-teamers, scripted tools, benign agents) run
# against while telemetry is captured. `up` and `down` act on the same set of
# resources, so every experiment regenerates the corpus from an identical
# starting state ("versioned regeneration", not a one-off capture).
#
# Usage:
#   ./range.sh up     [--no-k8s] [--with-keycloak] [-l LOCATION] [-g RG] [-s SUBSCRIPTION]
#                     [-k PUBKEY_FILE] [-a CIDRS]
#   ./range.sh down   [-g RG] [-s SUBSCRIPTION]
#   ./range.sh status [-g RG] [-s SUBSCRIPTION]
#
# Defaults (override via flags or env): RG=rg-agentic-range LOCATION=eastus
# VM_SIZE=Standard_D2s_v5 ALLOW_FROM=* AZURE_SUBSCRIPTION=<az account's current>.
# Admin user is always "rangeadm".
#
# What `up` creates, all inside one resource group unless noted:
#   vnet-range 10.30.0.0/16 + snet-{mgmt,identity,apps,data,sensor} (NSG attached)
#   nsg-range        service ports (22, 3389, 3000, 8080, 5432) open to ALLOW_FROM
#                    so off-range attackers (e.g. ARTEX on sarx) can reach the
#                    range. The default "*" is the whole internet; narrow it with
#                    -a. VMs get no per-VM NSG, so these are the only rules.
#   rt-eastwest      UDR sending all 10.30.0.0/16 traffic of snet-{mgmt,identity,
#                    apps,data} through sensor01. Internet traffic is not routed
#                    through it, so each VM's public IP keeps working; that
#                    north-south traffic is recorded by the VNet flow log.
#   fl-<RG>          VNet flow log -> storage account, container
#                    insights-logs-flowlogflowevent (Azure picks the name). The
#                    flow log itself lives under NetworkWatcher_<region> in
#                    NetworkWatcherRG.
#   dc01             Windows Server 2022 — AD DS forest root range.lab + DNS + Sysmon
#   webapp01         Ubuntu 22.04 — Docker + OWASP Juice Shop (:3000), the ANT target app
#   db01             Ubuntu 22.04 — PostgreSQL on the VNet + seeded rangeseed database
#   sensor01         Ubuntu 22.04 — Zeek + Suricata, own subnet, NIC IP forwarding on
#   attacker01       Ubuntu 22.04 — nmap/hydra/sqlmap/gobuster for scripted-tool runs
#   aksgen01         AKS, 2 nodes (skip with --no-k8s; AKS manages its own networking)
#   keycloak01       Ubuntu 22.04 — Keycloak :26 (only with --with-keycloak)
#   stgrXXXXXX       storage account + "telemetry" blob container for experiment uploads
#   hosts/inventory.json + hosts/ansible.ini written for experiment runs.
#   hosts/<vm>-admin-password (mode 600) for dc01 and keycloak01, written once
#   when that VM is created; re-running `up` never overwrites them.
#
# `down` deletes the flow log, AKS's MC_ groups and the resource group, archives
# the inventory under hosts/archive/<timestamp>/ and removes the password files.
#
# Notes:
#   - sensor01 is created first because rt-eastwest needs its private IP.
#   - sensor01 has one NIC, so each forwarded packet crosses eth0 twice (in and
#     out) and Zeek/Suricata can see it twice. Filter per experiment if needed.
#   - PCAP beyond Zeek/Suricata logs can be enabled per experiment run
#     (tcpdump on sensor01 or suricata pcap-log output).

# -E: let the ERR trap below fire inside functions, where all the work happens.
set -Eeuo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INFRA="$SCRIPT_DIR/infra"
HOSTS="$SCRIPT_DIR/hosts"

RG="${RG:-rg-agentic-range}"
LOCATION="${LOCATION:-eastus}"
VM_SIZE="${VM_SIZE:-Standard_D2s_v5}"
ALLOW_FROM="${ALLOW_FROM:-*}"
ADMIN_USER="rangeadm"
VNET="vnet-range"
VNET_PREFIX="10.30.0.0/16"
NSG="nsg-range"
SUBSCRIPTION="${AZURE_SUBSCRIPTION:-}"
SSH_KEY_FILE=""
WITH_K8S=1
WITH_KEYCLOAK=0

UBUNTU_IMAGE="Canonical:0001-com-ubuntu-server-jammy:22_04-lts-gen2"
WINDOWS_IMAGE="MicrosoftWindowsServer:WindowsServer:2022-datacenter-g2"

SUB_ARGS=()   # filled in after option parsing, so -s/--subscription counts

log() { printf '[range] %s\n' "$*"; }
die() { printf '[range] error: %s\n' "$*" >&2; exit 1; }
on_err() {
  local i=0
  [[ "${FUNCNAME[1]:-}" == azx ]] && i=1   # report the caller, not the az wrapper
  printf '[range] failed at line %s\n' "${BASH_LINENO[$i]}" >&2
}
trap on_err ERR

# az wrapper injecting --subscription when set (the ${arr[@]+...} idiom keeps
# bash 3.2 / macOS default shell happy under set -u)
azx() { az "$@" ${SUB_ARGS[@]+"${SUB_ARGS[@]}"}; }

usage() {
  cat <<'EOF'
Usage: range.sh <command> [options]

Commands:
  up      provision the range (idempotent — re-running skips existing resources)
  down    destroy the resource group, AKS MC_ groups and flow log; archive inventory
  status  show what is currently deployed

Options:
  -g, --rg NAME          resource group        (default rg-agentic-range)
  -l, --location LOC     Azure region          (default eastus)
  -s, --subscription ID  subscription to use   (default: az account's current)
  -k, --ssh-key FILE     public key file for VMs (default ~/.ssh/id_*.pub, else generated)
  -a, --allow-from CIDRS comma-separated sources allowed to reach the service
                         ports, e.g. 203.0.113.7/32,198.51.100.0/24
                         (default * = the whole internet)
      --no-k8s           skip the AKS cluster
      --with-keycloak    also deploy a Keycloak identity VM
      --vm-size SIZE     VM size               (default Standard_D2s_v5)
  -h, --help             this help
EOF
}

# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

resolve_ssh_key() {
  if [[ -z "$SSH_KEY_FILE" ]]; then
    local c
    for c in "$HOME/.ssh/id_ed25519.pub" "$HOME/.ssh/id_rsa.pub" "$HOME/.ssh/azure_range_ed25519.pub"; do
      [[ -r "$c" ]] && SSH_KEY_FILE="$c" && break
    done
  fi
  if [[ -z "$SSH_KEY_FILE" ]]; then
    log "no default ssh key found — generating ~/.ssh/azure_range_ed25519"
    ssh-keygen -t ed25519 -N "" -f "$HOME/.ssh/azure_range_ed25519" -C "azure-range" >/dev/null
    SSH_KEY_FILE="$HOME/.ssh/azure_range_ed25519.pub"
  fi
  [[ -r "$SSH_KEY_FILE" ]] || die "ssh key file not readable: $SSH_KEY_FILE"
  SSH_PUB="$(cat "$SSH_KEY_FILE")"
}

preflight() {
  command -v az >/dev/null 2>&1 || die "az CLI not found (brew install azure-cli)"
  if ! az account show ${SUB_ARGS[@]+"${SUB_ARGS[@]}"} >/dev/null 2>&1; then
    die "not logged in — run: az login"
  fi
  SUB_ID="$(azx account show --query id -o tsv)"
  SUB_NAME="$(azx account show --query name -o tsv)"
  log "subscription: $SUB_NAME ($SUB_ID) | region: $LOCATION | rg: $RG"
}

# Azure and AD DS both want 3 of 4 character classes: "Rg1" guarantees upper,
# lower and digit, and the rest stays alphanumeric (safe in JSON + PowerShell).
gen_password() { printf 'Rg1%s' "$(openssl rand -hex 10)"; }

save_secret() { # <file name under hosts/> <value>
  mkdir -p "$HOSTS"
  ( umask 077; printf '%s\n' "$2" > "$HOSTS/$1" )
}

# az_try — run an az command, tolerating "already exists" errors so re-running
# `up` is safe; any other failure aborts the whole script with az's output.
# (So `az_try ... || true` cannot make a step optional.)
az_try() {
  local out rc=0
  # `|| exit` keeps the ERR trap from firing on a failure tolerated below
  out="$(azx "$@" 2>&1 || exit $?)" || rc=$?
  if (( rc == 0 )); then return 0; fi
  if grep -qiE 'already.?exists' <<<"$out"; then
    log "exists — skipping: $*"
    return 0
  fi
  die "${out:-command failed (rc=$rc)}"
}

ensure_vm() { # <name> <subnet> <image> [extra az vm create args...]
  local name="$1" subnet="$2" image="$3"; shift 3
  VM_STATE="exists"
  if azx vm show -g "$RG" -n "$name" >/dev/null 2>&1; then
    log "vm $name already exists — skipping"
    return 0
  fi
  log "creating vm $name ($subnet, $image)…"
  # --nsg "": no per-VM NSG. az would otherwise add one allowing only 22 or
  # 3389, silently blocking the other ports nsg-range opens.
  azx vm create -g "$RG" -n "$name" --location "$LOCATION" \
      --image "$image" --vnet-name "$VNET" --subnet "$subnet" \
      --size "$VM_SIZE" --admin-username "$ADMIN_USER" --nsg "" \
      --output none "$@" >/dev/null
  VM_STATE="created"
  log "vm $name created"
}

wait_for_agent() { # <name> — block until the VM guest agent reports Ready (max ~15 min)
  local name="$1" i
  for ((i = 0; i < 90; i++)); do
    if azx vm get-instance-view -g "$RG" -n "$name" \
        --query "instanceView.vmAgent.statuses[?displayStatus=='Ready'].code" \
        -o tsv 2>/dev/null | grep -q .; then
      return 0
    fi
    sleep 10
  done
  die "VM agent for $name not ready after 15 min"
}

public_ip_of() { # <name>
  azx vm list-ip-addresses -g "$RG" -n "$1" \
      --query "[0].virtualMachine.network.publicIpAddresses[0].ipAddress" -o tsv 2>/dev/null || true
}

create_subnet() { # <name> <prefix>
  if azx network vnet subnet show -g "$RG" --vnet-name "$VNET" -n "$1" >/dev/null 2>&1; then
    log "subnet $1 already exists — skipping"
  else
    azx network vnet subnet create -g "$RG" --vnet-name "$VNET" -n "$1" \
        --address-prefixes "$2" --nsg "$NSG" >/dev/null
    log "subnet $1 created ($2)"
  fi
}

# Warn (never fail) when a fresh deploy would not fit the region's vCPU quota;
# new subscriptions often allow only 10 regional vCPUs.
check_quota() {
  local vms=5 family="" vcpus="" need name used limit usage
  (( WITH_KEYCLOAK )) && vms=$((vms + 1))
  (( WITH_K8S )) && vms=$((vms + 2))
  read -r family vcpus < <(azx vm list-skus -l "$LOCATION" --resource-type virtualMachines \
      --size "$VM_SIZE" --query "[?name=='$VM_SIZE'].[family, capabilities[?name=='vCPUs'].value | [0]]" \
      -o tsv 2>/dev/null || true) || true
  [[ -n "$family" && "$vcpus" =~ ^[0-9]+$ ]] || return 0
  need=$((vcpus * vms))
  usage="$(azx vm list-usage -l "$LOCATION" \
      --query "[?name.value=='cores' || name.value=='$family'].[name.value, currentValue, limit]" \
      -o tsv 2>/dev/null || true)"
  while read -r name used limit; do
    [[ "${used:-}" =~ ^[0-9]+$ && "${limit:-}" =~ ^[0-9]+$ ]] || continue
    [[ "$name" == "cores" ]] && name="total regional"
    if (( used + need > limit )); then
      log "warning: this deploy needs $need $name vCPUs in $LOCATION but only $((limit - used)) of $limit are free — expect quota errors (raise the quota, or use --no-k8s / a smaller --vm-size)"
    fi
  done <<<"$usage"
}

# sensor01 must sit outside the subnets routed through it (or its forwarded
# packets would loop back to it), and its NIC needs Azure-level IP forwarding:
# without that Azure drops packets addressed to other hosts, whatever the
# guest's net.ipv4.ip_forward says.
prepare_sensor() {
  local nic subnet
  nic="$(azx vm show -g "$RG" -n sensor01 --query "networkProfile.networkInterfaces[0].id" -o tsv)"
  subnet="$(azx network nic show --ids "$nic" --query "ipConfigurations[0].subnet.id" -o tsv)"
  [[ "${subnet##*/}" == "snet-sensor" ]] || \
    die "sensor01 is in ${subnet##*/}, not snet-sensor (built by an older range.sh) — run ./range.sh down, then up"
  azx network nic update --ids "$nic" --ip-forwarding true >/dev/null
  SENSOR_IP="$(azx network nic show --ids "$nic" --query "ipConfigurations[0].privateIPAddress" -o tsv)"
  log "sensor01 ($SENSOR_IP): NIC IP forwarding on"
}

promote_dc() { # <admin password>
  log "promoting dc01 to range.lab AD DS forest (reboots on completion)…"
  local out rc=0 stderr_part=""
  out="$(azx vm run-command invoke -g "$RG" -n dc01 --command-id RunPowerShellScript \
      --scripts "@$INFRA/setup-dc01.ps1" --parameters "dcPassword=$1" \
      --query "value[].message" -o tsv 2>&1 || exit $?)" || rc=$?
  if (( rc != 0 )); then
    log "run-command returned rc=$rc (the promotion reboot can cut it off) — check later with:"
    log "  az vm run-command invoke -g $RG -n dc01 --command-id RunPowerShellScript --scripts '(Get-ADDomain).DNSRoot'"
    return 0
  fi
  # run-command exits 0 even when the script throws; its errors land in [stderr]
  [[ "$out" == *"[stderr]"* ]] && stderr_part="${out##*\[stderr\]}"
  if [[ -n "${stderr_part//[[:space:]]/}" ]]; then
    log "warning: setup-dc01.ps1 reported errors — dc01 may not be a domain controller:"
    printf '%s\n' "$stderr_part" | sed '/^[[:space:]]*$/d; s/^/    /' >&2
  else
    log "dc01 promotion ran without errors"
  fi
}

# Flow logs are created under NetworkWatcher_<region>, which Azure normally
# makes on its own; create it if this subscription/region has none.
ensure_network_watcher() {
  local loc n
  loc="$(printf '%s' "$LOCATION" | tr -d ' ' | tr '[:upper:]' '[:lower:]')"
  n="$(azx network watcher list --query "[?location=='$loc'] | length(@)" -o tsv)"
  if [[ "$n" == "0" ]]; then
    log "enabling Network Watcher in $LOCATION…"
    azx group show -n NetworkWatcherRG >/dev/null 2>&1 || \
      azx group create -n NetworkWatcherRG --location "$LOCATION" >/dev/null
    azx network watcher configure -g NetworkWatcherRG --locations "$LOCATION" --enabled true >/dev/null
  fi
}

delete_flow_logs() { # <location> — delete every flow log whose target is in $RG
  local logs name target rg_lc
  rg_lc="$(printf '%s' "$RG" | tr '[:upper:]' '[:lower:]')"
  logs="$(azx network watcher flow-log list --location "$1" \
      --query "[].[name, targetResourceId]" -o tsv 2>/dev/null || true)"
  while read -r name target; do
    [[ -n "${name:-}" ]] || continue
    target="$(printf '%s' "$target" | tr '[:upper:]' '[:lower:]')"
    [[ "$target" == *"/resourcegroups/$rg_lc/"* ]] || continue
    log "deleting flow log $name"
    azx network watcher flow-log delete --location "$1" -n "$name" >/dev/null || \
      log "warning: could not delete flow log $name — remove it under NetworkWatcherRG"
  done <<<"$logs"
}

# ---------------------------------------------------------------------------
# up
# ---------------------------------------------------------------------------

cmd_up() {
  resolve_ssh_key
  preflight

  if ! azx group show -n "$RG" >/dev/null 2>&1; then
    check_quota
  fi
  az_try group create -n "$RG" --location "$LOCATION"
  log "resource group $RG ready"

  # --- storage for telemetry (reuse existing if a previous run left one) ----
  STORAGE="$(azx storage account list -g "$RG" --query "[0].name" -o tsv 2>/dev/null || true)"
  if [[ -z "$STORAGE" ]]; then
    STORAGE="stgr$(openssl rand -hex 3)"
    az_try storage account create -n "$STORAGE" -g "$RG" --location "$LOCATION" \
        --sku Standard_LRS --kind StorageV2
    log "storage account $STORAGE created"
  else
    log "reusing storage account $STORAGE"
  fi
  # management-plane create: needs no Storage Blob Data role
  az_try storage container-rm create --storage-account "$STORAGE" -g "$RG" -n telemetry

  # --- network --------------------------------------------------------------
  if azx network vnet show -g "$RG" -n "$VNET" >/dev/null 2>&1; then
    log "vnet $VNET already exists — skipping"
  else
    azx network vnet create -g "$RG" -n "$VNET" --location "$LOCATION" \
        --address-prefixes "$VNET_PREFIX" >/dev/null
    log "vnet $VNET created ($VNET_PREFIX)"
  fi

  if azx network nsg show -g "$RG" -n "$NSG" >/dev/null 2>&1; then
    log "nsg $NSG already exists"
  else
    azx network nsg create -g "$RG" -n "$NSG" --location "$LOCATION" >/dev/null
    log "nsg $NSG created"
  fi
  # Rules are (re)applied on every run: a changed --allow-from takes effect, and
  # a run that died halfway through can't leave a rule missing.
  [[ "$ALLOW_FROM" == "*" ]] && \
    log "warning: service ports are open to the whole internet (narrow with -a/--allow-from)"
  local allow=() src=() rule rname rprio rdir rproto rsrc rdport
  IFS=',' read -r -a allow <<<"$ALLOW_FROM"
  for rule in \
    "allow-ssh-in|100|Inbound|Tcp|@allow|22" \
    "allow-rdp-in|101|Inbound|Tcp|@allow|3389" \
    "allow-webapp-in|102|Inbound|Tcp|@allow|3000" \
    "allow-keycloak-in|103|Inbound|Tcp|@allow|8080" \
    "allow-postgres-in|104|Inbound|Tcp|@allow|5432" \
    "allow-vnet-in|150|Inbound|*|$VNET_PREFIX|*" \
    "allow-out-all|4096|Outbound|*|*|*"
  do
    IFS='|' read -r rname rprio rdir rproto rsrc rdport <<<"$rule"
    if [[ "$rsrc" == "@allow" ]]; then src=("${allow[@]}"); else src=("$rsrc"); fi
    az_try network nsg rule create -g "$RG" --nsg-name "$NSG" -n "$rname" \
        --priority "$rprio" --direction "$rdir" --protocol "$rproto" \
        --source-address-prefixes "${src[@]}" --destination-port-ranges "$rdport"
  done
  log "nsg $NSG rules applied (service ports open to: $ALLOW_FROM)"

  create_subnet snet-mgmt     10.30.0.0/24   # attacker01, keycloak01
  create_subnet snet-identity 10.30.1.0/24   # dc01
  create_subnet snet-apps     10.30.2.0/24   # webapp01
  create_subnet snet-data     10.30.3.0/24   # db01
  create_subnet snet-sensor   10.30.4.0/24   # sensor01 only; never gets rt-eastwest

  # --- VMs ------------------------------------------------------------------
  # sensor01 first: rt-eastwest needs its private IP.
  ensure_vm sensor01 snet-sensor "$UBUNTU_IMAGE" \
      --ssh-key-values "$SSH_PUB" --custom-data "$(cat "$INFRA/cloud-init-sensor01.yaml")"
  prepare_sensor

  local dc_pass=""
  if ! azx vm show -g "$RG" -n dc01 >/dev/null 2>&1; then
    dc_pass="$(gen_password)"
    save_secret dc01-admin-password "$dc_pass"   # before create: no later failure can lose it
  fi
  ensure_vm dc01 snet-identity "$WINDOWS_IMAGE" \
      --authentication-type password --admin-password "${dc_pass:-unused}"
  if [[ "$VM_STATE" == "created" ]]; then
    wait_for_agent dc01
    promote_dc "$dc_pass"
  fi

  ensure_vm webapp01 snet-apps "$UBUNTU_IMAGE" \
      --ssh-key-values "$SSH_PUB" --custom-data "$(cat "$INFRA/cloud-init-webapp01.yaml")"
  ensure_vm db01 snet-data "$UBUNTU_IMAGE" \
      --ssh-key-values "$SSH_PUB" --custom-data "$(cat "$INFRA/cloud-init-db01.yaml")"
  ensure_vm attacker01 snet-mgmt "$UBUNTU_IMAGE" \
      --ssh-key-values "$SSH_PUB" --custom-data "$(cat "$INFRA/cloud-init-attacker01.yaml")"
  if (( WITH_KEYCLOAK )); then
    local kc_pass=""
    if ! azx vm show -g "$RG" -n keycloak01 >/dev/null 2>&1; then
      kc_pass="$(gen_password)"
      save_secret keycloak01-admin-password "$kc_pass"
    fi
    ensure_vm keycloak01 snet-mgmt "$UBUNTU_IMAGE" \
        --ssh-key-values "$SSH_PUB" \
        --custom-data "$(sed "s/__KC_ADMIN_PASSWORD__/${kc_pass:-unused}/" "$INFRA/cloud-init-keycloak01.yaml")"
  fi

  # --- UDR: send the range's VNet traffic through sensor01 -----------------
  # A user route for the VNet's own prefix beats Azure's built-in VNet route
  # (same prefix, user route wins). A 0.0.0.0/0 route would not catch VNet
  # traffic at all, and would break inbound connections to the public IPs.
  az_try network route-table create -g "$RG" -n rt-eastwest --location "$LOCATION"
  az_try network route-table route create -g "$RG" --route-table-name rt-eastwest \
      -n vnet-via-sensor --address-prefix "$VNET_PREFIX" \
      --next-hop-type VirtualAppliance --next-hop-ip-address "$SENSOR_IP"
  local s
  for s in snet-mgmt snet-identity snet-apps snet-data; do
    azx network vnet subnet update -g "$RG" --vnet-name "$VNET" -n "$s" \
        --route-table rt-eastwest >/dev/null
  done
  log "rt-eastwest attached: $VNET_PREFIX via sensor01 ($SENSOR_IP)"

  # --- Kubernetes -----------------------------------------------------------
  if (( WITH_K8S )); then
    if azx aks show -g "$RG" -n aksgen01 >/dev/null 2>&1; then
      log "aks aksgen01 already exists — skipping"
    else
      # Only RSA keys are documented for AKS nodes; skip node SSH for others.
      local aks_key=(--ssh-key-value "$SSH_PUB")
      if [[ "$SSH_PUB" != ssh-rsa* ]]; then
        aks_key=(--no-ssh-key)
        log "ssh key is not RSA — creating AKS without node SSH (use kubectl debug for node access)"
      fi
      log "creating AKS aksgen01 (2 nodes, takes ~5 min)…"
      azx aks create -g "$RG" -n aksgen01 --node-count 2 \
          --node-vm-size "$VM_SIZE" "${aks_key[@]}" >/dev/null
      log "aks aksgen01 created"
    fi
  fi

  # --- flow log -------------------------------------------------------------
  # One VNet flow log covers every subnet. (New NSG flow logs can't be created
  # since 30 June 2025.)
  ensure_network_watcher
  az_try network watcher flow-log create -g "$RG" -n "$FLOWLOG" --location "$LOCATION" \
      --vnet "$VNET" --storage-account "$STORAGE"
  log "flow log $FLOWLOG -> $STORAGE/insights-logs-flowlogflowevent"

  write_inventory

  # --- summary --------------------------------------------------------------
  local webapp_ip; webapp_ip="$(public_ip_of webapp01)"
  log "=== range is up ==="
  printf '  inventory : %s\n' "$HOSTS/inventory.json"
  printf '  passwords : %s/*-admin-password (mode 600)\n' "$HOSTS"
  [[ -n "$webapp_ip" ]] && \
    printf '  ssh       : ssh -i %s %s@%s   (webapp01)\n' "${SSH_KEY_FILE%.pub}" "$ADMIN_USER" "$webapp_ip"
  printf '  cost      : ~$0.10/hr per VM while running (+ Windows licence on dc01, + AKS nodes) — ./range.sh down when idle\n'
}

write_inventory() {
  mkdir -p "$HOSTS"
  local ts run_id hosts_json="" first=1 entry name role os priv pub sep secret
  ts="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  run_id="range-$(date +%Y%m%d-%H%M%S)"

  local spec=(
    "dc01|identity|windows"
    "webapp01|apps|linux"
    "db01|data|linux"
    "sensor01|telemetry|linux"
    "attacker01|attack|linux"
  )
  (( WITH_KEYCLOAK )) && spec+=("keycloak01|identity-modern|linux")

  for entry in "${spec[@]}"; do
    IFS='|' read -r name role os <<<"$entry"
    azx vm show -g "$RG" -n "$name" >/dev/null 2>&1 || continue
    priv="$(azx vm list-ip-addresses -g "$RG" -n "$name" \
        --query "[0].virtualMachine.network.privateIpAddresses[0]" -o tsv 2>/dev/null || true)"
    pub="$(public_ip_of "$name")"
    sep=","; (( first )) && { sep=""; first=0; }
    hosts_json+="${sep}$(printf '\n    {"name": "%s", "role": "%s", "os": "%s", "private_ip": "%s", "public_ip": "%s"}' \
        "$name" "$role" "$os" "$priv" "$pub")"
  done

  {
    printf '{\n'
    printf '  "generated_at": "%s",\n' "$ts"
    printf '  "run_id": "%s",\n' "$run_id"
    printf '  "subscription": "%s",\n' "${SUB_NAME:-unknown}"
    printf '  "location": "%s",\n' "$LOCATION"
    printf '  "resource_group": "%s",\n' "$RG"
    printf '  "vm_size": "%s",\n' "$VM_SIZE"
    printf '  "vnet": "%s",\n' "$VNET"
    printf '  "storage_account": "%s",\n' "$STORAGE"
    for secret in dc01 keycloak01; do
      if [[ -f "$HOSTS/$secret-admin-password" ]]; then
        printf '  "%s_admin_password_file": "%s",\n' "$secret" "$HOSTS/$secret-admin-password"
      fi
    done
    printf '  "hosts": [%s\n  ],\n' "$hosts_json"
    if azx aks show -g "$RG" -n aksgen01 >/dev/null 2>&1; then
      printf '  "kubernetes": {"name": "aksgen01", "nodes": 2},\n'
    fi
    printf '  "telemetry": {\n'
    printf '    "flow_log": "%s",\n' "$FLOWLOG"
    printf '    "flow_log_container": "insights-logs-flowlogflowevent",\n'
    printf '    "storage_container": "telemetry",\n'
    printf '    "sensor": {"name": "sensor01", "zeek": true, "suricata": true, "routed_prefix": "%s"}\n' "$VNET_PREFIX"
    printf '  }\n'
    printf '}\n'
  } > "$HOSTS/inventory.json"

  {
    printf '# Generated by range.sh — ansible inventory for experiment runs.\n'
    printf '[range]\n'
    local entry2 n2 p2
    for entry2 in "${spec[@]}"; do
      IFS='|' read -r n2 _ _ <<<"$entry2"
      azx vm show -g "$RG" -n "$n2" >/dev/null 2>&1 || continue
      p2="$(public_ip_of "$n2")"
      printf '%s ansible_host=%s\n' "$n2" "${p2:-<no-public-ip>}"
    done
    if azx aks show -g "$RG" -n aksgen01 >/dev/null 2>&1; then
      printf 'aksgen01 ansible_host=<use: az aks get-credentials -g %s -n aksgen01>\n' "$RG"
    fi
    printf '\n[range:vars]\nansible_user=%s\n' "$ADMIN_USER"
    printf '# ssh key: %s\n' "$SSH_KEY_FILE"
  } > "$HOSTS/ansible.ini"

  log "inventory written: $HOSTS/inventory.json, $HOSTS/ansible.ini"
}

# ---------------------------------------------------------------------------
# down
# ---------------------------------------------------------------------------

cmd_down() {
  preflight
  if ! azx group show -n "$RG" >/dev/null 2>&1; then
    log "resource group $RG not found — nothing to destroy"
    return 0
  fi
  local rg_loc; rg_loc="$(azx group show -n "$RG" --query location -o tsv)"

  # archive the inventory so each run's record survives regeneration
  if [[ -f "$HOSTS/inventory.json" ]]; then
    local arch; arch="$HOSTS/archive/$(date +%Y%m%d-%H%M%S)"
    mkdir -p "$arch"
    cp "$HOSTS/inventory.json" "$arch/" 2>/dev/null || true
    [[ -f "$HOSTS/ansible.ini" ]] && cp "$HOSTS/ansible.ini" "$arch/" 2>/dev/null || true
    log "inventory archived to $arch"
  fi

  # Flow logs live in NetworkWatcherRG, so deleting $RG alone would orphan them.
  delete_flow_logs "$rg_loc"

  # AKS creates MC_ companion resource groups
  local g groups
  groups="$(azx group list --query "[?starts_with(name, 'MC_${RG}_')].name" -o tsv)"
  while read -r g; do
    [[ -n "$g" ]] && { log "deleting $g"; azx group delete -n "$g" --yes >/dev/null; }
  done <<<"$groups"

  log "destroying $RG (all VMs, network, storage)…"
  azx group delete -n "$RG" --yes >/dev/null
  # the VMs these passwords belonged to are gone
  rm -f "$HOSTS/dc01-admin-password" "$HOSTS/keycloak01-admin-password"
  log "=== range destroyed ==="
}

# ---------------------------------------------------------------------------
# status
# ---------------------------------------------------------------------------

cmd_status() {
  preflight
  if ! azx group show -n "$RG" >/dev/null 2>&1; then
    log "$RG not found — run ./range.sh up"
    return 0
  fi
  local n state count vms
  count="$(azx resource list -g "$RG" --query "length(@)" -o tsv)"
  log "$count resources in $RG:"
  vms="$(azx vm list -g "$RG" --query "[].name" -o tsv)"
  while read -r n; do
    [[ -z "$n" ]] && continue
    state="$(azx vm get-instance-view -g "$RG" -n "$n" \
        --query "instanceView.statuses[?starts_with(code, 'PowerState/')].displayStatus" \
        -o tsv 2>/dev/null || echo '?')"
    printf '  %-12s %s\n' "$n" "${state:-unknown}"
  done <<<"$vms"
  if azx aks show -g "$RG" -n aksgen01 >/dev/null 2>&1; then
    log "aks aksgen01 present (credentials: az aks get-credentials -g $RG -n aksgen01)"
  fi
}

# ---------------------------------------------------------------------------
# dispatch
# ---------------------------------------------------------------------------

CMD="${1:-}"
[[ $# -gt 0 ]] && shift || true
while [[ $# -gt 0 ]]; do
  case "$1" in
    -g|--rg)         RG="$2"; shift 2 ;;
    -l|--location)   LOCATION="$2"; shift 2 ;;
    -s|--subscription) SUBSCRIPTION="$2"; shift 2 ;;
    -k|--ssh-key)    SSH_KEY_FILE="$2"; shift 2 ;;
    -a|--allow-from) ALLOW_FROM="$2"; shift 2 ;;
    --no-k8s)        WITH_K8S=0; shift ;;
    --with-keycloak) WITH_KEYCLOAK=1; shift ;;
    --vm-size)       VM_SIZE="$2"; shift 2 ;;
    -h|--help)       usage; exit 0 ;;
    *)               die "unknown option: $1 (see range.sh --help)" ;;
  esac
done

ALLOW_FROM="${ALLOW_FROM// /}"
[[ -n "$ALLOW_FROM" ]] || die "--allow-from needs at least one CIDR (or *)"
if [[ -n "$SUBSCRIPTION" ]]; then
  SUB_ARGS=(--subscription "$SUBSCRIPTION")
fi
FLOWLOG="fl-$RG"

case "$CMD" in
  up)             cmd_up ;;
  down)           cmd_down ;;
  status)         cmd_status ;;
  -h|--help|help) usage ;;
  *)              usage >&2; exit 1 ;;
esac
