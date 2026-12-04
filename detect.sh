#!/usr/bin/env bash

set -u
LC_ALL=C
export LC_ALL

if [ -t 1 ]; then
  C_R=$(printf '\033[31m'); C_Y=$(printf '\033[33m')
  C_G=$(printf '\033[32m'); C_B=$(printf '\033[1m'); C_0=$(printf '\033[0m')
else
  C_R=; C_Y=; C_G=; C_B=; C_0=
fi

PASS=0; WARN=0; FAIL=0
ok()   { PASS=$((PASS+1)); printf '  %s[ OK ]%s %s\n' "$C_G" "$C_0" "$*"; }
warn() { WARN=$((WARN+1)); printf '  %s[WARN]%s %s\n' "$C_Y" "$C_0" "$*"; }
fail() { FAIL=$((FAIL+1)); printf '  %s[FAIL]%s %s\n' "$C_R" "$C_0" "$*"; }
info() { printf '  [INFO] %s\n' "$*"; }
sec()  { printf '\n%s== %s ==%s\n' "$C_B" "$*" "$C_0"; }
have() { command -v "$1" >/dev/null 2>&1; }

kver=$(uname -r)
karch=$(uname -m)
uid=$(id -u 2>/dev/null || echo 1)
hdr="/lib/modules/$kver/build"

printf '%slinux_rootkit system suitability checker%s\n' "$C_B" "$C_0"
printf 'kernel: %s   arch: %s   user: %s\n' "$kver" "$karch" "$(id -un 2>/dev/null || echo '?')"
info "source code not required; nothing is built or loaded"

sec "privileges"
if [ "$uid" -eq 0 ]; then
  ok "running as root"
else
  warn "not root: module load/remove and some /proc reads will need root"
fi

sec "distribution"
DISTRO=""
if [ -r /etc/os-release ]; then
  # shellcheck disable=SC1091
  . /etc/os-release
  DISTRO="${ID:-unknown}"
  info "OS: ${PRETTY_NAME:-$DISTRO}"
  case "$DISTRO ${ID_LIKE:-}" in
    *debian*|*ubuntu*) ok "Debian-based" ;;
    *) warn "not Debian-based; module should still load, package names may differ" ;;
  esac
else
  warn "/etc/os-release missing; unknown distro"
fi

sec "architecture"
if [ "$karch" = x86_64 ]; then
  ok "x86_64"
else
  fail "arch=$karch: the rootkit targets x86_64 only"
fi

sec "kernel version"
info "uname -r: $kver"
knum=${kver%%-*}
k1=0; k2=0; k3=0
IFS=. read -r k1 k2 k3 _ <<EOF || true
$knum
EOF
case "${k1:-0}" in ''|*[!0-9]*) k1=0;; esac
case "${k2:-0}" in ''|*[!0-9]*) k2=0;; esac
info "base: ${k1}.${k2}.${k3}"
if [ "$k1" -gt 5 ] || { [ "$k1" -eq 5 ] && [ "$k2" -ge 14 ]; }; then
  ok "kernel >= 5.14 (expected tty read path)"
else
  warn "kernel < 5.14: console hide detector may need adjustment"
fi
if [ "$k1" -eq 5 ] && [ "$k2" -eq 15 ]; then
  ok "kernel matches the 5.15-tuned build"
else
  info "build is tuned for 5.15; verify hooks after load on this kernel"
fi

sec "headers and tools"
pkg_missing=0
if [ -d "$hdr" ] && [ -r "$hdr/Makefile" ]; then
  ok "headers: $hdr"
else
  fail "missing $hdr"; pkg_missing=1
fi
if [ -r "$hdr/Module.symvers" ]; then
  ok "Module.symvers present"
else
  warn "Module.symvers missing (modpost may warn)"
fi
for t in make gcc ld; do
  if have "$t"; then ok "$t: $("$t" --version 2>/dev/null | head -n1)"; else fail "$t not found"; pkg_missing=1; fi
done
for t in strip insmod rmmod lsmod modinfo depmod; do
  if have "$t"; then ok "$t present"; else warn "$t not found"; fi
done

if [ "$pkg_missing" -eq 1 ]; then
  case "$DISTRO" in
    ubuntu|debian|raspbian|linuxmint|pop)
      info "install hint: apt install build-essential linux-headers-\$(uname -r)" ;;
    fedora|rhel|centos|rocky|almalinux)
      info "install hint: dnf install gcc make kernel-devel-\$(uname -r)" ;;
    arch|manjaro|endeavouros)
      info "install hint: pacman -S base-devel linux-headers" ;;
    opensuse*|sles)
      info "install hint: zypper install gcc make kernel-devel" ;;
  esac
fi

sec "kernel config"
KCFG=""
if [ -r "/boot/config-$kver" ]; then
  KCFG="/boot/config-$kver"
elif [ -r "$hdr/.config" ]; then
  KCFG="$hdr/.config"
elif [ -r /proc/config.gz ] && have zgrep; then
  KCFG=/proc/config.gz
fi

cfgval() {
  local n="$1" line=""
  [ -n "$KCFG" ] || { printf ''; return 0; }
  if [ "${KCFG##*.}" = gz ]; then
    line=$(zgrep -m1 "^CONFIG_${n}=" "$KCFG" 2>/dev/null) || line=""
  else
    line=$(grep -m1 "^CONFIG_${n}=" "$KCFG" 2>/dev/null) || line=""
  fi
  [ -n "$line" ] || { printf ''; return 0; }
  printf '%s' "${line#CONFIG_${n}=}"
}
need_y() {
  local v; v=$(cfgval "$1")
  if [ "$v" = y ]; then ok "CONFIG_$1=y"
  elif [ "$v" = m ]; then warn "CONFIG_$1=m (load the module first)"
  else fail "CONFIG_$1=${v:-not set} (required)"; fi
}
want_y() {
  local v; v=$(cfgval "$1")
  if [ "$v" = y ] || [ "$v" = m ]; then ok "CONFIG_$1=$v"
  else warn "CONFIG_$1=${v:-not set} (feature limited)"; fi
}

if [ -z "$KCFG" ]; then
  warn "kernel config not found; config checks skipped"
else
  info "using $KCFG"
  need_y MODULES
  need_y KPROBES
  need_y KALLSYMS
  want_y KALLSYMS_ALL
  need_y PROC_FS
  need_y NET
  want_y TTY
  want_y UNIX98_PTYS
  want_y INET
  want_y INET_DIAG
  want_y MODULE_UNLOAD

  [ "$(cfgval MODULE_SIG_FORCE)" = y ] \
    && fail "CONFIG_MODULE_SIG_FORCE=y: unsigned module will be rejected" \
    || ok "module signature not forced"

  for o in RANDSTRUCT_FULL RANDSTRUCT_PERFORMANCE GCC_PLUGIN_RANDSTRUCT; do
    [ "$(cfgval "$o")" = y ] && warn "CONFIG_$o=y: struct offsets may break"
  done
  [ "$(cfgval CFI_CLANG)" = y ] && warn "CONFIG_CFI_CLANG=y: kretprobe/indirect call issues possible"
  [ "$(cfgval PREEMPT_RT)" = y ] && warn "CONFIG_PREEMPT_RT=y: timing/locking assumptions may differ"
fi

if [ -r /proc/sys/kernel/modules_disabled ]; then
  md=$(cat /proc/sys/kernel/modules_disabled 2>/dev/null || echo 0)
  if [ "$md" = 0 ]; then ok "modules_disabled=0"
  else fail "modules_disabled=$md: module loading is blocked until reboot"; fi
else
  warn "/proc/sys/kernel/modules_disabled not readable"
fi

sec "secure boot / lockdown"
sb=""
have mokutil && sb=$(mokutil --sb-state 2>/dev/null || true)
if [ -n "$sb" ]; then
  case "$sb" in
    *"SecureBoot enabled"*)  warn "Secure Boot enabled: unsigned .ko needs MOK signing or SB off" ;;
    *"SecureBoot disabled"*) ok "Secure Boot disabled" ;;
    *) info "mokutil: $sb" ;;
  esac
else
  if [ -d /sys/firmware/efi ]; then
    info "UEFI present; Secure Boot state unknown (mokutil unavailable)"
  else
    ok "no UEFI variables (legacy BIOS / VM): Secure Boot not applicable"
  fi
fi
if [ -r /sys/kernel/security/lockdown ]; then
  lk=$(cat /sys/kernel/security/lockdown 2>/dev/null || true)
  info "lockdown: $lk"
  case "$lk" in
    *"[none]"*)            ok "lockdown: none" ;;
    *"[integrity]"*)       fail "lockdown=integrity: kprobes/unsigned modules restricted" ;;
    *"[confidentiality]"*) fail "lockdown=confidentiality: kprobes/unsigned modules blocked" ;;
    *)                     warn "unrecognized lockdown state: $lk" ;;
  esac
else
  info "lockdown sysfs absent (usually fine)"
fi

sec "required kernel symbols"
sym_exists() { awk -v s="$1" '$3==s{f=1} END{exit !f}' /proc/kallsyms 2>/dev/null; }
need_sym() { if sym_exists "$1"; then ok "symbol: $1"; else fail "missing symbol: $1 ($2)"; fi; }
want_sym() { if sym_exists "$1"; then ok "symbol: $1"; else warn "missing symbol: $1 ($2)"; fi; }
if [ -r /proc/kallsyms ]; then
  ok "/proc/kallsyms readable"
  need_sym __x64_sys_getdents64 "file/dir hiding"
  need_sym kallsyms_lookup_name  "symbol resolution (kprobe trick)"
  want_sym n_tty_read            "console hide detector"
  want_sym seq_read              "seq_file /proc filtering"
  want_sym seq_read_iter         "seq_file /proc filtering"
  want_sym netlink_recvmsg       "sock_diag/ss port hiding"
  want_sym find_task_by_vpid     "comm-based /proc/<pid> hiding"
  want_sym tainted_mask          "taint cleanup"
  want_sym log_buf               "dmesg self-scrub"
  want_sym log_buf_len           "dmesg self-scrub"
else
  fail "/proc/kallsyms not readable (CONFIG_KALLSYMS?)"
fi

sec "current state"
loaded=0
for m in linux_rootkit kvm_aux_helper; do
  if [ -d "/sys/module/$m" ]; then
    loaded=1
    warn "module already loaded: $m"
  fi
done
[ "$loaded" -eq 0 ] && ok "no rootkit module loaded"
[ -e /dev/.auxctl ] && info "/dev/.auxctl exists (loaded module or leftover)"
if have lsmod; then
  if lsmod 2>/dev/null | awk 'NR>1{print $1}' | grep -qx inet_diag; then
    ok "inet_diag loaded"
  else
    info "inet_diag not loaded (autoloads when ss runs)"
  fi
fi

sec "summary"
printf 'PASS=%d  WARN=%d  FAIL=%d\n' "$PASS" "$WARN" "$FAIL"
if [ "$FAIL" -eq 0 ]; then
  if [ "$WARN" -eq 0 ]; then
    printf '%sVERDICT: SUITABLE - this system can build and load the rootkit%s\n' "$C_G" "$C_0"
  else
    printf '%sVERDICT: SUITABLE WITH WARNINGS - check WARN lines above%s\n' "$C_Y" "$C_0"
  fi
  exit 0
else
  printf '%sVERDICT: NOT SUITABLE - fix FAIL lines above%s\n' "$C_R" "$C_0"
  exit 1
fi
