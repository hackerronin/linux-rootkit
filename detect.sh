#!/usr/bin/env bash
#
# debian.sh - linux_rootkit capability checker.
#
# Usage:  bash debian.sh
#
# No arguments, no install, no load. Checks whether this machine can build and
# run the rootkit LKM: arch, kernel, headers/toolchain, kernel config,
# Secure Boot/lockdown and required kallsyms symbols, then does a real build
# test in a temp dir. If linux_rootkit.c is next to this script it builds that;
# otherwise it builds a throwaway stub, so the check works without the source.
#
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
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd 2>/dev/null || echo .)

printf '%slinux_rootkit capability checker%s\n' "$C_B" "$C_0"
printf 'kernel: %s   arch: %s   user: %s\n' "$kver" "$karch" "$(id -un 2>/dev/null || echo '?')"

sec "privileges"
if [ "$uid" -eq 0 ]; then
  ok "running as root"
else
  warn "not root: some /proc and config details may be limited (check still works)"
fi

sec "distribution"
if [ -r /etc/os-release ]; then
  # shellcheck disable=SC1091
  . /etc/os-release
  info "OS: ${PRETTY_NAME:-${ID:-unknown}}"
  case "${ID:-} ${ID_LIKE:-}" in
    *debian*|*ubuntu*) ok "Debian-based" ;;
    *) warn "not Debian-based; paths may differ" ;;
  esac                                                                                                                                                              else
  warn "/etc/os-release missing; unknown distro"
fi

sec "architecture"
if [ "$karch" = x86_64 ]; then
  ok "x86_64"
else                                                                                                                                                                  fail "arch=$karch: this rootkit targets x86_64 only"
fi
sec "kernel version"                                                                                                                                                info "uname -r: $kver"
knum=${kver%%-*}                                                                                                                                                    k1=0; k2=0; k3=0
IFS=. read -r k1 k2 k3 _ <<EOF || true                                                                                                                              $knum
EOF                                                                                                                                                                 case "${k1:-0}" in ''|*[!0-9]*) k1=0;; esac
case "${k2:-0}" in ''|*[!0-9]*) k2=0;; esac                                                                                                                         info "base: ${k1}.${k2}.${k3}"
if [ "$k1" -gt 5 ] || { [ "$k1" -eq 5 ] && [ "$k2" -ge 14 ]; }; then                                                                                                  ok "kernel >= 5.14 (expected tty read path)"
else                                                                                                                                                                  warn "kernel < 5.14: console hide detector likely needs adjustment"
fi
if [ "$k1" -eq 5 ] && [ "$k2" -eq 15 ]; then
  ok "matches the 5.15-tuned source"
else
  info "source is tuned for 5.15; verify runtime hooks on this kernel"
fi

sec "build prerequisites"
if [ -d "$hdr" ] && [ -r "$hdr/Makefile" ]; then
  ok "headers: $hdr"
else
  fail "missing $hdr (apt install linux-headers-$kver)"
fi
if [ -r "$hdr/Module.symvers" ]; then
  ok "Module.symvers present"
else
  warn "Module.symvers missing; modpost may complain"
fi
for t in make gcc ld; do
  if have "$t"; then ok "$t: $("$t" --version 2>/dev/null | head -n1)"; else fail "$t not found"; fi
done
for t in strip insmod rmmod lsmod modinfo depmod; do
  if have "$t"; then ok "$t present"; else warn "$t not found"; fi
done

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
  elif [ "$v" = m ]; then warn "CONFIG_$1=m (ensure loaded)"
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

sec "secure boot / lockdown"
sb=""
have mokutil && sb=$(mokutil --sb-state 2>/dev/null || true)
if [ -n "$sb" ]; then
  case "$sb" in
    *"SecureBoot enabled"*)  warn "Secure Boot enabled: unsigned .ko will not load (MOK sign or disable SB)" ;;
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
  want_sym n_tty_read            "console hide detector"
  want_sym seq_read              "seq_file /proc filtering"
  want_sym seq_read_iter         "seq_file /proc filtering"
  want_sym netlink_recvmsg       "sock_diag/ss port hiding"
  want_sym kallsyms_lookup_name  "symbol resolution"
  want_sym find_task_by_vpid     "comm-based /proc/<pid> hiding"
  want_sym tainted_mask          "taint cleanup"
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

sec "build test"
build_ok=0
if [ ! -d "$hdr" ]; then
  fail "skipped: kernel headers missing"
else
  tmp=$(mktemp -d "${TMPDIR:-/tmp}/rkchk.XXXXXX" 2>/dev/null || true)
  if [ -z "$tmp" ]; then
    fail "mktemp failed"
  else
    trap 'rm -rf "$tmp"' EXIT
    log="$tmp/build.log"
    modname=linux_rootkit
    src=""
    if [ -r "$here/Makefile" ]; then
      m=$(sed -n 's/^[[:space:]]*obj-m[[:space:]]*[:+]*=[[:space:]]*\([A-Za-z0-9_.-]*\)\.o.*/\1/p' "$here/Makefile" | head -n1)
      [ -n "$m" ] && modname="$m"
    fi
    if [ -r "$here/linux_rootkit.c" ]; then
      src="$here/linux_rootkit.c"
    else
      src=$(ls "$here"/*.c 2>/dev/null | head -n1 || true)
    fi

    if [ -n "$src" ] && [ -f "$src" ]; then
      cp "$src" "$tmp/$modname.c"
      info "building actual source: $(basename "$src") as $modname.ko"
    else
      cat > "$tmp/$modname.c" <<'EOF'
#include <linux/module.h>
#include <linux/kernel.h>
static int __init t_init(void) { return 0; }
static void __exit t_exit(void) { }
module_init(t_init);
module_exit(t_exit);
MODULE_LICENSE("GPL");
EOF
      info "rootkit source not found; building throwaway stub (headers check only)"
    fi
    printf 'obj-m := %s.o\nccflags-y := -Os\n' "$modname" > "$tmp/Makefile"

    if have timeout; then
      timeout 240 make -s -C "$hdr" M="$tmp" modules >"$log" 2>&1
    else
      make -s -C "$hdr" M="$tmp" modules >"$log" 2>&1
    fi
    rc=$?
    if [ "$rc" -eq 0 ] && [ -f "$tmp/$modname.ko" ]; then
      ok "module build succeeded"
      info "built: $modname.ko ($(wc -c < "$tmp/$modname.ko") bytes, temp only)"
      build_ok=1
    else
      fail "module build failed (rc=$rc)"
      printf '    --- build log tail ---\n'
      tail -n 15 "$log" 2>/dev/null | sed 's/^/    /'
    fi
  fi
fi

sec "summary"
printf 'PASS=%d  WARN=%d  FAIL=%d\n' "$PASS" "$WARN" "$FAIL"
if [ "$FAIL" -eq 0 ]; then
  [ -z "${src:-}" ] && info "source was not present here; capability only"
  if [ "$WARN" -eq 0 ]; then
    printf '%sVERDICT: READY - this machine can build and load the rootkit%s\n' "$C_G" "$C_0"
  else
    printf '%sVERDICT: READY WITH WARNINGS - check WARN lines above%s\n' "$C_Y" "$C_0"
  fi
  exit 0
else
  printf '%sVERDICT: NOT READY - fix FAIL lines above%s\n' "$C_R" "$C_0"
  exit 1
fi
