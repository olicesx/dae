# Troubleshooting

## No network after `dae suspend`

Do not set dae as the DNS in DHCP setting. For example, you can set `223.5.5.5` as DNS in your DHCP setting.

Because dae will not hijack any DNS request if it was suspended.

## PVE related

- [PVE NIC Hardware passthrough](https://github.com/daeuniverse/dae/issues/43)

## dae fails to start with a leftover `/run/netns/daens`

A previous run left the named netns mount point `/run/netns/daens` behind. On
hosts where dae runs inside a user namespace context (LXC guests such as a
Proxmox VE container, sandboxed services), the kernel can lock that mount point
(`MNT_LOCKED`): `umount`, `umount -l` and `umount -f` all fail with `EINVAL`
while `rm` reports `EBUSY`, so no retry or flag combination clears it. The
namespace itself is gone; only the mount point survives.

Current builds detect exactly this signature and recover automatically: dae
covers `/run/netns` with a fresh tmpfs, logs a warning that names the recovery
and every other named netns the cover hides, and starts on the clean directory.
The cover persists until the next reboot — that is intentional; removing it
would expose the stale entry again. Older builds reported the misleading
`failed to create netns: open /run/netns/daens: file exists`.

Only when the environment denies the recovery mount does dae fail, with
`failed to clean up the stale named netns daens: ...` carrying the real errnos
and the manual command:

```bash
sudo mount -t tmpfs -o mode=755 tmpfs /run/netns
sudo systemctl start dae
```

The tmpfs hides every named netns in that mount namespace (`ip netns list` reads
the same directory), so `ip netns exec` for names other than `daens` stops
working. Nothing in `/run` survives a reboot: it clears the cover and the
stale entry, and the other named netns return only when the tools that own
them recreate them. See
[issue #1109](https://github.com/daeuniverse/dae/issues/1109).

## Binding to WAN but no network

### Troubleshoot local DNS service

If you use `adguardhome`, `mosdns` in `dns` section, refer to [external-dns](configuration/external-dns.md).

### Troubleshoot firewall

If you bind to wan, make sure firewall is stopped or mark `0x8000000` is allowed by firewall. Don't worry about the security of this port because this port has its own firewall rule.

Usual firewalls on Linux:

```bash
ufw
firewalld
```

#### ufw

UFW users may need some extra steps to make sure `Binding to LAN` working.

Such as adding as follows to `/etc/ufw/before*.rules`:

```bash
# before.rules
-A ufw-before-input -m mark --mark 0x8000000 -j ACCEPT

# before6.rules
-A ufw6-before-input -m mark --mark 0x8000000 -j ACCEPT
```

#### firewalld

If you use firewalld, it is hard to add mark support. You have to execute following commands every time machine boot and firewall rule changes:

```bash
sudo nft 'insert rule inet firewalld filter_INPUT mark 0x8000000 accept'
```

### Troubleshoot PPPoE

Old version of dae does not support PPPoE, Please use latest version.

## Binding to LAN but bad DNS in other machines

### Troubleshoot config of dae

Make sure you have bind to the correct LAN interfaces.

For example, if your use the same interface eth1 for WAN and LAN, write it as `wan_interface: eth1` and also in `lan_interface: eth1`. If the LAN interfaces you want to proxy are eth1 and docker0, write them both as `lan_interface: eth1,docker0`.

### Troubleshoot DNS

To verify on another machine in LAN:

```bash
curl -i 1.1.1.1
curl -i google.com
```

If the first line has a response and the second line doesn't, check whether port `53` is occupied by others on dae's machine.

```bash
netstat -ulpen|grep 53
# or
# lsof -i:53 -n
```

If does, stop the service process or change its listening port from 53 to others. Do not forget to modify `/etc/resolv.conf` to make DNS accessible (for example, with content `nameserver 223.5.5.5`, but do not use `nameserver 127.0.0.1`).

## Fail to load eBPF objects

> FATA[0022] load eBPF objects: field TproxyWanEgress: program tproxy_wan_egress: load program: argument list too long: 1617: (bf) r2 = r6: 1618: (85) call bpf_map_loo (truncated, 992 line(s) omitted)

If you use `clang-13` to compile dae, you may encounter this problem.

There are ways to resolve it:

1. Method 1: Use `clang-15` or higher versions to compile dae. Or just download dae from [releases](https://github.com/daeuniverse/dae/releases).
2. Method 2: Add CFLAGS `-D__UNROLL_ROUTE_LOOP` while compiling. However, it will increse memory occupation (or swap space) at the eBPF loading stage (about 180MB). For example, compile dae to ARM64 using `make CGO_ENABLED=0 GOARCH=arm64 CFLAGS="-D__UNROLL_ROUTE_LOOP"`.

## Profiling and goroutine leaks

Set `pprof_port` to a non-zero value to serve the Go pprof endpoints on the loopback interface, for example `pprof_port: 6060`. The profiles are then available under `http://127.0.0.1:6060/debug/pprof/`, such as `profile` (CPU), `heap` and `goroutine`.

Builds made with Go 1.27 or later also serve the `goroutineleak` profile:

```shell
go tool pprof http://127.0.0.1:6060/debug/pprof/goroutineleak
```

A leaked goroutine is one that is blocked on a channel, mutex or condition variable that no other goroutine can reach, so the profile helps when the goroutine count keeps growing after reloads or reconnects. Fetch it on demand only, because each request runs a garbage collection. Goroutines that are still reachable, including those held by global state, are not reported there; use the `goroutine` profile to inspect them.
