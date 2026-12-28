# Terminus

Terminus uses the Apple Neural Engine (ANE) to establish kernel access on iOS
27.0 through 27.2.1. It derives the required addresses from the exact running
kernelcache. It does not contain a machine/build profile table. Compatible
kernel address bands use one persistent socket carrier, so later reads and
writes load no ANE models. Every target exposes the same serialized buffer
API. Terminus has no runtime dependency on another kernel access project.
It has been tested on the device/build pairs listed below.
iOS 26.x and iOS 18.x are not susceptible to this bug.

The repository also includes a demo that uses Terminus to demonstrate
RemoteCall access to and interaction with SpringBoard.

## Device support

Terminus checks support from the exact kernelcache and the live ANE hardware
description at runtime. The following device/build pairs have completed
separate hardware validation:

| Device | iOS version | Build |
| --- | --- | --- |
| iPad mini (A17 Pro, `iPad16,1`) | 27.2.1 | `24B156` |
| iPhone 11 (`iPhone12,1`) | 27.2.1 | `24B156` |
| iPhone 11 Pro (`iPhone12,3`) | 27.2.1 | `24B156` |
| iPhone 11 Pro Max (`iPhone12,5`) | 27.2.1 | `24B156` |
| iPhone SE (2nd generation, `iPhone12,8`) | 27.0.1 | `24A446` |
| iPhone SE (2nd generation, `iPhone12,8`) | 27.2.1 | `24B156` |
| iPhone 18 Pro (`iPhone19,2`) | 27.0.1 | `24A446` |
| iPhone Duo (`iPhone19,4`) | 27.1 | `24A94425` |

Bringing up a target means validating its derived kernel addresses, scratch,
copyout layout, ANE family and carrier behavior on hardware. Historical
records are kept in [device_profiles](device_profiles/) as regression fixtures.
The app does not load them.

The runtime kernel resolver finds moving globals from instruction flow, Mach-O
sections and chained pointers in the exact kernelcache. The HWX parser resolves
read, zero, maximum-write and exact-write patch locations from model symbols,
relocations and graph structure. The write path contains no fixed model file
offsets. The app reads the live ANE architecture from AppleNeuralEngine, then
combines its HWX subtype with the carrier geometry derived from the ANE driver.
That pair selects one sealed model set. It does not select by machine or build.

Those details can differ between devices and builds. Model admission varies as
well: most carriers load directly, while the native H12 and H13 carriers use a
compiler-created clone. Unknown kernel signatures, live ANE subtypes, or
carrier combinations fail before the first model load.

The `iPhone19,2` / `24A446` path is runtime-validated on iPhone 18 Pro. Its
`arm64e.x1` kernel layout, H18 carrier planes, scratch window, kernel buffer
I/O, and acknowledged bulk session were all verified on the exact build.

## ANE parser bug

ANE models describe their inputs and outputs as numbered planes. As of iOS
27.2.1, the HWX parser trusted the plane ID supplied by each `PlanarMap`
through property `0x581`, even though only values 0 through 3 were valid. It
then used that number as an index into temporary stack and heap tables. A much
larger ID could therefore make the parser read or overwrite 32-bit values
outside those tables.

Terminus arranges otherwise valid HWX graphs so those misplaced writes become
useful zero and unsigned-max kernel stores. It combines them with a normal
kernel copyout path to provide the read/write primitive below.

Apple fixed the issue in iOS 27.3 beta 1 (`24C5037i`) by rejecting plane IDs
above 3 before they reach the vulnerable code.

## Primitive

Terminus uses ANE operations to redirect a `host_statistics64` cache for
kernel reads and to compose kernel writes. It restores the affected cache
state before returning to the caller. The public API in
[krw.h](sources/krw/krw.h) has one read function and one write function.
`krw_init` selects and activates the carrier. `krw_kreadbuf` and
`krw_kwritebuf` then accept unaligned byte ranges that can cross kernel pages.
Callers do not select targets or carriers, and the public API exposes no
session modes. Carrier-specific operations used by the bundled demo are private.
The optional logger receives lifecycle status and final errors in memory.
Terminus does not emit a record for each kernel operation or persist kernel
operation transcripts or relay contents.

On iPad mini (A17 Pro), `iPad16,1`; iPhone 11 Pro and Pro Max,
`iPhone12,3` and `iPhone12,5`; and iPhone SE (2nd generation), `iPhone12,8`,
with build `24B156`, `krw_init` uses ANE to set up one Unix socket. A temporary
internal read session inspects the process, page tables and socket. It is
closed before the socket queue changes. Terminus then waits for all ANE work
to finish. Later `krw_kreadbuf` and `krw_kwritebuf` calls use the socket without
loading an ANE model. Each socket call accesses at most eight bytes within one
16 KiB kernel page. Writes check the copied bytes. If a step fails, they try
to restore the original bytes. One public write is limited to 1 MiB. The caller
must supply a mapped kernel address.

For these targets, opening Terminus initializes one session and leaves kernel
buffer I/O active. Moving the app to the background calls `krw_deinit`, which
restores the socket queue and releases both file descriptors and the locked
app page. Five
earlier physical-device runs passed 50,000 reads and 2,500 write-and-restore
cycles in total, with no reported operation or cleanup failure. These five
runs do not measure long-term reliability. The iPhone SE socket route uses
addresses verified in its exact kernelcache.

An iPhone 11 Pro Max (`iPhone12,5`) on `24B156` also passed the complete
standalone path. A profile-free cold run downloaded the exact kernelcache,
derived its runtime layout, recovered KASLR and reached the socket carrier.
A second launch used only the same-boot derived cache and reached the same
active read/write state. Background cleanup restored the queue and stopped the
session without rebooting the device.

### How the stable carrier works

During `krw_init`, ANE finds the app's socket and the kernel address that
maps the same physical memory as one locked 16 KiB app page. The app puts a
synthetic `mbuf` header, the metadata for a socket message, on that page.
One ANE write points the kernel-owned receive queue's tail at this header.
Terminus then stops ANE.

For each chunk, the app sets the header's data address to a mapped kernel
address supplied by the caller. `recv(MSG_PEEK)` copies up to eight bytes
from that address; `send` copies up to eight bytes to it. Writes are read
back, with a restore attempt on failure. `krw_deinit` restores the queue,
closes the sockets, and unlocks and unmaps the page.

## Demo

`Demo` contains a SpringBoard remote-call demonstration built on
Terminus. It installs an animated overlay that remains active after Demo exits.
Reboot before retrying if `Documents/bulk_session.open` survives a run.

## KASLR slide recovery

Terminus now recovers the slide from freed kernel-stack pages. A truncated
LZFSE `bvxn` stream makes a sandboxed compressed-file read return pages that
the decompressor did not initialize. The resolver grooms freed kernel stacks,
recognizes frame chains, and votes their saved return addresses against the
exact kernelcache. It publishes a slide only when the leading vote has at
least 12 distinct return addresses and twice the runner-up's support.

This is the repository's sole KASLR resolver. On a cold run, Terminus uses the
vendored `libgrabkernel2` path to download the current machine/build
kernelcache from Apple's firmware CDN and caches it under the app's Caches
directory. A bundled `kernelcache.<machine>-<build>` or `kernelcache` resource
can be used for offline runs. In either case the resolver checks the kernel
UUID, or the running `kern.version` when UUID access is restricted. It then
derives the complete target descriptor from that verified image.

Terminus stores the recovered slide and derived layout only for the current
boot. It binds that cache to the device boot time and boot session identifier.
A reboot invalidates the cache and forces a new derivation.

The LZFSE disclosure is fixed in iOS 27.3. Terminus's supported 27.0 through
27.2.1 builds remain in range; a fixed build fails closed after the trigger
stops returning pages.


## Credits

- [0xjohnny](https://x.com/0xjohnny) for developing the ANE kernel exploit.
- [@ecc521](https://x.com/ecc521) for the freed-page KASLR slide resolver.
- [forcequit](https://x.com/forcequitOS) for the RemoteCall work.
- [htrowii](https://x.com/htrowii) for ANE research that helped exploit the
  bug.
- [weezerOSINT](https://x.com/weezerOSINT) for facilitating the team effort
  and creating [Zword](https://github.com/sai2fast/zword), used for high-speed
  reverse engineering.

### Additional credits

- [libgrabkernel2](https://github.com/alfiecg24/libgrabkernel2) by
  [Alfie CG](https://github.com/alfiecg24) for exact-build kernelcache
  downloading.
- [XPF](https://github.com/opa334/XPF) by opa334.
- [darksword-kexploit-fun](https://github.com/wh1te4ever/darksword-kexploit-fun)
  by wh1te4ever.
- [Dopamine](https://github.com/opa334/Dopamine) by opa334.
- [libkrw](https://github.com/Siguza/libkrw) by Siguza.

## License

Terminus is licensed under the GNU General Public License 3.0, with exceptions to [Dopamine](https://github.com/opa334/Dopamine) and any **open-source, MIT licensed** forks derived from Dopamine.
