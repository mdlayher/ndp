# CHANGELOG

# v1.2.0

- [Improvement]: updated dependencies. Go 1.26 or newer is now required, and
  tests run with Go 1.26 and 1.27.
- [Improvement]: fuzzing uses a native Go fuzz test, `FuzzParseMessage`. The
  `Fuzz` function built with the `gofuzz` tag is removed. Thanks @paulmakepeace
  for a fix to the fuzz property.
- [Bug Fix] [PR](https://github.com/mdlayher/ndp/pull/33): marshaling a
  `ndp.RouterAdvertisement` returns an error when its router lifetime, reachable
  time, or retransmit timer does not fit on the wire, instead of wrapping.
  Thanks @SashaMIT for the contribution.
- [Bug Fix] [PR](https://github.com/mdlayher/ndp/pull/34): marshaling a
  `ndp.PREF64` returns an error for a negative or oversized lifetime, instead of
  wrapping. Thanks @omrzk for this and the three fixes below.
- [Bug Fix] [PR](https://github.com/mdlayher/ndp/pull/35): parsing a
  `ndp.RouteInformation` keeps the trailing bits of a prefix whose length is not
  a multiple of 8.
- [Bug Fix] [PR](https://github.com/mdlayher/ndp/pull/36): options of 256 bytes
  or more can be marshaled and parsed.
- [Bug Fix] [PR](https://github.com/mdlayher/ndp/pull/37):
  `ndp.NewCaptivePortal` returns an error for a URI whose host is an IP address
  literal.
- [Bug Fix]
  [commit](https://github.com/mdlayher/ndp/commit/c05f81e7e0a9a0cd15a550d2ead4743a67da0965):
  `ndp.Listen` binds with the interface's index instead of its name, which could
  select the wrong interface after a rename. Thanks @xliuxu for the
  contribution.

# v1.1.0

- [Improvement]: updated dependencies, test with Go 1.22.
- [New API] [PR](https://github.com/mdlayher/ndp/pull/31): `ndp.PREF64`
  implements the PREF64 option as defined in RFC 8781. Thanks @jmbaur for the
  contribution.

# v1.0.1

- [Improvement]: updated dependencies, test with Go 1.20.
- [Improvement]: switch from `math/rand` to `crypto/rand` for Nonce generation.

## v1.0.0

First stable release, no API changes since v0.10.0.

## v0.10.0

- [API Change]
  [commit](https://github.com/mdlayher/ndp/commit/0e153112a3ae254e05f4e55afdb684da0712d5c9):
  `ndp.CaptivePortal` and `ndp.MTU` are now structs to allow for better
  extensibility. `ndp.NewCaptivePortal` now does argument validation and returns
  an error for various cases. `ndp.Unrestricted` is available to specify "no
  captive portal".
- [New API]
  [commit](https://github.com/mdlayher/ndp/commit/7d558c930180892ed63e3213bb45bc62c71b6fa5):
  `ndp.Nonce` implements the NDP Nonce option as described in RFC 3971. Though
  this library does not implement Secure Neighbor Discovery (SEND) as of today,
  this option can also be used for Enhanced Duplicate Address Detection (DAD).

## v0.9.0

**This is the first release of package `ndp` that only supports Go 1.18+ due to
the use of `net/netip`. Users on older versions of Go must use v0.8.0.**

- [Improvement]: cut over from `net.IP` to `netip.Addr` throughout
- [API Change]: drop `ndp.TestConns`; this API was awkward and didn't test
  actual ICMPv6 functionality. Users are encouraged to either run privileged
  ICMPv6 tests or to swap out `*ndp.Conn` via an interface.
- [Improvement]: drop a lot of awkward test functionality related to
  unprivileged UDP connections to mock out ICMPv6 connections

## v0.8.0

First release of package `ndp` based on the APIs that have been stable for years
with `net.IP`.

**This is the first and last release of package `ndp` which supports Go 1.17 or
older. Future versions will require Go 1.18 and `net/netip`.**
