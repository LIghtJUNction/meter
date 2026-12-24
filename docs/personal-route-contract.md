# Immutable personal route identity (isolated gated bridge candidate)

The current publisher credential authenticates an account and relay audience;
it does not prove a particular installation or native resource registration.
A connected device name, advertised hostname, tunnel session or the primary
device may change or be reused. The current legacy resource tuple
(owner, device, path) remains the authority for existing resource checks, but
must not be treated as an immutable physical publisher identity.

The storage and negotiated identity contract in access/route_registry.rs now
has an isolated owner-review bridge. The normal standalone and hosted paths
remain unchanged: the feature is absent unless explicitly opted in, the
established registry must already exist, and no alias or resource permission
is granted by this bridge. The native receiver still needs to negotiate the
protocol and provide the actual current publisher lease; the legacy publisher
API remains intact.

## Requirements for the future negotiated protocol

- The publisher generates a persistent installation signing key and opaque
  local mount keys; the keys are independent of hardware serial numbers,
  hostnames, native path strings and environment settings. Replacing a mount
  source must rotate its local mount key. Do not log the private signing key,
  source path or credential. Reuse the existing protected publisher storage
  pattern for the key. There is no migration of an unverified old device name
  to an installation identity.
- The receiver obtains the owner from authenticated publisher authorization,
  issues a short-lived single-use challenge for that exact owner and configured
  relay origin, and verifies a signature over the versioned mount manifest.
  The trusted current route catalog must be checked under the corresponding
  connection/registration lease, including single-use nonce consumption and
  expiry revalidation at commit. The test-only negotiated flow now implements
  a bounded, single-use challenge and a separate verified-commit ticket:
  at most 256 outstanding tickets and eight per authenticated owner, 120s
  validity across both stages, one proof attempt per challenge. A mismatched
  lease cannot consume another connection's ticket. The same lease and
  declared target-to-mount-key catalog must still be current at commit. A failed proof or
  consumed commit needs another fresh challenge. The socket-pair test uses
  an actual isolated bounded JSON exchange and Ed25519 signature between
  receiver and synthetic publisher processes/threads, not an external HTTP
  endpoint. Production connection identity, publisher persistence and owner
  review still need integration.
- A new registration requires an independent explicit owner human confirmation
  bound to the exact verified manifest and registry revision. The server then
  allocates an opaque route ID and persists the owner, installation key
  fingerprint, mount key, canonical declared target and current device display
  name. A verified reconnect may keep its route ID only when those immutable
  fields match; a new installation or replaced mount requires a new approved
  registration. Only one active registration may occupy an exact
  (owner, device, target) tuple, including registrations from the same installation. A source
  replacement requires explicit retirement of the old route before the same
  target may be registered again. Reuse of an older active legacy device name
  must not take over its route. Rotation/recovery of an installation signing key is a future
  separately reviewed flow.
- A personal alias binds an opaque registered route ID, not a display name.
  The owner must separately review the exact alias and registration ID with
  revision CAS. Reject reserved paths, duplicate/overlapping aliases and
  collisions with registered and legacy device names. Check the trusted
  catalog again on resolution so a newly appearing legacy device cannot be
  silently remapped. Retirement prevents implicit reactivation; a new route
  with the same display name must not revive an old alias.
- The future reader obtains a canonical resource only after the registry
  verifies this exact owner binding and the current live lease matches the
  registered installation, mount key and route ID. The test-only resolver now
  also requires the exact receipt issued to that validated current lease and
  its current declared mount key. Changing that key invalidates the old
  receipt even before durable retirement.
  The existing relay must establish that the passed lease is actually live,
  not simply accept a client-supplied lease snapshot; it must then invoke the
  existing resource ACL, publisher constraints, lock checks and per-operation
  permissions.
  Registry identity is never an authorization grant. An alias must not bypass
  those checks, inherit broad account permissions or address a host filesystem.
- Persist the registry under existing instance-private state ownership,
  single-writer lease, bounded regular-file validation and atomic durable
  replacement. Established registry loss/corruption must fail closed, never
  silently start a replacement. Production must bound and recover abandoned
  staging files under the exclusive writer lease. Until a full independent migration and recovery
  design is reviewed, no production registry file or listener is created.

Current schema-2 client-side alias declarations remain pending owner binding;
the read-only FHS view presents empty personal directories rather than
automatic device mirrors. Old explicit device paths and old clients remain
unchanged. Do not advertise runtime home aliases before actual negotiated
publisher proof, owner authorization, collision checks and paired tests pass.

## Gated Meter owner-review bridge (candidate)

An operator must opt in with `personal_route_registry_v1 = true` on a
standalone relay and provide an established private registry. A missing or
corrupt file disables only this optional feature; the ordinary access and
billing service remains available. The flag is absent/default false. There
is no automatic production initialization or migration.

The internal bridge is mounted only while this registry is available. It
requires existing Meter internal authentication and an exact signed Publish
bearer audience for a currently allowed account and its current connection
name. Browser-origin requests are rejected. The trusted receiver supplies
its exact current positive-channel lease generation, device and declared
opaque mount keys. It must never forward publisher-supplied arbitrary lease
claims. The synthetic HTTP fixture uses that trusted boundary, not a new
public publisher endpoint.

A new registration proof creates a short-lived review page for only the
canonical owner's existing browser session. The confirmation uses the
existing CSRF and narrow standalone same-origin browser checks, displays the
installation public-key fingerprint, device and target, and confirms only
this route identity. No file access, execution or sharing grant is changed.
Browser confirmation does not itself commit. The original receiver must
recheck the exact active connection generation and manifest immediately
before asking Meter to commit. A changed mount key consumes the verified
ticket so restoring the old key cannot revive it; duplicate active owner/
device/target remains prohibited. Proof, human approval and commit all expire
with the challenge, and in-memory approval is lost at restart.

A publisher reconnect may keep its route ID only when the installation and
mount key still match. If an earlier commit response was lost, a fresh
one-shot proof for the exact existing active owner/installation/mount key/
device/target and current revision may explicitly recover that existing
route receipt. Recovery is read-only, cannot rename or register a route, and
cannot grant access. A blind duplicate commit is not attempted. For a future alias read, the receiver must derive the
current live receipt and enforce the existing per-operation canonical ACL;
the current bridge does not expose any alias resolver or remote execution.
