# Deploy signal-web and use it with the vault phone app

signal-web ships as an OCI image: the relay (one static binary) and the signed
web bundle, nothing else (`FROM scratch`, user `65532:65532`, port 8080, plain
HTTP). One container serves three things on one port:

- the signed bundle (the page, `/`);
- `/tunnel`, the byte pipe between the browser and Signal's servers;
- `/mailbox/<id>`, where the browser and the **vault phone app** meet to pair.

**TLS comes from a reverse proxy in front.** Browsers only run service workers
(which verify the signed code) on HTTPS origins and on `localhost`, and the
vault app's release build only trusts publicly trusted certificates (not a
private CA). Examples for [Caddy](#caddy) and [Traefik](#traefik-docker-compose)
follow. Cutting a release is in [RELEASE.md](RELEASE.md).

## Get the image

`ghcr.io/5v715/signal-web`, for **linux/amd64, linux/arm64 and linux/arm/v7**.

| Tag | Built by | Bundle signed by | Use it for |
|---|---|---|---|
| `v1`, `v1.2.3`, ... | `release` workflow, after the owner signed `dist/` offline | the owner's release key | **anything you keep running** |
| `latest` | the same, only for the highest release tag | the owner's release key | the same, when you want the newest release |
| `sha-<commit>` | `ci` workflow, every push to `main` whose run passed | a throwaway key made for that build and discarded | trying out a commit |
| `main` | the same: the last `sha-` image that was still the tip of `main` | a throwaway key, as above | trying out `main` |

The label `dev.silas.signal-web.bundle-signer` (`owner` or `ci-ephemeral`) is
**informational only**: it is a build argument, so any local build can claim
`owner`. What a build really is, is the bundle it serves. Compare
`RELEASE_PUBLIC_KEY_B64` in the served `/sw.js` with the owner's key
(`base64 -w0 keys/release.pub` at the release tag), and open the page: a
release shows "Signed release vN · verified", a CI build shows a red
"UNRELEASED CI BUILD v0" banner.

**Images from `main` are not owner-signed.** The owner's release key never
enters CI, so CI signs the bundle it tested with a key it generates for that
run, uses once and deletes. The image is still what CI tested (it contains the
bundle the `wasm` job built and `image-smoke` served, verified again by the
Dockerfile), and it is tied to the commit by provenance and an attestation
(below). Every such bundle says so in its signed manifest: channel
`ci-ephemeral`, version `0`, and the fingerprint of the throwaway key. The
page shows "UNRELEASED CI BUILD v0 · throwaway key, not an owner release",
never "Signed release ... verified".

What a browser does with a second build of the same site (the install is bound
to the pair channel and signer, whatever the version):

| Installed | Served later | Result |
|---|---|---|
| a `main` build | another `main` build (other throwaway key) | **refused.** The tab keeps the build it installed and shows "Another build of this site was offered and not installed". Clear the site's data to switch |
| a `main` build | an owner release | refused, the same way |
| an owner release | a `main` build, or any build signed by another key | **refused, with a warning**: "this server is offering code signed by a different key ... Do not clear this site's data unless you trust that signer". The page never suggests clearing data |
| an owner release | a newer release of the same owner key | installed (version must be higher) |

So a `main` deployment is a place to try a commit, not one to keep users on:
moving to the next `main` image, or from `main` to a release, needs "Clear site
data" for the origin (and pairing the vault again). Use a release tag for
anything you keep.

**Owner-release installs: do not clear site data on a signer warning.** Clearing
removes the pin, and the next visit trusts whatever the server then serves
(trust on first use), so clearing is exactly what an attacker who controls the
server wants. Clear it only for a key change the owner announced outside the
site. The page footer shows the installed channel and the first 12 hex digits of
the signer fingerprint; the owner's is the SHA-256 of the 32-byte public key:
`sha256sum keys/release.pub` at the release tag (or `base64 -d` of
`RELEASE_PUBLIC_KEY_B64` from `/sw.js`, piped to `sha256sum`). Only an update
that failed for another reason (network, storage) shows a different message,
"An update could not be installed", which never calls for clearing data.

### Pin the digest

Tags move; a digest does not. Pin the digest of the image you checked:

```sh
docker buildx imagetools inspect ghcr.io/5v715/signal-web:v1 | head -n 3   # shows Digest: sha256:...
docker pull ghcr.io/5v715/signal-web@sha256:...
```

For a `main` image the digest is in the run's summary (job `publish-image`). Use
`image: ghcr.io/5v715/signal-web@sha256:...` in compose files.

The images carry BuildKit provenance (`mode=max`: the exact base-image digests
and build arguments):
`docker buildx imagetools inspect ghcr.io/5v715/signal-web:v1 --format '{{ json .Provenance }}'`.
Since the repository is public, each published image also has a GitHub
artifact attestation (SLSA build provenance), pushed to the registry next to
the image. Check it with the GitHub CLI (any logged-in account). Use the exact
workflow identity and the commit; `--signer-workflow` is a prefix match and
would also accept look-alikes such as `release.yml.yml`:

```sh
# a main image: <commit> is the commit you reviewed (the sha- tag)
gh attestation verify oci://ghcr.io/5v715/signal-web@sha256:... -R 5V715/signal-web \
  --cert-identity https://github.com/5V715/signal-web/.github/workflows/ci.yml@refs/heads/main \
  --source-ref refs/heads/main --source-digest <commit> --deny-self-hosted-runners
# a release image: built by release.yml from the signed release-dist/<tag> branch;
# <commit> is the tip of the signed branch:
#   git ls-remote https://github.com/5V715/signal-web refs/heads/release-dist/<tag>
# (a re-run uses the same branch, so the identity below holds for every release image)
gh attestation verify oci://ghcr.io/5v715/signal-web@sha256:... -R 5V715/signal-web \
  --cert-identity https://github.com/5V715/signal-web/.github/workflows/release.yml@refs/heads/release-dist/<tag> \
  --source-ref refs/heads/release-dist/<tag> --source-digest <commit> --deny-self-hosted-runners
```

What this does and does not protect against: GitHub takes a job's workflow from
the pushed ref, so anyone with write access could push a branch whose workflow
publishes an image. The exact `--cert-identity` plus `--source-ref` and a
`--source-digest` you checked tie a deployment to a reviewed commit. For
release images the owner's signature on the bundle is the stronger guarantee:
it is what browsers verify, and the owner signs only a bundle whose
`manifest.json` is attested as built by `release.yml` from the release tag's
commit (`scripts/sign-release.sh`, [RELEASE.md](RELEASE.md)). This relies on
the `v*` tag ruleset described there.

### Package visibility

The repository is public, but the package `ghcr.io/5v715/signal-web` does not
exist until the first image is pushed. GitHub **creates it private** on that
first push, and it stays private until the owner changes its visibility
(GitHub → the package → *Package settings* → *Change visibility*); making the
repository public does not change it.

- **Public package:** no login: `docker pull ghcr.io/5v715/signal-web:v1`.
- **While it is private:** log in once on the host with a personal access token
  (classic) that has only `read:packages`, typed at the prompt so it does not
  land in the shell history:

  ```sh
  docker login ghcr.io -u <github-user>      # paste the token as the password
  docker pull ghcr.io/5v715/signal-web:v1
  ```

  Docker keeps the token in `~/.docker/config.json` (or a credential helper);
  use a token with no other scope. (`gh attestation verify` also needs this
  login to read a private package.)

### Raspberry Pi

The same tag works on a Pi; Docker picks the platform matching its
**userland**:

- **Pi 3, 4, 5 and Zero 2 W with a 64-bit OS**: `linux/arm64`.
- **Pi 2, 3, 4, 5 and Zero 2 W with a 32-bit OS**: `linux/arm/v7`. Prefer the
  64-bit OS on any board that runs it.
- **Pi 1 and Zero (W)** (ARMv6): not built.

Check what Docker will pull with `docker version --format '{{.Server.Arch}}'`
(`arm64` or `arm`); `uname -m` shows the kernel, which can be 64-bit under a
32-bit userland. Install Docker from Docker's apt repository (or your
distribution's package); Docker's convenience script is meant for test machines,
not servers. Only the amd64 image is started in CI; the arm images are the same
cross-build.

### Build it yourself

From a checkout: [RELEASE.md, "Build locally"](RELEASE.md#build-locally).

## Configure

The only setting you must make is **the origin the page is served at**:

```sh
docker run -d --name signal-web --restart unless-stopped \
  --read-only --cap-drop ALL --security-opt no-new-privileges \
  -p 127.0.0.1:8080:8080 \
  -e RELAY_ALLOWED_ORIGINS=https://signal.example.org -e RELAY_TRUST_PROXY=true \
  ghcr.io/5v715/signal-web@sha256:...
```

### The public origin and `RELAY_ALLOWED_ORIGINS`

The **public origin** is `scheme://host[:port]` exactly as the browser's
address bar shows it for the page, e.g. `https://signal.example.org`. A
different host, scheme or port is a different origin.

- `RELAY_ALLOWED_ORIGINS` (**required**) lists it. A browser must send a listed
  `Origin` to open `/tunnel` or `/mailbox/<id>`; any other browser origin gets
  HTTP 403. Several origins are comma-separated. The relay normalizes them
  (lower case, default port dropped) and compares them byte for byte with the
  browser's `Origin`.
- The entries follow the vault's origin rules: `https://host[:port]`, or `http://`
  only for `localhost`, `127.0.0.1` and `[::1]`; no path, query, fragment or
  trailing `/`. Without the variable, or with a broken entry, the container
  exits at once with status 2 and the error in `docker logs` names the variable.
  There is no allow-any mode.
- **The vault is bound to the same origin** (below). Use one origin per
  deployment and keep it; moving the page to another host means a new vault for
  the new origin.
- The allowlist is not access control: a request to `/mailbox` **without** an
  `Origin` header (the phone app, `vault-dev`, `curl`) always passes, because a
  native vault sends none; so anyone can use the mailboxes from a non-browser
  client, bounded by the relay's limits. What the allowlist stops is other
  websites using your relay from their visitors' browsers. The relay only
  forwards Noise ciphertext between the two sides, so this costs availability,
  never data. `/tunnel` always needs a listed `Origin` and only reaches Signal's
  hosts (below).
- The page needs no other setting: it dials the relay on its own origin
  (`wss://<the page's host>/tunnel`, `/mailbox/<id>`), and puts that origin into
  the pairing QR code.

### Environment variables

| Variable | Default | Meaning |
|---|---|---|
| `RELAY_ALLOWED_ORIGINS` | **required** | The page origin(s), as above. |
| `RELAY_TRUST_PROXY` | `false` | Behind **one** reverse proxy: count the per-IP limits on the rightmost `X-Forwarded-For` entry, the one that proxy appended. Read only when the connection comes from a loopback or private address (127.0.0.0/8, ::1, 10/8, 172.16/12, 192.168/16, fc00::/7); a connection from a public address is counted as itself. Entries to the left are the client's and never used. See below. |
| `RELAY_PORT` | `8080` | Listen port |
| `RELAY_BIND` | `0.0.0.0` | Listen address |
| `RELAY_STATIC_DIR` | `/srv/signal-web` | Signed bundle directory |
| `RELAY_MAX_TUNNELS_PER_IP` | `8` | Concurrent tunnels per client IP; separately, concurrent vault mailboxes per client IP |
| `RELAY_MAX_TUNNELS_TOTAL` | `64` | Concurrent tunnels in total; separately, concurrent vault mailboxes in total |
| `RELAY_MAX_CONNECTIONS` | `256` | Concurrent HTTP connections (tunnels counted separately) |
| `RELAY_IDLE_TIMEOUT_S` | `120` | Close a tunnel (or a paired vault mailbox) after this many seconds without payload |
| `RELAY_STATIC_TIMEOUT_S` | `60` | A plain HTTP connection is cut after this many seconds without read or write progress |
| `RUST_LOG` | `info` | Log filter (payloads are never logged) |

Tunnels and vault mailboxes have **separate connection pools** with the same
caps, so one client IP can hold up to `RELAY_MAX_TUNNELS_PER_IP` tunnels *plus*
as many mailboxes. Mailbox-only settings keep their built-in values: an
unpaired mailbox expires after 60 s, at most 32 wait unpaired, frames are
capped at 64 KiB. Tunnel destinations are fixed: `chat.signal.org`,
`cdn.signal.org`, `cdn2.signal.org`, `cdn3.signal.org`, `storage.signal.org`,
port 443; private IP addresses are refused. Media on demand (M2a) needs
nothing new to deploy: the allowlist already includes the three CDN hosts, and
no new setting, port or header is involved.

### `RELAY_TRUST_PROXY` is for exactly one proxy hop

Behind a proxy every connection comes from the proxy's address, so all users
would share one limit. With `RELAY_TRUST_PROXY=true` the relay counts the
rightmost `X-Forwarded-For` entry instead. Therefore:

- **Publish 8080 only to the proxy**: on the compose network (no `ports:`, as in
  the Traefik example) or on `127.0.0.1` (as in the Caddy example). Never
  `-p 8080:8080`: Docker's published ports bypass host firewalls such as ufw,
  and another host or container on a private network could send its own header.
- **No other service on the proxy's network may reach port 8080**: any container
  there connects from a private address, so the relay would take its
  `X-Forwarded-For` at face value.
- **With a CDN or a second load balancer in front of the proxy**, the rightmost
  entry is that hop's address, not the client's, so all users behind one edge
  node share a limit. That is safe (nobody can choose the address) but coarse.
- How the proxies treat a client's own `X-Forwarded-For` depends on their
  version and settings; the relay does not depend on it: it uses only the entry
  the last proxy added. Without a proxy (a trusted LAN), leave the variable off.
- **Rootless Docker/Podman, and IPv6 clients reaching an IPv4-only container**,
  often arrive through the userland proxy, so the relay sees a private gateway
  address and then takes the `X-Forwarded-For` the client sent. Then the limit
  can be dodged by a header the client chooses. Publish only to the proxy as
  above, and test with `curl -H 'X-Forwarded-For: 1.2.3.4'` against the
  published port that nothing but your proxy can reach it.
- **Proxies in 100.64.0.0/10 (Tailscale, carrier-grade NAT) or link-local
  addresses** do not count as proxy peers: the relay then ignores the header,
  and every user behind that proxy shares one per-IP limit of 8.

All of this concerns the per-IP limits only (availability); it never exposes
data.

The `Origin` check does not depend on any of this: the browser sets `Origin` and
the proxy passes it through unchanged.

### What the page gets

Every response from the bundle carries the signed security headers of
`dist/.headers.json` (a strict CSP with `connect-src 'self'`, COOP/COEP,
Permissions-Policy, ...) plus `X-Content-Type-Options: nosniff`,
`Referrer-Policy: no-referrer` and `Cache-Control: no-cache`, even on the first,
unverified load. The files are served read-only, `GET` and `HEAD` only: no
directory listings, no dot-files, no percent-encoded or backslash paths, no
symlinks. Your proxy must not rewrite or strip these headers, and must pass
WebSocket upgrades (`/tunnel`, `/mailbox/...`) and `Origin`.

Each file also gets a strong `ETag` (the SHA-256 of the bytes sent), so a
browser revalidating with `If-None-Match` gets a `304` without a body. The
service worker fetches a release with `cache: "no-cache"`: every file is
revalidated, and for a `304` the browser hands it its cached copy (as a `200`;
checked in Chrome), so an update downloads only the files that changed. Each
file is still hashed against the signed manifest before it is used, so a stale
or altered cached copy is refused like any other bad file. Your proxy must keep
the `ETag` (or updates download everything again) and must not add `no-store`. A
browser that accepts `br` or `gzip` gets the file precompressed
(`Content-Encoding`, `Vary: Accept-Encoding`, and `X-Decoded-Length`, the
original's size, which only sizes the first-load progress bar); the image build writes those
`.br`/`.gz` siblings of the verified bundle and checks that each decodes back to
its original. They are never served under their own names, and API and tunnel
responses are never compressed. The service worker hashes the decoded bytes, so
verification is the same either way. Your proxy may pass this through as it is;
it need not (and for the WebSocket routes must not) compress anything itself.

## Caddy

Caddy gets its certificate on its own and proxies WebSocket upgrades by
default.

```caddyfile
# /etc/caddy/Caddyfile; DNS for signal.example.org points here, ports 80 and 443 are open
signal.example.org {
	reverse_proxy 127.0.0.1:8080
}
```

with the container started as in [Configure](#configure) (published on
`127.0.0.1` only). Caddy 2.5 and later ignores a client's `X-Forwarded-For`
unless it comes from a `trusted_proxies` address; either way the relay uses only
the entry Caddy appended.

## Traefik (docker compose)

Traefik terminates TLS with a Let's Encrypt certificate and forwards to the
container over the compose network. WebSocket upgrades pass through a Traefik
router without extra configuration.

```yaml
# compose.yaml; DNS for signal.example.org points at this host, ports 80 and 443 are open.
services:
  traefik:
    image: traefik:v3 # pin a version and digest in production: traefik:v3.x.y@sha256:...
    command:
      - --providers.docker=true
      - --providers.docker.exposedbydefault=false
      - --entrypoints.web.address=:80
      - --entrypoints.web.http.redirections.entrypoint.to=websecure
      - --entrypoints.web.http.redirections.entrypoint.scheme=https
      - --entrypoints.websecure.address=:443
      - --certificatesresolvers.le.acme.email=admin@signal.example.org
      - --certificatesresolvers.le.acme.storage=/letsencrypt/acme.json
      - --certificatesresolvers.le.acme.tlschallenge=true
    ports:
      - "80:80"
      - "443:443"
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock:ro
      - ./letsencrypt:/letsencrypt
    restart: unless-stopped

  signal-web:
    image: ghcr.io/5v715/signal-web@sha256:... # a digest you checked (a release tag's)
    environment:
      RELAY_ALLOWED_ORIGINS: https://signal.example.org
      RELAY_TRUST_PROXY: "true"
    # No `ports:`: only Traefik reaches 8080 (see RELAY_TRUST_PROXY above).
    read_only: true
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    labels:
      - traefik.enable=true
      - traefik.http.routers.signal.rule=Host(`signal.example.org`)
      - traefik.http.routers.signal.entrypoints=websecure
      - traefik.http.routers.signal.tls.certresolver=le
      - traefik.http.services.signal.loadbalancer.server.port=8080
    restart: unless-stopped
```

`docker compose up -d`, then check `https://signal.example.org/healthz` (`ok`)
and that `curl -sI https://signal.example.org/` shows the
`content-security-policy` header. Recent Traefik v3 releases set the entrypoint's
`transport.respondingTimeouts.readTimeout` to 60 s by default (check your
version's docs), which can also end an idle WebSocket. The browser pings often
enough, but if sessions drop after about a minute, raise it on `websecure`, e.g.
`--entrypoints.websecure.transport.respondingTimeouts.readTimeout=600s`.

## Use it with the vault phone app

signal-web keeps nothing in the browser: its persistent state lives in a vault.
The vault phone app (Android, application id `dev.silas.vault`; install and
requirements: [the vault's Android guide][android]) is that vault. It pairs
with the page through this deployment's relay. A vault belongs to exactly one
**app id and origin**; for signal-web the app id is **`signal-web`** and the
origin is your deployment's public origin, typed exactly as the browser shows it
(`https://signal.example.org`; a different port or host is a different origin).

1. **Check the deployment**: `RELAY_ALLOWED_ORIGINS` lists that origin and the
   page opens over HTTPS with a publicly trusted certificate.
2. **Create the vault in the app**, once: *Create a vault*, app id `signal-web`,
   the origin. Alternatively do step 3 first: scanning a code for an app that has
   no vault offers "No vault for this app", which creates one with the app id
   and origin pre-filled (pairing never creates a vault by itself). Confirm with
   your fingerprint or screen lock, **write the recovery key down on paper**
   (it is shown once), re-enter the 4 groups the app asks for, then add a
   replica in the vault's screen (without one, losing the phone loses the vault).
3. **Open the page** (`https://signal.example.org`) in a browser. It shows
   "Connect to your vault" with a QR code.
4. **Scan the QR code** in the app (*Scan a pairing code*; a laptop screen
   works). The phone shows the app id, the **origin** and the relay host (check
   that they are the page you opened and your server), the browser's device name
   and a 6-digit code.
5. **Compare the code** with the one in the browser. Only if they are identical:
   *Codes match - approve* on the phone, then your fingerprint or screen-lock PIN
   (one prompt: it unlocks the vault). Then press **Codes match** in the browser.
   If the codes differ, or the app warns that the pairing mailbox was taken, deny
   or press Cancel and start over with a new code: someone else may have read
   the pairing text.
6. The page continues with "Link this browser to your phone": in Signal on
   your phone, *Settings → Linked devices*, scan that second QR code.

The vault locks again when the session ends (the *Stop* action in the phone's
notification, the screen turning off, the idle timeout, the browser closing);
open the page again and repeat steps 3 to 5. If the page says "This vault
belongs to a different app or address.", the vault was created for another app id
or origin: create a new vault for the right one.

On a laptop instead of a phone, the vault repository's `vaultctl` and
`vault-dev` stand in for the app; see [vault/README.md](vault/README.md).

[android]: https://github.com/5V715/vault/blob/ca5b51c1611d3692ce9e7b3e51b52929260ecb37/docs/android.md
