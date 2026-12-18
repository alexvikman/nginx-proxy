# nginx-proxy

An automated nginx reverse proxy for Docker. Start a container with
`VIRTUAL_HOST=app.example.com` and it is routed. Add
`LETSENCRYPT_HOST=app.example.com` and it gets a TLS certificate.

The configuration format is compatible with
[nginx-proxy/nginx-proxy](https://github.com/nginx-proxy/nginx-proxy), so
existing setups move over by switching the image. The implementation is new:

- **One Go binary** watches the Docker API and renders the nginx config.
  There is no docker-gen, no forego and no third-party image in the
  runtime path, only the official `nginx` image.
- **Built-in ACME (Let's Encrypt).** No acme-companion container is needed.
- **Bad config never goes live.** Every change is checked with `nginx -t`
  before reload. If the check fails, the running configuration stays and the
  error is logged. When a single host is the cause, only that host is left
  out and all others keep being updated.
- **Reviewed and signed releases.** Base images are pinned by digest. Every
  update to them or to a Go dependency arrives as a pull request that runs
  the full test suite and is merged by a maintainer. Every published image
  is signed.

```
ghcr.io/alexvikman/nginx-proxy:latest
```

## Quick start

```yaml
services:
  # The only container with the Docker socket (minimal scratch image, no shell).
  # It answers the four read requests the proxy makes and has no published port.
  socket-proxy:
    image: ghcr.io/alexvikman/nginx-proxy:socket-proxy
    networks: [docker-api]
    volumes:
      - /var/run/docker.sock:/tmp/docker.sock:ro
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    read_only: true
    pids_limit: 64
    mem_limit: 64m
    logging:
      driver: json-file
      options:
        max-size: "10m"
        max-file: "5"
    restart: unless-stopped

  proxy:
    image: ghcr.io/alexvikman/nginx-proxy:latest
    networks: [proxy, docker-api]
    ports:
      - "80:80"
      - "443:443"
    environment:
      DOCKER_HOST: tcp://socket-proxy:2375
      DEFAULT_EMAIL: ops@example.com
      # Behind Cloudflare or a load balancer, set this:
      # TRUSTED_PROXIES: cloudflare
    volumes:
      - certs:/etc/nginx/certs
    cap_drop: [ALL]
    cap_add: [CHOWN, SETGID, SETUID, NET_BIND_SERVICE]
    security_opt: ["no-new-privileges:true"]
    read_only: true
    tmpfs:
      - /run:rw,noexec,nosuid,nodev,size=4m
      - /tmp:rw,noexec,nosuid,nodev,size=16m
      - /etc/nginx/conf.d:rw,noexec,nosuid,nodev,size=16m
      - /var/cache/nginx:rw,noexec,nosuid,nodev,size=64m
      - /usr/share/nginx/html/.well-known/acme-challenge:rw,noexec,nosuid,nodev,size=4m
    pids_limit: 256
    mem_limit: 256m
    logging:
      driver: json-file
      options:
        max-size: "10m"
        max-file: "5"
    depends_on: [socket-proxy]
    restart: unless-stopped

  whoami:
    image: traefik/whoami
    networks: [proxy]
    environment:
      VIRTUAL_HOST: whoami.example.com
      LETSENCRYPT_HOST: whoami.example.com

networks:
  proxy:
  docker-api:
    internal: true

volumes:
  certs:
```

The proxy can only reach containers that share a Docker network with it. In
the example above, Compose puts `proxy` and `whoami` on the same default
network. The Docker socket stays out of the container that handles traffic:
see [Socket proxy](#socket-proxy). The same setup is in
[`docker-compose.yml`](docker-compose.yml). Run both containers from the
same image tag. See [Security](#security) before exposing the proxy.

## Moving from nginx-proxy/nginx-proxy

1. Replace the image with `ghcr.io/alexvikman/nginx-proxy:latest`. The
   Docker socket mounted into the proxy works as before:

   ```yaml
     proxy:
       image: ghcr.io/alexvikman/nginx-proxy:latest
       volumes:
         - /var/run/docker.sock:/tmp/docker.sock:ro
   ```

   Moving the socket to a [socket proxy](#socket-proxy) can be done
   afterwards, as in the [quick start](#quick-start).
2. Keep your volumes. `/etc/nginx/certs`, `vhost.d`, `htpasswd`, `conf.d` and
   `toplevel.conf.d` are read from the same paths.
3. If you use **acme-companion**, either:
   - remove it and let the built-in ACME client take over. Existing
     certificates in `/etc/nginx/certs` are used until they need renewal.
   - or keep it and set `ENABLE_ACME=false` on the proxy.

The differences and missing features are listed under
[Not supported](#not-supported).

## Configuration

### Proxied containers

| Variable / label | Default | Description |
|---|---|---|
| `VIRTUAL_HOST` | | Comma-separated host names. Wildcards (`*.example.com`) and regexes (`~^app\..*`) work. Named captures do not. |
| `VIRTUAL_PORT` | single exposed port, else `80` | Port the container listens on. |
| `VIRTUAL_PROTO` | `http` | `http`, `https`, `grpc`, `grpcs`, `uwsgi` or `fastcgi`. |
| `VIRTUAL_PATH` | `/` | Route only this path (or nginx location regex) to the container. |
| `VIRTUAL_DEST` | | Rewrite `VIRTUAL_PATH` to this path prefix (starting with `/`) before proxying. |
| `VIRTUAL_ROOT` | `/var/www/public` | Document root for `fastcgi`. |
| `HTTPS_METHOD` | proxy value | `redirect`, `noredirect`, `nohttp` or `nohttps`. |
| `HSTS` | proxy value | `Strict-Transport-Security` value, or `off`. |
| `SSL_POLICY` | proxy value | `Mozilla-Intermediate`, `Mozilla-Modern` or `Mozilla-Old`. |
| `SSL_VERIFY_CLIENT` | `on` when `<host>.ca.crt` or `default.ca.crt` exists | mTLS client certificate verification: `on`, `off`, `optional` or `optional_no_ca`. Cannot weaken the proxy setting. |
| `SSL_VERIFY_DEPTH` | proxy value (`1`) | Maximum mTLS certificate chain depth (`1`–`10`). |
| `CERT_NAME` | | Use `/etc/nginx/certs/<CERT_NAME>.crt` instead of the per-host lookup. |
| `NETWORK_ACCESS` | `external` | `internal` only allows clients from `network_internal.conf`. Any other value than `external` is treated as `internal`. |
| `SERVER_TOKENS` | | `server_tokens` for this host. |
| `EXTERNAL_HTTPS_PORT` | `HTTPS_PORT` | Port used in HTTP to HTTPS redirects. |
| `ENABLE_HTTP_ON_MISSING_CERT` | proxy value | Serve HTTP when no certificate exists. |
| `ACME_HTTP_CHALLENGE_LOCATION` | proxy value | Answer ACME challenges for this host. |
| `LETSENCRYPT_HOST` | | Comma-separated host names to obtain certificates for. Each must also be in the container's `VIRTUAL_HOST`. |
| `LETSENCRYPT_EMAIL` | `DEFAULT_EMAIL` | ACME account contact. |
| `LETSENCRYPT_TEST` | `false` | Use the Let's Encrypt staging CA. When containers sharing a host disagree, `ACME_CA_URI` wins. |
| label `com.github.nginx-proxy.nginx-proxy.keepalive` | `auto` | Upstream keepalive: `auto` (2 × servers), a number, or `disabled`. |
| label `com.github.nginx-proxy.nginx-proxy.loadbalance` | | Upstream directive, e.g. `least_conn;`. |
| label `com.github.nginx-proxy.nginx-proxy.http2.enable` | proxy value | HTTP/2 for this host. |
| label `com.github.nginx-proxy.nginx-proxy.http3.enable` | proxy value | Disable HTTP/3 (`false`) for this host when `ENABLE_HTTP3=true`. |
| label `com.github.nginx-proxy.nginx-proxy.non-get-redirect` | proxy value | `307` or `308` for non-GET HTTPS redirects. |
| label `com.github.nginx-proxy.nginx-proxy.trust-default-cert` | proxy value | Fall back to `default.crt`. |

Containers are not trusted to write nginx configuration. A value that could
change its structure is refused with a warning: an unsafe `VIRTUAL_HOST`
entry is skipped, and any other unsafe value makes the proxy ignore the
container.

- Plain and wildcard host names consist of letters, digits, `.`, `-`, `_`
  and `*`. Write internationalized names in Punycode.
- Regex hosts and regex paths (those starting with `~`) must not contain
  whitespace, `;`, `{`, `}`, quotes or `#`, and must not end in a backslash.
  Named captures (`(?<name>...)`) are refused, because a named capture
  defines an nginx variable for every host, replacing any other variable of
  that name.
- Other `VIRTUAL_*` values must not contain whitespace, `;`, `{`, `}`,
  quotes, `#` or a backslash. `VIRTUAL_DEST` and `VIRTUAL_ROOT` must be
  absolute paths without `$`.

Host names that look like generated upstream names (40 hex digits, optionally
after a `-`) are ignored, and host names that differ only in case are one
host.

Every container that can set `VIRTUAL_HOST` is trusted to serve that host,
just as with nginx-proxy/nginx-proxy: two containers with the same host are
load balanced. Use `DOCKER_CONTAINER_FILTERS` to limit which containers the
proxy considers when not everyone who starts containers is trusted.

A container that uses another container's network namespace
(`network_mode: service:<name>` or `container:<name>`) is reached through
that container, which must be visible to the proxy.

### Proxy container

| Variable | Default | Description |
|---|---|---|
| `DOCKER_HOST` | `unix:///tmp/docker.sock` | Docker API endpoint (`unix://` or plain `tcp://`). |
| `DOCKER_CONTAINER_FILTERS` | | Comma-separated `key=value` Docker list filters. With the [socket proxy](#socket-proxy), set the same value on it. |
| `DEFAULT_HOST` | | Host served for unknown host names. |
| `DEFAULT_ROOT` | `404` | `return` value when no container serves `/`, or `none`. |
| `HTTPS_METHOD` | `redirect` | Default for all hosts. |
| `HSTS` | `max-age=31536000` | Default for all hosts. |
| `SSL_POLICY` | `Mozilla-Intermediate` | Default for all hosts. |
| `MIN_SSL_POLICY` | `Mozilla-Intermediate` (or `Mozilla-Old` when `SSL_POLICY=Mozilla-Old`) | Minimum TLS policy any container may request. |
| `SSL_VERIFY_CLIENT` | `on` when a `.ca.crt` file exists | Default mTLS verification mode (`on`, `off`, `optional`, `optional_no_ca`). Containers cannot weaken this floor. |
| `SSL_VERIFY_DEPTH` | `1` | Default mTLS certificate chain depth (`1`–`10`). |
| `UPSTREAM_SSL_VERIFY` | `false` | Verify upstream TLS certificates for `https` and `grpcs` backends. |
| `UPSTREAM_SSL_CA` | `/etc/ssl/certs/ca-certificates.crt` | Trusted CA bundle for upstream TLS verification. |
| `HTTP_PORT` / `HTTPS_PORT` | `80` / `443` | Ports nginx listens on inside the container. |
| `ENABLE_HTTP2` | `true` | |
| `ENABLE_HTTP3` | `false` | Opt-in HTTP/3 (QUIC) on UDP `HTTPS_PORT` (publish `443:443/udp` when enabled). |
| `ENABLE_PROXY_PROTOCOL` | `false` | Accept PROXY protocol on `HTTP_PORT` and `HTTPS_PORT`. Requires `TRUSTED_PROXIES`; defaults `REAL_IP_HEADER` to `proxy_protocol`. |
| `ENABLE_IPV6` | `false` | Also listen on `[::]`. |
| `PREFER_IPV6_NETWORK` | `false` | Reach containers over IPv6 when they have an address. |
| `TRUSTED_PROXIES` | | Addresses and CIDR ranges of the proxies in front, separated by commas, and `cloudflare` for [Cloudflare's ranges](https://www.cloudflare.com/ips/). Only requests from these get their client address and `X-Forwarded-*` headers believed; from Cloudflare, only the client address and scheme. Replaces `TRUST_DOWNSTREAM_PROXY`. See [Behind a CDN or load balancer](#behind-a-cdn-or-load-balancer). |
| `REAL_IP_HEADER` | `CF-Connecting-IP` when `TRUSTED_PROXIES` is only `cloudflare`, `X-Forwarded-For` without `cloudflare` | Header the trusted proxies put the client address in. Required when `TRUSTED_PROXIES` lists `cloudflare` and other proxies. |
| `TRUST_DOWNSTREAM_PROXY` | `false` | Forward client-supplied `X-Forwarded-*` headers. Defaults to `false` so client-supplied headers (`X-Forwarded-For` included) are replaced from the connection alone. Prefer `TRUSTED_PROXIES` when another proxy sits in front. Ignored when `TRUSTED_PROXIES` is set. |
| `TRUST_DEFAULT_CERT` | `true` | Use `default.crt` for hosts without their own certificate. |
| `ENABLE_HTTP_ON_MISSING_CERT` | `true` | |
| `NON_GET_REDIRECT` | `301` | |
| `RESOLVERS` | | nginx `resolver` value. |
| `LOG_FORMAT` / `LOG_FORMAT_ESCAPE` / `LOG_JSON` | | Access log format. |
| `DISABLE_ACCESS_LOGS` | `false` | |
| `SHA1_UPSTREAM_NAME` | `false` | Hash upstream names. |
| `ACME_HTTP_CHALLENGE_LOCATION` | `true` | Answer `/.well-known/acme-challenge/`. |
| `ACME_HTTP_CHALLENGE_ACCEPT_UNKNOWN_HOST` | `false` | Also answer challenges for unknown hosts. |
| `ENABLE_ACME` | `true` | Built-in ACME client. |
| `ACME_CA_URI` | Let's Encrypt production | ACME directory URL. |
| `DEFAULT_EMAIL` | | ACME account contact. |

### Behind a CDN or load balancer

When Cloudflare, a load balancer or another proxy sits in front, list it in
`TRUSTED_PROXIES` instead of setting `TRUST_DOWNSTREAM_PROXY=true`:

```yaml
    environment:
      TRUSTED_PROXIES: cloudflare            # or e.g. 10.0.0.0/8,192.0.2.10
```

For a request from a proxy **listed by address or range** (your own load
balancer), the proxy:

- takes the client address from `X-Forwarded-For` (or `REAL_IP_HEADER`),
  skipping trusted addresses from the right, so addresses a client put in
  front are ignored. It becomes `$remote_addr`, so the access log,
  `NETWORK_ACCESS=internal` and the `X-Real-IP` and `X-Forwarded-For` headers
  sent to your application all show the real client;
- passes on `X-Forwarded-Proto` (`http` or `https` only), `-Host` and `-Port`.

**`cloudflare`** trusts less, because Cloudflare's addresses are shared by
every Cloudflare customer: anyone can add a zone of their own that points at
your server's address and send requests from Cloudflare with headers of
their choosing. From these addresses the proxy only believes what Cloudflare
sets itself: the client address in `CF-Connecting-IP` (the default
`REAL_IP_HEADER` when `cloudflare` is listed) and `X-Forwarded-Proto`.
`X-Forwarded-Host` and `-Port` come from the request itself.

**Both** `cloudflare` and your own proxies, for example Cloudflare in front
of a load balancer, require `REAL_IP_HEADER`, because each choice can be
forged in some setups:

- `CF-Connecting-IP` if every request reaches your proxies through
  Cloudflare. A client that can reach them directly could set it itself.
- `X-Forwarded-For` if your proxies also take requests that do not come
  through Cloudflare. A request through another Cloudflare customer's zone
  can then forge the client address, as above.

Any other request, such as one sent straight to your server's address to get
around Cloudflare, gets its own address and this server's scheme, host and
port, whatever headers it sends. Your application receives a single address
in `X-Forwarded-For`: the client's, not the chain of proxies.

To accept traffic only from your own Cloudflare zone, not from Cloudflare in
general, use [Cloudflare Tunnel](https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/),
or turn on [Authenticated Origin Pulls](https://developers.cloudflare.com/ssl/origin-configuration/authenticated-origin-pull/)
with a certificate for your zone and require it in `vhost.d/<host>`:

```nginx
ssl_client_certificate /etc/nginx/certs/cloudflare-origin-pull.pem;
ssl_verify_client on;
```

Use the SSL/TLS mode *Full (strict)*. In *Flexible* mode Cloudflare connects
over plain HTTP, the proxy redirects it to HTTPS, and browsers end up in a
redirect loop. The built-in Cloudflare ranges are updated in this repository
when Cloudflare announces a change.

### Files

| Path | Purpose |
|---|---|
| `/etc/nginx/certs/<host>.crt`, `.key` | Certificate for a host. The parent domain's certificate is used for one subdomain level. `default.crt` is the fallback. |
| `/etc/nginx/certs/<host>.ca.crt`, `<host>.crl.pem`, `default.ca.crt`, `default.crl.pem` | Client CA certificate (and optional CRL) for mTLS client verification (`ssl_verify_client`). |
| `/etc/nginx/certs/<host>.chain.pem`, `<host>.dhparam.pem`, `dhparam.pem` | Optional TLS extras. |
| `/etc/nginx/vhost.d/<host>` or `default` | Included in the host's `server` block. |
| `/etc/nginx/vhost.d/<host>[_<sha1(path)>]_location` or `default_location` | Included in the `location` block. |
| `/etc/nginx/vhost.d/<host>[_<sha1(path)>]_location_override` | Replaces the generated `location` block. |
| `/etc/nginx/htpasswd/<host>[_<sha1(path)>]` | Basic authentication. |
| `/etc/nginx/proxy.conf` | Replaces the default `proxy_set_header` settings. |
| `/etc/nginx/conf.d/*.conf` | Extra `http` configuration. `default.conf` is generated. |
| `/etc/nginx/toplevel.conf.d/*.conf` | Extra top-level configuration, e.g. `stream {}`. |
| `/etc/nginx/network_internal.conf` | Allow list for `NETWORK_ACCESS=internal`. |
| `/usr/share/nginx/html/errors/50x.html` | Custom error page. |

For regex hosts, `<host>` is the SHA-1 of the regex. Other hosts are looked
up as the container wrote them and then in lower case (and without a leading
`.`), so the files for `app.example.com` also apply to a container that
announces `App.Example.com` or `.app.example.com`. Changes to any of these
files are picked up within 30 seconds, and certificate renewals within seconds.

> **Note on nginx directive inheritance:** In nginx, adding any
> `proxy_set_header` inside a `vhost.d/<host>` or `vhost.d/<host>_location`
> file clears all `http`-level `proxy_set_header` directives (including
> `X-Forwarded-*`, `X-Real-IP`, and `Proxy ""`) for that block. Likewise,
> adding any `add_header` inside a `location` block clears the server-level
> `Strict-Transport-Security` header. Repeat those directives if you add
> custom headers in `vhost.d`.

## TLS and ACME

When a container sets `LETSENCRYPT_HOST`, the proxy:

1. serves the host over HTTP with `/.well-known/acme-challenge/` answered
   from `/usr/share/nginx/html`;
2. checks that it can fetch its own challenge through nginx before asking
   the CA to validate, so a misconfigured host does not burn the CA's
   failed-validation rate limit;
3. writes `<host>.crt` (full chain), `<host>.key` and `<host>.chain.pem` to
   `/etc/nginx/certs` and reloads nginx. HTTP then redirects to HTTPS;
4. renews 30 days before expiry. Failures back off from 10 minutes up to 24
   hours.

Certificates use ECDSA P-256 keys. Mount `/etc/nginx/certs` on a volume so
certificates and the ACME account key survive container restarts. Wildcard
certificates need DNS-01, which is not supported. Provide them as files
instead.

## Security

To report a vulnerability, see [SECURITY.md](SECURITY.md).

**Trust.** The proxy's environment and the files mounted into it are trusted.
A container the proxy sees is trusted to serve the hosts it announces, and to
get certificates for them, but not to write nginx configuration. If not
everyone who can start containers should be able to claim a host name, limit
what the proxy considers with `DOCKER_CONTAINER_FILTERS`.

**Docker socket.** The proxy only reads from the Docker API: `GET /_ping`,
`/containers/json`, `/containers/<id>/json` and `/events`. Mounting the socket
with `:ro` does not limit the API, and access to it amounts to root on the
host. Use the [socket proxy](#socket-proxy) so that the container which
handles traffic does not have the socket at all.

When the socket is mounted into the proxy, the proxy process and the nginx
master run as root. The nginx workers, which handle the traffic, run as the
`nginx` user and must not be able to open the socket: the proxy logs a
warning at startup when they can, which is the case for a world-writable
socket or a socket group with the id of the image's `nginx` group.

**Container privileges and read-only rootfs.** The proxy needs four
capabilities: to bind ports 80 and 443, and to start the nginx workers as an
unprivileged user (keeping root master + `nginx` worker separation so a
compromised worker cannot read `0600` private TLS keys or the ACME account
key). Run it with `read_only: true`, `noexec,nosuid,nodev` tmpfs mounts, and
resource limits (`pids_limit`, `mem_limit`):

```yaml
    cap_drop: [ALL]
    cap_add: [CHOWN, SETGID, SETUID, NET_BIND_SERVICE]
    security_opt: ["no-new-privileges:true"]
    read_only: true
    tmpfs:
      - /run:rw,noexec,nosuid,nodev,size=4m
      - /tmp:rw,noexec,nosuid,nodev,size=16m
      - /etc/nginx/conf.d:rw,noexec,nosuid,nodev,size=16m
      - /var/cache/nginx:rw,noexec,nosuid,nodev,size=64m
      - /usr/share/nginx/html/.well-known/acme-challenge:rw,noexec,nosuid,nodev,size=4m
    pids_limit: 256
    mem_limit: 256m
```

The end-to-end tests run the proxy this way. Without `DAC_OVERRIDE`, root in
the container can only write certificates to a directory it owns. That is the
case for a named volume. A bind-mounted directory of another user needs a
`chown` to root, or `DAC_OVERRIDE` added.

**Network segmentation and host hardening.** Only attach containers that
should actually be routed to the proxy's network — keep databases, caches
and internal admin services on separate `internal: true` networks so a
compromised nginx worker cannot reach them. In production, also enable
Docker `userns-remap` (or Rootless Docker) on the host, and when running
behind Cloudflare or a load balancer, firewall ports 80/443 on the host to
only accept connections from those trusted ranges.

**Forwarded headers.** `TRUST_DOWNSTREAM_PROXY` defaults to `false`, so
`X-Forwarded-Proto`, `-Host`, `-Port`, `-For` and `X-Real-IP` are derived
from the connection alone across HTTP, gRPC, FastCGI and uWSGI backends.
With a CDN or load balancer in front, set `TRUSTED_PROXIES` so only it is
believed (see [Behind a CDN or load balancer](#behind-a-cdn-or-load-balancer)).
Only set `TRUST_DOWNSTREAM_PROXY=true` if every connection arrives through
a trusted proxy whose address cannot be listed.

**`NETWORK_ACCESS=internal`** compares the address nginx sees with
`network_internal.conf`. Where Docker does not preserve the client address
(Docker Desktop, rootless Docker, a load balancer in front), every client
arrives from a private address and is let in. Check the access log for real
client addresses before relying on it.

### Socket proxy

A minimal `FROM scratch` image (containing only the static Go binary, with
no shell, busybox or nginx) is published as
`ghcr.io/alexvikman/nginx-proxy:socket-proxy` (and versioned tags
`<version>-socket-proxy`). The main image also supports the `socket-proxy`
command. It answers the four requests above and refuses everything else, so
a compromised proxy cannot start, stop or exec into containers. It also
rebuilds every response from the fields the proxy reads: of other
containers' environment variables only those in
[Proxied containers](#proxied-containers) are passed on, of their labels only
`com.github.nginx-proxy.nginx-proxy.*`, and mounts, commands and the like not
at all. Passwords in other containers' environments do not reach the proxy.

The [quick start](#quick-start) and
[`docker-compose.yml`](docker-compose.yml) set it up: the socket proxy has the
socket and no published port, and the proxy reaches it with
`DOCKER_HOST=tcp://socket-proxy:2375` over an `internal` network that only
the two share.

The socket proxy also decides which containers are listed and which events
are sent: a client cannot pass its own filters, which could otherwise test
for a label or image the responses leave out. Set `DOCKER_CONTAINER_FILTERS`
on the socket proxy, and the same value on the proxy. When the two differ,
the socket proxy refuses the list and both log why.

With `DOCKER_CONTAINER_FILTERS` set, a container the filters exclude cannot
be inspected either: the socket proxy answers as if it did not exist. The
one exception is a container on a network the socket proxy is on, which is
how the proxy finds its own container when the filters exclude it.

The socket proxy listens on `SOCKET_PROXY_LISTEN` (default `:2375`) without
TLS or authentication. Publish no port for it and keep it on an `internal`
network that only the proxy shares. Any container on that network can make
the four requests.

A proxy with `network_mode: host` cannot join an internal network. Either
publish the socket proxy on `127.0.0.1` only, which lets every process on the
host make the four requests, or mount the socket into the proxy.

Run the proxy and the socket proxy from the same image tag. The socket
proxy passes on only the variables its version knows, so an older socket
proxy would hide a variable a newer proxy reads. The proxy compares the two
at startup and every 30 seconds, and logs an error when they differ.

## Not supported

### Intentionally not supported

- **OCSP stapling** — Let's Encrypt retired OCSP in 2025 in favour of
  short-lived certificates and CRLs.
- **The debug endpoint** — exposing container topology, internal IPs and
  proxy configuration over HTTP is an unnecessary information leak.
- **AWS `SSL_POLICY` presets** — Mozilla's `Mozilla-Intermediate` and
  `Mozilla-Modern` policies cover modern TLS configurations cleanly.
- **Separate-containers (`docker-gen`) mode** — keeping the Docker socket
  out of the container that handles traffic is served by the minimal
  `scratch` [socket proxy](#socket-proxy).

### Not supported yet

- `VIRTUAL_HOST_MULTIPORTS` (a warning is logged and `VIRTUAL_HOST` is used)
- Docker API over TLS (`DOCKER_TLS_VERIFY`)

Differences from upstream: `server_tokens` defaults to `off`,
`TRUST_DOWNSTREAM_PROXY` defaults to `false` (and also replaces
`X-Forwarded-For`), `MIN_SSL_POLICY` defaults to `Mozilla-Intermediate`,
and no DH parameters are generated at startup. Provide `dhparam.pem` if you
need DHE ciphers. ECDHE is used otherwise. Container values are validated
more strictly (see [Proxied containers](#proxied-containers)), an unknown
`NETWORK_ACCESS` value restricts instead of being ignored, and multi-container
hosts aggregate TLS settings fail-closed.

## Releases and updates

Images are published to GitHub Container Registry for `linux/amd64` and
`linux/arm64`, with SBOM and provenance attestations, and signed with
[cosign](https://github.com/sigstore/cosign).

| Tag | Updated |
|---|---|
| `latest`, `socket-proxy` | every merge to `main` |
| `sha-<commit>`, `sha-<commit>-socket-proxy` | every build |
| `<version>`, `<major>.<minor>` (and `-socket-proxy`) | on `v*` git tags |

Dependabot checks the nginx and Go base images and Go modules daily and
opens a pull request for each update. The unit, end-to-end, ACME and Grype
image vulnerability checks run on it, and a maintainer reviews and merges
it: nothing is merged automatically. A merge publishes new signed images
right away. A daily scheduled workflow also scans the published images for
newly disclosed OS or Go CVEs.

The nginx and Go base images are pinned by digest in the `Dockerfile`, so
an image tag that is published again with new content, for instance with
patched Alpine packages, also arrives as a pull request. There is no
scheduled rebuild: what an image contains was reviewed.

To check that an image was built by this repository's release workflow:

```bash
cosign verify ghcr.io/alexvikman/nginx-proxy:latest \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github\.com/alexvikman/nginx-proxy/\.github/workflows/release\.yml@refs/(heads/main|tags/v.+)$'
```

## Development

```bash
go test ./...                       # unit tests
docker build -t nginx-proxy:test .  # image
test/integration.sh                 # routing, TLS, events, rollback
test/acme.sh                        # ACME against Pebble
test/socket-proxy.sh                # Docker API through the socket proxy
test/trusted-proxies.sh             # forwarded headers from TRUSTED_PROXIES
```

Code layout:

- `cmd/nginx-proxy`: wiring, event loop, signal handling
- `internal/docker`: minimal Docker Engine API client
- `internal/socketproxy`: filtering Docker API proxy (`socket-proxy` command)
- `internal/proxy`: containers to config model, plus the nginx template
- `internal/nginx`: nginx process, `nginx -t` with rollback, reload
- `internal/acme`: HTTP-01 certificate issuance and renewal

## License

MIT
