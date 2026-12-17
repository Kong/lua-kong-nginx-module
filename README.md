Name
====
lua-kong-nginx-module - Nginx C module that exposes a Lua API to dynamically control Nginx


Table of Contents
=================

* [Name](#name)
* [Description](#description)
* [Install](#install)
* [Directives](#directives)
    * [lua\_kong\_load\_var\_index](#lua_kong_load_var_index)
    * [lua\_kong\_set\_static\_tag](#lua_kong_set_static_tag)
    * [lua\_kong\_error\_log\_request\_id](#lua_kong_error_log_request_id)
    * [lua\_kong\_request\_id\_header](#lua_kong_request_id_header)
    * [lua\_kong\_request\_id\_header\_from](#lua_kong_request_id_header_from)
    * [kong\_pass](#kong_pass)
* [Variables](#variables)
    * [$kong\_request\_id](#kong_request_id)
    * [$kong\_upstream\_ssl\_server\_raw\_cert](#kong_upstream_ssl_server_raw_cert)
    * [$kong\_upstream\_ssl\_protocol](#kong_upstream_ssl_protocol)
    * [$kong\_upstream\_ssl\_curve](#kong_upstream_ssl_curve)
    * [$kong\_worker\_connections\_total](#kong_worker_connections_total)
    * [$kong\_worker\_connections\_free](#kong_worker_connections_free)
* [Methods](#methods)
    * [resty.kong.tls.disable\_session\_reuse](#restykongtlsdisable_session_reuse)
    * [resty.kong.tls.get\_full\_client\_certificate\_chain](#restykongtlsget_full_client_certificate_chain)
    * [resty.kong.tls.set\_upstream\_cert\_and\_key](#restykongtlsset_upstream_cert_and_key)
    * [resty.kong.tls.set\_upstream\_ssl\_sans\_dnsnames](#restykongtlsset_upstream_ssl_sans_dnsnames)
    * [resty.kong.tls.set\_upstream\_ssl\_sans\_uris](#restykongtlsset_upstream_ssl_sans_uris)
    * [resty.kong.tls.set\_upstream\_ssl\_trusted\_store](#restykongtlsset_upstream_ssl_trusted_store)
    * [resty.kong.tls.set\_upstream\_ssl\_verify](#restykongtlsset_upstream_ssl_verify)
    * [resty.kong.tls.set\_upstream\_ssl\_verify\_depth](#restykongtlsset_upstream_ssl_verify_depth)
    * [resty.kong.tls.get\_ssl\_pointer](#restykongtlsget_ssl_pointer)
    * [resty.kong.tls.get\_request\_ssl\_pointer](#restykongtlsget_request_ssl_pointer)
    * [resty.kong.grpc.set\_authority](#restykonggrpcset_authority)
    * [resty.kong.tls.disable\_proxy\_ssl](#restykongtlsdisable_proxy_ssl)
    * [resty.kong.var.patch\_metatable](#restykongvarpatch_metatable)
    * [resty.kong.tag.get](#restykongtagget)
    * [resty.kong.log.set\_log\_level](#restykonglogset_log_level)
    * [resty.kong.log.get\_log\_level](#restykonglogget_log_level)
    * [resty.kong.upstream.set\_next\_upstream](#restykongupstreamset_next_upstream)
    * [resty.kong.request.has\_body](#restykongrequesthas_body)
* [License](#license)

Description
===========
Kong often needs to be able to change Nginx behavior at runtime. Traditionally this
has been done using various core patches. This module attempts to unify those approaches
and ensure the least amount of modifications made directly to Nginx to support future
maintainability.

Patches from [openresty-patches](https://github.com/Kong/kong-build-tools/tree/master/openresty-patches/patches)
are **required** for this module to compile successfully.
You may use the [openresty-build-tools](https://github.com/Kong/kong-build-tools/tree/master/openresty-build-tools)
script to automatically build an OpenResty binary with required patches as well as this module
included.

Install
=======
This module can be installed just like any ordinary Nginx C module, using the
`--add-module` configuration option:

```shell
./configure --prefix=/usr/local/kong-nginx \
            --add-module=/path/to/lua-kong-nginx-module \
            ...

```

Directives
=======

lua\_kong\_load\_var\_index
-------------------------------------------
**syntax:** *lua_kong_load_var_index $variable | default;*

**context:** *http*

Ensure *variable* is indexed. Note that variables defined by `set` directive
are always indexed by default and does not need to be defined here again.

Common variables defined by other modules that are already indexed:

- `$proxy_host`
- `$proxy_internal_body_length`
- `$proxy_internal_chunked`
- `$remote_addr`
- `$remote_user`
- `$request`
- `$http_referer`
- `$http_user_agent`
- `$host`

Note that `$remote_user` is derived from the `Authorization` request header,
and nginx caches the first parse in `r->headers_in.user`. Rewriting
`Authorization` afterwards does not refresh it, so `$remote_user` (and thus an
access log that records it) can disagree with `$http_authorization` within the
same request. This holds whether or not the variable is indexed.

Specially, use `lua_kong_load_var_index default` to
index *commonly used variables* as follows:

- `$args`
- `$is_args`
- `$bytes_sent`
- `$content_type`
- `$http_authorization`
- `$http_cache_control`
- `$http_connection`
- `$http_host`
- `$http_kong_debug`
- `$http_proxy`
- `$http_proxy_authorization`
- `$http_proxy_connection`
- `$http_te`
- `$http_upgrade`
- `$http_via`
- `$http_x_forwarded_for`
- `$http_x_forwarded_host`
- `$http_x_forwarded_path`
- `$http_x_forwarded_port`
- `$http_x_forwarded_prefix`
- `$http_x_forwarded_proto`
- `$http_x_kong_request_debug`
- `$http_x_kong_request_debug_token`
- `$http_x_kong_request_debug_log`
- `$https`
- `$http2`
- `$realip_remote_addr`
- `$realip_remote_port`
- `$binary_remote_addr`
- `$proxy_protocol_server_port`
- `$remote_port`
- `$request_length`
- `$request_method`
- `$request_time`
- `$request_uri`
- `$scheme`
- `$server_addr`
- `$server_port`
- `$ssl_cipher`
- `$ssl_client_fingerprint`
- `$ssl_client_raw_cert`
- `$ssl_client_s_dn`
- `$ssl_client_verify`
- `$ssl_curve`
- `$ssl_protocol`
- `$ssl_server_name`
- `$upstream_http_connection`
- `$upstream_http_trailer`
- `$upstream_http_upgrade`
- `$upstream_http_via`
- `$upstream_status`
- `$upstream_start_timestamp_us`
- `$upstream_connect_timestamp_us`
- `$upstream_request_timestamp_us`
- `$upstream_header_timestamp_us`
- `$upstream_response_timestamp_us`
- `$kong_request_id`
- `$kong_upstream_ssl_server_raw_cert`
- `$kong_upstream_ssl_protocol`
- `$kong_upstream_ssl_curve`
- `$kong_worker_connections_total`
- `$kong_worker_connections_free`

See [resty.kong.var.patch\_metatable](#restykongvarpatch_metatable) on how to enable
indexed variable access.

[Back to TOC](#table-of-contents)

lua\_kong\_set\_static\_tag
-------------------------------------------
**syntax:** *lua_kong_set_static_tag value;*

**context:** *location(http subsystem)* *server(stream subsystem)*

Add a static tag string for Nginx's `location`(http subsystem) or `server`(stream subsystem) block,
which can be accessed in Lua land by [`resty.kong.tag.get`](#restykongtagget).

Notice: the value of tag is bound with the `location`(http subsystem) or `server`(stream subsystem) block
where it is defined.
So if you defined multi tags in different `location`(http subsystem) or `server`(stream subsystem) block,
you will always get the value where your Lua code runs in but not others.

[Back to TOC](#table-of-contents)

lua\_kong\_error\_log\_request\_id
-------------------------------------------
**syntax:** *lua_kong_error_log_request_id $variable;*

**context:** *http* *server* *location*

Append a Request ID to the standard error log format, load the ID value from `$variable`. `$variable` must be previously defined.

For example, with this configuration:
```
lua_kong_error_log_request_id $request_id;
```
An error log line may look similar to the following:
```
2023/09/06 11:33:36 [error] 94085#0: *6 [lua] content_by_lua(nginx.conf:27):7: hello world, client: 127.0.0.1, server: , request: "GET /foo HTTP/1.1", host: "localhost:8080", request_id: "cd7706e903db672ac5fac333bc8db5ed"
```

[Back to TOC](#table-of-contents)

lua\_kong\_request\_id\_header
-------------------------------------------
**syntax:** *lua_kong_request_id_header header_name;*

**default:** *none*

**context:** *http* *server*

Use the value of the request header `header_name` as [`$kong_request_id`](#kong_request_id).
The name is matched without regard to case.
A hyphen and an underscore in the name are the same character, as in the `$http_*` variables.
A header with an underscore in its name reaches nginx only when `underscores_in_headers on` is set.

The value is valid when all of these conditions are true:

- The request has exactly one header with this name. The spellings `x-message-id` and `x_message_id` count as the same header.
- The value has 4 to 256 characters.
- Each character is an ASCII letter, an ASCII digit, or one of `.`, `_`, `:`, `|`, `+`, `/`, `=` and `-`.

When the value is not valid, or when the header is absent, `$kong_request_id` is generated as usual.
The request is never rejected.

Nginx reads the header once, at the start of the request. A later change to the header, for example
from Lua code, does not change `$kong_request_id`.

When [lua\_kong\_error\_log\_request\_id](#lua_kong_error_log_request_id) uses `$kong_request_id`,
log lines that nginx writes before it has read the request headers have no ID.

Nginx uses the header only when the connecting peer is listed by [lua\_kong\_request\_id\_header\_from](#lua_kong_request_id_header_from).
When no peer is listed, no peer is trusted and `$kong_request_id` is always generated.
Nginx does not check that the values are unique.

For example, with this configuration:
```
server {
    lua_kong_request_id_header x-message-id;
    lua_kong_error_log_request_id $kong_request_id;
}
```
A request with the header `x-message-id: message-id-abc123` gives `$kong_request_id` the value `message-id-abc123`,
and its error log lines end with `request_id: "message-id-abc123"`.

[Back to TOC](#table-of-contents)

lua\_kong\_request\_id\_header\_from
-------------------------------------------
**syntax:** *lua_kong_request_id_header_from address | CIDR | unix: | hostname;*

**default:** *none*

**context:** *http* *server*

Lists the peers that may set the request ID with the header of [lua\_kong\_request\_id\_header](#lua_kong_request_id_header).
The directive can be given more than once. The forms of the value are the same as in
[set\_real\_ip\_from](https://nginx.org/en/docs/http/ngx_http_realip_module.html#set_real_ip_from):
an IPv4 or IPv6 address, a CIDR block, `unix:` for peers that connect over a unix socket,
or a host name, which nginx resolves when it reads the configuration.

When the connecting peer matches no entry, `$kong_request_id` is generated as usual. The request is never rejected.
When the directive is not set, no peer is trusted. To trust every peer, list `0.0.0.0/0` and `::/0`.

The list of an inner block replaces the list of an outer block. The directive is not allowed in a `location`,
because nginx fixes the request ID before it selects a location.

The check uses the address of the TCP connection. It does not use the real-IP header.
Nginx fixes the request ID before the realip module runs, so a `set_real_ip_from` rule or an `X-Real-IP` header
does not change the result. The list is separate from the `set_real_ip_from` rules.
Set both from the same source when they must trust the same peers.

When the header directive is set, a subrequest gets the ID of its main request.

For example, with this configuration:
```
server {
    lua_kong_request_id_header x-message-id;
    lua_kong_request_id_header_from 10.0.0.0/8;
}
```
A request from `10.1.2.3` with the header `x-message-id: message-id-abc123` gives `$kong_request_id` the value `message-id-abc123`.
The same request from `192.0.2.1` gives a generated value.

[Back to TOC](#table-of-contents)

kong\_pass
-------------------------------------------
**syntax:** *kong_pass $selector host path [version=$variable];*

**context:** *location*

Mediates a single location between `proxy_pass` and `grpc_pass`, chosen per
request from `$selector`, and, for `proxy_pass`, additionally selects the
upstream HTTP version per request. It exists because both of those are
static, per-location directives: neither can be told "use HTTP/2 for this
request but HTTP/1.1 for the next one on the same location", and a location
can only have one of them configured at a time.

At configuration time, `kong_pass` builds a `<$selector>://<host><path>` URL
and internally invokes `proxy_pass` with it (path included) and `grpc_pass`
with it (path dropped, since gRPC carries the method in the `:path`
pseudo-header and `grpc_pass` does not accept a URI part). `kong_pass` then
installs its own request-time handler in place of whichever one of the two
ran last. Because that URL always embeds `$selector`, `proxy_pass` and
`grpc_pass` always take their own dynamic-URL code path (as they would for
any `proxy_pass`/`grpc_pass` value containing a variable): `host` is not
checked against known `upstream {}` blocks at configuration time, and, if it
does not name one, nginx resolves it as a hostname at request time, which
needs a [`resolver`](https://nginx.org/en/docs/http/ngx_http_core_module.html#resolver)
configured.

`$selector` must be a single variable, written either as `$name` or as
`${name}`, and is evaluated fresh for every request:

- a value of exactly `grpc` or `grpcs`, case-insensitive, dispatches to
  `grpc_pass`; the `version=` parameter, if given, is still parsed but has
  no effect, since gRPC always speaks HTTP/2
- a value that contains a `:` is rejected with a `500`, because it could
  name a host of its own: a selector of `http://127.0.0.1:8080/?` would
  otherwise build a URL for `127.0.0.1:8080`, whatever `host` says
- any other value dispatches to `proxy_pass`

`$selector` is read again when `proxy_pass` or `grpc_pass` builds the URL, so
it must give the same value throughout the request, which `set`, `map` and
`$arg_` variables do. A variable that can change between the two reads could
send a request down one path with a URL built for the other.

`host` and `path` are plain configuration tokens, not compiled separately:
`kong_pass` concatenates `$selector`, `host` and `path` into that one URL
string at configuration time and hands it, unchanged, to `proxy_pass` (and
to `grpc_pass`, minus `path`, per above). Because `$selector` guarantees the
string contains a variable reference, both directives compile it
dynamically, so a `$variable` written inside `host` or `path` is honoured
too, evaluated per request, the same as it would be in a literal
`proxy_pass`/`grpc_pass` value. `host` must not be empty; `path` may be, in
which case only `<$selector>://<host>` is passed to `proxy_pass`, leaving the
client's URI to the upstream. A `path` written as a literal must start with
`/`, because it is appended straight onto `host` with no separator; a `path`
that starts with `$` is evaluated per request, and so cannot be checked at
configuration time.

`host` must not be a `unix:` socket either, because `proxy_pass` and
`grpc_pass` disagree on where its path ends: `proxy_pass` ends it at the next
`:` and takes the rest as the URI, and `grpc_pass` takes all of it as the
path, so no one `host` works for both. Put the socket in an
[`upstream`](https://nginx.org/en/docs/http/ngx_http_upstream_module.html#upstream)
block instead, as `server unix:/path/to/socket;`, and name that block as
`host`. A `host` written as a `$variable` is not checked, so one that holds a
`unix:` socket fails per request in the same way.

Note what dropping `path` for `grpc_pass` means in practice: `path` decides
the upstream URI only for requests `$selector` sends to `proxy_pass`. A
request that goes to `grpc_pass` carries the client's own URI in the `:path`
pseudo-header, because that is where nginx's gRPC module takes it from, so
whatever rewriting `path` expresses does not reach it. A `path` of
`$upstream_uri` holding a rewritten path, for instance, applies to the
HTTP/1.x and HTTP/2 proxy dispatch and not to the gRPC one.

`version=$variable` is optional and, when given, must be a single variable,
in either spelling. It is evaluated per request, only when `$selector`
selected `proxy_pass`:

- an empty value, or `1.1`, uses whatever `proxy_http_version` is configured
  for the location, same as not specifying `version=` at all
- `2` proxies to the upstream over HTTP/2 for that request, regardless of
  `proxy_http_version`
- anything else is not supported; `kong_pass` logs a warning naming the
  value and falls back to `proxy_http_version`, so an unrecognised value
  does not silently look like it took effect

`$selector`, `host` and `path` are always required, in that order, and
`kong_pass` may only appear once per location, and only in the location
itself, not inside its `if` or `limit_except` blocks.
Every argument after `path` must be `name=value`; `version=` is currently
the only one `kong_pass` recognises, and it may only be given once.

A `kong_pass` in a location also covers that location's `if` and
`limit_except` blocks, which nginx runs against separate location configs of
their own: they inherit the selector, the `version=` value and the dispatch,
so `$selector` still decides between `proxy_pass` and `grpc_pass` for the
requests those blocks handle. A `proxy_pass` written inside a `limit_except`
block is what a non-`grpc` selector proxies to for the methods that block
restricts; a `grpc` selector still goes to the location's `grpc_pass`.

Take care where the selector and `version=` variables come from in that
case. A `limit_except` block runs against a location config that
`ngx_http_rewrite_module` does not inherit into, and `set` is not allowed
inside one either, so no `set` reaches the requests a `limit_except`
restricts: a selector taken from `set $upstream_scheme` evaluates empty for
them, and `proxy_pass` then rejects the URL. Use a variable that any
location config can read, such as one from
[`map`](https://nginx.org/en/docs/http/ngx_http_map_module.html#map), an
`$arg_` variable, or one whose value is assigned at request time.

`kong_pass` is only built when nginx builds both of the modules whose
directives it invokes, `ngx_http_proxy_module` and `ngx_http_grpc_module`, and
the latter needs `ngx_http_v2_module`, which `configure` leaves out unless
`--with-http_v2_module` is given. A build missing any of the three has no
`kong_pass` directive at all, and nginx rejects a configuration using it with
"unknown directive"; the rest of this module is unaffected either way.

Selecting HTTP/2 with `version=` additionally requires:

- nginx 1.29.4 or later, which is when `ngx_http_proxy_module.h` and its
  HTTP/2 upstream handler first shipped. On an older nginx, `kong_pass`
  still works for HTTP/1.x, but `version=` has no effect: it is still
  parsed (so the same configuration works unchanged across nginx versions),
  but a warning is logged at startup, and, in the request path, `2` falls
  back to `proxy_http_version`. It does so without a warning of its own,
  since it is a value `kong_pass` recognises and the startup warning has
  already reported that this build cannot honour it

No nginx patch is needed. A `version=2` request runs on an HTTP/2 copy of the
location's proxy configuration, made once at startup, because nginx's HTTP/2
upstream handler expects a proxy configuration that only ever proxies over
HTTP/2 and changes it accordingly. Every other directive applies to both
versions the same way.

Take care with upstream keepalive when one location proxies over both HTTP/1.x
and HTTP/2, since a pooled connection of the wrong protocol makes the request
hang until it times out:

- nginx's own cache, which 1.29.7 and later enable for every upstream block
  even without a `keepalive` directive, keeps the two versions apart by
  default, because they use different proxy configurations. An explicit
  `keepalive N` without the `local` parameter does not: it matches on the
  peer address only. Write `keepalive N local`, or leave the directive out.
- with `balancer_by_lua`, nginx's cache sits in front of the Lua balancer and
  takes each connection before `balancer_keepalive` can pool it. Switch it
  off with `keepalive 0`, and pool through `ngx.balancer.enable_keepalive`
  with a pool name that includes the scheme and the HTTP version, as Kong
  does: the Lua pool matches on the pool name and the peer address only.

[Back to TOC](#table-of-contents)

Variables
=========

$kong\_request\_id
------------------
Unique request identifier generated from 16 pseudo-random bytes, in hexadecimal.
When [lua\_kong\_request\_id\_header](#lua_kong_request_id_header) is set and the request has a
valid value in that header, and the connecting peer is listed by
[lua\_kong\_request\_id\_header\_from](#lua_kong_request_id_header_from), the variable has that value instead.
This variable is indexed.

[Back to TOC](#table-of-contents)

$kong\_upstream\_ssl\_server\_raw\_cert
----------------------------------------------------

Returns the upstream server certificate in the PEM format for an established SSL connection.

[Back to TOC](#table-of-contents)

$kong\_upstream\_ssl\_protocol
----------------------------------------------------

Returns the protocol of an established SSL connection for an upstream
HTTP request.

[Back to TOC](#table-of-contents)

$kong\_upstream\_ssl\_curve
----------------------------------------------------

Returns the negotiated key-exchange group of an established SSL connection
for an upstream HTTP request, for example `X25519`, `prime256v1` or the
hybrid post-quantum `X25519MLKEM768`.

The name is the one nginx gives the group for the downstream `$ssl_curve`,
so both sides of a proxied request spell a group the same way. A group that
carries no NID, which every hybrid post-quantum group does, is named through
`SSL_group_to_name()`, and falls back to its IANA code point (`0x11ec`) when
the linked OpenSSL cannot name it.

The variable is absent when the handshake negotiated no group at all. A
TLS 1.2 RSA key exchange does that, and so does a TLS 1.3 session resumed
with `psk_ke`. Note that `psk_dhe_ke`, the resumption mode OpenSSL uses by
default, still performs an (EC)DHE exchange, so a resumed TLS 1.3 session
normally does name a group.

Like `$kong_upstream_ssl_protocol`, the upstream connection must still be
open when this is read, so read it no later than `header_filter_by_lua*`.
The connection is gone by the log phase, and the value a log consumer sees
is the one an earlier read cached. Indexing the variable with
[lua\_kong\_load\_var\_index](#lua_kong_load_var_index) does not change this:
it assigns an index, it does not evaluate the variable.

Reading it earlier than that is safe. The variable is absent until the
upstream connection exists, and that absence is not cached, so a later read
still returns the group.

Example:
```lua
local curve = ngx.var.kong_upstream_ssl_curve
```

[Back to TOC](#table-of-contents)

$kong\_worker\_connections\_total
----------------------------------

Returns the total number of connection slots allocated for the current
worker process, corresponding to the
[`worker_connections`](https://nginx.org/en/docs/ngx_core_module.html#worker_connections)
directive value. This is a fixed value set at startup and does not change
at runtime.

Example:
```lua
local total = tonumber(ngx.var.kong_worker_connections_total)
```

[Back to TOC](#table-of-contents)

$kong\_worker\_connections\_free
---------------------------------

Returns the number of free (unused) connection slots currently available
in this worker process. This is the live value of
`ngx_cycle->free_connection_n` and reflects real-time connection pressure
on the worker.

Together with `$kong_worker_connections_total`, you can derive the number
of connections in use:

```lua
local total    = tonumber(ngx.var.kong_worker_connections_total)
local free     = tonumber(ngx.var.kong_worker_connections_free)
local in_use   = total - free
```

Note: `in_use` counts all connection slots consumed by this worker,
including listening sockets, upstream/keepalive pool connections, and
accepted client connections — not just active HTTP requests.

[Back to TOC](#table-of-contents)

Methods
=======

resty.kong.tls.disable\_session\_reuse
--------------------------------------
**syntax:** *succ, err = resty.kong.tls.disable\_session\_reuse()*

**context:** *ssl_certificate_by_lua&#42;*

**subsystems:** *http* *stream*

Prevents the TLS session for the current connection from being reused by
disabling session ticket and session ID for the current TLS connection.

This function returns `true` when the call is successful. Otherwise it returns
`nil` and a string describing the error.

[Back to TOC](#table-of-contents)

resty.kong.tls.get\_full\_client\_certificate\_chain
----------------------------------------------------
**syntax:** *pem_chain, err = resty.kong.tls.get\_full\_client\_certificate\_chain()*

**context:** *rewrite_by_lua&#42;, access_by_lua&#42;, content_by_lua&#42;, log_by_lua&#42;*, *preread_by_lua&#42;*

**subsystems:** *http* *stream*

Returns the PEM encoded downstream client certificate chain with the client certificate
at the top and intermediate certificates (if any) at the bottom.

If client did not present any certificate or if session was reused, then this
function will return `nil`.

This is functionally similar to
[$ssl\_client\_raw\_cert](https://nginx.org/en/docs/http/ngx_http_ssl_module.html#var_ssl_client_raw_cert)
provided by [ngx\_http\_ssl\_module](https://nginx.org/en/docs/http/ngx_http_ssl_module.html),
with the notable exception that this function also returns any certificate chain
client sent during handshake.

If the TLS session was reused, (signaled by
[$ssl\_session\_reused](https://nginx.org/en/docs/http/ngx_http_ssl_module.html#var_ssl_session_reused) returns "r"),
then no client certificate information will be available as a full handshake never occurred.
In this case caller should use
[$ssl\_session\_id](https://nginx.org/en/docs/http/ngx_http_ssl_module.html#var_ssl_session_id) to
associate this session with one of the previous handshakes to identify the connecting
client.

[Back to TOC](#table-of-contents)

resty.kong.tls.set\_upstream\_cert\_and\_key
--------------------------------------------
**syntax:** *ok, err = resty.kong.tls.set\_upstream\_cert\_and\_key(chain, key)*

**context:** *rewrite_by_lua&#42;, access_by_lua&#42;, balancer_by_lua&#42;*, *preread_by_lua&#42;*

**subsystems:** *http* *stream*

Overrides and enables sending client certificate while connecting to the
upstream in the current request.

`chain` is the client certificate and intermediate chain (if any) returned by
functions such as [ngx.ssl.parse\_pem\_cert](https://github.com/openresty/lua-resty-core/blob/master/lib/ngx/ssl.md#parse_pem_cert).

`key` is the private key corresponding to the client certificate returned by
functions such as [ngx.ssl.parse\_pem\_priv\_key](https://github.com/openresty/lua-resty-core/blob/master/lib/ngx/ssl.md#parse_pem_priv_key).

On success, this function returns `true` and future handshakes with upstream servers
will always use the provided client certificate. Otherwise `nil` and a string describing the error
will be returned.

This function can be called multiple times in the same request. Later calls override
previous ones.

[Back to TOC](#table-of-contents)

resty.kong.tls.set\_upstream\_ssl\_sans\_dnsnames
-----------------------------------------
**syntax:** *ok, err = resty.kong.tls.set\_upstream\_ssl\_sans\_dnsnames(entries)*

**context:** *rewrite_by_lua&#42;, access_by_lua&#42;, balancer_by_lua&#42;*, *preread_by_lua&#42;*

**subsystems:** *http* *stream*

Set additional SANs entries for name validation of upstream ssl certificate,
where `entries` is an array of DNS-names.

On success, this function returns `true`. Otherwise `nil` and a string
describing the error will be returned.

This function can be called multiple times in the same request. Later calls override
previous ones.

[Back to TOC](#table-of-contents)

resty.kong.tls.set\_upstream\_ssl\_sans\_uris
-----------------------------------------
**syntax:** *ok, err = resty.kong.tls.set\_upstream\_ssl\_sans\_uris(entries)*

**context:** *rewrite_by_lua&#42;, access_by_lua&#42;, balancer_by_lua&#42;*, *preread_by_lua&#42;*

**subsystems:** *http* *stream*

Set additional SANs entries for name validation of upstream ssl certificate,
where `entries` is an array of URIs.

On success, this function returns `true`. Otherwise `nil` and a string
describing the error will be returned.

This function can be called multiple times in the same request. Later calls override
previous ones.

[Back to TOC](#table-of-contents)

resty.kong.tls.set\_upstream\_ssl\_trusted\_store
-------------------------------------------------
**syntax:** *ok, err = resty.kong.tls.set\_upstream\_ssl\_trusted\_store(store)*

**context:** *rewrite_by_lua&#42;, access_by_lua&#42;, balancer_by_lua&#42;*, *preread_by_lua&#42;*

**subsystems:** *http* *stream*

Set upstream ssl verification trusted store of current request. Global setting set by
`proxy_ssl_trusted_certificate` will be overwritten for the current request.

`store` is a table object that can be created by
[resty.openssl.x509.store.new](https://github.com/fffonion/lua-resty-openssl#storenew).

On success, this function returns `true` and future handshakes with upstream servers
will be verified with given store. Otherwise `nil` and a string describing the
error will be returned.

This function can be called multiple times in the same request. Later calls override
previous ones.

Example:
```lua
local x509 = require("resty.openssl.x509")
local crt, err = x509.new([[-----BEGIN CERTIFICATE-----
...
-----END CERTIFICATE-----]])
if err then
    ngx.log(ngx.ERR, "failed to parse cert: ", err)
    ngx.exit(500)
end
local store = require("resty.openssl.x509.store")
local st, err = store.new()
if err then
    ngx.log(ngx.ERR, "failed to create store: ", err)
    ngx.exit(500)
end
local ok, err = st:add(crt)
if err then
    ngx.log(ngx.ERR, "failed to add cert to store: ", err)
    ngx.exit(500)
end
-- st:add can be called multiple times, also accept a crl
-- st:add(another_crt)
-- st:add(crl)
-- OR
-- st:use_default() to load default CA bundle
local tls = require("resty.kong.tls")
local ok, err = tls.set_upstream_ssl_trusted_store(st.ctx)
if err then
    ngx.log(ngx.ERR, "failed to set upstream trusted store: ", err)
    ngx.exit(500)
end
local ok, err = tls.set_upstream_ssl_verify(true)
if err then
    ngx.log(ngx.ERR, "failed to set upstream ssl verify: ", err)
    ngx.exit(500)
end
```

[Back to TOC](#table-of-contents)

resty.kong.tls.set\_upstream\_ssl\_verify
-----------------------------------------
**syntax:** *ok, err = resty.kong.tls.set\_upstream\_ssl\_verify(verify)*

**context:** *rewrite_by_lua&#42;, access_by_lua&#42;, balancer_by_lua&#42;*, *preread_by_lua&#42;*

**subsystems:** *http* *stream*

Set upstream ssl verification enablement of current request to the given boolean
argument `verify`. Global setting set by `proxy_ssl_verify` will be overwritten.

On success, this function returns `true`. Otherwise `nil` and a string
describing the error will be returned.

This function can be called multiple times in the same request. Later calls override
previous ones.

[Back to TOC](#table-of-contents)

resty.kong.tls.set\_upstream\_ssl\_verify\_depth
------------------------------------------------
**syntax:** *ok, err = resty.kong.tls.set\_upstream\_ssl\_verify\_depth(depth)*

**context:** *rewrite_by_lua&#42;, access_by_lua&#42;, balancer_by_lua&#42;*, *preread_by_lua&#42;*

**subsystems:** *http* *stream*

Set upstream ssl verification depth of current request to the given non-negative integer
argument `depth`. Global setting set by `proxy_ssl_verify_depth` will be overwritten.

On success, this function returns `true`. Otherwise `nil` and a string
describing the error will be returned.

This function can be called multiple times in the same request. Later calls override
previous ones.

[Back to TOC](#table-of-contents)

resty.kong.tls.get\_ssl\_pointer
----------------------------------------------------
**syntax:** *ssl_ptr, err = resty.kong.tls.get\_ssl\_pointer(sock)*

**context:** *rewrite_by_lua&#42;, access_by_lua&#42;, content_by_lua&#42;, log_by_lua&#42;*, *preread_by_lua&#42;*

**subsystems:** *http* *stream*

Retrieves the OpenSSL `SSL*` object for the current tcpsock `sock`.

On success, this function returns the pointer of type `SSL`. Otherwise `nil` and a string
describing the error will be returned.

[Back to TOC](#table-of-contents)

resty.kong.tls.get\_request\_ssl\_pointer
----------------------------------------------------
**syntax:** *ssl_ptr, err = resty.kong.get\_request\_ssl\_pointer()*

**context:** *client_hello_by_lua&#42;, *ssl_certificate_by_lua&#42;, *rewrite_by_lua&#42;, access_by_lua&#42;, content_by_lua&#42;, log_by_lua&#42;*, *preread_by_lua&#42;*

**subsystems:** *http* *stream*

Retrieves the OpenSSL `SSL*` object of the downstream connection: the current
request in the http subsystem, and the current session in the stream subsystem.

On success, this function returns the pointer of type `SSL`. Otherwise `nil` and a string
describing the error will be returned.

[Back to TOC](#table-of-contents)

resty.kong.grpc.set\_authority
------------------------------
**syntax:** *ok, err = resty.kong.grpc.set_authority(new_authority)*

**context:** *rewrite_by_lua&#42;, access_by_lua&#42;, balancer_by_lua&#42;*

**subsystems:** *http*

Overrides the `:authority` pseudo header sent to gRPC upstream by
[ngx\_http\_grpc\_module](https://nginx.org/en/docs/http/ngx_http_grpc_module.html).

This function is a capability not possible in Nginx through means of config
directive alone. Reason being Nginx auto-generates the `:authority` pseudo header
without giving us a way to override it at config time. Closest being
`grpc_set_header Host "foo.example.com"`, but this will cause the gRPC
module to use the `Host` header and not generate the `:authority` pseudo header,
causing problems for certain gRPC server.

When called, this function accepts a new value to override the `:authority`
pseudo header that will be generated by the ngx\_http\_grpc\_module for the
current request.

The `new_authority` parameter **can not** be an empty string.

On success, this function returns `true`. Otherwise `nil` and a string
describing the error will be returned.

This function can be called multiple times in the same request. Later calls override
previous ones.

If called in the `balancer_by_lua` context, the request needs to be recreated
(see [balancer.recreate](https://github.com/openresty/lua-resty-core/blob/master/lib/ngx/balancer.md#recreate_request).

[Back to TOC](#table-of-contents)

resty.kong.tls.disable\_proxy\_ssl
----------------------------------
**syntax:** *ok, err = resty.kong.tls.disable_proxy_ssl()*

**context:** *preread_by_lua&#42;, balancer_by_lua&#42;*

**subsystems:** *stream*

Disables the TLS handshake to upstream for [ngx\_stream\_proxy\_module](https://nginx.org/en/docs/stream/ngx_stream_proxy_module.html).
Effectively this overrides [proxy\_ssl](https://nginx.org/en/docs/stream/ngx_stream_proxy_module.html#proxy_ssl) directive to `off` setting
for the current stream session.

This function has no side effects if the `proxy_ssl off;` setting has already
been specified inside `nginx.conf` or if this function has been previously
called from the current session.

[Back to TOC](#table-of-contents)

resty.kong.var.patch\_metatable
----------------------------------
**syntax:** *resty.kong.var.patch_metatable()*

**context:** *init_by_lua*

**subsystems:** *http*

Indexed variable access is a faster way of accessing Nginx variables for OpenResty.
This method patches the metatable of `ngx.var` to enable index access to variables
that supports it. It should be called once in the `init` phase which will be effective for
all subsequent `ngx.var` uses.

For variables that does not have indexed access, the slower hash based lookup will
be used instead (this is the OpenResty default behavior).

To ensure a variable can be accessed using index, you can use the [lua_kong_load_var_index](#lua_kong_load_var_index)
directive.

[Back to TOC](#table-of-contents)

resty.kong.tag.get
----------------------------------
**syntax:** *resty.kong.tag.get()*

**context:** *rewrite_by_lua&#42;, access_by_lua&#42;, content_by_lua&#42;, log_by_lua&#42;, header_filter_by_lua&#42;, body_filter_by_lua&#42;*

**subsystems:** *http* *stream*

Return the tag value which is set by [`lua_kong_set_static_tag`](#lua_kong_set_static_tag) directive.

If there is no tag in `location`(http subsystems) or `server`(stream subsystems) block,
it will return `nil`.

[Back to TOC](#table-of-contents)

resty.kong.log.set\_log\_level
----------------------------------
**syntax:** *resty.kong.log.set_log_level(level, timeout)*

**context:** *any*

**subsystems:** *http*

Dynamically configures the [level](http://nginx.org/en/docs/ngx_core_module.html#error_log)
with a timeout for the current worker, and **must** be one
of the [Nginx log level constants](https://github.com/openresty/lua-nginx-module#nginx-log-level-constants).

The `timeout` specifies a number of seconds after which the log level will be
reset to the previous value. If `timeout` is `0`, the log level will be reset to the
default `log_level` setting from Nginx configuration immediately.

If this method is called again before the timeout, the log level and timeout will be overwritten.

If we don’t pass timeout to set_log_level(), it will raise a Lua error.

[Back to TOC](#table-of-contents)

resty.kong.log.get\_log\_level
----------------------------------
**syntax:** *current_level, timeout, original_level = resty.kong.log.get_log_level()*

**context:** *any*

**subsystems:** *http*

Returns the current dynamic log level, remaining timeout (in seconds),
and the original log level.

If the dynamic log level is not set or not active,
the `timeout` will be `0`.

Please see [Nginx log level constants](https://github.com/openresty/lua-nginx-module#nginx-log-level-constants)
for the possible value of `level`.

[Back to TOC](#table-of-contents)

resty.kong.upstream.set\_next\_upstream
----------------------------------
**syntax:** *res = resty.kong.upstream.set_next_upstream("http_404")*

**context:** *rewrite_by_lua&#42;, access_by_lua&#42;, balancer_by_lua&#42;*


**subsystems:** *http*

Set the retry criteria for the current request. This overrides the settings
from [`proxy_next_upstream`](http://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_next_upstream).

The `set_next_upstream` function supports variable length of arguments, and each argument must be one of the following strings (also defined in [`proxy_next_upstream`](http://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_next_upstream)):
- `error`
- `timeout`
- `invalid_header`
- `http_500`
- `http_502`
- `http_503`
- `http_504`
- `http_403`
- `http_404`
- `http_429`
- `non_idempotent`
- `off`

In addition to the options above, `http_<status>` accepts any three-digit HTTP
error status from `400` through `599`. Custom statuses are stored per request;
no reload or per-status nginx constant is needed. Calling this function again
replaces both the previous options and the custom status set. `off` disables all
retries, including when combined with other options.

Native statuses retain nginx's failure accounting. Custom 4xx statuses advance
to the next peer without marking the peer failed; custom 5xx statuses mark it
failed. The real upstream status is retained in retry history. Retry limits,
timeouts, request-body buffering and `non_idempotent` restrictions still apply.
Custom status retries require the companion nginx dynamic next-upstream status
patch. The module can build without it, but setting custom statuses alone does
not enable those retries in an unpatched nginx.

On success, this function returns `nil`. On failure, it returns a string
describing the error and leaves the previous criteria unchanged.

This function can be called multiple times in the same request. Later calls override
previous ones.

[Back to TOC](#table-of-contents)

resty.kong.request.has\_body
----------------------------------

**syntax:** *has_body = resty.kong.request.has_body()*

**context:** *rewrite_by_lua&#42;, access_by_lua&#42;, content_by_lua&#42;, log_by_lua&#42;, header_filter_by_lua&#42;, body_filter_by_lua&#42;*

**subsystems:** *http*

Returns `true` when the client provably sent a request body, `false` when the
absence of a body is proven, and `nil, "pending"` when neither can be proven
yet. Works without a `Content-Length` header, which makes it usable for HTTP/2
requests whose body length is only delimited by the framing layer
(`END_STREAM`). For such requests
`ngx.var.content_length` stays `nil` and `ngx.var.http_transfer_encoding` is
absent, so neither can answer this question.

HTTP/3 is not supported: calling this function on an HTTP/3 request raises
an error.

A zero length body is not a body: a request whose `HEADERS` frame allowed a body
but that only carried a zero length `DATA` frame with `END_STREAM` returns
`false` once that frame has been parsed.

The answer is based on the number of body bytes actually received. Only HTTP/2
maintains such a count, so how exact the answer is depends on the protocol:

| Protocol | Pending resolution |
| --- | --- |
| HTTP/2 | Resolves as soon as the `DATA` frame carrying `END_STREAM` has been parsed: a zero length one yields `false`, any payload yields `true` |
| HTTP/1.x with `Content-Length` | Never pending: a positive length proves `true`, zero or absent proves `false` |
| HTTP/1.x chunked | Pending until the body has been read to its end: the chunked filter accumulates the parsed chunk sizes into `content_length_n`, so once the read completes a body of at least one byte proves `true` and a body that carried nothing but the terminating chunk proves `false` |

For HTTP/2 there is one timing subtlety worth knowing: `ngx_http_v2_run_request`
runs the request phases inline, right after the `HEADERS` frame, so a handler
that neither reads the body nor yields can run *before* the following `DATA`
frame has been parsed. At that point all that is known is that the `HEADERS`
frame allowed a body, and the answer is `nil, "pending"`. Calling
[ngx.req.read_body](https://github.com/openresty/lua-nginx-module#ngxreqread_body)
first, or calling from a phase that runs after the body was read, gives the
byte-accurate answer.

Two further notes:

* The answer always describes the downstream client request. Inside a subrequest
  (`ngx.location.capture`) it still reports the main request, not the body given
  to the subrequest.
* The answer always describes the body the client sent, never one set
  from Lua.
  [ngx.req.set_body_data](https://github.com/openresty/lua-nginx-module#ngxreqset_body_data)
  rewrites the request buffers and `content_length_n`, but not the
  received-byte counter or the HTTP/2 stream state this function relies on, so
  after a rewrite the answer can still describe the original body. Call it
  before any Lua request-body mutation; describing the effective body after a
  rewrite is outside this API's contract.


[Back to TOC](#table-of-contents)

License
=======

```
Copyright 2020-2025 Kong Inc.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

   http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
```

[Back to TOC](#table-of-contents)
