# DNS

dae intercepts all UDP and TCP traffic to port 53 that it routes or that leaves the host, and sniffs DNS. Only a rule that resolves to `must_direct` keeps port 53 traffic away from dae; `direct` alone still hands it to the DNS module. A query from a LAN client to a socket on the dae host itself, such as a local dnsmasq on port 53, is routed like any other and reaches the DNS module, UDP and TCP alike. What delivers such a query to that socket instead — with dae never seeing the answer — is a `must_direct` rule, for example `l4proto(udp) && dport(53) && dip(<address of the dae host>) -> must_direct`. Only queries over the loopback interface never pass a dae hook. This page gives examples and templates for DNS configuration.

# Schema

DoH3

```
h3://<host>:<port>/<path>
http3://<host>:<port>/<path>

default port: 443
default path: /dns-query
```

DoH

```
https://<host>:<port>/<path>

default port: 443
default path: /dns-query
```

DoT

```
tls://<host>:<port>

default port: 853
```

DoQ

```
quic://<host>:<port>

default port: 853
```

UDP
  
```
udp://<host>:<port>

default port: 53
```

TCP

```
tcp://<host>:<port>

default port: 53
```

TCP and UDP

```
tcp+udp://<host>:<port>

default port: 53
```

A truncated answer (`TC=1`, RFC 1035 §4.2.1) is retried over TCP, as RFC 7766
§5 requires: an `udp://` upstream retries that query over TCP, while a
`tcp+udp://` upstream always did. The built-in `asis` destination is not
retried — the answer the destination sent is passed to the client as it
arrived, so the client decides whether to retry, exactly as it would without
dae in the path. Every other scheme keeps its declared transport. A truncated
reply is used as the retry signal without requiring it to echo the question;
dae still rejects a truncated reply whose question names a different domain,
and the final TCP answer is validated independently.

## Upstream failure handling

After three consecutive exchange failures on a DNS path, dae skips that path for five seconds. Once the cooldown ends, one admitted query probes the path; a failed probe doubles the cooldown, up to 60 seconds. A valid DNS reply, including a negative answer, clears the failure count. Only an exchange admitted after the path's latest trip can clear or extend that state: a late reply to an older in-flight query is ignored. A query canceled by the caller, or cut short by a local short-budget timeout rather than a full exchange timeout, is not evidence about the path: it neither counts as a failure nor clears the failure count. Health state is bounded; when it is full of in-flight exchanges, a query is forwarded untracked instead of being rejected. TCP and UDP, IPv4 and IPv6, and different outbounds have separate failure state. A healthy TCP path can still serve a `tcp+udp://` upstream while its UDP path is cooling down. Reloading the DNS runtime starts with fresh failure state.

With optimistic caching enabled, an expired entry can remain eligible for up to 30 minutes after expiry while the path that supplied the answer is degraded. This only extends a shorter, finite stale window. Cached replies retain the configured stale reply TTL and remain subject to the cache size limit.

## Examples

```shell
dns {
    # For example, if ipversion_prefer is 4 and the domain name has both type A and type AAAA records, the dae will only
    # respond to type A queries and response empty answer to type AAAA queries.
    ipversion_prefer: 4

    # Give a fixed ttl for domains. Zero means that dae will request to upstream every time and not cache DNS results
    # for these domains.
    fixed_domain_ttl {
        ddns.example.org: 10
        test.example.org: 3600
    }

    # Bind to local address to listen for DNS queries
    #bind: '127.0.0.1:5353'

    upstream {
        # Scheme list: tcp, udp, tcp+udp, https, tls, http3, h3, quic, details see above Schema.
        # If host is a domain and has both IPv4 and IPv6 record, dae will automatically choose
        # IPv4 or IPv6 to use according to group policy (such as min latency policy).
        # Please make sure DNS traffic will go through and be forwarded by dae, which is REQUIRED for domain routing.
        # If dial_mode is "ip", the upstream DNS answer SHOULD NOT be polluted, so domestic public DNS is not recommended.

        alidns: 'udp://dns.alidns.com:53'
        googledns: 'tcp+udp://dns.google:53'

        # alih3: 'h3://dns.alidns.com:443'
        # alih3_path: 'h3://dns.alidns.com:443/dns-query'
        # alihttp3: 'http3://dns.alidns.com:443'
        # alihttp3_path: 'http3://dns.alidns.com:443/dns-query'
        # ali_quic: 'quic://dns.alidns.com:853'

        # h3_custom_path: 'h3://dns.example.com:443/custom-path'
        # http3_custom_path: 'http3://dns.example.com:443/custom-path'

        # ali_doh: 'https://dns.alidns.com:443'
        # ali_dot: 'tls://dns.alidns.com:853'

        # doh_custom_path: 'https://dns.example.com:443/custom-path'
    }
    # The routing format of 'request' and 'response' is similar with section 'routing'.
    # See https://github.com/daeuniverse/dae/blob/main/docs/en/configuration/routing.md
    routing {
        # According to the request of dns query, decide to use which DNS upstream.
        # Match rules from top to bottom.
        request {
            # Built-in outbounds in 'request': asis, reject.
            # asis queries the server the request was addressed to, as the request arrived.
            # Do not point other LAN devices at dae:53 (loop risk).
            # You can also use user-defined upstreams.

            # Available functions for ordinary DNS requests: qname, qtype.
            # Additional internal dae selectors in the same block: sub, node, subnode.
            # - sub(): subscription fetch requests
            # - node(): node host resolution requests
            # - subnode(): node host resolution requests for subscription-derived nodes
            #   and it is checked before node()
            # Internal selectors:
            # - only affect dae's own DNS lookups
            # - must target names defined in dns.upstream
            # - do not use fallback
            # - cannot be mixed with qname/qtype in the same rule

            # DNS request name (omit suffix dot '.').
            qname(geosite:category-ads-all) -> reject
            qname(geosite:google@cn) -> alidns # Also see: https://github.com/v2fly/domain-list-community#attributes
            qname(suffix: abc.com, keyword: google) -> googledns
            qname(full: ok.com, regex: '^yes') -> googledns
            # DNS request type
            qtype(a, aaaa) -> alidns
            qtype(cname) -> googledns
            # disable ECH to avoid affecting traffic split
            qtype(https) -> reject

            # Route dae's own subscription fetch DNS to googledns.
            # sub(my_sub) -> googledns
            # Route all nodes with "hk" in their name to googledns.
            # node(name_keyword: hk) -> googledns
            # Use alidns for nodes from subscription "my_sub" before node() rules are checked.
            # subnode(subtag: my_sub) -> alidns

            # If no match, fallback to this upstream.
            fallback: asis
        }
        # According to the response of dns query, decide to accept or re-lookup using another DNS upstream.
        # Match rules from top to bottom.
        response {
            # Built-in outbounds in 'response': accept, reject.
            # You can use user-defined upstreams.

            # Available functions: qname, qtype, upstream, ip.
            # Accept the response if the request is sent to upstream 'googledns'. This is useful to avoid loop.
            upstream(googledns) -> accept
            # If DNS request name is not in CN and response answers include private IP, which is most likely polluted
            # in China mainland. Therefore, resend DNS request to 'googledns' to get correct result.
            ip(geoip:private) && !qname(geosite:cn) -> googledns
            fallback: accept
        }
    }

}
```

## Bootstrap resolver (`global`)

`global.bootstrap_resolver` covers the lookups that must succeed before dae's
own DNS routing can serve them: resolving DNS upstream hostnames,
`dial_mode: real-domain` probes, and node addresses that no `node`/`sub` rule
routes (see below). Left unset, dae falls back to `119.29.29.29:53`
and then `223.5.5.5:53`; setting the option replaces those defaults entirely and
is used alone. A host outside mainland China usually wants a closer resolver:

```shell
global {
  bootstrap_resolver: '9.9.9.9:53'
}
```

A node address that no `node`/`sub` rule in `dns.routing` selects an upstream
for is resolved through the system resolver and through the bootstrap resolvers
at the same time, and the first answer wins. The system view is the first
non-loopback server in `/etc/resolv.conf`, or `global.fallback_resolver` when
that file is missing, unreadable, or supplies no non-loopback server; its query
leaves directly, without dae DNS routing. Racing the two keeps one blocked
resolver from stopping every node: an unusable system resolver still reaches the
bootstrap resolvers, and blocked bootstrap resolvers still resolve through the
system view. Each leg of the race stops after 10 seconds, so a resolver that
silently drops queries cannot hold node dialing open; an answer that arrives
sooner still wins immediately. Because the first answer wins, a host
resolver that filters or rewrites the node's name decides the address; when the
two views must not be interchangeable, route that node's hostname in
`dns.routing.node` to a specific upstream and dae uses it instead.

Two consequences deserve spelling out. A node's hostname now also reaches the
system resolver even when `global.bootstrap_resolver` is explicitly pinned, so
an operator who must keep proxy hostnames off the host resolver has to route
them in `dns.routing.node`. And subscription hosts fetched at startup that no
`dns.routing.sub` rule routes are still resolved through the bootstrap resolvers
only: a matching `sub` rule still selects its upstream on the startup router,
and no runtime generation exists yet at that point, so the race described above
starts with the first generation.

## Templates

```shell
# Use alidns for China mainland domains and googledns for others.
dns {
  upstream {
    googledns: 'tcp+udp://dns.google:53'
    alidns: 'udp://dns.alidns.com:53'
  }
  routing {
    # According to the request of dns query, decide to use which DNS upstream.
    # Match rules from top to bottom.
    request {
      # Lookup China mainland domains using alidns, otherwise googledns.
      qname(geosite:cn) -> alidns
      # fallback is also called default.
      fallback: googledns
    }
  }
}
```

```shell
# Use alidns for all DNS queries and fallback to googledns if pollution result detected.
dns {
  upstream {
    googledns: 'tcp+udp://dns.google:53'
    alidns: 'udp://dns.alidns.com:53'
  }
  routing {
    # According to the request of dns query, decide to use which DNS upstream.
    # Match rules from top to bottom.
    request {
      # fallback is also called default.
      fallback: alidns
    }
    # According to the response of dns query, decide to accept or re-lookup using another DNS upstream.
    # Match rules from top to bottom.
    response {
      # Trusted upstream. Always accept its result.
      upstream(googledns) -> accept
      # Possibly polluted, re-lookup using googledns.
      ip(geoip:private) && !qname(geosite:cn) -> googledns
      # fallback is also called default.
      fallback: accept
    }
  }
}
```
