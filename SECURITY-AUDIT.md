# Security audit

Audit of this integration: the decoder (`decoders/`), the rules (`rules/local_rules.xml`), the agent configuration (`agent/naxsi_localfile.conf`), `install-decoder.sh` and the README. The log format was checked against the source code of naxsi 1.6 and nginx. Every fix was checked on the production Wazuh manager with `wazuh-logtest`, before and after the change, and against the production reverse proxy with harmless requests.

This report lists the findings that are fixed. Each fix is in this repository and runs on the production manager and reverse proxy.

## How this audit was done

- **AI**: Claude Opus 5.5 (`claude-opus-5-5`, by Anthropic), working in Claude Code as a single agent. The repository owner set the scope and the rules, and decided what to fix and what to leave open.
- **Effort level** (the Claude Code reasoning effort setting), by pass:

| Pass | When | Effort |
|---|---|---|
| First pass: full static review of the repository | before 30 November 2026 | medium |
| Checks on the running systems, first fixes | 30 November to 3 December (midday) | medium |
| Second, deeper pass; fixes, live checks and this report | 3 December 2026 | max |

- **Method**:
  1. Read the whole repository before drawing any conclusion, one repository at a time.
  2. Keep only findings that are verified, or plausible with a precise scenario. No generic best practice without a shown impact.
  3. For each finding: file and line, severity (critical, high, medium, low), a concrete attack (payload or request where it applies) and the smallest fix.
  4. Where a finding depends on parsing or runtime behaviour, check it against the upstream source code, then reproduce it in a sandbox.
  5. On production systems, use only harmless requests and test files. No exploit was run against them.
  6. Apply the smallest fix and check it before and after. Only fixed findings are published here.

## Summary

| ID | Severity | Finding | Fix |
|---|---|---|---|
| [H1](#h1--no-naxsi-rule-ever-fired-wazuhs-built-in-decoder-took-every-line) | High | No naxsi rule ever fired: Wazuh's built-in decoder took every line | `323cf05` |
| [M1](#m1--fields-forged-in-the-host-header-turned-a-block-into-a-level-3-event) | Medium | Fields forged in the Host header turned a block into a level 3 event | `323cf05` |
| [M2](#m2--the-scan-correlation-never-counted-a-classified-block) | Medium | The scan correlation never counted a classified block | `65e0cf5` |
| [M3](#m3--an-empty-or-ipv6-server-left-the-line-undecoded) | Medium | An empty or IPv6 `server=` left the line undecoded | `fda3390` |
| [L1](#l1--the-client-could-pick-the-attack-class) | Low | The client could pick the attack class | `fda3390`, `65e0cf5` |
| [L2](#l2--fixed-list-of-log-files-a-new-vhost-was-not-watched) | Low | Fixed list of log files: a new vhost was not watched | `df63a02` |

---

## H1 – No naxsi rule ever fired: Wazuh's built-in decoder took every line

- **Where**: `decoders/local_decoder.xml` at the time
- **Severity**: high

naxsi lines start with nginx's error log prefix (`2026/09/22 09:19:18 [error] 81500#100360: NAXSI_FMT: ...`). Wazuh's built-in decoder `nginx-errorlog` takes them first, then its child `nginx-naxsi`, which only knows the old naxsi format (`learning=`, `vers=`). The root decoder this repository added in `local_decoder.xml` never got a chance: `naxsi_action` stayed empty, and the rules 100200-100207 never fired. Every naxsi block reached Wazuh as the built-in rule 31334, level 3, with no alert.

**Fix**: `install-decoder.sh` builds a local copy of the built-in `0170-nginx_decoders.xml`, with `nginx-naxsi` rewritten for the current format, and excludes the built-in file in `ossec.conf` (`<decoder_exclude>`).

**Check on the production manager**: a block line is decoded with `naxsi_action: 'block'` and ends on its attack class rule (100204 for an XSS block), and blocks from the production proxy arrive as such alerts.

---

## M1 – Fields forged in the Host header turned a block into a level 3 event

- **Where**: the decoder (now `decoders/nginx-naxsi.xml`)
- **Severity**: medium

naxsi writes the client's Host header in `server=`, as is. nginx accepts `&` and `=` in a Host header (it refuses `/`). The decoder split the line into `\S+` fields, each ending at the first `&` that follows. With `Host: x&uri=a&config=learning&rid=0`, the line

```
NAXSI_FMT: ip=203.0.113.7&server=x&uri=a&config=learning&rid=0&uri=/&config=block&rid=9f…&cscore0=$XSS&score0=16&zone0=ARGS&id0=1302&var_name0=q
```

was read as `config=learning`: no block alert (100201, level 8), no attack class alert (100203-100206, level 10), no scan correlation (100207, level 12). Only a level 3 event was left.

**Attack**: a scanner sends every probe with that Host header. When the request lands on a naxsi vhost (the default server of its `listen`, on a single-site proxy for instance), naxsi still blocks it, but Wazuh records nothing above level 3.

**Fix**: rule 100208 (level 10) reports any naxsi line that carries a second `&config=` or `&uri=`. naxsi escapes the URI, so only the Host header can bring them.

**Check on the production manager**: the forged line above fires 100208.

---

## M2 – The scan correlation never counted a classified block

- **Where**: rule 100207 in `rules/local_rules.xml`
- **Severity**: medium

Rule 100207 (level 12) flags a scan: 8 blocks from one address within 2 minutes. It counted `<if_matched_sid>100201</if_matched_sid>`. But a block that 100203-100206 classify (SQL injection, XSS, traversal, RFI) becomes an alert of that child rule, not of 100201. Drops (100202) and forged lines (100208) were left out as well. Scanners mostly trip classified rules, so the correlation hardly ever saw them.

On the production manager, over 30 days: 325 block alerts, 316 of them classified, and 0 alerts 100207. Counting every block, 100207 would have fired 7 times, for 3 addresses.

**Attack**: none needed. A scanner sends 50 SQL injection probes in a minute: Wazuh records 50 level 10 alerts, and never the level 12 scan alert, which is the one a mail threshold above 10 still lets through.

**Fix**: the block, drop and forged-line rules (100201-100206, 100208) are in a `naxsi_block` group, and 100207 counts that group: `<if_matched_group>naxsi_block</if_matched_group>`.

**Check on the production manager**, 12 XSS block lines from one address in one `wazuh-logtest` session:

| Before | After |
|---|---|
| 12 × 100204 | 11 × 100204 and 1 × 100207 |

---

## M3 – An empty or IPv6 server= left the line undecoded

- **Where**: `decoders/nginx-naxsi.xml`
- **Severity**: medium, for a proxy whose naxsi vhost is the default server

The decoder required at least one host name character after `server=`. naxsi writes the Host header there, which is empty for an HTTP/1.0 request without Host, and keeps the brackets of an IPv6 literal (`[2001:db8::1]`). The regex then failed, no field was extracted, and none of the rules 100200-100208 fired: only the built-in rule 31334, level 3.

**Attack**: a scanner sends every probe in HTTP/1.0, without a Host header:

```sh
printf 'GET /?q=%%3Cscript%%3Ealert(1)%%3C/script%%3E HTTP/1.0\r\n\r\n' \
  | openssl s_client -quiet -servername site.example -connect site.example:443
```

When the naxsi vhost is the default server of its `listen`, nginx hands it the request, naxsi blocks it and logs `server=&uri=/…`, and Wazuh only records a level 3 event. On the production proxy, such a request lands on a default server that rejects it.

**Fix**: `server=([^&]*)`: anything but `&`.

**Check on the production manager**, block lines with `server=` and with `server=[2001:db8::1]`: before, rule 31334 only; after, decoded and classified (100204).

---

## L1 – The client could pick the attack class

- **Where**: `naxsi_data` in `decoders/nginx-naxsi.xml`; rules 100203-100206
- **Severity**: low

`naxsi_data` held everything after `rid=…&`, nginx's suffix included: `, client: …, request: "GET /…?… HTTP/1.1", host: "…"`. The class rules looked for `$SQL`, `$XSS`, `$TRAVERSAL` or `$RFI` anywhere in it. The request line is raw client data, and so is an argument name (`var_name0=`).

**Attack**: `&x=$SQL$RFI` added to the query string of an XSS probe made it an SQL injection alert, and so did an argument named `$SQL`. A scanner could flood one class to bury the probes of another, or skew the per-class counts.

**Fix**: `naxsi_data` stops before `, client: `, and the class rules only match naxsi's own fields: `cscore\d+=\$SQL`.

**Check on the production manager**: an XSS block with `$SQL$RFI` in its request line, and one with an argument named `$SQL`: 100203 (SQL injection) before, 100204 (XSS) after.

---

## L2 – Fixed list of log files: a new vhost was not watched

- **Where**: `agent/naxsi_localfile.conf`
- **Severity**: low

The agent configuration listed one `<localfile>` per vhost. A vhost added to the proxy later blocked requests without a single event reaching Wazuh, and without an error anywhere.

**Fix**: one `<localfile>` with a wildcard, `/var/log/nginx/*/naxsi_error.log`. The agent picks up new matching files on its own.

**Check on the production proxy**: after the change, the agent reads the 12 naxsi logs through the wildcard, and a blocked test request (`?audit=<script>alert(1)</script>`, answered 403) comes out as a classified alert on the manager.
