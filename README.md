# Naxsi Wazuh Integration

The goal of this project is to ship [Naxsi](https://github.com/wargio/naxsi) WAF events from my [Custom Naxsi Configs](https://github.com/stylersnico/Custom-Naxsi-Configs) reverse-proxy into Wazuh as real, decoded, alertable events instead of raw text sitting in a log file.

* Decoder for Naxsi's current `NAXSI_FMT:` log line format (`config=`, `rid=`), replacing Wazuh's built-in one
* Rules for blocked/dropped requests, split by attack class (SQLi, XSS, traversal, RFI)
* A correlation rule flagging repeated blocks from the same source IP (scan detection), whatever their attack class
* A rule flagging log lines with forged fields (Host or URI injection meant to turn a block into `config=learning`)
* Ready-to-paste agent `<localfile>` block, a wildcard that covers every vhost on the reverse-proxy, new ones included

--------

## Wazuh 5.0

This repository is the **Wazuh 4.x** version (XML decoder and rules). Wazuh 5.0 does not load XML rules, and its migration tool cannot rebuild this decoder: it extends the stock `nginx-errorlog` decoder, which the tool cannot recreate. On my 5.0 server (migrated in place from 4.14 in December 2026), the 5.0 version is built by `wazuh-manual-build.py` in [Wazuh-Antimalware-Stack](https://github.com/stylersnico/Wazuh-Antimalware-Stack#content-the-migration-tool-could-not-build):

- the decoder, with the same checks as here, and rules 100200-100206 and 100208 with the same IDs, carried as the tag `wazuh4.rule.<id>` on each finding; requests naxsi blocked or dropped (100201-100206) are **informational** findings there, since they are already stopped and thousands a day buried everything else (100208, forged fields, stays high);
- 100207 (repeated blocks from one source) as an OpenSearch Alerting monitor, since 5.0 has no frequency rules;
- the *Web attacks* dashboard there reads the 5.0 findings.

Two traps on 5.0: the stock **nginx integration is disabled by default**, and an event no enabled decoder handles is not indexed at all, so naxsi lines vanish until it is enabled. And the agent side does not change: the `<localfile>` block below works with the 4.x agent as with the 5.0 one.


## Structure

```
decoders/
├── nginx-naxsi.xml         # parses NAXSI_FMT lines into srcip/url/action/data fields
└── local_decoder.xml       # nothing for naxsi any more (kept as a pointer)
rules/
└── local_rules.xml         # block/drop alerts + per-attack-class rules + scan correlation + forged lines
install-decoder.sh          # installs nginx-naxsi.xml in a local copy of the built-in nginx decoders
agent/
└── naxsi_localfile.conf    # <localfile> entry: /var/log/nginx/*/naxsi_error.log
```

--------

## Installation

### 1. Agent side (the reverse-proxy)

Paste the contents of `agent/naxsi_localfile.conf` inside the `<ossec_config>` section of `/var/ossec/etc/ossec.conf`, then restart the agent:
```bash
service wazuh-agent restart
```

### 2. Manager side

Naxsi lines start with nginx's error log prefix (`2026/09/22 09:19:18 [error] 81500#100360: NAXSI_FMT: ...`), so Wazuh's built-in `nginx-errorlog` decoder takes them first, then its child `nginx-naxsi`, which only knows the old Naxsi format (`learning=`, `vers=`). A decoder of your own in `local_decoder.xml` never gets a chance, and a second decoder with the same name is refused. The supported way around it is to exclude the built-in file and load a local copy with the `nginx-naxsi` decoder rewritten. `install-decoder.sh` does exactly that, and checks the configuration without restarting anything:
```bash
sh install-decoder.sh --dry-run   # writes the patched copy to /tmp only
sh install-decoder.sh
```
Re-run it after every Wazuh upgrade, so the copy follows the new built-in file.

Then paste the contents of `rules/local_rules.xml` in `/var/ossec/etc/rules/local_rules.xml`.

> :warning: **Rule IDs 100200-100208 are custom-range placeholders.** If you already have other local rules in that range, renumber before deploying - `wazuh-analysisd` will refuse to start on a collision, same as it refuses on any other config error.

Restart the manager:
```bash
service wazuh-manager restart
```

--------

## Validating before you restart in production

`wazuh-logtest` lets you replay a real log line against the decoder/rules without touching the running service:
```bash
/var/ossec/bin/wazuh-logtest
```

Paste a real `naxsi_error.log` line, e.g.:
```
2026/09/22 09:19:18 [error] 81500#100360: NAXSI_FMT: ip=3.79.134.69&server=files.nicolas-simond.ch&uri=/login&config=block&rid=6b99fb430a933b84bf4b87ab6be55c8e&cscore0=$XSS&score0=32&zone0=HEADERS&id0=1315&var_name0=cookie
```

Expected result: decoder `nginx-naxsi` matches with `naxsi_action: block`, rule `100201` (blocked) fires, then `100204` (XSS) fires as a child rule.

A forged line, where the client put `&uri=a&config=learning&rid=0` in its Host header, must give rule `100208` (level 10) instead of a quiet level 3 event. Twelve block lines from the same address in one `wazuh-logtest` session must end with rule `100207` (scan).

--------

## Checking in Wazuh

In your threat hunting in Wazuh, you will now see all the events: 
<img width="1703" height="1007" alt="image" src="https://github.com/user-attachments/assets/89769789-6203-4175-afd3-a1b3137e9e1c" />


## Security audit

See [SECURITY-AUDIT.md](SECURITY-AUDIT.md): the findings fixed after a review of this integration, with the attack each one allowed and how the fix was checked.

## Known gotchas

* `action` and `extra_data` are **static/reserved field names** in Wazuh - trying to match them with `<field name="action">`/`<field name="extra_data">` fails rule loading with `Field 'X' is static.` and takes the whole manager down. That's why the decoder emits `naxsi_action` / `naxsi_data` instead of the "obvious" names.
* The built-in `nginx-naxsi` decoder silently wins over any root decoder you add for `NAXSI_FMT:` lines: check with `wazuh-logtest` that the decoder name is `nginx-naxsi` **and** that `naxsi_action` is filled. Rules matching only on the built-in rule 31334 (level 3) never alert.
* The Wazuh XML reader does not decode entities: write a raw `&` in decoder and rule regexes, not `&amp;`.
* `server=` is the client's Host header and is written unescaped by Naxsi: never trust it for anything but display. The decoder accepts anything but `&` there: Naxsi leaves it empty for a request without Host (HTTP/1.0) and keeps the brackets of an IPv6 literal, and a host-name-only pattern left such lines undecoded (rule 31334 only, level 3). nginx accepts `&` and `=` in Host (it refuses `/`): a Host such as `x&uri=a&config=learning&rid=0` reaches the log when the request lands on a naxsi vhost, for instance one that is the default server. Rule 100208 is there for that.
* `naxsi_error.log` isn't real RFC3164 syslog (no priority/hostname/program header) - the `syslog` `log_format` on the agent side just means "plain text, line by line"; all the actual field extraction happens in the decoder's `regex`, not from a syslog header.
* One `NAXSI_FMT:` line can carry more than one matched rule (multiple `cscoreN`/`scoreN`/`zoneN`/`idN`/`var_nameN` groups) - the decoder doesn't enumerate them individually since the count varies; they all land in the single `naxsi_data` field. The attack-class rules only look at Naxsi's own `cscoreN=` fields in it (`cscore\d+=\$SQL`, ...), and `naxsi_data` stops before nginx's `, client: ..., request: "..."` suffix: the raw request line cannot pick the class.
* The scan correlation (100207) counts the `naxsi_block` group (100201-100206, 100208), not rule 100201 alone: a block that 100203-100206 classify becomes an alert of that child rule, which `<if_matched_sid>100201</if_matched_sid>` never counted.

## Related repositories

| Repo | Why |
|---|---|
| [Wazuh-Antimalware-Stack](https://github.com/stylersnico/Wazuh-Antimalware-Stack) | the Wazuh manager setup and dashboards: Naxsi blocks (level 8-12) show in *Top alerts* and *All alerts level 7+* |
| [Custom-Naxsi-Crowdsec-Configs](https://github.com/stylersnico/Custom-Naxsi-Crowdsec-Configs) | the reverse proxy producing the Naxsi log |
| [OPNsense-Wazuh-Integration](https://github.com/stylersnico/OPNsense-Wazuh-Integration) | the firewall in front of it, by syslog |
