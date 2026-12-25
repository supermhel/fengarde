# Senders over TLS with a client certificate

> **Status of this recipe.** All four configs ran live on Linux containers on 2026-12-24 (rsyslog 8.2610.0, syslog-ng 4.13.1,
> Fluent Bit 5.2.2, Vector 0.64.0) with the certificates of step 1, against ws1's own listener code in one process, not
> against the booted hardened stack. Results: [real-syslog-senders-2026-12-24.md](../../reports/real-syslog-senders-2026-12-24.md).

ws1 has two TLS listeners. Both ask every sender for a certificate, and the certificate's CN becomes the sender id on the
event. They are off by default; [hardened-profile.md](../hardened-profile.md#sender-identity-by-client-certificate-adr-012-s2-m)
says how to switch them on and what the certificate authority may and may not do.

| Port | Protocol | Senders on this page | Parser |
|---|---|---|---|
| 6514/tcp | syslog over TLS (RFC 5425), octet-counting framing only | rsyslog, syslog-ng | by content: `linux_ssh`, `generic_syslog`, ... |
| 8555/tcp | HTTPS `POST /v1/ingest`, no `Authorization` header | Fluent Bit, Vector | `linux_ssh` for sshd lines |

## 1. Certificates

Run this in an empty directory, on a machine you trust with the two CA keys. Replace `ws1.example.internal`, `192.0.2.10`
and `web01` first.

```sh
# a CA for ws1's own certificate
openssl req -x509 -newkey rsa:3072 -noenc -days 3650 -subj "/CN=FENGARDE server CA" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" -keyout server-ca.key -out server-ca.pem
# ws1's certificate: list every name and address the senders connect to
printf 'subjectAltName=DNS:ws1.example.internal,IP:192.0.2.10\nextendedKeyUsage=serverAuth\n' > server.ext
openssl req -new -newkey rsa:3072 -noenc -subj "/CN=ws1.example.internal" -keyout server.key -out server.csr
openssl x509 -req -days 825 -in server.csr -CA server-ca.pem -CAkey server-ca.key -extfile server.ext -out server.pem

# a second CA that issues sender certificates and nothing else (hardened-profile.md)
openssl req -x509 -newkey rsa:3072 -noenc -days 3650 -subj "/CN=FENGARDE sender CA" \
  -addext "basicConstraints=critical,CA:TRUE,pathlen:0" -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -keyout client-ca.key -out client-ca.pem
# one certificate per sender: the CN is the sender id
printf 'extendedKeyUsage=clientAuth\n' > sender.ext
openssl req -new -newkey rsa:3072 -noenc -subj "/CN=web01" -keyout sender.key -out sender.csr
openssl x509 -req -days 825 -in sender.csr -CA client-ca.pem -CAkey client-ca.key -extfile sender.ext -out sender.pem
```

- To the ws1 host, into `FENGARDE_MTLS_DIR`: `server.pem`, `server.key`, `client-ca.pem`. ws1 runs as uid 10001 and must be
  able to read the key.
- To the sender, into `/etc/fengarde-tls/`: `server-ca.pem`, `sender.pem`, `sender.key`. The sender's user must be able to
  read the key (rsyslog on Debian and Ubuntu may run as `syslog`, Fluent Bit and Vector as their own user).
- The two CA keys stay where you made them. Run the last three commands again, with another CN, for every further sender.

## 2. The sender

```ini rsyslog-tls.conf
# /etc/rsyslog.d/fengarde.conf  (any Linux box) -- RFC 5424 over TLS with a client certificate. Run live on Linux containers 2026-12-24 (docs/reports/real-syslog-senders-2026-12-24.md).
# StreamDriver "ossl" needs rsyslog's OpenSSL driver (lmnsd_ossl); "gtls" is the GnuTLS one (lmnsd_gtls, package rsyslog-gnutls) and was not run.
# Without the driver rsyslog starts, logs "could not load module" and sends nothing.
# StreamDriverPermittedPeers is the name in ws1's certificate, not the address.
# 192.0.2.10 is a placeholder: see "Reaching ws1 from another host" in docs/guides/shipping/README.md.
*.* action(type="omfwd" Target="192.0.2.10" Port="6514" Protocol="tcp"
          TCP_Framing="octet-counted" Template="RSYSLOG_SyslogProtocol23Format"
          StreamDriver="ossl" StreamDriverMode="1"
          StreamDriverAuthMode="x509/name" StreamDriverPermittedPeers="ws1.example.internal"
          StreamDriver.CAFile="/etc/fengarde-tls/server-ca.pem"
          StreamDriver.CertFile="/etc/fengarde-tls/sender.pem"
          StreamDriver.KeyFile="/etc/fengarde-tls/sender.key")
```

```ini syslog-ng-tls.conf
# syslog-ng on any Linux box -- RFC 5424 over TLS with a client certificate. Run live on Linux containers 2026-12-24 (docs/reports/real-syslog-senders-2026-12-24.md).
# The syslog() driver counts octets, which the TLS listener needs; network() does not. The notes in syslog-ng-forward.conf on
# "source s_local" and time-reopen apply here too. ws1's certificate must carry the address or name used here (subjectAltName).
# 192.0.2.10 is a placeholder: see "Reaching ws1 from another host" in docs/guides/shipping/README.md.
source s_local { system(); internal(); };
destination d_fengarde {
  syslog("192.0.2.10" port(6514) transport("tls") time-reopen(5)
    tls(
      ca-file("/etc/fengarde-tls/server-ca.pem")
      cert-file("/etc/fengarde-tls/sender.pem")
      key-file("/etc/fengarde-tls/sender.key")
      peer-verify(required-trusted)));
};
log { source(s_local); destination(d_fengarde); };
```

```ini fluent-bit-journald-tls.conf
# Fluent Bit (Linux) systemd/journald -> FENGARDE HTTPS ingest with a client certificate, no token. Run live on Linux containers 2026-12-24 (docs/reports/real-syslog-senders-2026-12-24.md).
# The input is that of fluent-bit-journald.conf; its notes, the one on ws1's request limits included, apply. ws1's certificate must carry the address or name used as Host (subjectAltName).
[SERVICE]
    storage.path  /var/lib/fluent-bit/storage/
    Flush        1

[INPUT]
    Name               systemd
    Tag                host.auth
    Systemd_Filter     SYSLOG_IDENTIFIER=sshd
    Systemd_Filter     SYSLOG_IDENTIFIER=sshd-session
    Systemd_Filter     SYSLOG_IDENTIFIER=sshd-auth
    Read_From_Tail     Off
    DB                 /var/lib/fluent-bit/journald.db
    Strip_Underscores  Off
    Max_Entries        500
    storage.type  filesystem

[OUTPUT]
    Name             http
    Match            host.*
    Host             192.0.2.10
    Port             8555
    URI              /v1/ingest?source_type=generic_syslog&format=ndjson
    Format           json_lines
    Json_Date_Key    false
    tls              On
    tls.verify       On
    tls.ca_file      /etc/fengarde-tls/server-ca.pem
    tls.crt_file     /etc/fengarde-tls/sender.pem
    tls.key_file     /etc/fengarde-tls/sender.key
    Header           X-Fengarde-Shipper fluentbit-journald
    Header           X-Fengarde-Source web01
    Retry_Limit      no_limits
```

```toml vector-journald-tls.toml
# Vector (Linux) journald -> FENGARDE HTTPS ingest with a client certificate, no token. Run live on Linux containers 2026-12-24 (docs/reports/real-syslog-senders-2026-12-24.md).
# The input is that of vector-journald.toml; its notes apply. ws1's certificate must carry the address or name used in uri (subjectAltName).
[sources.journal]
type = "journald"

[sources.journal.include_matches]
SYSLOG_IDENTIFIER = ["sshd", "sshd-session", "sshd-auth"]

[transforms.to_line]
type = "remap"
inputs = ["journal"]
source = '''
msg = replace(string!(.message), "\n", "#012")
line = join!(["<38>", format_timestamp!(.timestamp, format: "%b %e %H:%M:%S"), " ", string!(.host), " sshd[", string!(._PID), "]: ", msg], separator: "")
. = {"message": line}
'''

[sinks.fengarde]
type = "http"
inputs = ["to_line"]
uri = "https://192.0.2.10:8555/v1/ingest?source_type=generic_syslog&format=ndjson"
method = "post"
encoding.codec = "json"
framing.method = "newline_delimited"
tls.ca_file = "/etc/fengarde-tls/server-ca.pem"
tls.crt_file = "/etc/fengarde-tls/sender.pem"
tls.key_file = "/etc/fengarde-tls/sender.key"
request.headers = { "X-Fengarde-Source" = "web01" }
# at most 1000 records in one request and one request per second: ws1 takes 2000 records per second, answers 429 to a
# request that goes over that, and Vector then sends the whole request again
batch.max_events = 1000
request.rate_limit_num = 1
request.rate_limit_duration_secs = 1
```

The two journald configs carry sshd lines only, like the recipes in [linux-auth.md](linux-auth.md). For Fluent Bit raise ws1's
request limits first; they hold for port 8555 too ([Request limits](../ingest-http.md#request-limits)).

## What was seen

- All four delivered both sshd versions' failed logons, the brute-force alert came, and time and host name were right.
- Each sender refuses a ws1 certificate it cannot check: with a `server-ca.pem` that had not issued it, none of the four sent
  anything. rsyslog and Fluent Bit write `certificate verify failed` to their log, Vector `client error (Connect)`.
- rsyslog with the settings this guide's predecessor named (`StreamDriver="gtls"` in an image without that driver) started,
  wrote `could not load module 'lmnsd_gtls'` to its own log and sent nothing. syslog-ng with `transport("tls")` and no
  `tls()` block did not start (`tls() options missing`).
- syslog-ng's `syslog()` driver sends a message of several lines as one frame. The generic parser turns the line breaks into
  spaces.
- **rsyslog cut the 10,003-character message at 8 KB.** Put `global(maxMessageSize="64k")` at the top of `/etc/rsyslog.conf`, before the
  first `module(...)`. The other three sent it whole.
- **A burst needs a spool or raised limits.** Of 5,000 lines at once ws1 took 3,508 and 3,888 from rsyslog and 3,906 and
  3,039 from syslog-ng in two runs and refused the rest; with `SYSLOG_SPOOL_PATH` set all arrived. For Fluent Bit see the request
  limits above.
- ws1 closes a connection after 30 quiet seconds. rsyslog and the two HTTP senders reconnect at once; syslog-ng waits
  `time-reopen` seconds (60 by default, 5 here), so its first message after a quiet time can come some seconds late. No message
  was lost.

## Not covered

- rsyslog's GnuTLS driver (`gtls`): not run, the vendor's container image has only the OpenSSL one.
- The listeners behind the hardened compose stack, and a certificate revocation list with a real sender.
