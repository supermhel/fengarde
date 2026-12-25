- The log type of an unlabelled syslog line now comes from the program that wrote it: the tags of sshd, Cisco ASA and
  dnsmasq are read at the start of the line or right after the syslog header (RFC 3164, RFC 5424, the forms of
  journalctl and logread, a relay's header, a log forwarder's tag, a container name, a host name without a timestamp).
  Lines of other programs stay `generic_syslog`; SCALANCE and RUGGEDCOM messages follow the same rule. A declared
  source type is still tried first. Tested with synthetic lines (`parsers/test_log_type_from_header.py`), not with
  live senders.
- `linux_ssh` keeps a failed logon whatever the account name is, takes account and address from the fixed part of the
  message for certificate logons too, and reads `message repeated N times` as one logon.
- `dns_query` reads the client address from the end of the line.
- `siemens_netsyslog` keeps a failed logon whatever the account name is, blanks included.
