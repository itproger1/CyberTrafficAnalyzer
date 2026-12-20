# Security and privacy

CyberTraffic Analyzer is designed to run locally. It does not require a server,
cloud account or application API token. PCAP files and the SQLite database are
read and written on the local machine.

## Release hygiene

- Local SQLite files, lock files, logs, exports, caches and virtual environments
  are excluded by `.gitignore`.
- The Windows distribution does not bundle the repository database or local
  validation output.
- Npcap is an optional external dependency for live capture and is not silently
  installed by the application.

## Sensitive traffic

Packet captures can contain IP addresses, hostnames, payloads and other
potentially sensitive information. Import only captures that you are authorized
to process. Do not attach private captures, production databases or logs to
public issues or releases.

## Reporting a vulnerability

Do not disclose credentials, private packet captures or exploit details in a
public issue. Until a dedicated security contact is configured, open a minimal
issue containing only a non-sensitive summary and request a private follow-up.
