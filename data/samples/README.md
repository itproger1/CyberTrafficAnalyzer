# Reproducible PCAP samples

This directory contains only real, offline packet captures. The complete
provenance, direct URLs, dates, sizes, SHA-256 hashes, formats and limitations
are in [`../manifests/manifest.json`](../manifests/manifest.json).

```
data/samples/
├── benign/       # existing HTTP sample and Zeek quickstart sample
├── protocols/    # DNS, DHCP, TCP, UDP, ICMP, TLS and PCAPNG samples
└── security/     # reserved for obtained labelled security captures
```

The legacy `data/samples/wireshark-http.cap` is retained byte-for-byte for
backwards compatibility; the canonical manifest path is
`data/samples/benign/wireshark-http.cap`.

The official CIC-IDS2017 portal was checked but returned a registration form.
No personal information was submitted, no CIC PCAP/CSV was downloaded, and no
threat result is inferred from a different dataset. See
[`../manifests/cic-ids-2017-access.json`](../manifests/cic-ids-2017-access.json).

Run the reproducible offline validation with:

```powershell
$env:PYTHONPATH = 'D:\Suvaido\CyberTrafficAnalizer\src'
python scripts\validate_real_dataset.py
```

The validator writes JSON and CSV summaries to `data/validation/` and uses a
temporary SQLite database instead of the production database.
