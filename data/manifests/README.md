# Real-data manifest

`manifest.json` is the integrity and provenance index for the downloaded
captures. Hashes are SHA-256 values of the exact local bytes. The two
decompressed PCAPNG files are listed separately from their `.gz` source
artifacts so both the download and the imported derivative are auditable.

The official CIC-IDS2017 portal was checked but returned its registration form
instead of a dataset file. No personal information was submitted and no CIC
PCAP or labelled CSV is claimed as downloaded. The access result and the
official landing-page metadata are recorded in `cic-ids-2017-access.json`.
