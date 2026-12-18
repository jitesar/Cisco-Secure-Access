# CSA Traffic — Cisco Secure Access Traffic Dashboard

[![Download latest release ZIP](https://img.shields.io/badge/Download-latest%20release%20ZIP-2ec4a6?style=for-the-badge&logo=github)](https://github.com/jitesar/Cisco-Secure-Access/releases/download/v0.22/csa-traffic-v0.22.zip)

**[Download ZIP (v0.22)](https://github.com/jitesar/Cisco-Secure-Access/releases/download/v0.22/csa-traffic-v0.22.zip)** · [Latest release and installation notes](https://github.com/jitesar/Cisco-Secure-Access/releases/latest)

Local application, version 0.22, for analyzing traffic volumes from Cisco Secure Access logs exported to Amazon S3. Filter by subnet, IP range, address list or identity, select a time period within the last 30 days, and view upload/download totals and an hourly chart.

![Web Proxy dashboard with source IP filters, saved filters and sync coverage](docs/screenshots/dashboard-filters.png)

![Traffic totals, hourly volume and the top source IP addresses](docs/screenshots/traffic-overview.png)

## System requirements

| Component | Requirement |
| --- | --- |
| Operating system | macOS, Windows or Linux. |
| Python | Python 3.10 or later with the standard `sqlite3` module. The launcher uses `python3` on macOS and `python` on Windows. The application uses the Python standard library and runs directly from the extracted ZIP. |
| S3 synchronization | curl 7.75 or later with `--aws-sigv4` support, network access to Amazon S3, and credentials that can list the configured prefix and read its log files. |
| Browser | A current web browser to open the local dashboard. Encrypted configuration backups require Web Crypto support. The ZIP includes the dashboard’s JavaScript. |
| Storage | A writable directory for the local SQLite database. Space needs depend on log volume and retention settings. You can select a directory on an external drive in the application settings. |

## Quick start

1. Download the **[v0.22 application ZIP](https://github.com/jitesar/Cisco-Secure-Access/releases/download/v0.22/csa-traffic-v0.22.zip)**, extract it, and open the folder containing `app.py`. Alternatively, clone the repository:

   ```sh
   git clone https://github.com/jitesar/Cisco-Secure-Access.git
   cd Cisco-Secure-Access
   ```

2. Start the application:

   | Platform | Start command |
   | --- | --- |
   | macOS | Open `Start.command`, or run `python3 app.py --open-browser` |
   | Windows | Open `start.cmd`, or run `python app.py --open-browser` |
   | Linux | Run `python3 app.py --open-browser` |

3. Open [http://127.0.0.1:8765](http://127.0.0.1:8765) if the browser does not open automatically. Use the **Čeština / English** selector in the header to choose your language.
4. On first launch, **S3 settings** opens automatically. Enter your S3 Data Path (`s3://bucket/customer-prefix/`), AWS region, Access Key ID and Secret Access Key. Use the credentials for your log storage.
5. Optionally select **Test connection**, then **Save and connect**. Saving verifies access, stores the configuration locally and starts importing logs.
6. Select a log source, traffic type, subnet or identity, and time interval to display the report.

No terminal configuration is required. S3 settings remains available from the header. The server listens on `127.0.0.1` only and is intended for local use.

The connection test checks permission to list the configured S3 prefix. Reading individual log files is verified during import. A failed connection test leaves the working configuration unchanged. Settings cannot be changed during an import.

If you keep the same S3 path and region, leave both key fields blank to reuse the saved credentials. Changing the path or region requires both keys to be entered again. Regular settings responses do not return saved key values to the browser; explicitly requested backups do, so the browser can encrypt them.

## Reports and filters

- Choose **Cloud Firewall** or **Web proxy** as the source.
- Under **Filter by**, select **All sources**, enter an IP filter, choose an identity, or choose **Named IP ranges** and check one or more subjects. Named ranges come from **S3 settings → Synchronization and local data**. Select **Show traffic** to apply the selected subjects’ addresses to Cloud Firewall or Web proxy.
- View received and sent bytes, average throughput over the entire interval, an hourly chart, the 20 most active IP addresses, and CSV, XLS and PDF report exports.
- Select Internet, Private Access or unclassified firewall traffic, based on the `Private Flow` field. When Private Flow is empty, an optional Rule ID mapping can supply the traffic type. Otherwise the record stays unclassified. Web proxy provides a separate Internet traffic view.
- Use a preset or a custom From–To interval within the last 30 days, ending no later than the current time. The GUI accepts minute-level boundaries.

Check **Branch office** and **Engineering lab**, then select **Show traffic** to see traffic from either subject.

![Named IP ranges filter with Branch office and Engineering lab checked and the other subjects unchecked](docs/screenshots/named-ip-ranges.png)

### IP filter examples

| Input | Matches |
| --- | --- |
| `10.20.0.0/16` | An IPv4 subnet in CIDR notation |
| `10.20.1.5` | One address |
| `10.20.1.10-10.20.1.50` | An inclusive address range |
| `10-11.30-33.1-2.3-50` | All IPv4 combinations of the four octet ranges (768 addresses) |
| `10.30.1.3-50` | Last-octet range with the other octets fixed |
| `10.20.1.5, 10.30.0.0/16` | A combination of addresses and subnets |
| `2001:db8::/64` | An IPv6 subnet |

Separate entries with commas, semicolons, spaces or newlines. Full address range endpoints must use the same IP version. Ranges are compared without expanding them into individual addresses, and overlapping entries do not double-count traffic.

IPv4 octet ranges use either a single value or an inclusive `low-high` range in each of the four positions. Each bound must be between 0 and 255, with the lower bound first. For example, `10-11.30-33.1-2.3-50` includes `10.30.1.3` and `11.33.2.50`, but excludes `10.34.1.3` and `10.30.1.51`. It is a combination of independent octet ranges, not one continuous interval between two addresses. You can mix it with IPs, CIDRs and full IPv4/IPv6 ranges in the same filter. Octet-range syntax is IPv4-only; IPv6 continues to use full addresses, CIDRs or full address ranges.

Subnet filters match source IP addresses recorded in the logs. NAT may hide the original subnet. Text identity labels are preserved as a whole; JSON identity arrays are split into individual entries. The application does not currently retrieve AD/Entra group membership.

### Explore individual transfers

The **Top source IP addresses** table shows the top 20 addresses by default. Select 50, 100, 250 or 500 to show more. You can sort the displayed addresses by source IP, share, received bytes, sent bytes or total bytes. Select a header again to reverse direction; IP addresses use numeric ordering.

Select a row or source IP in **Top source IP addresses** to open its individual log records. The detail panel uses the report's source, time interval and filters. It shows 50 records per page.

If the report stays open long enough for the start of the interval to fall outside the **rolling 30-day window**, the panel shows the adjusted start time and recalculates totals for the remaining interval. The original end time stays fixed. If the entire interval has expired, select a more recent period.

An amber notice shows the cutoff of the **last complete S3 sync** when the selected period extends beyond it. Newer transfers may be missing. The panel also flags a sync in progress or a missing initial sync. You can still browse cached records.

Select a column header to sort all matching records before pagination. Select it again to reverse the direction. An arrow marks the active sort. IP addresses and destination ports sort numerically, with missing values last in both directions.

**Display destination** switches between **Server Name** and **IP / hostname**. Web proxy lists open in Server Name mode, showing the actual destination server (for example `grafana.com`), then FQDNs or the destination IP if unavailable. The proxy Hostname and full URL are excluded in this mode; the original URL remains available in the expanded record details. Sorting the destination header follows the selected display mode across all pages.

Select a record's timestamp or row to expand it. The panel shows identities, exact counters and the available original fields, including destination IP/port, protocol or HTTP method, action, rule IDs and session timestamps. Proxy records can also include hostname, URL and HTTP status. Missing fields are explicitly marked; each row is a log record rather than an individual packet.

![Individual Web Proxy transfers with the HTTP method filter open](docs/screenshots/transfer-details.png)

![Transfer drill-down showing destination selection, sortable web proxy records and expanded log details](docs/screenshots/expanded-transfer.png)

Older caches remain readable. Expanding an older record downloads only its source file from your configured S3 storage to backfill the available details. The application checks that the file still matches the cached records before attaching details. Normal synchronization skips unchanged files even if their details have not been cached yet. New or changed files include their details on import. S3 data is never changed.

Sorting uses the fields currently available in the local cache and does not download missing details just to sort. If loading details changes a destination/protocol/action sort, select **Refresh order** in the panel before moving to another page.

If the cache changes during browsing, refresh the main report before reopening the transfers. This prevents combining pages from different cache versions. Source-file paths and customer S3 prefixes are not included in detail responses. Fields longer than 16,384 characters are explicitly marked as truncated. Detailed fields, including URLs and identities, are stored in the local cache and should be treated as private report data.

### Measurement details

Firewall and proxy totals are **kept separate** because they measure different layers and may represent the same traffic.

| Log source | Counters |
| --- | --- |
| Cloud Firewall | `Bytes Sent` and `Bytes Received` |
| Web proxy | `Request Size` and `Response Size` |

`Response Body Size` is not added again. Missing counters are reported rather than treated as verified zero traffic. Units are decimal: 1 GB = 10^9 bytes.

Each record is assigned to the half-open interval `[from, to)` and an hourly bucket using its log timestamp. Bytes from a long-running session are not distributed across the duration of that session, so the chart does not necessarily represent instantaneous link utilization.

Choose the display time zone in **S3 settings → Date and time display**. It applies to interval inputs, history, charts, synchronization times, transfer details and all report exports. Changing zones preserves the selected absolute interval; internal filters remain UTC. Czech uses day–month–year dates and a 24-hour clock in every zone. In English, date order and 12/24-hour conventions follow the territory associated with the IANA zone (for example Czech formatting for Prague and US formatting for New York). UTC and unmapped zones use international British 24-hour formatting. Chart labels follow the interface language (Czech or British English) and use the selected time zone and a 24-hour clock. UTC offsets distinguish repeated hours in displayed records. Nonexistent or ambiguous interval boundaries during daylight-saving transitions are rejected; choose a boundary outside that hour. The choice persists in this browser and is included in encrypted configuration backups.

## Reporting

**PoC Report** exports one PDF per named subject and a shared Excel (.xls) workbook in a single ZIP. Define subjects under **S3 settings → Synchronization and local data**, entering one line per subject, for example `Lab = 192.0.2.0/25, 198.51.100.10`. These source addresses also participate in extended retention.

Choose a preset ending at the last synchronization or enter a custom interval. The dialog shows whether detailed history covers all sources or only watched subjects. When a backfill is needed, it explains the retention and disk impact before you start synchronization. The workbook shows both measurements per subject and source IP. Its deciding volume is the larger of the firewall and proxy totals for each subject.

In v0.22, select the subjects to include in the ZIP. Enable **Include ACL rule hit counts** to add per-rule statistics to each subject PDF. The dialog below shows three of four fictional subjects selected for a one-month report.

![PoC Report v0.22 with ACL hit counts enabled and Branch office, Engineering lab and Monitoring selected. Test network is unchecked.](docs/screenshots/poc-dialog.png)

The Excel workbook shows those three subjects in the summary, followed by their source IPs. The Cloud Firewall and Web Proxy columns line up across both tables. In the Branch office row, the Web Proxy total is 9 GB: 7.90 GB received and 1.10 GB sent.

![PoC Excel workbook with received, sent and bold total volumes grouped by Cloud Firewall and Web Proxy, followed by per-IP traffic and record counts.](docs/screenshots/poc-excel-summary.png)

[Download the v0.22 sample ZIP](https://github.com/jitesar/Cisco-Secure-Access/raw/refs/heads/main/docs/examples/poc-report-sample.zip) for the workbook shown above and three PDFs with ACL hit counts enabled: Branch office, Engineering lab and Monitoring. All addresses, rule names and traffic figures in the sample are fictional.

The Branch office PDF shows 3 GB of Cloud Firewall traffic and 9 GB of Web Proxy traffic. Its ACL table accounts for all 6,000 firewall records and 10,300 proxy records. [Open the sample PDF](docs/examples/poc-branch-office.pdf).

[![Branch office PDF from the sample ZIP showing daily traffic, hits by ACL rule and two active source IPs](docs/screenshots/poc-branch-office.png)](docs/examples/poc-branch-office.pdf)

Use **Export report** above the summary cards to download the currently displayed report as **CSV**, **Excel (.xls)** or **PDF**. Exports use the displayed snapshot and its applied filters, even if you have edited the form without selecting **Show traffic**. Downloads are temporarily disabled while a new report is loading. Reports with no matching records can also be exported. Enable **Complete report (Cloud Firewall + Web Proxy)** to include both sources in one file. Each section shows its applied filters and totals. The PDF includes clickable contents, links back to the contents, and cards for traffic volume and firewall traffic types.

All three formats include:

- Source, IP/identity filter, traffic type and the exact selected interval in the chosen display time zone.
- Generation time, last complete synchronization and the source's available record range.
- Received, sent and total bytes, record count, average throughput, and missing/unclassified counter counts.
- Hourly byte values, up to 20 top source IPs and measurement/coverage notes. An ongoing or failed import is identified when known.

**CSV** is UTF-8 with a byte-order mark and semicolon separators. It contains labeled sections for metadata, summary, hourly data and top IPs, replacing the earlier hourly-only export. Text that could be interpreted as a spreadsheet formula is escaped.

**XLS** is a native Excel 97–2003 binary workbook, with numeric cells and Unicode text. It contains one formatted `Report` worksheet; external identity labels are stored as text, never formulas. No additional spreadsheet libraries are needed to run the application.

**PDF** downloads directly as a paginated A4 report, including the hourly chart and tables. Pages are rendered as images to preserve Czech characters and consistent layout across PDF viewers; text is not searchable or selectable. The chart and all table timestamps use the selected display time zone, which is identified in report metadata. Tables include exact byte values; the displayed average rate is rounded to two decimal places.

Exports follow the current GUI language. They contain report data such as IP addresses and identities, but do not include S3 credentials or connection configuration. Report generation runs locally in the browser, without uploading data to an external service.

![PDF table of contents for Cloud Firewall and Web Proxy](docs/screenshots/report-contents.png)

![Cloud Firewall report filters, traffic summary and measurement notes](docs/screenshots/report-summary.png)

![Firewall traffic types and record counts by classification method](docs/screenshots/report-classification.png)

![Hourly received, sent and combined traffic charts above the top source IP table](docs/screenshots/report-charts.png)

## History, import and limitations

The available-history panel shows the first and last cached record for the selected source and warns if the selected interval starts before the available history. Selecting 3, 7 or 30 days changes the reporting interval; it does not create older logs. Enabling S3 export today does not automatically provide a week of historical data.

In **Synchronization and local data**, select the full history for every source (1 hour, 24 hours, 3, 7, 14, 21 or 30 days). Optionally extend history for exact identity names (one per line) and/or source IP addresses, CIDRs or ranges. For example, retain all transfers for 24 hours and matching transfers for 7 days. A match on either criterion retains the original transfer and its details. Choose **Full history only** for complete storage over the selected period.

Save the periods and use **Load new logs** to apply them. Changing the report filter only changes the view. Changing watched sources schedules previously filtered files for reconsideration at the next sync, including files with unchanged ETags. The importer can reuse complete files. Daily compressed objects still need to be read from S3 on first import. The filter reduces persistent storage. Sync removes rows outside the saved retention profile, and SQLite can reuse the released pages. Explicit local cleanup can also compact the database when enough temporary space is available. Settings show the database size including SQLite working files and the free and total capacity of the database volume.

After the initial connection or configuration restore, refresh data manually using the synchronization button. The importer:

- Checks the UTC date folders overlapping the selected rolling window for both sources, including paginated S3 results. Up to four listing requests run concurrently, so late-arriving logs in older directories remain discoverable.
- During synchronization, an S3 timeout (curl 28) automatically retries the affected listing page or file. The delay increases up to one minute. Use **Stop** to interrupt the wait or download. Previously committed files stay in the cache.
- Compares the S3 listing with the local key/ETag manifest and downloads new, changed or incompletely retained files needed for the current selection. Missing detail fields in an otherwise unchanged cached file do not trigger a full re-download; they are fetched on demand when a transfer is expanded.
- Downloads up to four files concurrently into a private temporary directory. A single database writer parses one file at a time and commits each complete file atomically. The number of queued downloads is bounded. Newer date directories are prioritized.
- Displays separate progress for checking S3 folders, importing new/changed files and cleanup, followed by imported/unchanged file counts and elapsed time.
- Atomically replaces a file's old rows if its ETag changes.
- Keeps successfully imported files if another file fails, and reports an incomplete import.
- Deletes records and their details older than 31 days after a successful import. Recent empty-file manifests are retained to avoid downloading empty logs repeatedly; old manifests without cached records expire.

Supported formats include CSV with named headers and headerless v10/v17 files with exactly 34/40 firewall columns or 49/57 proxy columns. Mixed versions during a schema upgrade are supported. Other headerless layouts are rejected to avoid interpreting the wrong columns as byte counters.

A file may be up to 150 MB compressed. At most four compressed downloads are held in temporary storage (up to approximately 600 MB at the file-size limit). Compressed files are read from disk during parsing and temporary files are removed on completion or failure. This version keeps one parsed file and the selected report in memory; very large deployments still require streaming parsed rows and more scalable storage. Late events placed in directories outside the imported date window may be missed. The first and last record timestamps do not prove complete coverage. S3 contents are never modified.

### Firewall classification

Expand **How traffic was classified** to see record counts and combined sent/received bytes for the selected time, IP and identity before applying the traffic type filter. **Most frequent Rule IDs in unclassified transfers** queries up to ten groups on demand, including records without a cached Rule ID.

In **S3 settings → Access policy**, enter the Cisco API key and secret once and select **Load and apply entire policy**. Use a key with `policies.rules:read` and, when Cisco omits the organization ID, `deployments.roamingcomputersOrgInfo:read`. The app stores the credentials in a connection-specific private file beside its configuration (owner read/write on macOS and Linux). It refreshes the policy before each log sync and reuses the last successful snapshot if a refresh fails. The encrypted S3 configuration backup does not include this Cisco API key.

Reports and transfer details use the current policy to match firewall Rule IDs whenever Private Flow is missing, including records predating the rule’s latest change. This assumes a given Rule ID has the same access type throughout the selected history. Date-limited manual mappings apply when the current ACL provides no type for the Rule ID. **Look up rules in Cisco API** still supports individual lookups. See [Cisco Get Rule](https://developer.cisco.com/docs/cloud-security/get-rule/).

After verifying a rule in Cisco Secure Access, open **S3 settings → Access policy**. Expand **Manual mappings for specific periods** and enter the Rule ID, type and optional start/end dates (inclusive UTC calendar days). Rows for one ID must have disjoint validity periods. Save to reclassify cached records at query time. Confirmed Private Flow values take precedence. Mapped transfers carry a “by rule” label, and exported reports include the breakdown. Rule mappings are stored in the local SQLite database for that connection.

## Configuration and credential storage

The application reads `config.json` and its referenced credentials file from a user-specific directory outside the project:

| Platform | Default directory |
| --- | --- |
| macOS | `~/Library/Application Support/CSA Traffic/` |
| Windows | `%LOCALAPPDATA%\CSA Traffic\` |
| Linux | `$XDG_CONFIG_HOME/csa-traffic/`, or `~/.config/csa-traffic/` |

`config.json` contains `s3Path`, `region` and `credentialsFile`. Relative credential paths are resolved against the configuration file's directory. The credentials file contains `accessKeyId` and `secretAccessKey`; it may be named `credentials.json` by the original setup or `credentials-<id>.json` by the GUI.

Key fields mask entered values. Files are stored outside the project, with mode `600` for files and `700` for the containing directory on macOS/Linux. These local JSON files are not an encrypted vault. Use encrypted configuration backups for portable copies, or your own secure backup system.

In **S3 settings → Database directory**, enter the absolute path of an existing writable directory on the external drive, then save. Each connection uses its own subdirectory there. The app reuses an existing cache or builds a new one from S3. Switching locations leaves the original cache on disk. Configuration and credentials stay in the configuration directory. Leave the field blank to use the default location.

By default the SQLite cache is stored at `cache/<connection-fingerprint>/traffic.sqlite` within the configuration directory. It is separate for each bucket, prefix and region, and contains actual IP addresses and identities. Keep it out of shared packages. Removing it causes logs to be downloaded again on the next import.

No customer S3 organization or credentials are hardcoded. The files [config.example.json](config.example.json) and [credentials.example.json](credentials.example.json) contain placeholders only. Credentials are passed to curl through standard input and are not stored in the traffic cache.

### Optional command-line configuration

```sh
python3 app.py --setup
python3 app.py
```

On Windows, use `python` instead of `python3`.

| Option / environment variable | Purpose |
| --- | --- |
| `--config /path/config.json` / `CSA_CONFIG_FILE` | Override the configuration file location |
| `--credentials /path/credentials.json` / `CSA_CREDENTIALS_FILE` | Override the credentials file location |
| `--port` | Change the local HTTP port |
| `--open-browser` | Open the GUI when the server starts |

If curl is missing or too old, connection testing/import reports an error; existing cached data remains readable.

### Local API protections

Settings writes require a localhost Host header, an exact matching Origin and a CSRF token generated for the current server run. Settings JSON requests have a size limit. Testing does not persist credentials. Saving writes a new credentials file and atomically switches the configuration; a write failure preserves the previous configuration.

Replaced credentials files managed by the application are removed after a successful switch. If you back up local files directly, include the entire configuration directory rather than assuming the active file is always named `credentials.json`.

## Encrypted configuration backup and restore

### Create a backup

1. Open **S3 settings → Back up and restore configuration**.
2. Enter a password of at least 12 characters and repeat it.
3. Select **Download encrypted backup** to download a `.csabackup` file.

The backup contains the saved S3 path, region, both current access keys, the selected language, display time zone and saved search filters from this browser. It excludes logs, cache, database contents and machine-specific absolute paths. Unsaved settings form edits are not included. Keep the password separately; the backup cannot be recovered without it.

### Restore on another computer

1. Download and start the application on the other computer.
2. Open the same backup panel, select the `.csabackup` file and enter its password.
3. Select **Restore and connect**.

Restore also works on a fresh installation without a saved connection. The application verifies S3 access before replacing the current configuration. An incorrect password, damaged file or failed connection check leaves the existing settings unchanged. Saved filters are merged with those in the target browser; filters from the backup replace existing filters with the same name. Other local filters remain. Older backups without saved filters leave local filters unchanged. A merge exceeding 100 filters, an invalid filter or insufficient browser storage is rejected before changing the S3 connection. If the S3 restore fails, the staged filter import is rolled back. Logs are imported again after a successful restore.

Restoring a backup does not renew or reactivate S3 keys. If they have expired or been rotated, supply the current credentials.

### Backup format

Encryption runs in the browser using Web Crypto: AES-256-GCM, a random 16-byte salt, a 12-byte IV, a 128-bit authentication tag and PBKDF2-SHA256 with 600,000 iterations. Format v1 accepts only these parameters and remains compatible with older backups without saved filters. The decrypted payload is limited to 16 MiB and the encrypted file to 24 MiB.

The password is neither sent to the server nor stored. During an explicit backup request, credentials are retrieved into browser memory through a protected POST request and encrypted before download. Credentials are not saved to localStorage; the downloaded backup contains them only in encrypted form.

## Language and appearance

The dark GUI supports Czech and English through the header selector. The choice is saved in browser localStorage and synchronized between open application tabs. Switching languages preserves the current filters and interval.

Labels, charts, dynamic statistics, known error messages, empty states, measurement notes and CSV headers are localized. Numbers follow the selected GUI language; Czech date and time labels and interval fields use Czech formatting in every time zone. In English, regional formatting follows the selected time zone. Native calendar dialogs may follow the browser or operating system language. Identity names, technical log field names and S3 error codes remain unchanged.

## Create a distributable ZIP

```sh
python3 export_app.py --output csa-traffic.zip
```

The export uses an explicit source-file allowlist. It includes the application, static assets, tests, launchers, documentation and example configuration. Actual configuration, credentials, databases, screenshots and log history are excluded. Share the ZIP with another user, who can configure their own S3 connection in the GUI.

To move your own connection to another computer, transfer a separate encrypted `.csabackup` file and keep its password separate.

## Development checks

Run from the repository root:

```sh
python3 -m unittest discover -s tests -v
node --check static/app.js
node tests/test_backup.js
node tests/test_filters.js
node tests/test_time.js
node tests/test_exports.js
```

Node.js 18+ is needed only for the developer checks, not to run the application. The backup tests cover encryption/decryption, incorrect passwords, tampering, format validation and fresh randomness.

### Saved search filters

Name the current filter and select **Save / update**. Saved filters include the measurement source, address or identity filter, traffic type and time selection. Filters saved with **Named IP ranges** restore the checked subjects and use their current addresses. If a selected subject was removed or renamed, the filter uses its saved address list. To add subject names to an older address-only filter, select the subjects and save it again. Select one of the saved filters and choose **Apply filter** to run it, or **Delete** to remove it. Saving under the same name replaces that filter (up to 100 saved filters).

Quick periods such as **24 hours** are recalculated relative to the current time when applied. Custom From–To intervals keep their original dates; if they fall outside the last 30 days, adjust the interval before running the search. Filters persist in this browser's local storage for the application URL. They are included in encrypted configuration backups, so they can be restored on another computer, but are excluded from the application ZIP. Clearing browser site data removes the local copies. Saved custom intervals retain their original UTC instants; relative periods are recalculated when applied.
