# Tools

Atlas's tool server registers 394 tools in 41 namespaces. Each is listed below under its
namespace with the first sentence of its description; the full description and the parameters are what the
server hands a client.

A name is the server's: the namespace, an underscore, the tool. Where a tool's own name already starts with
its namespace, the analyst's tool list drops the doubled prefix, and that spelling stands beside the name.
"Needs" names what a tool does not run without: programs, Python modules, or an install the line describes.
"Unavailable with" names a setting that has to be made first, an API key for example. Tools an addon
registers are not listed here, see [Writing addons](addons.md).

Namespaces: [accuracy](#accuracy), [af](#af), [archive](#archive), [attribution](#attribution), [bin](#bin), [brain](#brain), [carve](#carve), [claim](#claim), [correlate](#correlate), [coverage](#coverage), [crypto](#crypto), [dair](#dair), [deob](#deob), [enrich](#enrich), [ese](#ese), [evt](#evt), [ewf](#ewf), [export](#export), [ez](#ez), [hash](#hash), [hayabusa](#hayabusa), [images](#images), [img](#img), [job](#job), [live](#live), [misc](#misc), [monitor](#monitor), [net](#net), [plaso](#plaso), [reason](#reason), [respond](#respond), [search](#search), [steg](#steg), [strings](#strings), [table](#table), [thumbcache](#thumbcache), [tsk](#tsk), [velo](#velo), [vol](#vol), [winsearch](#winsearch), [yara](#yara).

## accuracy

Not offered to the analyst.

- `accuracy_accuracy_compare` (listed as `accuracy_compare`): Compare current execution-log findings against a ground-truth manifest.
- `accuracy_accuracy_export_report` (listed as `accuracy_export_report`): Run accuracy_compare and write a Markdown report to output_path.

## af

- `af_af_ads_enumeration` (listed as `af_ads_enumeration`): Enumerate suspicious NTFS Alternate Data Streams from an MFTECmd $MFT CSV.
- `af_af_event_log_clear` (listed as `af_event_log_clear`): Detect Windows event-log clearing: EID 1102 (Security log cleared) and EID 104 (System log cleared), with the clearing account.
- `af_af_linux_history_tampering` (listed as `af_linux_history_tampering`): Detect shell-history tampering on a mounted Linux filesystem.
- `af_af_linux_log_tampering` (listed as `af_linux_log_tampering`): Detect login-log (wtmp/btmp) and auth.log tampering on a mounted Linux FS.
- `af_af_prefetch_deletion` (listed as `af_prefetch_deletion`): Detect prefetch deletion by cross-referencing executed binaries (AppCompat/Amcache) against prefetch files (PECmd).
- `af_af_sysmon_evasion` (listed as `af_sysmon_evasion`): Parse a SYSTEM hive (RECmd CSV) and flag Sysmon-evasion indicators.
- `af_af_timestomp_drift` (listed as `af_timestomp_drift`): Detect timestomping by comparing $SI vs $FN timestamps in an MFTECmd CSV.
- `af_af_usn_gaps` (listed as `af_usn_gaps`): DEPRECATED — retired detector.
- `af_af_usn_journal_deleted` (listed as `af_usn_journal_deleted`): Detect a deleted / reset USN change journal from an MFTECmd $MFT CSV.
- `af_af_zone_identifier_read` (listed as `af_zone_identifier_read`): Parse an already-extracted NTFS Zone.Identifier alternate-data-stream.

## archive

- `archive_archive_extract_7z` (listed as `archive_extract_7z`): Extract an archive 7-Zip opens, via the external `7z` binary (p7zip-full): 7z, cab, msi, chm, wim (esd, swm), cpio, rpm, deb, xar, lzh (lha), arj, an optical-disc image (iso), an NSIS installer, and a single compressed stream (.bz2, .xz, .lzma, .Z). Needs the program `7z` or `7za`.
- `archive_archive_extract_rar` (listed as `archive_extract_rar`): Extract a .rar archive via the external `unrar` binary. Needs the program `unrar`.
- `archive_archive_list_7z` (listed as `archive_list_7z`): List what an archive holds without writing anything: one line per member (path, uncompressed size, modified time, encrypted or not), the archive's type, the member and folder counts and the uncompressed bytes an extraction would write. Needs the program `7z` or `7za`.
- `archive_gzip_extract`: Decompress a single .gz-compressed file (not a tar.gz container — use tar_extract for those) to output_path.
- `archive_tar_extract`: Extract a .tar, .tar.gz/.tgz, .tar.bz2/.tbz2, or .tar.xz archive (compression judged by the tar module from the bytes, not the name).
- `archive_zip_extract`: Extract a .zip archive (judged by its structure, not its name).

## attribution

- `attribution_attribute_actors`: Rank MITRE ATT&amp;CK Groups by overlap with observed techniques in the trace.

## bin

- `bin_binwalk_extract`: Extract embedded files identified by binwalk into output_dir. Needs the program `binwalk`.
- `bin_binwalk_scan`: Signature-scan a file with binwalk to find embedded files and data. Needs the program `binwalk`.
- `bin_diec_scan`: Identify packers, compilers, and protectors with Detect It Easy (diec). Needs the program `die` or `diec`.
- `bin_r2_summary`: Headless radare2/rizin structural summary: file info, sections with entropy, and imports. Needs the program `rz-bin` or `r2`.
- `bin_tlsh_compare`: Compare two files by TLSH distance (0 = identical, higher = more different; &lt; 100 typically indicates strong similarity).
- `bin_tlsh_hash`: Compute a TLSH locality-sensitive hash of a file for fuzzy similarity.
- `bin_upx_detect`: Test whether a binary is UPX-packed (non-destructive `upx -t`). Needs the program `upx`.
- `bin_upx_unpack`: Unpack a UPX-packed binary to output_path (under analysis/ or exports/). Needs the program `upx`.

## brain

- `brain_consult`: Consult Atlas's cross-case Brain (forensic wiki) for reusable lessons.
- `brain_search_notes`: Search durable Brain notes (CLI-equivalent of ``atlas brain search``).

## carve

- `carve_bulk_extractor_report`: Read and summarize bulk_extractor output feature files from a completed scan.
- `carve_bulk_extractor_scan`: Carve features from a disk image or raw file using bulk_extractor. Needs the program `bulk_extractor`.
- `carve_bulk_extractor_unallocated`: Run bulk_extractor on a raw unallocated blocks file (from tsk_blkls).
- `carve_foremost_carve`: Carve files by header/footer signatures using foremost. Needs the program `foremost`.
- `carve_scalpel_carve`: Carve files by signature using scalpel (faster than foremost for large images). Needs the program `scalpel`.

## claim

- `claim_add_claim`: Record a Claim derived from observations/evidence.
- `claim_add_conflict`: Record a Conflict Finding when claims or runs disagree.
- `claim_add_hypothesis`: Record a competing Hypothesis linked to one or more claims.
- `claim_add_indicators`: Attach typed indicators to a recorded claim or conclusion: each row {"type", "value", "side"} with optional "first_seen"/"last_seen", the same rows misc.record_finding takes.
- `claim_add_observation`: Record a single-source Observation on the claim graph (low interpretation).
- `claim_detect_contradictions`: Scan the claim graph for hard contradictions (e.g. auth success vs no success).
- `claim_list_recommendations`: The current response plan, ordered: open first, then urgency, then how strong the basis is.
- `claim_promote_conclusion`: Record a conclusion: one statement resting on recorded claims.
- `claim_record_recommendation`: Record what the responder should do, resting on named beliefs.
- `claim_resolve_conflict`: Resolve a conflict: winner stays active; losers are withdrawn, shown wrong by the winner; nothing they carried moves to it.
- `claim_revalidate`: A belief marked needs_review was re-checked and still holds, or a current claim an open review point asks to reword stands as worded.
- `claim_snapshot`: Return active claims, conclusions, conflicts, and hypotheses for report grounding.
- `claim_supersede`: Retire a belief.
- `claim_update_recommendation`: Mark a recommendation open | done | dismissed.

## correlate

- `correlate_cross_source_reconciliation`: Reconcile forensic events across SIEM exports, disk event-log CSVs, and investigation timelines.
- `correlate_killchain_timeline`: Order the investigation's recorded findings along the attack kill chain: each finding mapped to its ATT&amp;CK technique and tactic (the gate-validated technique on the finding, else inferred by keyword when infer_unlabeled), arranged in tactic order (rolled up to coarse kill-chain phases) and tied to the call that produced it (evidence, tool, finding, stage).
- `correlate_mitre_map`: Map a finding to candidate MITRE ATT&amp;CK technique IDs by keyword score.
- `correlate_mitre_validate`: Verify an ATT&amp;CK technique ID exists in the reference table.
- `correlate_network_to_process`: Join vol.netscan/netstat connections to vol.pslist/psscan process names for the same PID.
- `correlate_process_to_file`: Join vol.psscan/pslist (memory) findings to tsk.fls/MFTECmd (disk) records for the same image paths.

## coverage

- `coverage_audit_evidence_coverage`: Which successful, output-producing calls no finding was ever built from (by linked_call_id / input_call_ids).
- `coverage_audit_hostile_auth_coverage`: Auth success coverage gaps: endpoints with both auth.failure and auth.success observations in the Claim Graph where the success was never surfaced as a finding/claim for that endpoint/date.
- `coverage_audit_tool_coverage`: Which investigative capabilities this case's evidence admits were never exercised: reads the versioned tool manifest, keeps the capabilities whose evidence classes the case actually has, and reports which of those no tool call ever touched.
- `coverage_coverage_report` (listed as `coverage_report`): Emit a TTP coverage checklist over the current trace.
- `coverage_ledger_status`: Evidence coverage ledger status: which high-value evidence units the exit floor tracks, their statuses (unseen | probed | answered | blocked), and the unseen gaps that block degraded exit / force-report.
- `coverage_mark_blocked`: Mark ONE coverage-ledger unit as blocked with an auditable reason: a read of it failed - the file is corrupt, empty or unparseable, the image's filesystem does not open.
- `coverage_set_evidence_disposition`: Record what was decided about one evidence item, one content class, or one class label on every host.

## crypto

- `crypto_algorithms_supported`: List the algorithms, AES modes, and key encodings crypto.decrypt supports.
- `crypto_decrypt`: Decrypt a symmetrically-encrypted file (AES or RC4) and write the plaintext.

## dair

- `dair_dair_assess` (listed as `dair_assess`): Assess the current DAIR phase, challenge findings, and direct the next steps.

## deob

- `deob_base64_hunt`: Find base64 blobs in a file, decode them, and keep the ones that look real.
- `deob_decode_chain`: Apply a CyberChef-style chain of decode operations to a string, in order.
- `deob_hex_decode`: Decode a hex string, tolerating 0x / \\x prefixes, spaces, and colons.
- `deob_js_beautify`: Beautify minified/obfuscated JavaScript using jsbeautifier (pure-Python).
- `deob_powershell_decode`: Unwrap an obfuscated PowerShell command line.
- `deob_supported_ops`: List the operations available for decode_chain.
- `deob_xor_bruteforce`: Brute-force XOR keys against the start of a file and rank candidates.

## enrich

- `enrich_abuseipdb_check`: Check an IP address against the AbuseIPDB database. Unavailable with no ABUSEIPDB_API_KEY configured.
- `enrich_enrichment_status`: Check which enrichment services are currently configured (API keys present).
- `enrich_machinae_lookup`: Look up an IOC (IP, domain, hash, URL) using machinae (multi-source OSINT tool). Needs the program `machinae`.
- `enrich_misp_lookup`: Search a MISP instance for attributes matching an IOC value. Unavailable with no MISP_URL and MISP_API_KEY configured.
- `enrich_otx_lookup`: Look up an indicator on AlienVault OTX. Unavailable with no OTX_API_KEY configured.
- `enrich_oui_lookup`: Look up a MAC address / OUI prefix in the local IEEE OUI registry.
- `enrich_passive_dns`: Passive DNS resolutions for a domain via AlienVault OTX (requires OTX_API_KEY). Unavailable with no OTX_API_KEY configured.
- `enrich_urlscan_fetch_result`: Fetch a scan submitted with urlscan_submit_scan. Unavailable with no URLSCAN_API_KEY configured.
- `enrich_urlscan_search`: Search urlscan.io's public scan database (read-only — does not submit or scan any URL). Unavailable with no URLSCAN_API_KEY configured.
- `enrich_urlscan_submit_scan`: Submit a URL to urlscan.io for a sandboxed visit. Unavailable with no URLSCAN_API_KEY configured.
- `enrich_vt_lookup_domain`: Look up a domain on VirusTotal. Unavailable with no VIRUSTOTAL_API_KEY configured.
- `enrich_vt_lookup_hash`: Look up a file hash (MD5/SHA1/SHA256) on VirusTotal. Unavailable with no VIRUSTOTAL_API_KEY configured.
- `enrich_vt_lookup_ip`: Look up an IP address on VirusTotal. Unavailable with no VIRUSTOTAL_API_KEY configured.
- `enrich_vt_lookup_url`: Look up a URL on VirusTotal — reputation, categories, and the final URL VT's own crawler landed on after following redirects, if VT has already scanned it. Unavailable with no VIRUSTOTAL_API_KEY configured.
- `enrich_whois_lookup`: WHOIS registration lookup for a domain (or IP) using the system `whois` binary.

## ese

- `ese_esedb_export`: Export an ESE database (SRUDB.dat, WebCacheV01.dat, Windows.edb, ...) to one tab-separated text file per table under output_dir/&lt;name&gt;.export/. Needs the program `esedbexport`.
- `ese_esedb_info`: Tables and record counts of an ESE database (esedbinfo), to pick a table for esedb_export. Needs the program `esedbinfo`.

## evt

- `evt_evt_export` (listed as `evt_export`): Export a legacy .evt event log to text, output_dir/&lt;name&gt;.txt: one block per record with its times, source, event id, type and strings. Needs the program `evtexport`.

## ewf

Needs the programs `ewfmount`, `ewfinfo`, `ewfverify`.

- `ewf_ewf_info` (listed as `ewf_info`): Display E01 image metadata: acquisition hash, timestamps, notes, examiner info.
- `ewf_ewf_mount` (listed as `ewf_mount`): Mount an E01/EWF image as a raw device at mount_point.
- `ewf_ewf_umount` (listed as `ewf_umount`): Unmount an EWF mount point.
- `ewf_ewf_verify` (listed as `ewf_verify`): Verify E01 image integrity by recomputing and comparing MD5/SHA1 hashes.
- `ewf_mount_full_image`: Convenience: mount an E01 image end-to-end.
- `ewf_mount_ntfs`: Mount an NTFS partition from a raw EWF device.
- `ewf_umount_filesystem`: Unmount a mounted filesystem.

## export

- `export_export_iocs` (listed as `export_iocs`): Export the case's indicator list as a STIX 2.1 bundle and/or flat CSV (fmt: "stix" | "csv" | "all") for SIEM/EDR/firewall import: the rows a tool output that read evidence shows, as the report's indicator file lists them.
- `export_export_navigator` (listed as `export_navigator`): Write a MITRE ATT&amp;CK Navigator layer (&lt;case_id&gt;.navigator.json) from the current findings — techniques scored by finding confidence tier, gate-validated technique IDs first-class.

## ez

Needs the program `dotnet`.

- `ez_ez_amcacheparser` (listed as `ez_amcacheparser`): Parse Amcache.hve — program execution evidence with SHA1 hashes.
- `ez_ez_appcompatcacheparser` (listed as `ez_appcompatcacheparser`): Parse AppCompatCache (ShimCache) from SYSTEM hive — execution evidence with timestamps.
- `ez_ez_bstrings` (listed as `ez_bstrings`): Extract strings from a binary file with better filtering than GNU strings.
- `ez_ez_evtxecmd` (listed as `ez_evtxecmd`): Parse Windows Event Log (.evtx) files with enriched field mapping.
- `ez_ez_jlecmd` (listed as `ez_jlecmd`): Parse Jump Lists (AutomaticDestinations / CustomDestinations).
- `ez_ez_lecmd` (listed as `ez_lecmd`): Parse Windows shortcut (.lnk) files — reveal accessed paths, timestamps, machine info.
- `ez_ez_mftecmd` (listed as `ez_mftecmd`): Parse the Master File Table ($MFT) from a mounted or extracted NTFS volume.
- `ez_ez_mftecmd_dir` (listed as `ez_mftecmd_dir`): Parse $MFT from a directory scan of a mounted volume (searches for $MFT automatically).
- `ez_ez_mftecmd_usn` (listed as `ez_mftecmd_usn`): Parse the NTFS change journal ($UsnJrnl:$J, usually extracted as $J) into CSV: every create, rename, write and delete the journal still holds.
- `ez_ez_pecmd` (listed as `ez_pecmd`): Parse Windows Prefetch files — execution timestamps (up to 8 last run times), file references.
- `ez_ez_rbcmd` (listed as `ez_rbcmd`): Parse Recycle Bin $I files — deleted file metadata (original path, deletion time, file size).
- `ez_ez_recentfilecache` (listed as `ez_recentfilecache`): Parse RecentFileCache.bcf — Windows XP/Vista execution artifact.
- `ez_ez_recmd_batch` (listed as `ez_recmd_batch`): Run a RECmd batch config against a directory of hives (targeted key extraction).
- `ez_ez_recmd_dir` (listed as `ez_recmd_dir`): Parse all registry hives in a directory recursively using a RECmd batch file.
- `ez_ez_recmd_hive` (listed as `ez_recmd_hive`): Parse a single registry hive using a RECmd batch file.
- `ez_ez_rla` (listed as `ez_rla`): Replay registry transaction logs (.LOG1/.LOG2) into their hives, so later parsing sees keys that were still only in the logs at acquisition time.
- `ez_ez_sbecmd` (listed as `ez_sbecmd`): Parse Shellbags (UsrClass.dat) — folder access history including network and removable media.
- `ez_ez_sqlecmd` (listed as `ez_sqlecmd`): Parse SQLite databases with known schema maps (browser history, Windows Timeline, etc.).
- `ez_ez_srumecmd` (listed as `ez_srumecmd`): Parse SRUM (Windows/System32/sru/SRUDB.dat): per-application network bytes, CPU and energy use and push notifications, kept for about 30 days — the artifact for "which program sent how much, and when".
- `ez_ez_sumecmd` (listed as `ez_sumecmd`): Parse Windows Server User Access Logging (the SUM databases in Windows/System32/LogFiles/Sum: SystemIdentity.mdb, Current.mdb and one {GUID}.mdb per year) into CSV: which account, from which address, used which server role, day by day, for up to three years.
- `ez_ez_wxtcmd` (listed as `ez_wxtcmd`): Parse Windows 10 Timeline database (ActivitiesCache.db) — user activity history.

## hash

- `hash_hash_directory` (listed as `hash_directory`): Hash all files in a directory.
- `hash_hash_file` (listed as `hash_file`): Compute MD5, SHA1, and SHA256 hashes of a file in one pass.
- `hash_hashdeep_audit`: Audit a directory against a hashdeep manifest to detect modified, missing, or unknown files. Needs the program `hashdeep`.
- `hash_hashdeep_compute`: Compute multiple hashes for files using hashdeep (supports md5, sha1, sha256, tiger, whirlpool). Needs the program `hashdeep`.
- `hash_md5deep_scan`: Compute MD5 hashes for all files in a directory using md5deep.
- `hash_ssdeep_compare`: Compare two files using ssdeep fuzzy hashing — returns similarity score 0-100.
- `hash_ssdeep_hash`: Compute ssdeep fuzzy hash for similarity comparison. Needs the program `ssdeep`.
- `hash_ssdeep_scan_directory`: Find similar files in a directory using ssdeep.
- `hash_verify_evidence_hash`: Compute hashes of an evidence file and optionally compare to known values.

## hayabusa

Needs hayabusa release under \~/.local/share/atlas/hayabusa.

- `hayabusa_status`: Whether Hayabusa is ready to scan: the executable, the rules folder, its rule count, whether the build has the scan command Atlas runs, and anything wrong with them.
- `hayabusa_summary`: Summarise a JSONL that hayabusa.triage or its background job wrote, without scanning again: raise min_level to cut noise, or top_n to list more rules.
- `hayabusa_triage`: Run Hayabusa's Sigma rules over Windows event logs and get the detections back ranked by severity, each with the ATT&amp;CK techniques of the rule that fired: a fast, attack-shaped first look at .evtx evidence.

## images

Needs the Python module `PIL`. Unavailable with no vision model configured (set VISION_BACKEND to a registered provider whose model takes images, and VISION_MODEL for the id).

- `images_describe`: Describe what one picture shows with a vision-capable model: what is depicted, every piece of visible text verbatim, the objects shown.

## img

Needs the program `qemu-img`.

- `img_bde_info`: Display BitLocker encryption information from an image. Needs the program `bdeinfo`.
- `img_bde_mount`: Mount a BitLocker-encrypted image or partition using bdemount. Needs the program `bdemount`.
- `img_losetup_create`: Create a loop device from a disk image (alternative to mount -o loop).
- `img_losetup_detach`: Detach a loop device (e.g. /dev/loop0) whose image lies in this case.
- `img_losetup_list`: List all active loop devices.
- `img_partprobe_refresh`: Inform the OS of partition table changes on a device.
- `img_photorec_carve`: Carve files from a disk image by file signature using PhotoRec (non-interactive mode). Needs the program `photorec`.
- `img_vmdk_chain_info`: Report the VMware snapshot chain for a .vmdk file or a VM directory.
- `img_vmdk_export_raw`: Copy a disk container (VMDK, VHD, VHDX, QCOW2 or VDI, its snapshot chain applied) to a local raw image.
- `img_vshadow_list`: List mounted Volume Shadow Copies after vshadow_mount.
- `img_vshadow_mount`: Mount Volume Shadow Copies (VSS) from a disk image or device using vshadowmount. Needs the program `vshadowmount`.
- `img_vshadow_umount`: Unmount a vshadowmount mount point.
- `img_xmount_image`: Mount a disk image in any format as a raw device using xmount.
- `img_xmount_umount`: Unmount an xmount mount point.

## job

- `job_job_cancel` (listed as `job_cancel`): Cancel a running background job: SIGTERM to the process group of the job's supervisor, after checking that the recorded pid is still that supervisor.
- `job_job_collect` (listed as `job_collect`): Collect a finished background job: returns the capped tool output (full log path in stdout_file) and records the completion in the execution trace, linked to the job's start entry.
- `job_job_list` (listed as `job_list`): List all background jobs for the current case with their states.
- `job_job_start_bulk_extractor` (listed as `job_start_bulk_extractor`): Start a bulk_extractor feature scan as a detached background job.
- `job_job_start_foremost_carve` (listed as `job_start_foremost_carve`): Start a foremost signature carve as a detached background job.
- `job_job_start_hayabusa` (listed as `job_start_hayabusa`): Run hayabusa.triage as a detached background job, for event-log sets too large to wait on.
- `job_job_start_image_extract` (listed as `job_start_image_extract`): Copy files or folders out of several disk images as one background job, so that one parser call over the copies reads them all.
- `job_job_start_plaso_targeted` (listed as `job_start_plaso_targeted`): Start a targeted plaso timeline (artifact filters) as a background job.
- `job_job_start_plaso_timeline` (listed as `job_start_plaso_timeline`): Start a FULL plaso timeline (log2timeline) as a detached background job.
- `job_job_start_scalpel_carve` (listed as `job_start_scalpel_carve`): Start a scalpel signature carve as a detached background job.
- `job_job_status` (listed as `job_status`): Status of a background job: running / finished / failed / aborted, elapsed vs its size-scaled budget hint, and the last 40 log lines.
- `job_job_wait` (listed as `job_wait`): Block until a background job finishes (or `timeout` seconds pass), then collect and return its result — one call instead of a job_status poll per agent turn.
- `job_job_wait_all` (listed as `job_wait_all`): Block until a whole set of background jobs finishes, then collect each.

## live

- `live_live_event_log_tail` (listed as `live_event_log_tail`): journalctl -u &lt;unit&gt; -n &lt;lines&gt; for a systemd-managed unit's log tail.
- `live_live_hosts` (listed as `live_hosts`): List configured live endpoints.
- `live_live_network_connections` (listed as `live_network_connections`): All TCP connections + listening sockets with owning PID.
- `live_live_open_files` (listed as `live_open_files`): List open file handles for a single process via lsof.
- `live_live_persistence_audit` (listed as `live_persistence_audit`): One-shot persistence sweep — services + timers + crontabs + autostart files.
- `live_live_process_details` (listed as `live_process_details`): Read /proc/&lt;pid&gt;/{status,cmdline,environ,maps} for a single process.
- `live_live_processes` (listed as `live_processes`): Snapshot the full process list on a live endpoint.
- `live_live_read_file` (listed as `live_read_file`): Read a remote file, capped at max_bytes.
- `live_live_recent_logins` (listed as `live_recent_logins`): journalctl ssh logins within the last `hours` hours + lastlog snapshot.
- `live_live_scheduled_tasks` (listed as `live_scheduled_tasks`): systemd timers + per-user crontabs + /etc/cron.\* + /etc/anacrontab.
- `live_live_services` (listed as `live_services`): systemctl list-units --type=service for all systemd-managed services.
- `live_live_users` (listed as `live_users`): User accounts (getent passwd) + recent login history (last -F).
- `live_live_yara_scan` (listed as `live_yara_scan`): Run a YARA scan on a directory of the live endpoint.

## misc

- `misc_analyzemft_parse`: Parse an extracted $MFT to CSV with analyzeMFT (Python; no .NET runtime). Needs the program `analyzemft`.
- `misc_batch_run`: Run several independent raw commands concurrently (argv lists via exec, not a shell: no pipes, redirects or &amp;&amp; chains) and return every result, for low-level batches such as hashing ten files or stating five paths. Needs the program `sqlite3`.
- `misc_capa_analyze`: Analyze a binary's capabilities using FLARE's capa. Needs the program `capa`.
- `misc_chainsaw_hunt`: Run chainsaw to hunt Sigma rules across EVTX logs. Needs the program `chainsaw`.
- `misc_clamscan_directory`: Scan a directory for malware using ClamAV. Needs the program `clamscan`.
- `misc_clamscan_file`: Scan a file for malware using ClamAV. Needs the program `clamscan`.
- `misc_clear_case_run`: Reset a case for a fresh investigation run. Not offered to the analyst.
- `misc_current_investigation_state`: Return the Current Investigation State for this case (Phase 7).
- `misc_defender_quarantine`: Read Microsoft Defender's quarantine: what was detected, where the file was, and the quarantined file itself. Needs the Python module `Crypto`.
- `misc_densityscout_scan`: Run densityscout to identify packed / encrypted regions in a file or directory. Needs the program `densityscout`.
- `misc_device_install_inventory`: COMPLETE structured inventory of every device from the Windows device-install log (setupapi.dev.log) — the BadUSB / removable-media ingress lens.
- `misc_evtx_dump`: Read an EVTX file record by record and return (or write) its XML. Needs the Python module `Evtx`.
- `misc_evtx_filter`: Stream an EVTX file and keep the records with the given Event IDs — without parsing the whole log into memory or into a CSV first. Needs the Python module `Evtx`.
- `misc_export_execution_log`: Export the execution trace to &lt;output_path&gt;.json and &lt;output_path&gt;.md.
- `misc_hindsight_chrome`: Parse Chrome/Chromium browser history, cookies, cache, and extensions using Hindsight. Needs the program `hindsight.py` or `hindsight`.
- `misc_inventory_evidence`: Mandatory evidence assessment before any forensic tool.
- `misc_knowns_pattern_generate`: Generate combined search patterns from a known reference set for use as IOCs against evidence.
- `misc_list_evidence_dir`: List basenames (and sizes) under an evidence/analysis directory.
- `misc_list_investigation_tasks`: List investigation tasks for this case (from .atlas/investigation_tasks.json).
- `misc_mft_rule_hunt`: Match every file name and path in an extracted $MFT, deleted entries included, against chainsaw's public $MFT rules, which name offensive, remote-access and file-transfer tools and copies of credential stores. Needs the program `chainsaw`.
- `misc_mraptor_scan`: Triage an Office document for malicious-macro indicators using MRaptor. Needs the program `mraptor`.
- `misc_olevba_scan`: Extract and analyze VBA macros from Microsoft Office documents using olevba. Needs the program `olevba`.
- `misc_onedrive_odl`: Read OneDrive client sync logs (.odl, .odlgz, .odlsent, .aodl in the profile's AppData/Local/Microsoft/OneDrive/logs/&lt;account&gt; folder) into CSV with odl.py: what the client uploaded, downloaded, renamed and deleted, and when.
- `misc_parse_email`: Parse an RFC 822 email (.eml/.msg-as-mime) and return reconciled headers and attachment metadata — the citable alternative to eyeballing `From:`/`To:`.
- `misc_parse_emlx`: Parse an Apple Mail .emlx message (Mail.app's per-message store, under \~/Library/Mail/.../Messages/).
- `misc_parse_msg_ole`: Parse a native Outlook OLE-format .msg (the binary compound-file format Outlook itself writes — not MIME-as-.msg, which is misc.parse_email's job).
- `misc_parse_scheduled_tasks`: List and read Windows Scheduled Task XML files from disk.
- `misc_pdf_parser_analyze`: Deep analysis of a PDF file using pdf-parser. Needs the program `pdf-parser.py` or `pdf-parser`.
- `misc_pdfid_scan`: Quick triage of a PDF file using pdfid. Needs the program `pdfid.py` or `pdfid`.
- `misc_pe_carver`: Carve PE files from a binary blob (memory dump, disk image segment) using pe-carver. Needs the program `pe-carver`.
- `misc_pe_scanner`: Triage a PE executable: headers, timestamps, sections with entropy, imports of interest, the import hash (imphash), overlay and packer hints (pefile, in process). Needs the Python module `pefile`.
- `misc_pff_export`: Extract PST/OST email containers using pffexport (libpff). Needs the program `pffexport`.
- `misc_readpst_extract`: Convert a PST file to mbox (default) or per-message MIME using readpst. Needs the program `readpst`.
- `misc_record_agent_message`: Log the orchestrator's analysis or interpretation to the execution trace, optionally with structured findings recorded atomically.
- `misc_record_curiosity_probe`: Log an exploratory probe — a read-only artifact you chose to look at on a HUNCH, outside the current dair_assess directives.priority_tools.
- `misc_record_finding`: Record a confirmed finding to the execution trace.
- `misc_record_self_correction`: Record a first-class self-correction event in the execution trace.
- `misc_regripper_hive`: Parse a registry hive with regripper (rip.pl). Needs the program `rip.pl`.
- `misc_regripper_list_plugins`: List all available regripper plugins. Needs the program `rip.pl`.
- `misc_serve_dashboard`: Return a deep-link URL into the running standalone Atlas dashboard.
- `misc_start_execution_log`: Open the execution trace log for a case.
- `misc_supersede_investigation_task`: Mark old_task_id dropped in favor of new_task_id (explicit supersession).
- `misc_symlink_evidence`: Create an ASCII-safe symlink to an evidence file whose name contains non-ASCII characters (e.g. an attachment named in a non-Latin script).
- `misc_update_investigation_task`: Update an investigation task: its status, the beliefs that answer it, and its parts (the things a request lists, each with the kind of value it asks for).
- `misc_usnparser_parse`: Parse the NTFS USN Change Journal ($UsnJrnl:$J). Needs the program `usn.py` or `usnparser`.
- `misc_write_case_document`: Write a custom analyst Markdown/text document under the case.
- `misc_write_final_report`: Write a final Markdown report (gated + linted).
- `misc_write_projected_final_report`: Write the final report as a projection of Current Investigation State.

## monitor

- `monitor_ack_alert`: Mark an alert consumed (set consumed=true on the alert JSON).
- `monitor_baseline_capture`: Snapshot processes / persistence / network for `client_id`; write baseline JSON.
- `monitor_check_alerts`: Return alerts with seq &gt; since_seq, oldest first, capped at max_alerts.
- `monitor_clear_awaiting_approval`: Clear one action_id from the awaiting-approval set (after it's approved + executed).
- `monitor_end_investigation`: Finalise the investigation: export `.json` + `.md` to `<case>/reports/<case>_<investigation_id>.{json,md}`, swap the trace back to the case-wide file, log a closing `agent_message` in the case-wide trace, and remove `monitoring/_open_investigation.json`.
- `monitor_extend_investigation`: Append `new_alert_ids` to an existing open investigation.
- `monitor_get_response_state`: Report autonomous-response state for the open investigation.
- `monitor_list_watchers`: All watchers for the case — alive/dead, uptime, alerts emitted.
- `monitor_next_investigation_id`: Atomically increment `monitoring/_inv_seq.txt` and return the next investigation id formatted as `INV-NNN` (zero-padded to 3).
- `monitor_open_investigation_state`: Read `monitoring/_open_investigation.json` if present.
- `monitor_set_awaiting_approval`: Mark destructive action_ids as awaiting operator approval — pauses autonomous response for the open investigation until they're approved.
- `monitor_start_investigation`: Switch the active Atlas trace to a per-investigation file before running the investigation chain (`reason.hypothesize` + `dair_assess` + tool batch + `record_finding` + `respond.*`).
- `monitor_start_watcher`: Render detector artifacts, push them to the client event table, spawn sidecar.
- `monitor_stop_watcher`: SIGTERM the sidecar; remove Atlas artifacts from the client event table.

## net

Needs the programs `tshark`, `tcpdump`.

- `net_http_session_inventory`: Structured extraction of every HTTP session identity artifact from a PCAP.
- `net_ngrep_search`: Search PCAP payload data for a string or regex pattern using ngrep. Needs the program `ngrep`.
- `net_pcap_identity_timeline`: Build a deterministic timeline of identity-bearing PCAP artifacts.
- `net_suricata_analyze`: Run Suricata IDS over a PCAP offline into output_dir (analysis/ or exports/). Needs the program `suricata`.
- `net_tcpdump_extract_dns`: Extract DNS queries and responses from a PCAP file.
- `net_tcpdump_extract_http`: Extract HTTP traffic (ports 80, 8080, 8000, 8443) from a PCAP file.
- `net_tcpdump_extract_ips`: Extract all unique IP addresses from a PCAP.
- `net_tcpdump_list_connections`: Extract unique source/destination IP pairs and ports from a PCAP.
- `net_tcpdump_read`: Read and display packets from a PCAP file.
- `net_tcpdump_write_filtered`: Write a filtered subset of packets to a new PCAP file.
- `net_tcpxtract_streams`: Carve files out of the packet payloads of a PCAP by content signature (tcpxtract). Needs the program `tcpxtract`.
- `net_tshark_conversations`: Conversation statistics for a PCAP (endpoints, packets, bytes), via tshark.
- `net_tshark_export_objects`: Write the objects a protocol carried in a PCAP as whole files, reassembled from the TCP stream by tshark's dissectors, each under the name the protocol gave it (an HTTP object: its URL path, with / and ? encoded).
- `net_tshark_ja3`: Extract JA3/JA3S TLS client/server fingerprints from a PCAP via tshark.
- `net_tshark_protocol_hierarchy`: Protocol hierarchy statistics (io,phs) for a PCAP, via tshark.
- `net_zeek_analyze`: Run Zeek over a PCAP offline, producing protocol logs (conn.log, dns.log, http.log, ssl.log, files.log, …) in output_dir (under analysis/ or exports/). Needs the program `zeek`.

## plaso

Needs the program `log2timeline.py`.

- `plaso_plaso_create_targeted` (listed as `plaso_create_targeted`): Create a targeted Plaso timeline using artifact filters (much faster than full parse).
- `plaso_plaso_create_timeline` (listed as `plaso_create_timeline`): Create a Plaso storage file from an evidence source (disk image, directory, or file).
- `plaso_plaso_export_csv` (listed as `plaso_export_csv`): Export a Plaso storage file to l2tCSV format.
- `plaso_plaso_export_json` (listed as `plaso_export_json`): Export a Plaso storage file to JSON Lines format.
- `plaso_plaso_filter_incident_window` (listed as `plaso_filter_incident_window`): Export events within an incident time window to CSV.
- `plaso_plaso_info` (listed as `plaso_info`): Display metadata and statistics about a Plaso storage file (event counts, parsers used).
- `plaso_plaso_list_parsers` (listed as `plaso_list_parsers`): List all available Plaso parsers and plugins.

## reason

- `reason_reason_audit_findings` (listed as `reason_audit_findings`): Audit the live trace for unrecorded findings (delta-only).
- `reason_reason_cite_check` (listed as `reason_cite_check`): Proactively verify every concrete claim in `finding` is backed by a citation in `supporting_evidence`.
- `reason_reason_confidence_score` (listed as `reason_confidence_score`): Score a finding's confidence tier from its supporting evidence.
- `reason_reason_evaluate_finding` (listed as `reason_evaluate_finding`): Adversarially challenge a specific conclusion before it goes into the report.
- `reason_reason_hypothesize` (listed as `reason_hypothesize`): Generate ranked hypotheses to guide the investigation.
- `reason_reason_plan` (listed as `reason_plan`): Generate a prioritized investigation plan before deep forensic tool runs.
- `reason_reason_pre_report_check` (listed as `reason_pre_report_check`): Verify all mandatory investigation checkpoints before writing the report.
- `reason_reason_synthesize` (listed as `reason_synthesize`): Cross-finding consistency and completeness check.

## respond

- `respond_approve_action`: Record operator approval for a (destructive) action.
- `respond_execute_action`: Execute a containment action over the gated write-SSH path.
- `respond_list_actions`: List the suggested containment actions for the case (with their manual_command).
- `respond_revert_action`: Undo a previously-executed action by running its recorded inverse.
- `respond_suggest_containment`: Recommend operator-runnable containment commands for a finding.

## search

- `search_intel_sweep`: Search the evidence gathered so far for every active row of the case's threat context (the indicators the operator supplied, shown in the THREAT CONTEXT block), or only the row ids given (e.g. \["intel-0003"\]).
- `search_search_evidence` (listed as `search_evidence`): Full-text search across ALL tool output gathered so far this case — including the truncated majority of large outputs that never reached your context.
- `search_search_index_status` (listed as `search_index_status`): Evidence-index health: how many sources/windows are indexed, broken down by tool.

## steg

- `steg_steg_extract` (listed as `steg_extract`): Extract data hidden in a carrier image, or search several carriers and several passphrases in one call. Needs the program `steghide` or `outguess` or `jpseek`.
- `steg_steg_status` (listed as `steg_status`): Which steganography extractors are installed and what each reads.

## strings

Needs the program `strings`.

- `strings_exiftool_batch`: Extract EXIF metadata from all files in a directory.
- `strings_exiftool_metadata`: Extract EXIF and metadata from files (images, Office docs, PDFs, executables). Needs the program `exiftool`.
- `strings_file_identify`: Identify file type using magic bytes (libmagic).
- `strings_file_identify_directory`: Identify file types for all files in a directory.
- `strings_floss_extract`: Extract obfuscated, stacked, and decoded strings from a malware sample using FLARE's floss. Needs the program `floss`.
- `strings_hexdump`: Display file content as hex dump.
- `strings_read_text`: Read a text document (XML, JSON, INI, script, log, task definition) as decoded text — the reader for files that are neither binary containers (strings.\*) nor tabular exports (table.\*).
- `strings_stat_file`: Display filesystem metadata for a file: timestamps, permissions, inode, size.
- `strings_strings_extract` (listed as `strings_extract`): Extract printable ASCII and Unicode strings from a binary file.
- `strings_strings_grep` (listed as `strings_grep`): Extract strings from a file and filter by regex pattern.
- `strings_xxd_dump`: Display file content as xxd hex dump (more readable than hexdump for some cases).

## table

- `table_table_grep` (listed as `table_grep`): Regex search across ALL cells of a tabular evidence file or a SQLite database (every table, or the one sheet names); returns each matching row with the column that hit.
- `table_table_pivot` (listed as `table_pivot`): Group-by / count: frequency of each distinct value combination of the group_by columns (after optional where filter).
- `table_table_query` (listed as `table_query`): Filter/sort rows from a tabular evidence file (xlsx/csv/tsv/jsonl) or a SQLite database.
- `table_table_schema` (listed as `table_schema`): Discover the structure of a tabular evidence file (xlsx/csv/tsv/jsonl) or of a SQLite database: sheets (a workbook's sheets, a database's tables), column names, row counts, which columns hold no value in any row (columns_without_values, or columns_with_values when those are the fewer), and per-column example values sampled from the first rows.

## thumbcache

- `thumbcache_extract`: Write out the pictures of Explorer thumbnail caches (thumbcache\_\*.db, Vista and later; Thumbs.db, XP) with Vinetto and list them, one tab-separated row per picture in output_dir/thumbnails\_&lt;source name&gt;\_&lt;8 hex of the path&gt;.tsv (tsv in the result; each cache's pictures in &lt;cache name&gt;\_&lt;8 hex&gt;.thumbs/, so two profiles or hosts never share a file): cache file, entry id, picture file, width, height. Needs the program `vinetto`.

## tsk

Needs the programs `fls`, `icat`, `mmls`, `istat`.

- `tsk_tsk_blkcalc` (listed as `tsk_blkcalc`): Convert between disk and image block addresses.
- `tsk_tsk_blkcat` (listed as `tsk_blkcat`): Extract raw content of a specific data block.
- `tsk_tsk_blkls` (listed as `tsk_blkls`): Extract raw disk blocks for carving.
- `tsk_tsk_blkstat` (listed as `tsk_blkstat`): Display statistics on a specific data block (allocation status, containing file).
- `tsk_tsk_ffind` (listed as `tsk_ffind`): Find the filename(s) for a given inode number.
- `tsk_tsk_fls` (listed as `tsk_fls`): List files and directories in a disk image, including deleted entries (marked \*).
- `tsk_tsk_fsstat` (listed as `tsk_fsstat`): Filesystem metadata: NTFS version, cluster size, MFT offset, volume ID.
- `tsk_tsk_hfind` (listed as `tsk_hfind`): Look up a file hash in a hash database (NSRL, hashkeeper, md5sum format).
- `tsk_tsk_icat` (listed as `tsk_icat`): Extract file content by inode number to output_path.
- `tsk_tsk_ils` (listed as `tsk_ils`): List inodes in a filesystem.
- `tsk_tsk_index_find` (listed as `tsk_index_find`): Find files inside the case's disk images in the contents index built at intake (every image listed once with fls), without running fls.
- `tsk_tsk_indxparse` (listed as `tsk_indxparse`): Parse a directory's NTFS index ($I30 INDX records) with INDXParse.py and recover the entries left in its slack: files the directory once listed that were deleted or renamed, which MFTECmd and Vol3 miss. Needs the program `INDXParse.py`.
- `tsk_tsk_istat` (listed as `tsk_istat`): Display inode metadata: MAC times, size, allocated blocks, file type.
- `tsk_tsk_jcat` (listed as `tsk_jcat`): Output the contents of an ext3/ext4 journal entry by inode number.
- `tsk_tsk_jls` (listed as `tsk_jls`): List journal entries from an ext3/ext4 filesystem.
- `tsk_tsk_mactime` (listed as `tsk_mactime`): Generate a MAC timeline from a bodyfile (output of fls -m).
- `tsk_tsk_mmcat` (listed as `tsk_mmcat`): Output the contents of a partition slot (raw partition data).
- `tsk_tsk_mmls` (listed as `tsk_mmls`): Display partition table (MBR and GPT) — get sector offsets for mounting.
- `tsk_tsk_mmstat` (listed as `tsk_mmstat`): Display statistics about the volume system (disk layout metadata).
- `tsk_tsk_recover` (listed as `tsk_recover`): Extract the files of one directory tree from a disk image.
- `tsk_tsk_resolve_path` (listed as `tsk_resolve_path`): Resolve a path \*inside\* a disk image to its inode by walking the directories one level at a time (case-insensitive), e.g. fs_path="Windows/System32/winevt/Logs".
- `tsk_tsk_sigfind` (listed as `tsk_sigfind`): Find a hex byte signature in a disk image.
- `tsk_tsk_sorter` (listed as `tsk_sorter`): Sort files from a disk image into categories based on file type.

## velo

Needs the program `velociraptor`.

- `velo_client_info`: Full record for a single client (id, OS, labels, last_seen_at, IP).
- `velo_collect_artifact`: Kick off a one-shot artifact collection on a client.
- `velo_get_client_event_table`: Show the artifacts currently in the global client monitoring table.
- `velo_get_collection_results`: Fetch rows produced by a completed flow's artifact source.
- `velo_list_clients`: List all clients enrolled with the Velociraptor server.
- `velo_query`: Run an arbitrary VQL statement.
- `velo_update_client_event_table`: Replace the global client monitoring table with the given artifact set.
- `velo_upload_artifact_yaml`: Register (or update) a custom artifact on the Velociraptor server.
- `velo_wait_for_flow`: Block until a flow reaches a terminal state (FINISHED or ERROR).

## vol

Needs the program `vol`.

- `vol_vol_amcache` (listed as `vol_amcache`): Extract Amcache.hve entries from a running system — program execution evidence.
- `vol_vol_cachedump` (listed as `vol_cachedump`): Extract cached domain credentials (DCC2 hashes) from memory.
- `vol_vol_callbacks` (listed as `vol_callbacks`): List kernel notification callbacks (PsSetCreateProcessNotifyRoutine, etc.).
- `vol_vol_cmdline` (listed as `vol_cmdline`): Extract command-line arguments for all or a specific process.
- `vol_vol_cmdscanner` (listed as `vol_cmdscanner`): Scan for COMMAND_HISTORY and CONSOLE_INFORMATION structures — console input history.
- `vol_vol_consoles` (listed as `vol_consoles`): Extract console I/O buffers — what was typed and displayed in cmd.exe windows.
- `vol_vol_devicetree` (listed as `vol_devicetree`): Display driver/device object tree — shows device stacking for rootkit detection.
- `vol_vol_dlllist` (listed as `vol_dlllist`): List loaded DLLs per process.
- `vol_vol_driverirp` (listed as `vol_driverirp`): List IRP handlers for all drivers — used to find hooked dispatch routines.
- `vol_vol_driverscan` (listed as `vol_driverscan`): Scan for DRIVER_OBJECT structures in pool memory.
- `vol_vol_dumpfiles` (listed as `vol_dumpfiles`): Dump files from memory by virtual address (from filescan output) or PID.
- `vol_vol_envars` (listed as `vol_envars`): Extract environment variables per process (reveals working dir, injected vars).
- `vol_vol_filescan` (listed as `vol_filescan`): Scan for FILE_OBJECT structures — lists all files cached in memory.
- `vol_vol_getsids` (listed as `vol_getsids`): Extract security identifiers (SIDs) associated with processes.
- `vol_vol_handles` (listed as `vol_handles`): List open handles per process (files, registry keys, mutexes, events, threads).
- `vol_vol_hashdump` (listed as `vol_hashdump`): Dump NTLM password hashes from SAM and SYSTEM hives in memory.
- `vol_vol_hollowprocesses` (listed as `vol_hollowprocesses`): Detect process hollowing by comparing VAD entries against PEB module list.
- `vol_vol_info` (listed as `vol_info`): Display OS version, architecture, and kernel build from a memory image.
- `vol_vol_ldrmodules` (listed as `vol_ldrmodules`): Cross-reference loaded modules across PEB/VAD/LDR lists.
- `vol_vol_linux_check_modules` (listed as `vol_linux_check_modules`): Detect hidden kernel modules on Linux — compares sysfs vs module list.
- `vol_vol_linux_lsmod` (listed as `vol_linux_lsmod`): List loaded Linux kernel modules.
- `vol_vol_linux_lsof` (listed as `vol_linux_lsof`): List open files per Linux process.
- `vol_vol_linux_malfind` (listed as `vol_linux_malfind`): Find suspicious memory regions in Linux processes.
- `vol_vol_linux_netstat` (listed as `vol_linux_netstat`): Linux network connections from memory.
- `vol_vol_linux_pslist` (listed as `vol_linux_pslist`): List Linux processes.
- `vol_vol_linux_psscan` (listed as `vol_linux_psscan`): Scan for Linux TASK_STRUCT objects.
- `vol_vol_linux_pstree` (listed as `vol_linux_pstree`): Linux process hierarchy.
- `vol_vol_lsadump` (listed as `vol_lsadump`): Dump LSA secrets from memory (service account passwords, auto-logon creds).
- `vol_vol_malfind` (listed as `vol_malfind`): Find RWX memory regions with PE headers or shellcode — primary injection scanner.
- `vol_vol_memmap` (listed as `vol_memmap`): Show or dump memory map for a process.
- `vol_vol_mftscan` (listed as `vol_mftscan`): Scan for MFT entries in memory — finds files not in the live filesystem.
- `vol_vol_modscan` (listed as `vol_modscan`): Pool-tag scan for kernel modules — finds hidden/unlinked drivers.
- `vol_vol_modules` (listed as `vol_modules`): List loaded kernel modules via linked list walk.
- `vol_vol_mutantscan` (listed as `vol_mutantscan`): Scan for mutex objects — malware often uses mutexes to prevent reinfection.
- `vol_vol_netscan` (listed as `vol_netscan`): Pool-tag scan for network connections — finds historical/closed connections too.
- `vol_vol_netstat` (listed as `vol_netstat`): Walk TCP/IP structures — active connections at capture time.
- `vol_vol_pebmasquerade` (listed as `vol_pebmasquerade`): Detect PEB masquerading — process pretending to be a different executable.
- `vol_vol_privileges` (listed as `vol_privileges`): List token privileges per process (look for SeDebugPrivilege, SeTcbPrivilege).
- `vol_vol_pslist` (listed as `vol_pslist`): List processes via EPROCESS linked list walk.
- `vol_vol_psscan` (listed as `vol_psscan`): Scan for EPROCESS pool tags — finds hidden and exited processes.
- `vol_vol_pstree` (listed as `vol_pstree`): Display process hierarchy with parent-child relationships.
- `vol_vol_psxview` (listed as `vol_psxview`): Cross-reference process lists (pslist, psscan, sessions, etc.) to find hidden processes.
- `vol_vol_registry_amcache` (listed as `vol_registry_amcache`): Extract Amcache entries from memory (program execution evidence).
- `vol_vol_registry_hivelist` (listed as `vol_registry_hivelist`): List all loaded registry hives and their virtual addresses.
- `vol_vol_registry_hivescan` (listed as `vol_registry_hivescan`): Pool-tag scan for registry hives — finds unloaded/hidden hives.
- `vol_vol_registry_printkey` (listed as `vol_registry_printkey`): Print a registry key and its values from memory.
- `vol_vol_scheduled_tasks` (listed as `vol_scheduled_tasks`): Extract scheduled tasks from registry in memory.
- `vol_vol_sessions` (listed as `vol_sessions`): List active user sessions.
- `vol_vol_shimcachemem` (listed as `vol_shimcachemem`): Extract AppCompatCache (ShimCache) from memory — execution evidence with timestamps.
- `vol_vol_ssdt` (listed as `vol_ssdt`): Display the System Service Descriptor Table — detect SSDT hooks.
- `vol_vol_suspicious_threads` (listed as `vol_suspicious_threads`): Find threads with suspicious start addresses (e.g. starting in non-image memory).
- `vol_vol_svcdiff` (listed as `vol_svcdiff`): Diff services found via SCM vs pool scan to detect hidden services.
- `vol_vol_svclist` (listed as `vol_svclist`): List services via SCM (Service Control Manager) structures.
- `vol_vol_svcscan` (listed as `vol_svcscan`): Enumerate services via pool scan — finds hidden and deleted services still in memory.
- `vol_vol_symbol_check` (listed as `vol_symbol_check`): Pre-flight check: verify the memory image exists and Volatility 3 symbol files are cached.
- `vol_vol_symlinkscan` (listed as `vol_symlinkscan`): Scan for symbolic link objects in kernel pool memory.
- `vol_vol_thrdscan` (listed as `vol_thrdscan`): Scan for ETHREAD objects — thread-level investigation.
- `vol_vol_timeliner` (listed as `vol_timeliner`): Generate a unified timeline of all memory artifacts.
- `vol_vol_unhooked_system_calls` (listed as `vol_unhooked_system_calls`): Compare SSDT entries to expected values to find unhooked system calls.
- `vol_vol_userassist` (listed as `vol_userassist`): Extract UserAssist registry entries — GUI execution evidence (programs run via Explorer).
- `vol_vol_vadinfo` (listed as `vol_vadinfo`): Inspect Virtual Address Descriptor tree for a process — all memory regions.
- `vol_vol_vadwalk` (listed as `vol_vadwalk`): Walk the VAD tree structure for a process.
- `vol_vol_vadyarascan` (listed as `vol_vadyarascan`): YARA scan of process VAD regions directly from memory.
- `vol_vol_yarascan` (listed as `vol_yarascan`): YARA scan across all process memory regions.

## winsearch

- `winsearch_index_export`: Export the Windows search index of Windows 11 (Windows.db, SQLite, under ProgramData/Microsoft/Search/Data/Applications/Windows) to one tab-separated file per property store under output_dir/&lt;name&gt;\_&lt;8 hex of the path&gt;.export/ (export_dir in the result, so two hosts' indexes never share a folder): a row per indexed item (WorkId), a column per Windows property it holds (System.ItemPathDisplay, System.DateModified, System.Search.AutoSummary, ...), dates as UTC times.

## yara

Needs the Python module `yara`.

- `yara_yara_compile_check` (listed as `yara_compile_check`): Compile and validate a YARA rule file without scanning anything.
- `yara_yara_scan_directory` (listed as `yara_scan_directory`): Scan all files in a directory with YARA rules.
- `yara_yara_scan_file` (listed as `yara_scan_file`): Scan a single file with YARA rules.
- `yara_yara_scan_memory_image` (listed as `yara_scan_memory_image`): Scan a full memory image (e.g. ws01-memory.img) with YARA rules.
- `yara_yara_scan_process_memory` (listed as `yara_scan_process_memory`): Scan a process memory dump file with YARA rules.
- `yara_yara_scan_strings` (listed as `yara_scan_strings`): Scan a file using an inline YARA rule string.
