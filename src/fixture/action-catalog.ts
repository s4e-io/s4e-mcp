/**
 * Fixture action catalog mirrored from api.test.s4e.dev (read-only list_actions).
 * Pull date: 2026-12-04.
 * Synthetic task-36 actions are marked synthetic: true and kept for tests.
 * Descriptions truncated to the first sentence; hosts/emails in descriptions replaced with placeholders.
 * suggested_custom_parameters kept exactly as returned by the live API (per-action shape).
 */

export type FixtureActionCatalogItem = {
  action_uniq_uuid: string;
  name: string;
  description: string;
  suggested_custom_parameters?: unknown;
  estimated_time: number;
  scan_slugs: string[] | null;
  interval: number | null;
  synthetic?: boolean;
};

export const FIXTURE_ACTION_CATALOG: FixtureActionCatalogItem[] = 
[
  {
    "action_uniq_uuid": "insights-mailer",
    "name": "Insights Emailer",
    "description": "Sends the S4E Insights Report by email on the assignment schedule.",
    "suggested_custom_parameters": {
      "subscriptions": [
        {
          "assets_per_port": 10,
          "email": [
            "soc@example.com",
            "network@example.com"
          ],
          "group_by_port": true,
          "label": "Weekly insights",
          "max_rows": 5,
          "ports_exclude": [
            80,
            443
          ],
          "rows": {
            "non_web_ports": 25
          },
          "sections": [
            "security_score",
            "missing_port_services",
            "not_advanced_security_assets",
            "newly_added_assets",
            "asset_sources",
            "active_passive_ports",
            "top_services",
            "non_web_ports",
            "ai_driven_scans",
            "crawler_url_changes",
            "http_status_codes",
            "asset_findings",
            "ssl_expiry",
            "waf"
          ]
        }
      ]
    },
    "estimated_time": 60,
    "scan_slugs": null,
    "interval": null
  },
  {
    "action_uniq_uuid": "f0893288-d0a0-4969-9626-c854ea4eabb3",
    "name": "Live Host Sweep",
    "description": "Finds out which of your assets are reachable right now and keeps them tagged as live-detected.",
    "suggested_custom_parameters": [
      {
        "default": "icmp,tcp,udp",
        "description": "How to check a host: icmp (ping), tcp, udp, or any mix. A host counts as live when it answers any of them. Ping alone is the fastest; tcp and udp also find hosts that block ping.",
        "key": "methods",
        "required": false,
        "type": "string"
      },
      {
        "description": "Your own list of TCP ports to try, instead of the 20 most common ones (up to 20, comma separated).",
        "key": "tcp_ports",
        "required": false,
        "type": "string"
      },
      {
        "description": "TCP ports to try on top of the default list, for example a service port your hosts always expose (up to 20).",
        "key": "extra_tcp_ports",
        "required": false,
        "type": "string"
      },
      {
        "description": "Your own list of UDP ports to try, instead of the 10 common ones such as DNS, NTP and SNMP (up to 20).",
        "key": "udp_ports",
        "required": false,
        "type": "string"
      },
      {
        "default": 2,
        "description": "Seconds to wait for a host to answer (0.2-10). Raise it for slow or distant networks.",
        "key": "timeout",
        "required": false,
        "type": "number"
      },
      {
        "default": 1,
        "description": "How many more times to try a host that did not answer (0-3).",
        "key": "retries",
        "required": false,
        "type": "number"
      },
      {
        "default": 1000,
        "description": "Checks sent per second (100-10000). Lower it if your firewall or intrusion detection reacts to the traffic; raise it to finish large inventories faster.",
        "key": "rate",
        "required": false,
        "type": "number"
      },
      {
        "description": "Check only assets that have one of these tags (comma separated).",
        "key": "include_tags",
        "required": false,
        "type": "string"
      },
      {
        "description": "Skip assets that have one of these tags, for example hosts you know block every probe.",
        "key": "exclude_tags",
        "required": false,
        "type": "string"
      },
      {
        "description": "Check only assets inside these IPs, CIDR blocks or IP ranges (up to 20).",
        "key": "cidrs",
        "required": false,
        "type": "string"
      },
      {
        "default": true,
        "description": "Remove the tag from hosts that stopped answering. Turn it off to keep the tag on every host ever seen live.",
        "key": "remove_when_down",
        "required": false,
        "type": "boolean"
      }
    ],
    "estimated_time": 10,
    "scan_slugs": null,
    "interval": null
  },
  {
    "action_uniq_uuid": "c0f0616a-1fe1-493e-b9e0-8cde513b6dfc",
    "name": "SNMP Inventory Enrichment",
    "description": "Collects an SNMP inventory snapshot (hostname, platform, uptime, location and, optionally, interfaces, IP addresses, hardware and installed software) and keeps it in the asset description.",
    "suggested_custom_parameters": [
      {
        "default": "auto",
        "description": "auto tries SNMPv3 first (when a username is set), then SNMPv2c.",
        "enum": [
          "auto",
          "2c",
          "3"
        ],
        "key": "snmp_version",
        "required": false,
        "type": "string"
      },
      {
        "description": "SNMPv3 USM username.",
        "key": "username",
        "required": false,
        "type": "string"
      },
      {
        "description": "SNMPv3 authentication passphrase (minimum 8 characters).",
        "key": "auth_secret",
        "required": false,
        "type": "password"
      },
      {
        "description": "SNMPv3 privacy passphrase (minimum 8 characters).",
        "key": "privacy_secret",
        "required": false,
        "type": "password"
      },
      {
        "default": "SHA256",
        "description": "SNMPv3 authentication protocol.",
        "enum": [
          "MD5",
          "SHA",
          "SHA224",
          "SHA256",
          "SHA384",
          "SHA512"
        ],
        "key": "auth_protocol",
        "required": false,
        "type": "string"
      },
      {
        "default": "AES128",
        "description": "SNMPv3 privacy protocol.",
        "enum": [
          "DES",
          "AES128",
          "AES192",
          "AES256"
        ],
        "key": "privacy_protocol",
        "required": false,
        "type": "string"
      },
      {
        "description": "SNMPv3 context name, when the device uses one.",
        "key": "context_name",
        "required": false,
        "type": "string"
      },
      {
        "description": "SNMPv2c community.",
        "key": "community",
        "required": false,
        "type": "password"
      },
      {
        "default": true,
        "description": "Try the read-only public community when no community is supplied.",
        "key": "try_public",
        "required": false,
        "type": "boolean"
      },
      {
        "default": "system",
        "description": "Comma separated data to collect. system is always collected; optional tables: interfaces, ip_addresses, entity, software.",
        "key": "data_groups",
        "required": false,
        "type": "string"
      },
      {
        "description": "Comma separated extra scalar OIDs to read (up to 20).",
        "key": "custom_oids",
        "required": false,
        "type": "string"
      },
      {
        "default": 50,
        "description": "Maximum rows read per table group (1-500).",
        "key": "max_rows",
        "required": false,
        "type": "number"
      },
      {
        "default": "section_only",
        "description": "section_only replaces only the SNMP block; overwrite replaces the whole asset description with the SNMP block.",
        "enum": [
          "section_only",
          "overwrite"
        ],
        "key": "update_mode",
        "required": false,
        "type": "string"
      },
      {
        "default": "keep_existing",
        "description": "keep_existing leaves the last collected block untouched when a device does not answer; write_status replaces it with a no response note.",
        "enum": [
          "keep_existing",
          "write_status"
        ],
        "key": "on_no_response",
        "required": false,
        "type": "string"
      },
      {
        "default": 161,
        "description": "SNMP UDP port. Interval runs select assets with this port open.",
        "key": "port",
        "required": false,
        "type": "number"
      },
      {
        "default": 2,
        "description": "Per-request timeout in seconds (0.5-10).",
        "key": "timeout",
        "required": false,
        "type": "number"
      },
      {
        "default": 0,
        "description": "Retries per request (0-2).",
        "key": "retries",
        "required": false,
        "type": "number"
      },
      {
        "description": "Comma separated asset tag names. Only assets carrying at least one of them are queried.",
        "key": "include_tags",
        "required": false,
        "type": "string"
      },
      {
        "description": "Comma separated asset tag names. Assets carrying any of them are skipped.",
        "key": "exclude_tags",
        "required": false,
        "type": "string"
      },
      {
        "description": "Comma separated IPs, CIDRs or IP ranges (up to 20). Only assets whose IP falls inside are queried; assets without an IP are skipped.",
        "key": "cidrs",
        "required": false,
        "type": "string"
      },
      {
        "default": false,
        "description": "Try the SNMP connection even when the port is not recorded as open. Only accepted together with include_tags or cidrs.",
        "key": "force",
        "required": false,
        "type": "boolean"
      },
      {
        "description": "Several credential sets, each for its own assets. A list of objects with a name, a selector (include_tags, exclude_tags, cidrs, force) and credentials (snmp_version, username, auth_secret, privacy_secret, auth_protocol, privacy_protocol, context_name, community, try_public). The first matching profile is used for an asset. When profiles is set, credentials and selectors are not accepted at the top level. See the action description for an example.",
        "key": "profiles",
        "required": false,
        "type": "array"
      }
    ],
    "estimated_time": 8,
    "scan_slugs": null,
    "interval": null
  },
  {
    "action_uniq_uuid": "358fa5b7-1860-478a-a00b-4ce6ddb2f72b",
    "name": "Cyber Drill: Linux Lateral Movement Recon",
    "description": "Connects over SSH and mimics the reconnaissance an operator performs to move laterally: it discovers pivot targets (known_hosts, ssh config, authorized_keys, shell history, /etc/hosts, ansible inventory, ARP), maps the local network (routes, interfaces, DNS), reviews active connections, discovers NFS/SMB shares, and runs a bounded connect-only probe of discovered neighbours on common lateral-movement ports (SSH, SMB, RDP, WinRM, databases, NFS).",
    "suggested_custom_parameters": [
      {
        "description": "Target Linux host IP or DNS name. Falls back to DEFAULT_LINUX_SERVER_IP from user_config.",
        "key": "server_ip",
        "required": false,
        "type": "string"
      },
      {
        "description": "Remote SSH username. Falls back to DEFAULT_LINUX_SERVER_USERNAME.",
        "key": "username",
        "required": false,
        "type": "string"
      },
      {
        "description": "Remote SSH password. Falls back to DEFAULT_LINUX_SERVER_PASSWORD.",
        "key": "password",
        "required": false,
        "type": "string"
      },
      {
        "default": 22,
        "description": "SSH TCP port.",
        "key": "port",
        "required": false,
        "type": "integer"
      },
      {
        "default": 30,
        "description": "SSH connection/command timeout in seconds.",
        "key": "timeout",
        "required": false,
        "type": "integer"
      }
    ],
    "estimated_time": 90,
    "scan_slugs": null,
    "interval": null
  },
  {
    "action_uniq_uuid": "c1c99b2f-eae6-4d47-8da3-47cad3dd072f",
    "name": "Cyber Drill: Linux Credential Harvest Test",
    "description": "Connects over SSH and runs read-only checks that mimic an operator hunting for secrets: it reads /etc/shadow, SSH/GPG private keys, credential files (AWS, GCP, Azure, Docker, git, kube, DB, .env), environment and process command lines, shell history, container/k8s tokens, and the cloud instance metadata API.",
    "suggested_custom_parameters": [
      {
        "description": "Target Linux host IP or DNS name. Falls back to DEFAULT_LINUX_SERVER_IP from user_config.",
        "key": "server_ip",
        "required": false,
        "type": "string"
      },
      {
        "description": "Remote SSH username. Falls back to DEFAULT_LINUX_SERVER_USERNAME.",
        "key": "username",
        "required": false,
        "type": "string"
      },
      {
        "description": "Remote SSH password. Falls back to DEFAULT_LINUX_SERVER_PASSWORD.",
        "key": "password",
        "required": false,
        "type": "string"
      },
      {
        "default": 22,
        "description": "SSH TCP port.",
        "key": "port",
        "required": false,
        "type": "integer"
      },
      {
        "default": 30,
        "description": "SSH connection/command timeout in seconds.",
        "key": "timeout",
        "required": false,
        "type": "integer"
      }
    ],
    "estimated_time": 120,
    "scan_slugs": null,
    "interval": null
  },
  {
    "action_uniq_uuid": "66bd988c-86ec-4cd0-887d-dd7214bfd98d",
    "name": "Cyber Drill: Linux User Sudo Local Admin Test",
    "description": "Controlled Linux account lifecycle simulation over SSH: it creates a temporary local user, grants sudo/wheel privileges, verifies membership, and deletes the account within the same run.",
    "suggested_custom_parameters": [
      {
        "description": "Target Linux host IP or DNS name. Falls back to DEFAULT_LINUX_SERVER_IP from user_config.",
        "key": "server_ip",
        "required": false,
        "type": "string"
      },
      {
        "description": "Remote SSH username. Falls back to DEFAULT_LINUX_SERVER_USERNAME.",
        "key": "username",
        "required": false,
        "type": "string"
      },
      {
        "description": "Remote SSH password. Falls back to DEFAULT_LINUX_SERVER_PASSWORD.",
        "key": "password",
        "required": false,
        "type": "string"
      },
      {
        "default": 22,
        "description": "SSH TCP port.",
        "key": "port",
        "required": false,
        "type": "integer"
      },
      {
        "default": 30,
        "description": "SSH connection/command timeout in seconds.",
        "key": "timeout",
        "required": false,
        "type": "integer"
      }
    ],
    "estimated_time": 60,
    "scan_slugs": null,
    "interval": null
  },
  {
    "action_uniq_uuid": "d15572f2-d23c-4684-8c8c-aac8a035707c",
    "name": "Cyber Drill: Linux Mitre - 10 Recon Commands",
    "description": "Connects to a remote Linux host over SSH and runs 10 read-only reconnaissance commands mapped to MITRE ATT&CK, chosen to generate SIEM, EDR, and auditd telemetry.",
    "suggested_custom_parameters": [
      {
        "description": "Target Linux host IP or DNS name. Falls back to DEFAULT_LINUX_SERVER_IP from user_config.",
        "key": "server_ip",
        "required": false,
        "type": "string"
      },
      {
        "description": "Remote SSH username. Falls back to DEFAULT_LINUX_SERVER_USERNAME.",
        "key": "username",
        "required": false,
        "type": "string"
      },
      {
        "description": "Remote SSH password. Falls back to DEFAULT_LINUX_SERVER_PASSWORD.",
        "key": "password",
        "required": false,
        "type": "string"
      },
      {
        "default": 22,
        "description": "SSH TCP port.",
        "key": "port",
        "required": false,
        "type": "integer"
      },
      {
        "default": 30,
        "description": "SSH connection/command timeout in seconds.",
        "key": "timeout",
        "required": false,
        "type": "integer"
      }
    ],
    "estimated_time": 120,
    "scan_slugs": null,
    "interval": null
  },
  {
    "action_uniq_uuid": "ccc0d73d-9986-45c0-8d79-9699ac868f10",
    "name": "External API Asset Sync",
    "description": "Fetches your organization's domain list from an external API endpoint, compares it with the assets already in your inventory, and adds the missing ones as automatically verified assets.",
    "suggested_custom_parameters": {
      "api_url": "https://example.com/api/asset-list",
      "authorization": "your-api-key",
      "request_body": "param=value"
    },
    "estimated_time": 120,
    "scan_slugs": null,
    "interval": null
  },
  {
    "action_uniq_uuid": "findings-mailer",
    "name": "Findings Emailer",
    "description": "Sends a periodic findings digest.",
    "suggested_custom_parameters": {
      "only_new_findings": true,
      "subscriptions": [
        {
          "asset_filter": [
            "app.example.com",
            "10.0.0.0/24",
            "*.example.com"
          ],
          "email": [
            "soc@example.com",
            "leadership@example.com"
          ],
          "label": "Production findings",
          "max_findings": 50,
          "only_new_findings": true,
          "severity_filter": [
            "critical",
            "high",
            "medium",
            "low",
            "informational"
          ],
          "shareable": {
            "ai_solutionable": false,
            "commentable": false,
            "lang": "en",
            "rescanable": true
          },
          "status_filter": [
            "open",
            "fixed",
            "request for approval",
            "accepted risk",
            "false positive",
            "support ongoing",
            "no need action",
            "re-opened",
            "in-progress"
          ],
          "tag_filter": [
            "Production",
            "DMZ"
          ]
        }
      ]
    },
    "estimated_time": 60,
    "scan_slugs": null,
    "interval": null
  },
  {
    "action_uniq_uuid": "7a1388f3-8121-41f2-8c90-e077f4467f02",
    "name": "test",
    "description": "testt",
    "suggested_custom_parameters": {},
    "estimated_time": 100,
    "scan_slugs": [
      "technology-identifier"
    ],
    "interval": null
  },
  {
    "action_uniq_uuid": "44b32af1-9426-4b4d-97ef-b628697c55ce",
    "name": "Accessibility Alert for Internal Asset",
    "description": "Fetches all assets for the assigned user, filters them by prefix (e.g.",
    "suggested_custom_parameters": {
      "assets": [
        "example.com"
      ],
      "cidr": "192.168.0.0/16",
      "prefix": [
        "test",
        "dev",
        "uat",
        "demo",
        "staging",
        "beta",
        "qa",
        "preprod",
        "poc"
      ]
    },
    "estimated_time": 120,
    "scan_slugs": null,
    "interval": null
  },
  {
    "action_uniq_uuid": "f3c7a1d5-2e8b-4f9c-a6d4-1b3e5a7c9f2d",
    "name": "AI Asset Classifier",
    "description": "Automatically classifies web assets by industry sector and site type using AI-powered content analysis.",
    "suggested_custom_parameters": {
      "overwrite": false,
      "temperature": 0.1
    },
    "estimated_time": 300,
    "scan_slugs": null,
    "interval": 1
  },
  {
    "action_uniq_uuid": "e4e45675-1fce-4ff2-be14-1d04e2a1c424",
    "name": "Cyber Drill: Windows WMI Net User Local Admin Test",
    "description": "Controlled Windows account lifecycle simulation executed remotely via WMI/WinRM.",
    "suggested_custom_parameters": [
      {
        "description": "Target Windows host IP or DNS name. Falls back to DEFAULT_WINDOWS_DOMAIN_SERVER_IP from user_config.",
        "key": "server_ip",
        "required": false,
        "type": "string"
      },
      {
        "default": "",
        "description": "Windows domain or workgroup. Leave empty for a local account.",
        "key": "domain",
        "required": false,
        "type": "string"
      },
      {
        "description": "Remote Windows username. Falls back to DEFAULT_WINDOWS_DOMAIN_SERVER_USERNAME.",
        "key": "username",
        "required": false,
        "type": "string"
      },
      {
        "description": "Remote Windows password. Falls back to DEFAULT_WINDOWS_DOMAIN_SERVER_PASSWORD.",
        "key": "password",
        "required": false,
        "type": "string"
      },
      {
        "default": 30,
        "description": "Per-transport timeout in seconds.",
        "key": "timeout",
        "required": false,
        "type": "integer"
      },
      {
        "default": "ps",
        "description": "Shell interpreter for remote command execution. Accepted values: 'ps' (PowerShell, default), 'cmd' (Command Prompt).",
        "key": "shell",
        "required": false,
        "type": "string"
      }
    ],
    "estimated_time": 60,
    "scan_slugs": null,
    "interval": null
  },
  {
    "action_uniq_uuid": "fd02a6b1-eb46-4fdf-ba96-d8b11886a631",
    "name": "Cyber Drill: Windows Mitre - 10 Recon Commands",
    "description": "Connects to a remote Windows host and runs 10 read-only reconnaissance commands chosen to generate useful SIEM, EDR, and audit telemetry.",
    "suggested_custom_parameters": [
      {
        "description": "Target Windows host IP or DNS name. Falls back to DEFAULT_WINDOWS_DOMAIN_SERVER_IP from user_config.",
        "key": "server_ip",
        "required": false,
        "type": "string"
      },
      {
        "default": "",
        "description": "Windows domain or workgroup. Leave empty for a local account.",
        "key": "domain",
        "required": false,
        "type": "string"
      },
      {
        "description": "Remote Windows username. Falls back to DEFAULT_WINDOWS_DOMAIN_SERVER_USERNAME.",
        "key": "username",
        "required": false,
        "type": "string"
      },
      {
        "description": "Remote Windows password. Falls back to DEFAULT_WINDOWS_DOMAIN_SERVER_PASSWORD.",
        "key": "password",
        "required": false,
        "type": "string"
      },
      {
        "default": [
          "winrm",
          "wmi",
          "psexec",
          "dcom"
        ],
        "description": "Transport order to try during authentication and command execution.",
        "enum": [
          "winrm",
          "wmi",
          "psexec",
          "dcom"
        ],
        "key": "methods",
        "required": false,
        "type": "array"
      },
      {
        "default": [
          "ntlm",
          "basic",
          "negotiate"
        ],
        "description": "WinRM auth transports to try in order when the selected method includes winrm.",
        "enum": [
          "ntlm",
          "basic",
          "negotiate",
          "credssp",
          "kerberos"
        ],
        "key": "winrm_transports",
        "required": false,
        "type": "array"
      },
      {
        "default": 5985,
        "description": "WinRM TCP port.",
        "key": "port_winrm",
        "required": false,
        "type": "integer"
      },
      {
        "default": 445,
        "description": "SMB TCP port used by the PSExec path.",
        "key": "port_smb",
        "required": false,
        "type": "integer"
      },
      {
        "default": 30,
        "description": "Per-transport timeout in seconds.",
        "key": "timeout",
        "required": false,
        "type": "integer"
      },
      {
        "default": "ps",
        "description": "Shell interpreter for remote command execution. Accepted values: 'ps' (PowerShell, default), 'cmd' (Command Prompt).",
        "key": "shell",
        "required": false,
        "type": "string"
      }
    ],
    "estimated_time": 120,
    "scan_slugs": null,
    "interval": null
  },
  {
    "action_uniq_uuid": "d4e5f6a7-b2c3-4901-cdef-123456789012",
    "name": "Cyber Drill: Data Exfiltration Test (Chunked)",
    "description": "Sends random data from the on-prem action pod to an external endpoint using separate HTTP POST requests per chunk.",
    "suggested_custom_parameters": {
      "chunk_mb": 10,
      "target_url": "https://speed.cloudflare.com/__up",
      "timeout_min": 50,
      "volume_gb": 10
    },
    "estimated_time": 900,
    "scan_slugs": null,
    "interval": null
  },
  {
    "action_uniq_uuid": "c3d4e5f6-a1b2-4890-bcde-f12345678901",
    "name": "Cyber Drill: Data Exfiltration Test (Streaming)",
    "description": "Streams random data from the on-prem action pod to an external endpoint in a single HTTP POST.",
    "suggested_custom_parameters": {
      "chunk_mb": 10,
      "target_url": "https://speed.cloudflare.com/__up",
      "timeout_min": 50,
      "volume_gb": 10
    },
    "estimated_time": 600,
    "scan_slugs": null,
    "interval": null
  },
  {
    "action_uniq_uuid": "7432ce72-8d41-4e56-bb82-80fac637854c",
    "name": "TEST - Favicon Finder",
    "description": "Generates a PDF report composed of security-score cards — one card per sub-group or asset cluster within the selected tag.",
    "suggested_custom_parameters": null,
    "estimated_time": 20,
    "scan_slugs": [
      "favicon-finder"
    ],
    "interval": null
  },
  {
    "action_uniq_uuid": "c9d8e7f6-a5b4-3210-dcba-fedcba987654",
    "name": "Cyber Drill: Large Data Download Test",
    "description": "A controlled network traffic simulation tool used in security exercises.",
    "suggested_custom_parameters": {
      "custom_targets": {
        "description": "Custom targets — replace URLs with your own speed-test endpoints",
        "parallel": 4,
        "targets": [
          "https://proof.ovh.net/files/1Gb.dat",
          "http://ipv4.download.thinkbroadband.com/1GB.zip"
        ],
        "timeout_min": 40,
        "volume_gb": 50
      },
      "full_test": {
        "description": "Full exercise — 100 GB, 4 workers, terminates on timeout at 50 minutes",
        "parallel": 4,
        "timeout_min": 50,
        "volume_gb": 100
      },
      "medium_test": {
        "description": "Standard exercise — 25 GB, 4 workers, 20 minutes",
        "parallel": 4,
        "timeout_min": 20,
        "volume_gb": 25
      },
      "quick_test": {
        "description": "Quick validation — 5 GB, 5 minutes, 2 workers",
        "parallel": 2,
        "targets": [
          "https://proof.ovh.net/files/1Gb.dat",
          "http://ipv4.download.thinkbroadband.com/1GB.zip"
        ],
        "timeout_min": 5,
        "volume_gb": 5
      }
    },
    "estimated_time": 3000,
    "scan_slugs": null,
    "interval": null
  },
  {
    "action_uniq_uuid": "b1c2d3e4-f5a6-7890-abcd-ef1234567890",
    "name": "Asset Custom Tag Adder",
    "description": "Tags assets in the 'live' group based on custom_parameters rules.",
    "suggested_custom_parameters": {
      "*.example.com": "tag_name",
      "1.1.1.1": "tag_name",
      "10.0.0.0/24": "tag_name",
      "example.com": "tag_name"
    },
    "estimated_time": 30,
    "scan_slugs": null,
    "interval": null
  },
  {
    "action_uniq_uuid": "03ec2063-4e60-458d-876f-a92b4bfec585",
    "name": "Tag Report: Full Report (Legacy)",
    "description": "Backward-compatible alias for the Full Tag Report action.",
    "suggested_custom_parameters": null,
    "estimated_time": 30,
    "scan_slugs": null,
    "interval": null
  },
  {
    "action_uniq_uuid": "cce7af2f-e0b9-42f8-a5a7-f248abf63643",
    "name": "Tag Report: Top Vulnerabilities & Recommended Actions",
    "description": "Generates a PDF report that highlights the most impactful vulnerabilities found across the selected tag group and pairs each one with a concrete, prioritised remediation action.",
    "suggested_custom_parameters": null,
    "estimated_time": 45,
    "scan_slugs": null,
    "interval": null
  },
  {
    "action_uniq_uuid": "d8c62e0b-39e3-4859-97fc-b70d6d3583c7",
    "name": "Tag Report: Web Exposure",
    "description": "Generates a PDF report analysing the web-facing posture of all assets in the selected tag group.",
    "suggested_custom_parameters": null,
    "estimated_time": 25,
    "scan_slugs": null,
    "interval": null
  },
  {
    "action_uniq_uuid": "a245901a-3221-4454-b6cc-404691c2b6b4",
    "name": "Tag Report: Security Score Trend",
    "description": "Generates a PDF report that visualises the security-score evolution of the selected tag group over the last four weekly intervals.",
    "suggested_custom_parameters": null,
    "estimated_time": 20,
    "scan_slugs": null,
    "interval": null
  },
  {
    "action_uniq_uuid": "a10087b7-bd88-444a-bc3f-481cb4d43f89",
    "name": "Tag Report: Service Monitoring",
    "description": "Generates a PDF report that maps all network services detected on assets within the selected tag group.",
    "suggested_custom_parameters": null,
    "estimated_time": 25,
    "scan_slugs": null,
    "interval": null
  },
  {
    "action_uniq_uuid": "add3389f-551a-429d-b35e-abd9f5e1cbf7",
    "name": "Tag Report: Vulnerability Findings",
    "description": "Generates a PDF report focused on vulnerability findings from the latest scans across all assets in the selected tag group.",
    "suggested_custom_parameters": null,
    "estimated_time": 30,
    "scan_slugs": null,
    "interval": null
  },
  {
    "action_uniq_uuid": "d74e08cb-6c68-4a61-ab4f-f470e2b2f2d2",
    "name": "Tag Report: Asset Inventory",
    "description": "Generates a PDF report providing a structured inventory of all assets associated with the selected tag.",
    "suggested_custom_parameters": null,
    "estimated_time": 25,
    "scan_slugs": null,
    "interval": null
  },
  {
    "action_uniq_uuid": "6632ed5d-d5f9-4506-8c8b-1cc047205297",
    "name": "Tag Report: Full Report",
    "description": "Generates a comprehensive, multi-section PDF report that consolidates every available data dimension for the selected tag group into a single document.",
    "suggested_custom_parameters": null,
    "estimated_time": 45,
    "scan_slugs": null,
    "interval": null
  },
  {
    "action_uniq_uuid": "682b197b-29b3-4d1d-a738-0ec6e6667d21",
    "name": "Tag Report: Group Status Overview",
    "description": "Generates a PDF report composed of security-score cards — one card per sub-group or asset cluster within the selected tag.",
    "suggested_custom_parameters": null,
    "estimated_time": 20,
    "scan_slugs": null,
    "interval": null
  },
  {
    "action_uniq_uuid": "fb1c2419-da7e-481c-a5e7-aa225c2961d1",
    "name": "Tag Report: Executive Summary",
    "description": "Generates a concise executive-summary PDF report scoped to the assets grouped under a specific tag.",
    "suggested_custom_parameters": null,
    "estimated_time": 20,
    "scan_slugs": null,
    "interval": null
  },
  {
    "action_uniq_uuid": "action-uuid-1",
    "name": "[Fixture Synthetic] Param Sweep",
    "description": "Synthetic catalog action for parameter validation tests (array shape).",
    "suggested_custom_parameters": [
      {
        "key": "server_ip",
        "type": "string",
        "required": true,
        "description": "Target host IP"
      },
      {
        "key": "interval_minutes",
        "type": "number",
        "required": false,
        "description": "Optional repeat interval"
      }
    ],
    "estimated_time": 60,
    "scan_slugs": null,
    "interval": null,
    "synthetic": true
  },
  {
    "action_uniq_uuid": "action-uuid-secret",
    "name": "[Fixture Synthetic] Webhook Notifier",
    "description": "Synthetic catalog action for secret-parameter validation tests.",
    "suggested_custom_parameters": [
      {
        "key": "api_token",
        "type": "string",
        "required": true,
        "description": "API token for the webhook"
      },
      {
        "key": "channel",
        "type": "string",
        "required": false,
        "description": "Destination channel name"
      }
    ],
    "estimated_time": 30,
    "scan_slugs": null,
    "interval": null,
    "synthetic": true
  },
  {
    "action_uniq_uuid": "action-uuid-json",
    "name": "[Fixture Synthetic] JSON Params Action",
    "description": "Synthetic catalog action with suggested_custom_parameters as a JSON string.",
    "suggested_custom_parameters": "[{\"key\": \"label\", \"type\": \"string\", \"required\": false, \"description\": \"Optional label\"}]",
    "estimated_time": 15,
    "scan_slugs": null,
    "interval": null,
    "synthetic": true
  }
];

