//! SQLite persistence layer: assets, open ports, scans, change history and scan schedules.

use std::collections::{BTreeSet, HashSet};
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};

use anyhow::Result;
use rusqlite::{params, Connection, OptionalExtension, Row};
use serde::Serialize;

use crate::scanner::HostResult;

const SCHEMA: &str = r#"
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS assets (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    ip              TEXT NOT NULL,
    ip_num          INTEGER NOT NULL DEFAULT 0,
    mac             TEXT,
    vendor          TEXT,
    hostname        TEXT,
    netbios_name    TEXT,
    netbios_domain  TEXT,
    os_guess        TEXT,
    device_type     TEXT,
    snmp_descr      TEXT,
    snmp_name       TEXT,
    snmp_location   TEXT,
    snmp_contact    TEXT,
    http_title      TEXT,
    http_server     TEXT,
    ssh_banner      TEXT,
    ttl             INTEGER,
    status          TEXT NOT NULL DEFAULT 'online',
    notes           TEXT NOT NULL DEFAULT '',
    first_seen      TEXT NOT NULL,
    last_seen       TEXT NOT NULL,
    last_scan_id    INTEGER
);
CREATE INDEX IF NOT EXISTS idx_assets_ip  ON assets(ip);
CREATE INDEX IF NOT EXISTS idx_assets_mac ON assets(mac);

CREATE TABLE IF NOT EXISTS ports (
    asset_id   INTEGER NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    port       INTEGER NOT NULL,
    proto      TEXT NOT NULL DEFAULT 'tcp',
    service    TEXT,
    banner     TEXT,
    last_seen  TEXT NOT NULL,
    PRIMARY KEY (asset_id, port, proto)
);

CREATE TABLE IF NOT EXISTS scans (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    targets        TEXT NOT NULL,
    trigger        TEXT NOT NULL DEFAULT 'manual',
    started_at     TEXT NOT NULL,
    finished_at    TEXT,
    status         TEXT NOT NULL DEFAULT 'running',
    hosts_scanned  INTEGER NOT NULL DEFAULT 0,
    hosts_up       INTEGER NOT NULL DEFAULT 0,
    new_assets     INTEGER NOT NULL DEFAULT 0,
    error          TEXT
);

CREATE TABLE IF NOT EXISTS changes (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    asset_id   INTEGER NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    scan_id    INTEGER,
    at         TEXT NOT NULL,
    field      TEXT NOT NULL,
    old_value  TEXT,
    new_value  TEXT
);
CREATE INDEX IF NOT EXISTS idx_changes_asset ON changes(asset_id);

CREATE TABLE IF NOT EXISTS api_tokens (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    name        TEXT NOT NULL UNIQUE,
    token_hash  TEXT NOT NULL UNIQUE,
    prefix      TEXT NOT NULL,
    created_at  TEXT NOT NULL,
    last_used   TEXT,
    revoked     INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS mcp_audit (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    at           TEXT NOT NULL,
    transport    TEXT NOT NULL,
    client       TEXT,
    remote_addr  TEXT,
    method       TEXT NOT NULL,
    tool         TEXT,
    arguments    TEXT,
    ok           INTEGER NOT NULL,
    error        TEXT,
    rows         INTEGER,
    duration_ms  INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_mcp_audit_at ON mcp_audit(at);

CREATE TABLE IF NOT EXISTS sites (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    name         TEXT NOT NULL UNIQUE COLLATE NOCASE,
    description  TEXT NOT NULL DEFAULT '',
    subnets      TEXT NOT NULL,
    created_at   TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS custom_fields (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    name        TEXT NOT NULL UNIQUE COLLATE NOCASE,
    created_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS asset_custom_values (
    asset_id  INTEGER NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    field_id  INTEGER NOT NULL REFERENCES custom_fields(id) ON DELETE CASCADE,
    value     TEXT NOT NULL,
    PRIMARY KEY (asset_id, field_id)
);

CREATE TABLE IF NOT EXISTS credentials (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    name          TEXT NOT NULL UNIQUE COLLATE NOCASE,
    kind          TEXT NOT NULL DEFAULT 'windows',
    username      TEXT NOT NULL,
    -- DPAPI (LocalMachine) protected password, base64. Never stored in plain text.
    secret        TEXT NOT NULL,
    site_id       INTEGER REFERENCES sites(id) ON DELETE CASCADE,
    created_at    TEXT NOT NULL,
    last_success  TEXT
);

CREATE TABLE IF NOT EXISTS windows_inventory (
    asset_id            INTEGER PRIMARY KEY REFERENCES assets(id) ON DELETE CASCADE,
    collected_at        TEXT NOT NULL,
    credential          TEXT,
    computer_name       TEXT,
    domain              TEXT,
    part_of_domain      INTEGER,
    manufacturer        TEXT,
    model               TEXT,
    system_type         TEXT,
    serial_number       TEXT,
    bios_version        TEXT,
    bios_date           TEXT,
    os_name             TEXT,
    os_version          TEXT,
    os_build            TEXT,
    os_arch             TEXT,
    os_install_date     TEXT,
    last_boot           TEXT,
    last_user           TEXT,
    cpu                 TEXT,
    cpu_count           INTEGER,
    cores               INTEGER,
    logical_processors  INTEGER,
    memory_mb           INTEGER,
    min_free_pct        REAL,
    disks               TEXT,
    nics                TEXT
);

CREATE TABLE IF NOT EXISTS software (
    asset_id      INTEGER NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    name          TEXT NOT NULL,
    product       TEXT NOT NULL,
    version       TEXT,
    publisher     TEXT,
    install_date  TEXT,
    arch          TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (asset_id, name, arch)
);
CREATE INDEX IF NOT EXISTS idx_software_product ON software(product);

CREATE TABLE IF NOT EXISTS services (
    asset_id        INTEGER NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    name            TEXT NOT NULL,
    display_name    TEXT,
    state           TEXT,
    start_mode      TEXT,
    start_name      TEXT,
    path            TEXT,
    unquoted_path   INTEGER NOT NULL DEFAULT 0,
    custom_account  INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (asset_id, name)
);

CREATE TABLE IF NOT EXISTS hotfixes (
    asset_id      INTEGER NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    hotfix_id     TEXT NOT NULL,
    description   TEXT,
    installed_on  TEXT,
    PRIMARY KEY (asset_id, hotfix_id)
);

CREATE TABLE IF NOT EXISTS schedules (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    name              TEXT NOT NULL,
    targets           TEXT NOT NULL,
    interval_minutes  INTEGER NOT NULL,
    enabled           INTEGER NOT NULL DEFAULT 1,
    last_run          TEXT,
    created_at        TEXT NOT NULL
);
"#;

pub fn now() -> String {
    chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string()
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct Asset {
    pub id: i64,
    pub ip: String,
    pub mac: Option<String>,
    pub vendor: Option<String>,
    pub hostname: Option<String>,
    pub netbios_name: Option<String>,
    pub netbios_domain: Option<String>,
    pub os_guess: Option<String>,
    pub device_type: Option<String>,
    pub snmp_descr: Option<String>,
    pub snmp_name: Option<String>,
    pub snmp_location: Option<String>,
    pub snmp_contact: Option<String>,
    pub http_title: Option<String>,
    pub http_server: Option<String>,
    pub ssh_banner: Option<String>,
    pub ttl: Option<i64>,
    pub status: String,
    pub notes: String,
    pub first_seen: String,
    pub last_seen: String,
    pub open_ports: i64,
    pub site_id: Option<i64>,
    pub site: Option<String>,
    /// True when IT pinned the asset to its site by hand (auto-assignment won't move it).
    pub site_manual: bool,
    pub name_override: Option<String>,
    pub asset_tag: Option<String>,
    pub serial_number: Option<String>,
    pub manufacturer: Option<String>,
    pub model: Option<String>,
    pub owner: Option<String>,
    pub department: Option<String>,
    pub cost_center: Option<String>,
    pub location: Option<String>,
    pub purchase_date: Option<String>,
    pub po_number: Option<String>,
    pub supplier: Option<String>,
    pub warranty_end: Option<String>,
    /// Where the record came from: scanner, manual, import, api.
    pub source: String,
    /// How the scanner last established the device was up (tcp, ping, netbios, snmp, arp).
    pub detected_by: Option<String>,
    pub scan_count: i64,
    /// Credentialed inventory: "ok", "error" or None (never attempted).
    pub inventory_status: Option<String>,
    pub inventory_error: Option<String>,
    pub inventory_at: Option<String>,
}

impl Asset {
    /// Best human-friendly name for the asset.
    pub fn display_name(&self) -> String {
        self.name_override
            .clone()
            .filter(|s| !s.is_empty())
            .or_else(|| self.netbios_name.clone())
            .or_else(|| self.hostname.clone())
            .or_else(|| self.snmp_name.clone())
            .or_else(|| (!self.ip.is_empty()).then(|| self.ip.clone()))
            .unwrap_or_else(|| format!("(unnamed #{})", self.id))
    }

    /// Value of an editable column by name.
    pub fn editable(&self, column: &str) -> Option<String> {
        match column {
            "name_override" => self.name_override.clone(),
            "asset_tag" => self.asset_tag.clone(),
            "serial_number" => self.serial_number.clone(),
            "manufacturer" => self.manufacturer.clone(),
            "model" => self.model.clone(),
            "owner" => self.owner.clone(),
            "department" => self.department.clone(),
            "cost_center" => self.cost_center.clone(),
            "location" => self.location.clone(),
            "purchase_date" => self.purchase_date.clone(),
            "po_number" => self.po_number.clone(),
            "supplier" => self.supplier.clone(),
            "warranty_end" => self.warranty_end.clone(),
            "notes" => Some(self.notes.clone()).filter(|n| !n.is_empty()),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Port {
    pub port: i64,
    pub proto: String,
    pub service: Option<String>,
    pub banner: Option<String>,
    pub last_seen: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Scan {
    pub id: i64,
    pub targets: String,
    pub trigger: String,
    pub started_at: String,
    pub finished_at: Option<String>,
    pub status: String,
    pub hosts_scanned: i64,
    pub hosts_up: i64,
    pub new_assets: i64,
    pub error: Option<String>,
    pub site_id: Option<i64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Change {
    pub id: i64,
    pub asset_id: i64,
    pub asset_name: String,
    pub scan_id: Option<i64>,
    pub at: String,
    pub field: String,
    pub old_value: Option<String>,
    pub new_value: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Schedule {
    pub id: i64,
    pub name: String,
    pub targets: String,
    pub interval_minutes: i64,
    pub enabled: bool,
    pub last_run: Option<String>,
    pub created_at: String,
    /// When set, the schedule scans this site's current subnets (targets is informational).
    pub site_id: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct Stats {
    pub total: i64,
    pub online: i64,
    pub offline: i64,
    pub new_7d: i64,
    pub by_type: Vec<(String, i64)>,
    pub by_vendor: Vec<(String, i64)>,
    pub by_site: Vec<(String, i64)>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ApiToken {
    pub id: i64,
    pub name: String,
    /// First characters of the token, for identification only.
    pub prefix: String,
    pub created_at: String,
    pub last_used: Option<String>,
    pub revoked: bool,
    /// None = all sites; Some(ids) = only these sites.
    pub sites: Option<Vec<i64>>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditEntry {
    pub id: i64,
    pub at: String,
    pub transport: String,
    pub client: Option<String>,
    pub remote_addr: Option<String>,
    pub method: String,
    pub tool: Option<String>,
    pub arguments: Option<String>,
    pub ok: bool,
    pub error: Option<String>,
    pub rows: Option<i64>,
    pub duration_ms: i64,
}

#[derive(Debug, Clone, Default)]
pub struct NewAudit<'a> {
    pub transport: &'a str,
    pub client: Option<&'a str>,
    pub remote_addr: Option<&'a str>,
    pub method: &'a str,
    pub tool: Option<&'a str>,
    pub arguments: Option<String>,
    pub ok: bool,
    pub error: Option<String>,
    pub rows: Option<i64>,
    pub duration_ms: i64,
}

#[derive(Debug, Default, Clone)]
pub struct AssetFilter {
    pub q: Option<String>,
    pub device_type: Option<String>,
    pub status: Option<String>,
    pub sort: Option<String>,
    pub desc: bool,
    pub scan_id: Option<i64>,
    /// Some(0) = unassigned assets only.
    pub site_id: Option<i64>,
    /// Restrict to these sites (site-scoped API tokens). Empty = nothing.
    pub allowed_sites: Option<Vec<i64>>,
}

#[derive(Clone)]
pub struct Db {
    conn: Arc<Mutex<Connection>>,
}

const ASSET_COLS: &str = "a.id, a.ip, a.mac, a.vendor, a.hostname, a.netbios_name, a.netbios_domain, \
    a.os_guess, a.device_type, a.snmp_descr, a.snmp_name, a.snmp_location, a.snmp_contact, \
    a.http_title, a.http_server, a.ssh_banner, a.ttl, a.status, a.notes, a.first_seen, a.last_seen, \
    (SELECT COUNT(*) FROM ports p WHERE p.asset_id = a.id) AS open_ports, \
    a.site_id, (SELECT st.name FROM sites st WHERE st.id = a.site_id), a.site_manual, \
    a.name_override, a.asset_tag, a.serial_number, a.manufacturer, a.model, a.owner, a.department, a.cost_center, \
    a.location, a.purchase_date, a.po_number, a.supplier, a.warranty_end, a.source, a.detected_by, a.scan_count, \
    a.inventory_status, a.inventory_error, a.inventory_at";

fn asset_from_row(r: &Row) -> rusqlite::Result<Asset> {
    Ok(Asset {
        id: r.get(0)?,
        ip: r.get(1)?,
        mac: r.get(2)?,
        vendor: r.get(3)?,
        hostname: r.get(4)?,
        netbios_name: r.get(5)?,
        netbios_domain: r.get(6)?,
        os_guess: r.get(7)?,
        device_type: r.get(8)?,
        snmp_descr: r.get(9)?,
        snmp_name: r.get(10)?,
        snmp_location: r.get(11)?,
        snmp_contact: r.get(12)?,
        http_title: r.get(13)?,
        http_server: r.get(14)?,
        ssh_banner: r.get(15)?,
        ttl: r.get(16)?,
        status: r.get(17)?,
        notes: r.get(18)?,
        first_seen: r.get(19)?,
        last_seen: r.get(20)?,
        open_ports: r.get(21)?,
        site_id: r.get(22)?,
        site: r.get(23)?,
        site_manual: r.get::<_, i64>(24)? != 0,
        name_override: r.get(25)?,
        asset_tag: r.get(26)?,
        serial_number: r.get(27)?,
        manufacturer: r.get(28)?,
        model: r.get(29)?,
        owner: r.get(30)?,
        department: r.get(31)?,
        cost_center: r.get(32)?,
        location: r.get(33)?,
        purchase_date: r.get(34)?,
        po_number: r.get(35)?,
        supplier: r.get(36)?,
        warranty_end: r.get(37)?,
        source: r.get(38)?,
        detected_by: r.get(39)?,
        scan_count: r.get(40)?,
        inventory_status: r.get(41)?,
        inventory_error: r.get(42)?,
        inventory_at: r.get(43)?,
    })
}

fn scan_from_row(r: &Row) -> rusqlite::Result<Scan> {
    Ok(Scan {
        id: r.get(0)?,
        targets: r.get(1)?,
        trigger: r.get(2)?,
        started_at: r.get(3)?,
        finished_at: r.get(4)?,
        status: r.get(5)?,
        hosts_scanned: r.get(6)?,
        hosts_up: r.get(7)?,
        new_assets: r.get(8)?,
        error: r.get(9)?,
        site_id: r.get(10)?,
    })
}

const SCAN_COLS: &str =
    "id, targets, trigger, started_at, finished_at, status, hosts_scanned, hosts_up, new_assets, error, site_id";

/// Columns added after v0.1. `CREATE TABLE IF NOT EXISTS` doesn't alter existing tables,
/// so older databases get them added here.
const MIGRATIONS: &[(&str, &str, &str)] = &[
    ("assets", "site_id", "INTEGER REFERENCES sites(id) ON DELETE SET NULL"),
    ("assets", "site_manual", "INTEGER NOT NULL DEFAULT 0"),
    ("scans", "site_id", "INTEGER"),
    ("schedules", "site_id", "INTEGER REFERENCES sites(id) ON DELETE CASCADE"),
    ("api_tokens", "sites", "TEXT"),
    // Phase 2: editable asset details and scan visibility
    ("assets", "name_override", "TEXT"),
    ("assets", "asset_tag", "TEXT"),
    ("assets", "serial_number", "TEXT"),
    ("assets", "manufacturer", "TEXT"),
    ("assets", "model", "TEXT"),
    ("assets", "owner", "TEXT"),
    ("assets", "department", "TEXT"),
    ("assets", "cost_center", "TEXT"),
    ("assets", "location", "TEXT"),
    ("assets", "purchase_date", "TEXT"),
    ("assets", "po_number", "TEXT"),
    ("assets", "supplier", "TEXT"),
    ("assets", "warranty_end", "TEXT"),
    ("assets", "source", "TEXT NOT NULL DEFAULT 'scanner'"),
    ("assets", "detected_by", "TEXT"),
    ("assets", "scan_count", "INTEGER NOT NULL DEFAULT 0"),
    // Phase 3: credentialed inventory status ("scan errors")
    ("assets", "inventory_status", "TEXT"),
    ("assets", "inventory_error", "TEXT"),
    ("assets", "inventory_at", "TEXT"),
    ("assets", "inventory_credential_id", "INTEGER"),
    // Phase 3b: software & services collection status
    ("windows_inventory", "software_count", "INTEGER"),
    ("windows_inventory", "software_error", "TEXT"),
    ("windows_inventory", "services_error", "TEXT"),
    // Phase 3c: security posture
    ("windows_inventory", "av_products", "TEXT"),
    ("windows_inventory", "av_ok", "INTEGER"),
    ("windows_inventory", "defender_realtime", "INTEGER"),
    ("windows_inventory", "defender_sig_updated", "TEXT"),
    ("windows_inventory", "bitlocker", "TEXT"),
    ("windows_inventory", "bitlocker_os", "INTEGER"),
    ("windows_inventory", "firewall", "TEXT"),
    ("windows_inventory", "firewall_off", "INTEGER"),
    ("windows_inventory", "reboot_pending", "INTEGER"),
    ("windows_inventory", "last_patch_date", "TEXT"),
    ("windows_inventory", "hotfix_count", "INTEGER"),
    ("windows_inventory", "display_version", "TEXT"),
    ("windows_inventory", "ubr", "INTEGER"),
    ("windows_inventory", "protection_errors", "TEXT"),
    // Phase 3d: Linux over SSH
    ("windows_inventory", "platform", "TEXT NOT NULL DEFAULT 'windows'"),
    ("credentials", "key_path", "TEXT"),
];

/// SQL expression for an asset's display name (alias `a`). Keep in sync with `Asset::display_name`.
pub const NAME_SQL: &str =
    "COALESCE(NULLIF(a.name_override,''), a.netbios_name, a.hostname, a.snmp_name, NULLIF(a.ip,''), '(unnamed #' || a.id || ')')";

/// Fields IT can edit by hand / import: (column, label). Column names are whitelisted SQL identifiers.
pub const EDITABLE_FIELDS: &[(&str, &str)] = &[
    ("name_override", "Name"),
    ("asset_tag", "Asset tag"),
    ("serial_number", "Serial number"),
    ("manufacturer", "Manufacturer"),
    ("model", "Model"),
    ("owner", "Owner"),
    ("department", "Department"),
    ("cost_center", "Cost center"),
    ("location", "Location"),
    ("purchase_date", "Purchase date"),
    ("po_number", "PO number"),
    ("supplier", "Supplier"),
    ("warranty_end", "Warranty end"),
    ("notes", "Notes"),
];

pub const DATE_FIELDS: &[&str] = &["purchase_date", "warranty_end"];

/// Validate/normalise a value for an editable field. Empty → None (clear).
pub fn normalize_field(column: &str, value: &str) -> Result<Option<String>> {
    let v = value.trim();
    if v.is_empty() {
        return Ok(None);
    }
    if DATE_FIELDS.contains(&column) {
        let d = chrono::NaiveDate::parse_from_str(v, "%Y-%m-%d")
            .or_else(|_| chrono::NaiveDate::parse_from_str(v, "%m/%d/%Y"))
            .or_else(|_| chrono::NaiveDate::parse_from_str(v, "%Y/%m/%d"))
            .map_err(|_| anyhow::anyhow!("'{v}' is not a date (use YYYY-MM-DD)"))?;
        return Ok(Some(d.format("%Y-%m-%d").to_string()));
    }
    if v.chars().count() > 500 {
        anyhow::bail!("value too long (max 500 characters)");
    }
    Ok(Some(v.to_string()))
}

/// Custom field names: letters, digits, space, - and _, 1–40 chars, not clashing with built-in columns.
pub fn validate_custom_field_name(name: &str) -> Result<String> {
    let n = name.trim();
    if n.is_empty() || n.chars().count() > 40 || !n.chars().all(|c| c.is_alphanumeric() || " -_".contains(c)) {
        anyhow::bail!("custom field names must be 1–40 letters, digits, spaces, '-' or '_'");
    }
    let key = n.to_lowercase().replace(' ', "_");
    const RESERVED: &[&str] = &["id", "ip", "name", "site", "mac", "vendor", "dns_name", "netbios_name", "domain", "device_type",
        "os_guess", "open_ports", "status", "snmp_descr", "snmp_location", "first_seen", "last_seen", "source", "detected_by", "scan_count"];
    if RESERVED.contains(&key.as_str()) || EDITABLE_FIELDS.iter().any(|(c, l)| *c == key || l.eq_ignore_ascii_case(n)) {
        anyhow::bail!("'{n}' is already a built-in field");
    }
    Ok(n.to_string())
}

fn migrate(conn: &Connection) -> Result<()> {
    for (table, col, decl) in MIGRATIONS {
        let exists: bool = conn
            .prepare(&format!("SELECT 1 FROM pragma_table_info('{table}') WHERE name=?1"))?
            .exists([col])?;
        if !exists {
            conn.execute_batch(&format!("ALTER TABLE {table} ADD COLUMN {col} {decl}"))?;
        }
    }
    conn.execute_batch("CREATE INDEX IF NOT EXISTS idx_assets_site ON assets(site_id);")?;
    Ok(())
}

fn ids_to_text(ids: &[i64]) -> String {
    ids.iter().map(|i| i.to_string()).collect::<Vec<_>>().join(",")
}

fn text_to_ids(s: Option<String>) -> Option<Vec<i64>> {
    s.map(|s| s.split(',').filter_map(|x| x.trim().parse().ok()).collect())
}

impl Db {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let conn = Connection::open(path)?;
        conn.execute_batch(SCHEMA)?;
        migrate(&conn)?;
        // Any scan left "running" from a previous process was interrupted.
        conn.execute(
            "UPDATE scans SET status='interrupted', finished_at=?1 WHERE status='running'",
            params![now()],
        )?;
        Ok(Self { conn: Arc::new(Mutex::new(conn)) })
    }

    fn lock(&self) -> MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Run a closure with the raw connection (used by the structured query engine).
    pub fn with_conn<T>(&self, f: impl FnOnce(&Connection) -> Result<T>) -> Result<T> {
        f(&self.lock())
    }

    // ---------------------------------------------------------------- assets

    pub fn list_assets(&self, f: &AssetFilter) -> Result<Vec<Asset>> {
        let mut sql = format!("SELECT {ASSET_COLS} FROM assets a WHERE 1=1");
        let mut args: Vec<String> = Vec::new();
        if let Some(q) = f.q.as_ref().filter(|s| !s.trim().is_empty()) {
            let like = format!("%{}%", q.trim());
            let n = args.len();
            sql.push_str(&format!(
                " AND (a.ip LIKE ?{0} OR a.mac LIKE ?{0} OR a.hostname LIKE ?{0} OR a.netbios_name LIKE ?{0} \
                 OR a.vendor LIKE ?{0} OR a.os_guess LIKE ?{0} OR a.device_type LIKE ?{0} OR a.snmp_descr LIKE ?{0} \
                 OR a.notes LIKE ?{0} OR a.http_title LIKE ?{0} OR a.name_override LIKE ?{0} OR a.asset_tag LIKE ?{0} \
                 OR a.serial_number LIKE ?{0} OR a.owner LIKE ?{0} OR a.department LIKE ?{0} OR a.location LIKE ?{0} \
                 OR a.model LIKE ?{0} OR a.manufacturer LIKE ?{0} \
                 OR EXISTS (SELECT 1 FROM asset_custom_values cv WHERE cv.asset_id=a.id AND cv.value LIKE ?{0}) \
                 OR EXISTS (SELECT 1 FROM ports p WHERE p.asset_id=a.id AND (CAST(p.port AS TEXT)=?{1} OR p.service LIKE ?{0})))",
                n + 1,
                n + 2
            ));
            args.push(like);
            args.push(q.trim().to_string());
        }
        if let Some(t) = f.device_type.as_ref().filter(|s| !s.is_empty()) {
            args.push(t.clone());
            sql.push_str(&format!(" AND a.device_type = ?{}", args.len()));
        }
        if let Some(s) = f.status.as_ref().filter(|s| !s.is_empty()) {
            args.push(s.clone());
            sql.push_str(&format!(" AND a.status = ?{}", args.len()));
        }
        if let Some(sid) = f.scan_id {
            args.push(sid.to_string());
            sql.push_str(&format!(" AND a.last_scan_id = CAST(?{} AS INTEGER)", args.len()));
        }
        match f.site_id {
            Some(0) => sql.push_str(" AND a.site_id IS NULL"),
            Some(id) => sql.push_str(&format!(" AND a.site_id = {id}")),
            None => {}
        }
        if let Some(allowed) = &f.allowed_sites {
            sql.push_str(&format!(" AND a.site_id IN ({})", if allowed.is_empty() { "NULL".into() } else { ids_to_text(allowed) }));
        }
        // Whitelisted sort columns only (never interpolate user input directly).
        let order = match f.sort.as_deref() {
            Some("name") => "COALESCE(NULLIF(a.name_override,''), a.netbios_name, a.hostname, a.ip) COLLATE NOCASE",
            Some("mac") => "a.mac",
            Some("serial") => "a.serial_number COLLATE NOCASE",
            Some("vendor") => "a.vendor COLLATE NOCASE",
            Some("type") => "a.device_type",
            Some("os") => "a.os_guess",
            Some("ports") => "open_ports",
            Some("last_seen") => "a.last_seen",
            Some("status") => "a.status",
            Some("site") => "(SELECT st.name FROM sites st WHERE st.id = a.site_id) COLLATE NOCASE",
            _ => "a.ip_num",
        };
        let dir = if f.desc { "DESC" } else { "ASC" };
        sql.push_str(&format!(" ORDER BY {order} {dir}, a.ip_num"));
        let conn = self.lock();
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(rusqlite::params_from_iter(args.iter()), asset_from_row)?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    pub fn get_asset(&self, id: i64) -> Result<Option<Asset>> {
        let conn = self.lock();
        Ok(conn
            .query_row(&format!("SELECT {ASSET_COLS} FROM assets a WHERE a.id=?1"), [id], asset_from_row)
            .optional()?)
    }

    pub fn asset_ports(&self, id: i64) -> Result<Vec<Port>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT port, proto, service, banner, last_seen FROM ports WHERE asset_id=?1 ORDER BY port",
        )?;
        let rows = stmt.query_map([id], |r| {
            Ok(Port {
                port: r.get(0)?,
                proto: r.get(1)?,
                service: r.get(2)?,
                banner: r.get(3)?,
                last_seen: r.get(4)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    pub fn delete_asset(&self, id: i64) -> Result<()> {
        self.lock().execute("DELETE FROM assets WHERE id=?1", [id])?;
        Ok(())
    }

    pub fn device_types(&self) -> Result<Vec<String>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT DISTINCT device_type FROM assets WHERE device_type IS NOT NULL ORDER BY device_type",
        )?;
        let rows = stmt.query_map([], |r| r.get(0))?;
        Ok(rows.collect::<rusqlite::Result<Vec<String>>>()?)
    }

    pub fn stats(&self) -> Result<Stats> {
        let conn = self.lock();
        let count = |sql: &str| -> rusqlite::Result<i64> { conn.query_row(sql, [], |r| r.get(0)) };
        let mut s = Stats {
            total: count("SELECT COUNT(*) FROM assets")?,
            online: count("SELECT COUNT(*) FROM assets WHERE status='online'")?,
            offline: count("SELECT COUNT(*) FROM assets WHERE status='offline'")?,
            ..Default::default()
        };
        let week_ago = (chrono::Local::now() - chrono::Duration::days(7))
            .format("%Y-%m-%d %H:%M:%S")
            .to_string();
        s.new_7d = conn.query_row(
            "SELECT COUNT(*) FROM assets WHERE first_seen >= ?1",
            [week_ago],
            |r| r.get(0),
        )?;
        let group = |sql: &str| -> rusqlite::Result<Vec<(String, i64)>> {
            let mut st = conn.prepare(sql)?;
            let rows = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
            rows.collect()
        };
        s.by_type = group(
            "SELECT COALESCE(device_type,'Unknown'), COUNT(*) c FROM assets GROUP BY 1 ORDER BY c DESC",
        )?;
        s.by_site = group(
            "SELECT COALESCE((SELECT st.name FROM sites st WHERE st.id = a.site_id),'Unassigned'), COUNT(*) c FROM assets a GROUP BY 1 ORDER BY c DESC",
        )?;
        s.by_vendor = group(
            "SELECT COALESCE(vendor,'Unknown'), COUNT(*) c FROM assets GROUP BY 1 ORDER BY c DESC LIMIT 10",
        )?;
        Ok(s)
    }

    /// Insert or update an asset from a scan result. Returns (asset_id, was_new).
    pub fn record_host(&self, scan_id: i64, h: &HostResult) -> Result<(i64, bool)> {
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        let ts = now();
        let ip = h.ip.to_string();

        // Identify the asset: MAC is the strongest identity, then IP.
        let mut existing: Option<i64>;
        if let Some(mac) = &h.mac {
            existing = tx
                .query_row("SELECT id FROM assets WHERE mac=?1 ORDER BY last_seen DESC LIMIT 1", [mac], |r| r.get(0))
                .optional()?;
            if existing.is_none() {
                existing = tx
                    .query_row(
                        "SELECT id FROM assets WHERE ip=?1 AND mac IS NULL ORDER BY last_seen DESC LIMIT 1",
                        [&ip],
                        |r| r.get(0),
                    )
                    .optional()?;
            }
        } else {
            existing = tx
                .query_row("SELECT id FROM assets WHERE ip=?1 ORDER BY last_seen DESC LIMIT 1", [&ip], |r| r.get(0))
                .optional()?;
        }

        let fields: [(&str, Option<String>); 16] = [
            ("ip", Some(ip.clone())),
            ("mac", h.mac.clone()),
            ("vendor", h.vendor.clone()),
            ("hostname", h.hostname.clone()),
            ("netbios_name", h.netbios_name.clone()),
            ("netbios_domain", h.netbios_domain.clone()),
            ("os_guess", h.os_guess.clone()),
            ("device_type", h.device_type.clone()),
            ("snmp_descr", h.snmp.as_ref().and_then(|s| s.descr.clone())),
            ("snmp_name", h.snmp.as_ref().and_then(|s| s.name.clone())),
            ("snmp_location", h.snmp.as_ref().and_then(|s| s.location.clone())),
            ("snmp_contact", h.snmp.as_ref().and_then(|s| s.contact.clone())),
            ("http_title", h.http_title.clone()),
            ("http_server", h.http_server.clone()),
            ("ssh_banner", h.ssh_banner.clone()),
            ("status", Some("online".to_string())),
        ];
        // Fields whose changes are worth recording in history.
        const TRACKED: &[&str] =
            &["ip", "mac", "hostname", "netbios_name", "os_guess", "device_type", "snmp_descr", "status"];

        let snmp_serial = h.snmp.as_ref().and_then(|s| s.serial.clone());

        let (asset_id, is_new) = match existing {
            None => {
                tx.execute(
                    "INSERT INTO assets (ip, first_seen, last_seen, last_scan_id) VALUES (?1, ?2, ?2, ?3)",
                    params![ip, ts, scan_id],
                )?;
                let id = tx.last_insert_rowid();
                for (col, val) in &fields {
                    if val.is_some() {
                        tx.execute(&format!("UPDATE assets SET {col}=?1 WHERE id=?2"), params![val, id])?;
                    }
                }
                tx.execute(
                    "INSERT INTO changes (asset_id, scan_id, at, field, old_value, new_value) VALUES (?1,?2,?3,'discovered',NULL,?4)",
                    params![id, scan_id, ts, ip],
                )?;
                (id, true)
            }
            Some(id) => {
                let has_inventory: bool =
                    tx.prepare("SELECT 1 FROM windows_inventory WHERE asset_id=?1")?.exists([id])?;
                for (col, val) in &fields {
                    let Some(new) = val else { continue }; // never erase data we failed to re-collect
                    if has_inventory && (*col == "os_guess" || *col == "device_type") {
                        continue; // credentialed inventory knows better than port fingerprinting
                    }
                    let old: Option<String> =
                        tx.query_row(&format!("SELECT {col} FROM assets WHERE id=?1"), [id], |r| r.get(0))?;
                    if old.as_deref() != Some(new.as_str()) {
                        tx.execute(&format!("UPDATE assets SET {col}=?1 WHERE id=?2"), params![new, id])?;
                        if TRACKED.contains(col) {
                            tx.execute(
                                "INSERT INTO changes (asset_id, scan_id, at, field, old_value, new_value) VALUES (?1,?2,?3,?4,?5,?6)",
                                params![id, scan_id, ts, col, old, new],
                            )?;
                        }
                    }
                }
                tx.execute(
                    "UPDATE assets SET last_seen=?1, last_scan_id=?2 WHERE id=?3",
                    params![ts, scan_id, id],
                )?;
                (id, false)
            }
        };

        // Fill a blank serial only: IT-entered and credentialed-inventory values win.
        if let Some(sn) = snmp_serial {
            tx.execute(
                "UPDATE assets SET serial_number=?1 WHERE id=?2 AND (serial_number IS NULL OR serial_number='')",
                params![sn, asset_id],
            )?;
        }
        let ip_num: i64 = match h.ip {
            std::net::IpAddr::V4(v4) => u32::from(v4) as i64,
            std::net::IpAddr::V6(_) => 0,
        };
        tx.execute("UPDATE assets SET ip_num=?1 WHERE id=?2", params![ip_num, asset_id])?;
        if let Some(ttl) = h.ttl {
            tx.execute("UPDATE assets SET ttl=?1 WHERE id=?2", params![ttl as i64, asset_id])?;
        }
        tx.execute(
            "UPDATE assets SET scan_count = scan_count + 1, detected_by = ?1 WHERE id = ?2",
            params![h.detected_by.join(", "), asset_id],
        )?;

        // Port diff.
        let old_ports: BTreeSet<u16> = {
            let mut st = tx.prepare("SELECT port FROM ports WHERE asset_id=?1 AND proto='tcp'")?;
            let rows = st.query_map([asset_id], |r| r.get::<_, i64>(0))?;
            rows.filter_map(|r| r.ok()).map(|p| p as u16).collect()
        };
        let new_ports: BTreeSet<u16> = h.ports.iter().map(|p| p.port).collect();
        if !is_new {
            for p in new_ports.difference(&old_ports) {
                tx.execute(
                    "INSERT INTO changes (asset_id, scan_id, at, field, old_value, new_value) VALUES (?1,?2,?3,'port opened',NULL,?4)",
                    params![asset_id, scan_id, ts, p.to_string()],
                )?;
            }
            for p in old_ports.difference(&new_ports) {
                tx.execute(
                    "INSERT INTO changes (asset_id, scan_id, at, field, old_value, new_value) VALUES (?1,?2,?3,'port closed',?4,NULL)",
                    params![asset_id, scan_id, ts, p.to_string()],
                )?;
            }
        }
        tx.execute("DELETE FROM ports WHERE asset_id=?1 AND proto='tcp'", [asset_id])?;
        for p in &h.ports {
            tx.execute(
                "INSERT INTO ports (asset_id, port, proto, service, banner, last_seen) VALUES (?1,?2,'tcp',?3,?4,?5)",
                params![asset_id, p.port as i64, p.service, p.banner, ts],
            )?;
        }
        tx.commit()?;
        Ok((asset_id, is_new))
    }

    /// Mark assets whose IP was scanned but not found (and not matched this scan) as offline.
    pub fn mark_offline(&self, scan_id: i64, scanned_ips: &HashSet<String>, seen_ids: &HashSet<i64>) -> Result<usize> {
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        let ts = now();
        let candidates: Vec<(i64, String)> = {
            let mut st = tx.prepare("SELECT id, ip FROM assets WHERE status='online'")?;
            let rows = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
            rows.filter_map(|r| r.ok()).collect()
        };
        let mut n = 0;
        for (id, ip) in candidates {
            if scanned_ips.contains(&ip) && !seen_ids.contains(&id) {
                tx.execute("UPDATE assets SET status='offline' WHERE id=?1", [id])?;
                tx.execute(
                    "INSERT INTO changes (asset_id, scan_id, at, field, old_value, new_value) VALUES (?1,?2,?3,'status','online','offline')",
                    params![id, scan_id, ts],
                )?;
                n += 1;
            }
        }
        tx.commit()?;
        Ok(n)
    }

    // ---------------------------------------------------------------- changes

    pub fn changes(&self, asset_id: Option<i64>, limit: i64) -> Result<Vec<Change>> {
        let conn = self.lock();
        let sql = "SELECT c.id, c.asset_id, COALESCE(NULLIF(a.name_override,''), a.netbios_name, a.hostname, NULLIF(a.ip,''), '#' || a.id), c.scan_id, c.at, c.field, c.old_value, c.new_value \
                   FROM changes c JOIN assets a ON a.id=c.asset_id \
                   WHERE (?1 IS NULL OR c.asset_id=?1) ORDER BY c.id DESC LIMIT ?2";
        let mut st = conn.prepare(sql)?;
        let rows = st.query_map(params![asset_id, limit], |r| {
            Ok(Change {
                id: r.get(0)?,
                asset_id: r.get(1)?,
                asset_name: r.get(2)?,
                scan_id: r.get(3)?,
                at: r.get(4)?,
                field: r.get(5)?,
                old_value: r.get(6)?,
                new_value: r.get(7)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    // ---------------------------------------------------------------- scans

    pub fn create_scan_for_site(&self, targets: &str, trigger: &str, site_id: Option<i64>) -> Result<i64> {
        let conn = self.lock();
        conn.execute(
            "INSERT INTO scans (targets, trigger, started_at, site_id) VALUES (?1, ?2, ?3, ?4)",
            params![targets, trigger, now(), site_id],
        )?;
        Ok(conn.last_insert_rowid())
    }

    pub fn finish_scan(
        &self,
        id: i64,
        status: &str,
        hosts_scanned: usize,
        hosts_up: usize,
        new_assets: usize,
        error: Option<&str>,
    ) -> Result<()> {
        self.lock().execute(
            "UPDATE scans SET status=?1, finished_at=?2, hosts_scanned=?3, hosts_up=?4, new_assets=?5, error=?6 WHERE id=?7",
            params![status, now(), hosts_scanned as i64, hosts_up as i64, new_assets as i64, error, id],
        )?;
        Ok(())
    }

    pub fn list_scans(&self, limit: i64) -> Result<Vec<Scan>> {
        let conn = self.lock();
        let mut st = conn.prepare(&format!("SELECT {SCAN_COLS} FROM scans ORDER BY id DESC LIMIT ?1"))?;
        let rows = st.query_map([limit], scan_from_row)?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    pub fn get_scan(&self, id: i64) -> Result<Option<Scan>> {
        let conn = self.lock();
        Ok(conn
            .query_row(&format!("SELECT {SCAN_COLS} FROM scans WHERE id=?1"), [id], scan_from_row)
            .optional()?)
    }

    // ---------------------------------------------------------------- schedules

    pub fn list_schedules(&self) -> Result<Vec<Schedule>> {
        let conn = self.lock();
        let mut st = conn.prepare(
            "SELECT id, name, targets, interval_minutes, enabled, last_run, created_at, site_id FROM schedules ORDER BY id",
        )?;
        let rows = st.query_map([], |r| {
            Ok(Schedule {
                id: r.get(0)?,
                name: r.get(1)?,
                targets: r.get(2)?,
                interval_minutes: r.get(3)?,
                enabled: r.get::<_, i64>(4)? != 0,
                last_run: r.get(5)?,
                created_at: r.get(6)?,
                site_id: r.get(7)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    pub fn add_schedule(&self, name: &str, targets: &str, interval_minutes: i64) -> Result<i64> {
        self.add_schedule_for_site(name, targets, interval_minutes, None)
    }

    pub fn add_schedule_for_site(&self, name: &str, targets: &str, interval_minutes: i64, site_id: Option<i64>) -> Result<i64> {
        let conn = self.lock();
        conn.execute(
            "INSERT INTO schedules (name, targets, interval_minutes, created_at, site_id) VALUES (?1,?2,?3,?4,?5)",
            params![name, targets, interval_minutes, now(), site_id],
        )?;
        Ok(conn.last_insert_rowid())
    }

    pub fn delete_schedule(&self, id: i64) -> Result<()> {
        self.lock().execute("DELETE FROM schedules WHERE id=?1", [id])?;
        Ok(())
    }

    pub fn toggle_schedule(&self, id: i64) -> Result<()> {
        self.lock()
            .execute("UPDATE schedules SET enabled = 1 - enabled WHERE id=?1", [id])?;
        Ok(())
    }

    pub fn touch_schedule(&self, id: i64) -> Result<()> {
        self.lock()
            .execute("UPDATE schedules SET last_run=?1 WHERE id=?2", params![now(), id])?;
        Ok(())
    }

    // ---------------------------------------------------------------- API tokens

    pub fn create_token(&self, name: &str, token_hash: &str, prefix: &str, sites: Option<&[i64]>) -> Result<i64> {
        let conn = self.lock();
        conn.execute(
            "INSERT INTO api_tokens (name, token_hash, prefix, created_at, sites) VALUES (?1,?2,?3,?4,?5)",
            params![name, token_hash, prefix, now(), sites.map(ids_to_text)],
        )?;
        Ok(conn.last_insert_rowid())
    }

    pub fn list_tokens(&self) -> Result<Vec<ApiToken>> {
        let conn = self.lock();
        let mut st = conn.prepare("SELECT id, name, prefix, created_at, last_used, revoked, sites FROM api_tokens ORDER BY id")?;
        let rows = st.query_map([], |r| {
            Ok(ApiToken {
                id: r.get(0)?,
                name: r.get(1)?,
                prefix: r.get(2)?,
                created_at: r.get(3)?,
                last_used: r.get(4)?,
                revoked: r.get::<_, i64>(5)? != 0,
                sites: text_to_ids(r.get(6)?),
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    /// Look up an active token by hash; records last use. Returns (id, name, site scope).
    pub fn token_by_hash(&self, token_hash: &str) -> Result<Option<(i64, String, Option<Vec<i64>>)>> {
        let conn = self.lock();
        let found: Option<(i64, String, Option<Vec<i64>>)> = conn
            .query_row(
                "SELECT id, name, sites FROM api_tokens WHERE token_hash=?1 AND revoked=0",
                [token_hash],
                |r| Ok((r.get(0)?, r.get(1)?, text_to_ids(r.get(2)?))),
            )
            .optional()?;
        if let Some((id, _, _)) = &found {
            conn.execute("UPDATE api_tokens SET last_used=?1 WHERE id=?2", params![now(), id])?;
        }
        Ok(found)
    }

    pub fn active_token_count(&self) -> Result<i64> {
        Ok(self.lock().query_row("SELECT COUNT(*) FROM api_tokens WHERE revoked=0", [], |r| r.get(0))?)
    }

    /// Revoke by id or name. Returns true if a token was revoked.
    pub fn revoke_token(&self, id_or_name: &str) -> Result<bool> {
        let n = self.lock().execute(
            "UPDATE api_tokens SET revoked=1 WHERE revoked=0 AND (CAST(id AS TEXT)=?1 OR name=?1)",
            [id_or_name],
        )?;
        Ok(n > 0)
    }

    // ---------------------------------------------------------------- MCP audit log

    pub fn add_audit(&self, a: &NewAudit) -> Result<()> {
        self.lock().execute(
            "INSERT INTO mcp_audit (at, transport, client, remote_addr, method, tool, arguments, ok, error, rows, duration_ms) \
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",
            params![now(), a.transport, a.client, a.remote_addr, a.method, a.tool, a.arguments, a.ok as i64, a.error, a.rows, a.duration_ms],
        )?;
        Ok(())
    }

    pub fn list_audit(&self, limit: i64) -> Result<Vec<AuditEntry>> {
        let conn = self.lock();
        let mut st = conn.prepare(
            "SELECT id, at, transport, client, remote_addr, method, tool, arguments, ok, error, rows, duration_ms \
             FROM mcp_audit ORDER BY id DESC LIMIT ?1",
        )?;
        let rows = st.query_map([limit], |r| {
            Ok(AuditEntry {
                id: r.get(0)?,
                at: r.get(1)?,
                transport: r.get(2)?,
                client: r.get(3)?,
                remote_addr: r.get(4)?,
                method: r.get(5)?,
                tool: r.get(6)?,
                arguments: r.get(7)?,
                ok: r.get::<_, i64>(8)? != 0,
                error: r.get(9)?,
                rows: r.get(10)?,
                duration_ms: r.get(11)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    // ---------------------------------------------------------------- sites

    pub fn list_sites(&self) -> Result<Vec<Site>> {
        let conn = self.lock();
        let mut st = conn.prepare(
            "SELECT s.id, s.name, s.description, s.subnets, s.created_at, \
               (SELECT COUNT(*) FROM assets a WHERE a.site_id = s.id), \
               (SELECT COUNT(*) FROM assets a WHERE a.site_id = s.id AND a.status = 'online') \
             FROM sites s ORDER BY s.name COLLATE NOCASE",
        )?;
        let rows = st.query_map([], |r| {
            Ok(Site {
                id: r.get(0)?,
                name: r.get(1)?,
                description: r.get(2)?,
                subnets: r.get(3)?,
                created_at: r.get(4)?,
                asset_count: r.get(5)?,
                online: r.get(6)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    pub fn get_site(&self, id: i64) -> Result<Option<Site>> {
        Ok(self.list_sites()?.into_iter().find(|s| s.id == id))
    }

    /// Find a site by numeric id or (case-insensitive) name.
    pub fn find_site(&self, id_or_name: &str) -> Result<Option<Site>> {
        let key = id_or_name.trim();
        Ok(self
            .list_sites()?
            .into_iter()
            .find(|s| s.id.to_string() == key || s.name.eq_ignore_ascii_case(key)))
    }

    pub fn unassigned_count(&self) -> Result<i64> {
        Ok(self.lock().query_row("SELECT COUNT(*) FROM assets WHERE site_id IS NULL", [], |r| r.get(0))?)
    }

    /// Create a site; subnets must already be validated/normalised. Re-assigns assets.
    pub fn add_site(&self, name: &str, subnets: &str, description: &str) -> Result<i64> {
        let id = {
            let conn = self.lock();
            conn.execute(
                "INSERT INTO sites (name, subnets, description, created_at) VALUES (?1,?2,?3,?4)",
                params![name.trim(), subnets, description.trim(), now()],
            )
            .map_err(|e| if e.to_string().contains("UNIQUE") { anyhow::anyhow!("a site named '{}' already exists", name.trim()) } else { e.into() })?;
            conn.last_insert_rowid()
        };
        self.reassign_sites()?;
        Ok(id)
    }

    pub fn update_site(&self, id: i64, name: &str, subnets: &str, description: &str) -> Result<()> {
        self.lock()
            .execute(
                "UPDATE sites SET name=?1, subnets=?2, description=?3 WHERE id=?4",
                params![name.trim(), subnets, description.trim(), id],
            )
            .map_err(|e| if e.to_string().contains("UNIQUE") { anyhow::anyhow!("a site named '{}' already exists", name.trim()) } else { anyhow::Error::from(e) })?;
        self.reassign_sites()?;
        Ok(())
    }

    pub fn delete_site(&self, id: i64) -> Result<()> {
        {
            let conn = self.lock();
            conn.execute("UPDATE assets SET site_id = NULL, site_manual = 0 WHERE site_id = ?1", [id])?;
            conn.execute("DELETE FROM sites WHERE id = ?1", [id])?;
        }
        self.reassign_sites()?;
        Ok(())
    }

    /// Recompute automatic site membership for every asset not pinned by hand.
    /// Returns how many assets changed site.
    pub fn reassign_sites(&self) -> Result<usize> {
        let sites: Vec<(i64, Vec<ipnet::Ipv4Net>)> = self
            .list_sites()?
            .into_iter()
            .filter_map(|s| crate::sites::parse_subnets(&s.subnets).ok().map(|n| (s.id, n)))
            .collect();
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        let assets: Vec<(i64, String, Option<i64>)> = {
            let mut st = tx.prepare("SELECT id, ip, site_id FROM assets WHERE site_manual = 0")?;
            let rows = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
            rows.filter_map(|r| r.ok()).collect()
        };
        let mut changed = 0;
        for (id, ip, cur) in assets {
            let want = crate::sites::site_for_ip(&sites, &ip);
            if want != cur {
                tx.execute("UPDATE assets SET site_id=?1 WHERE id=?2", params![want, id])?;
                changed += 1;
            }
        }
        tx.commit()?;
        Ok(changed)
    }

    /// Pin an asset to a site (Some) or return it to automatic assignment (None).
    pub fn set_asset_site(&self, asset_id: i64, site_id: Option<i64>) -> Result<()> {
        match site_id {
            Some(sid) => {
                self.lock().execute("UPDATE assets SET site_id=?1, site_manual=1 WHERE id=?2", params![sid, asset_id])?;
            }
            None => {
                self.lock().execute("UPDATE assets SET site_manual=0 WHERE id=?1", [asset_id])?;
                self.reassign_sites()?;
            }
        }
        Ok(())
    }
}

/// Stored login used for credentialed inventory. `secret` is DPAPI-protected and never serialised.
#[derive(Debug, Clone, Serialize)]
pub struct Credential {
    pub id: i64,
    pub name: String,
    pub kind: String,
    pub username: String,
    #[serde(skip)]
    pub secret: String,
    /// SSH credentials: path to the private key file (never the key itself).
    pub key_path: Option<String>,
    pub site_id: Option<i64>,
    pub site: Option<String>,
    pub created_at: String,
    pub last_success: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct InventoryIssue {
    pub asset_id: i64,
    pub name: String,
    pub ip: String,
    pub site: Option<String>,
    pub at: Option<String>,
    pub error: String,
}

impl Db {
    // ---------------------------------------------------------------- credentials

    pub fn list_credentials_with_secrets(&self) -> Result<Vec<Credential>> {
        let conn = self.lock();
        let mut st = conn.prepare(
            "SELECT c.id, c.name, c.kind, c.username, c.secret, c.site_id, (SELECT s.name FROM sites s WHERE s.id = c.site_id), \
                    c.created_at, c.last_success, c.key_path FROM credentials c ORDER BY c.name COLLATE NOCASE",
        )?;
        let rows = st.query_map([], |r| {
            Ok(Credential {
                id: r.get(0)?,
                name: r.get(1)?,
                kind: r.get(2)?,
                username: r.get(3)?,
                secret: r.get(4)?,
                site_id: r.get(5)?,
                site: r.get(6)?,
                created_at: r.get(7)?,
                last_success: r.get(8)?,
                key_path: r.get(9)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    /// Credentials for display (secrets blanked).
    pub fn list_credentials(&self) -> Result<Vec<Credential>> {
        Ok(self.list_credentials_with_secrets()?.into_iter().map(|mut c| { c.secret.clear(); c }).collect())
    }

    pub fn add_credential(&self, name: &str, username: &str, protected_secret: &str, site_id: Option<i64>) -> Result<i64> {
        let (name, username) = (name.trim(), username.trim());
        if name.is_empty() || username.is_empty() {
            anyhow::bail!("name and username are required");
        }
        let conn = self.lock();
        conn.execute(
            "INSERT INTO credentials (name, username, secret, site_id, created_at) VALUES (?1,?2,?3,?4,?5)",
            params![name, username, protected_secret, site_id, now()],
        )
        .map_err(|e| if e.to_string().contains("UNIQUE") { anyhow::anyhow!("a credential named '{name}' already exists") } else { e.into() })?;
        Ok(conn.last_insert_rowid())
    }

    /// Add an SSH key credential. Only the key's path is stored.
    pub fn add_ssh_credential(&self, name: &str, username: &str, key_path: &str, site_id: Option<i64>) -> Result<i64> {
        let (name, username, key_path) = (name.trim(), username.trim(), key_path.trim());
        if name.is_empty() || username.is_empty() || key_path.is_empty() {
            anyhow::bail!("name, username and key file are required");
        }
        if !std::path::Path::new(key_path).is_file() {
            anyhow::bail!("key file '{key_path}' not found");
        }
        let conn = self.lock();
        conn.execute(
            "INSERT INTO credentials (name, kind, username, secret, key_path, site_id, created_at) VALUES (?1,'ssh',?2,'',?3,?4,?5)",
            params![name, username, key_path, site_id, now()],
        )
        .map_err(|e| if e.to_string().contains("UNIQUE") { anyhow::anyhow!("a credential named '{name}' already exists") } else { e.into() })?;
        Ok(conn.last_insert_rowid())
    }

    pub fn delete_credential(&self, id: i64) -> Result<()> {
        let conn = self.lock();
        conn.execute("UPDATE assets SET inventory_credential_id = NULL WHERE inventory_credential_id = ?1", [id])?;
        conn.execute("DELETE FROM credentials WHERE id = ?1", [id])?;
        Ok(())
    }

    pub fn last_inventory_credential(&self, asset_id: i64) -> Result<Option<i64>> {
        Ok(self
            .lock()
            .query_row("SELECT inventory_credential_id FROM assets WHERE id=?1", [asset_id], |r| r.get(0))
            .optional()?
            .flatten())
    }

    // ---------------------------------------------------------------- Windows inventory

    pub fn record_inventory_error(&self, asset_id: i64, error: &str) -> Result<()> {
        self.lock().execute(
            "UPDATE assets SET inventory_status='error', inventory_error=?1, inventory_at=?2 WHERE id=?3",
            params![error.chars().take(1000).collect::<String>(), now(), asset_id],
        )?;
        Ok(())
    }

    /// Store a successful collection: upsert the inventory row, log meaningful changes, fill
    /// empty asset details (never overwriting what IT entered) and set OS/type from the source.
    pub fn save_windows_inventory(
        &self,
        asset_id: i64,
        inv: &crate::inventory::WinInventory,
        credential_id: Option<i64>,
        credential_label: &str,
    ) -> Result<()> {
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        let ts = now();
        let old: Option<(Option<String>, Option<String>, Option<i64>, Option<String>, Option<String>)> = tx
            .query_row(
                "SELECT os_name, os_build, memory_mb, cpu, serial_number FROM windows_inventory WHERE asset_id=?1",
                [asset_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()?;
        let serial = inv.real_serial();
        let old_posture: Option<(Option<i64>, Option<i64>, Option<i64>)> = tx
            .query_row("SELECT av_ok, bitlocker_os, firewall_off FROM windows_inventory WHERE asset_id=?1", [asset_id], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .optional()?;
        if let Some((os, build, mem, cpu, sn)) = &old {
            let pairs: [(&str, Option<String>, Option<String>); 5] = [
                ("windows: os", os.clone(), inv.os_name.clone()),
                ("windows: build", build.clone(), inv.os_build.clone()),
                ("windows: memory_mb", mem.map(|m| m.to_string()), inv.memory_mb().map(|m| m.to_string())),
                ("windows: cpu", cpu.clone(), inv.cpu.clone()),
                ("windows: serial", sn.clone(), serial.clone()),
            ];
            for (field, o, n) in pairs {
                if n.is_some() && o != n {
                    tx.execute(
                        "INSERT INTO changes (asset_id, scan_id, at, field, old_value, new_value) VALUES (?1,NULL,?2,?3,?4,?5)",
                        params![asset_id, ts, field, o, n],
                    )?;
                }
            }
        } else {
            tx.execute(
                "INSERT INTO changes (asset_id, scan_id, at, field, old_value, new_value) VALUES (?1,NULL,?2,'windows: inventoried',NULL,?3)",
                params![asset_id, ts, inv.os_name],
            )?;
        }
        tx.execute(
            "INSERT OR REPLACE INTO windows_inventory (asset_id, collected_at, credential, computer_name, domain, part_of_domain, \
               manufacturer, model, system_type, serial_number, bios_version, bios_date, os_name, os_version, os_build, os_arch, \
               os_install_date, last_boot, last_user, cpu, cpu_count, cores, logical_processors, memory_mb, min_free_pct, disks, nics) \
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,?22,?23,?24,?25,?26,?27)",
            rusqlite::params![
                asset_id, ts, credential_label, inv.computer_name, inv.domain, inv.part_of_domain as i64,
                inv.manufacturer, inv.model, inv.system_type, serial, inv.bios_version, inv.bios_date,
                inv.os_name, inv.os_version, inv.os_build, inv.os_arch, inv.os_install_date, inv.last_boot,
                inv.last_user, inv.cpu, inv.cpu_count, inv.cores, inv.logical_processors, inv.memory_mb(),
                inv.min_free_pct(), serde_json::to_string(&inv.disks)?, serde_json::to_string(&inv.nics)?,
            ],
        )?;
        // Software: replace the set, logging installs/removals/upgrades (not on the first collection).
        if inv.software_error.is_none() {
            let had: std::collections::HashMap<(String, String), Option<String>> = {
                let mut st = tx.prepare("SELECT name, arch, version FROM software WHERE asset_id=?1")?;
                let rows = st.query_map([asset_id], |r| Ok(((r.get::<_, String>(0)?, r.get::<_, String>(1)?), r.get::<_, Option<String>>(2)?)))?;
                rows.collect::<rusqlite::Result<_>>()?
            };
            let first = had.is_empty();
            let label = |n: &str, v: &Option<String>| format!("{n}{}", v.as_deref().map(|v| format!(" {v}")).unwrap_or_default());
            let mut now_keys = std::collections::HashSet::new();
            for sw in &inv.software {
                let arch = sw.arch.clone().unwrap_or_default();
                now_keys.insert((sw.name.clone(), arch.clone()));
                if !first {
                    match had.get(&(sw.name.clone(), arch.clone())) {
                        None => { tx.execute("INSERT INTO changes (asset_id, scan_id, at, field, old_value, new_value) VALUES (?1,NULL,?2,'software installed',NULL,?3)", params![asset_id, ts, label(&sw.name, &sw.version)])?; }
                        Some(v) if *v != sw.version => { tx.execute("INSERT INTO changes (asset_id, scan_id, at, field, old_value, new_value) VALUES (?1,NULL,?2,'software updated',?3,?4)", params![asset_id, ts, label(&sw.name, v), label(&sw.name, &sw.version)])?; }
                        _ => {}
                    }
                }
            }
            if !first {
                for ((name, arch), v) in &had {
                    if !now_keys.contains(&(name.clone(), arch.clone())) {
                        tx.execute("INSERT INTO changes (asset_id, scan_id, at, field, old_value, new_value) VALUES (?1,NULL,?2,'software removed',?3,NULL)", params![asset_id, ts, label(name, v)])?;
                    }
                }
            }
            tx.execute("DELETE FROM software WHERE asset_id=?1", [asset_id])?;
            for sw in &inv.software {
                tx.execute(
                    "INSERT OR REPLACE INTO software (asset_id, name, product, version, publisher, install_date, arch) VALUES (?1,?2,?3,?4,?5,?6,?7)",
                    params![asset_id, sw.name, crate::inventory::normalize_product(&sw.name), sw.version,
                        sw.publisher.as_deref().map(crate::inventory::normalize_publisher), sw.install_date_iso(), sw.arch.clone().unwrap_or_default()],
                )?;
            }
        }
        // Services: replace the set, logging added/removed services and start-mode changes.
        if inv.services_error.is_none() {
            let had: std::collections::HashMap<String, Option<String>> = {
                let mut st = tx.prepare("SELECT name, start_mode FROM services WHERE asset_id=?1")?;
                let rows = st.query_map([asset_id], |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?)))?;
                rows.collect::<rusqlite::Result<_>>()?
            };
            let first = had.is_empty();
            let now_names: std::collections::HashSet<&str> = inv.services.iter().map(|s| s.name.as_str()).collect();
            if !first {
                for sv in &inv.services {
                    match had.get(&sv.name) {
                        None => { tx.execute("INSERT INTO changes (asset_id, scan_id, at, field, old_value, new_value) VALUES (?1,NULL,?2,'service added',NULL,?3)", params![asset_id, ts, sv.name])?; }
                        Some(m) if *m != sv.start_mode => { tx.execute("INSERT INTO changes (asset_id, scan_id, at, field, old_value, new_value) VALUES (?1,NULL,?2,'service start mode',?3,?4)", params![asset_id, ts,
                            format!("{}: {}", sv.name, m.as_deref().unwrap_or("?")), format!("{}: {}", sv.name, sv.start_mode.as_deref().unwrap_or("?"))])?; }
                        _ => {}
                    }
                }
                for name in had.keys().filter(|n| !now_names.contains(n.as_str())) {
                    tx.execute("INSERT INTO changes (asset_id, scan_id, at, field, old_value, new_value) VALUES (?1,NULL,?2,'service removed',?3,NULL)", params![asset_id, ts, name])?;
                }
            }
            tx.execute("DELETE FROM services WHERE asset_id=?1", [asset_id])?;
            for sv in &inv.services {
                tx.execute(
                    "INSERT OR REPLACE INTO services (asset_id, name, display_name, state, start_mode, start_name, path, unquoted_path, custom_account) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)",
                    params![asset_id, sv.name, sv.display_name, sv.state, sv.start_mode, sv.start_name, sv.path, sv.unquoted_path() as i64, sv.custom_account() as i64],
                )?;
            }
        }
        tx.execute(
            "UPDATE windows_inventory SET software_count = (SELECT COUNT(*) FROM software WHERE asset_id=?1), software_error=?2, services_error=?3 WHERE asset_id=?1",
            params![asset_id, inv.software_error, inv.services_error],
        )?;
        // Security posture.
        if let Some(p) = &inv.protection {
            let b = |x: Option<bool>| x.map(|v| v as i64);
            let av_list = p.antivirus.as_ref().map(|list| {
                serde_json::to_string(&list.iter().map(|a| serde_json::json!({
                    "name": a.name, "enabled": a.enabled(), "up_to_date": a.up_to_date()
                })).collect::<Vec<_>>()).unwrap_or_default()
            });
            tx.execute(
                "UPDATE windows_inventory SET av_products=?2, av_ok=?3, defender_realtime=?4, defender_sig_updated=?5, bitlocker=?6, \
                   bitlocker_os=?7, firewall=?8, firewall_off=?9, reboot_pending=?10, last_patch_date=?11, hotfix_count=?12, \
                   display_version=?13, ubr=?14, protection_errors=?15 WHERE asset_id=?1",
                rusqlite::params![
                    asset_id, av_list, b(p.av_ok()), p.defender.as_ref().map(|d| d.realtime_enabled as i64),
                    p.defender.as_ref().and_then(|d| d.signature_updated.clone()),
                    p.bitlocker.as_ref().map(|v| serde_json::to_string(v).unwrap_or_default()), b(p.bitlocker_os()),
                    p.firewall.as_ref().map(|f| serde_json::to_string(f).unwrap_or_default()), b(p.firewall_off()),
                    b(p.reboot_pending), p.last_patch_date(), p.hotfixes.as_ref().map(|h| h.len() as i64),
                    p.display_version, p.ubr, (!p.errors.is_empty()).then(|| p.errors.join(" | ")),
                ],
            )?;
            if let Some(hfs) = &p.hotfixes {
                tx.execute("DELETE FROM hotfixes WHERE asset_id=?1", [asset_id])?;
                for h in hfs.iter().filter(|h| h.id.as_deref().is_some_and(|i| !i.trim().is_empty())) {
                    tx.execute(
                        "INSERT OR REPLACE INTO hotfixes (asset_id, hotfix_id, description, installed_on) VALUES (?1,?2,?3,?4)",
                        params![asset_id, h.id.as_deref().map(str::trim), h.description, h.date_iso()],
                    )?;
                }
            }
            // Log posture changes (only when both old and new values are known).
            if let Some((av, bl, fw)) = old_posture {
                let label = |field: &str, v: i64| match (field, v) {
                    ("av", 1) => "protected", ("av", _) => "NOT protected",
                    ("bitlocker", 1) => "on", ("bitlocker", _) => "off",
                    ("firewall", 1) => "a profile is off", (_, _) => "all profiles on",
                };
                for (field, o, n) in [("av", av, b(p.av_ok())), ("bitlocker", bl, b(p.bitlocker_os())), ("firewall", fw, b(p.firewall_off()))] {
                    if let (Some(o), Some(n)) = (o, n) {
                        if o != n {
                            tx.execute(
                                "INSERT INTO changes (asset_id, scan_id, at, field, old_value, new_value) VALUES (?1,NULL,?2,?3,?4,?5)",
                                params![asset_id, ts, format!("windows: {field}"), label(field, o), label(field, n)],
                            )?;
                        }
                    }
                }
            }
        }
        // Fill blanks only — IT-entered values win.
        for (col, val) in [("manufacturer", inv.manufacturer.clone()), ("model", inv.model.clone()), ("serial_number", serial)] {
            if let Some(v) = val.filter(|v| !v.trim().is_empty()) {
                tx.execute(&format!("UPDATE assets SET {col}=?1 WHERE id=?2 AND ({col} IS NULL OR {col}='')"), params![v.trim(), asset_id])?;
            }
        }
        let dtype = format!(
            "{}{}",
            if inv.is_linux() { "Linux Server" } else if inv.is_server() { "Windows Server" } else { "Windows Workstation" },
            if inv.is_virtual() { " (VM)" } else { "" }
        );
        tx.execute(
            "UPDATE windows_inventory SET platform=?1 WHERE asset_id=?2",
            params![if inv.is_linux() { "linux" } else { "windows" }, asset_id],
        )?;
        tx.execute(
            "UPDATE assets SET os_guess=COALESCE(?1, os_guess), device_type=?2, inventory_status='ok', inventory_error=NULL, \
               inventory_at=?3, inventory_credential_id=?4 WHERE id=?5",
            params![inv.os_name, dtype, ts, credential_id, asset_id],
        )?;
        if let Some(cid) = credential_id {
            tx.execute("UPDATE credentials SET last_success=?1 WHERE id=?2", params![ts, cid])?;
        }
        tx.commit()?;
        Ok(())
    }

    /// The stored inventory for an asset as JSON (disks/nics parsed).
    pub fn windows_inventory(&self, asset_id: i64) -> Result<Option<serde_json::Value>> {
        let conn = self.lock();
        let mut st = conn.prepare("SELECT * FROM windows_inventory WHERE asset_id=?1")?;
        let cols: Vec<String> = st.column_names().map(|c| c.to_string()).collect();
        let row = st
            .query_row([asset_id], |r| {
                let mut m = serde_json::Map::new();
                for (i, c) in cols.iter().enumerate() {
                    let v = match r.get_ref(i)? {
                        rusqlite::types::ValueRef::Null => serde_json::Value::Null,
                        rusqlite::types::ValueRef::Integer(n) => serde_json::json!(n),
                        rusqlite::types::ValueRef::Real(f) => serde_json::json!(f),
                        rusqlite::types::ValueRef::Text(t) => {
                            let s = String::from_utf8_lossy(t).into_owned();
                            if c == "disks" || c == "nics" {
                                serde_json::from_str(&s).unwrap_or(serde_json::Value::Null)
                            } else {
                                serde_json::Value::String(s)
                            }
                        }
                        rusqlite::types::ValueRef::Blob(_) => serde_json::Value::Null,
                    };
                    m.insert(c.clone(), v);
                }
                Ok(serde_json::Value::Object(m))
            })
            .optional()?;
        Ok(row)
    }

    pub fn asset_software(&self, asset_id: i64) -> Result<Vec<serde_json::Value>> {
        let conn = self.lock();
        let mut st = conn.prepare("SELECT name, version, publisher, install_date, arch FROM software WHERE asset_id=?1 ORDER BY name COLLATE NOCASE")?;
        let rows = st.query_map([asset_id], |r| {
            Ok(serde_json::json!({"name": r.get::<_, String>(0)?, "version": r.get::<_, Option<String>>(1)?, "publisher": r.get::<_, Option<String>>(2)?,
                "install_date": r.get::<_, Option<String>>(3)?, "arch": r.get::<_, String>(4)?}))
        })?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    pub fn asset_services(&self, asset_id: i64) -> Result<Vec<serde_json::Value>> {
        let conn = self.lock();
        let mut st = conn.prepare(
            "SELECT name, display_name, state, start_mode, start_name, path, unquoted_path, custom_account FROM services WHERE asset_id=?1 \
             ORDER BY CASE WHEN start_mode='Auto' AND state<>'Running' THEN 0 ELSE 1 END, display_name COLLATE NOCASE",
        )?;
        let rows = st.query_map([asset_id], |r| {
            Ok(serde_json::json!({"name": r.get::<_, String>(0)?, "display_name": r.get::<_, Option<String>>(1)?, "state": r.get::<_, Option<String>>(2)?,
                "start_mode": r.get::<_, Option<String>>(3)?, "start_name": r.get::<_, Option<String>>(4)?, "path": r.get::<_, Option<String>>(5)?,
                "unquoted_path": r.get::<_, i64>(6)? != 0, "custom_account": r.get::<_, i64>(7)? != 0}))
        })?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    /// Fleet-wide software summary: (product, publisher, installs, distinct versions), filtered by text.
    pub fn software_summary(&self, q: Option<&str>, limit: i64) -> Result<Vec<(String, Option<String>, i64, i64)>> {
        let conn = self.lock();
        let like = format!("%{}%", q.unwrap_or("").trim());
        let mut st = conn.prepare(
            "SELECT product, MAX(publisher), COUNT(DISTINCT asset_id), COUNT(DISTINCT COALESCE(version,'')) FROM software \
             WHERE product LIKE ?1 OR publisher LIKE ?1 GROUP BY product ORDER BY 3 DESC, product COLLATE NOCASE LIMIT ?2",
        )?;
        let rows = st.query_map(params![like, limit], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    /// Devices with a given product installed: (asset id, display name, ip, site, version).
    pub fn software_installs(&self, product: &str) -> Result<Vec<(i64, String, String, Option<String>, Option<String>)>> {
        let conn = self.lock();
        let mut st = conn.prepare(&format!(
            "SELECT a.id, {NAME_SQL}, a.ip, (SELECT st.name FROM sites st WHERE st.id=a.site_id), s.version \
             FROM software s JOIN assets a ON a.id=s.asset_id WHERE s.product=?1 ORDER BY s.version DESC, a.ip_num"
        ))?;
        let rows = st.query_map([product], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)))?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    /// Security posture checks: (key, label, SQL condition on windows_inventory w).
    pub const POSTURE_CHECKS: &'static [(&'static str, &'static str, &'static str)] = &[
        ("no-av", "No working antivirus", "w.av_ok = 0"),
        ("bitlocker-off", "BitLocker off (C:)", "w.bitlocker_os = 0"),
        ("not-patched", "No update in 45+ days", "w.last_patch_date < date('now','-45 day')"),
        ("reboot-pending", "Restart pending", "w.reboot_pending = 1"),
        ("firewall-off", "Firewall profile off", "w.firewall_off = 1"),
    ];

    /// (key, label, failing devices, devices with data) for each posture check.
    pub fn posture_counts(&self) -> Result<Vec<(&'static str, &'static str, i64, i64)>> {
        let conn = self.lock();
        let total: i64 = conn.query_row("SELECT COUNT(*) FROM windows_inventory WHERE platform='windows'", [], |r| r.get(0))?;
        let mut out = Vec::new();
        for (key, label, cond) in Self::POSTURE_CHECKS {
            let n: i64 = conn.query_row(&format!("SELECT COUNT(*) FROM windows_inventory w WHERE {cond}"), [], |r| r.get(0))?;
            out.push((*key, *label, n, total));
        }
        Ok(out)
    }

    /// Assets failing one posture check.
    pub fn posture_assets(&self, key: &str) -> Result<Option<(&'static str, Vec<Asset>)>> {
        let Some((_, label, cond)) = Self::POSTURE_CHECKS.iter().find(|(k, _, _)| *k == key) else { return Ok(None) };
        let conn = self.lock();
        let mut st = conn.prepare(&format!(
            "SELECT {ASSET_COLS} FROM assets a JOIN windows_inventory w ON w.asset_id = a.id WHERE {cond} ORDER BY a.ip_num"
        ))?;
        let rows = st.query_map([], asset_from_row)?;
        Ok(Some((label, rows.collect::<rusqlite::Result<Vec<_>>>()?)))
    }

    /// Assets whose last inventory attempt failed ("scanning issues").
    pub fn inventory_issues(&self, limit: i64) -> Result<Vec<InventoryIssue>> {
        let conn = self.lock();
        let mut st = conn.prepare(&format!(
            "SELECT a.id, {NAME_SQL}, a.ip, (SELECT s.name FROM sites s WHERE s.id=a.site_id), a.inventory_at, a.inventory_error \
             FROM assets a WHERE a.inventory_status='error' ORDER BY a.inventory_at DESC LIMIT ?1"
        ))?;
        let rows = st.query_map([limit], |r| {
            Ok(InventoryIssue { asset_id: r.get(0)?, name: r.get(1)?, ip: r.get(2)?, site: r.get(3)?, at: r.get(4)?, error: r.get(5)? })
        })?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct CustomField {
    pub id: i64,
    pub name: String,
    pub created_at: String,
    pub in_use: i64,
}

impl Db {
    // ---------------------------------------------------------------- editable details

    /// Apply edits to whitelisted columns. Each (column, value) with value None clears the field.
    /// Changed values are recorded in the change log. Returns the number of fields changed.
    pub fn update_asset_fields(&self, asset_id: i64, edits: &[(String, Option<String>)]) -> Result<usize> {
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        let ts = now();
        let mut n = 0;
        for (col, val) in edits {
            let Some((col, _)) = EDITABLE_FIELDS.iter().find(|(c, _)| c == col) else {
                anyhow::bail!("'{col}' is not an editable field");
            };
            let old: Option<String> = tx
                .query_row(&format!("SELECT {col} FROM assets WHERE id=?1"), [asset_id], |r| r.get(0))
                .optional()?
                .ok_or_else(|| anyhow::anyhow!("no asset {asset_id}"))?;
            let old = old.filter(|s| !s.is_empty());
            if old.as_deref() == val.as_deref() {
                continue;
            }
            let stored = if *col == "notes" { Some(val.clone().unwrap_or_default()) } else { val.clone() };
            tx.execute(&format!("UPDATE assets SET {col}=?1 WHERE id=?2"), params![stored, asset_id])?;
            tx.execute(
                "INSERT INTO changes (asset_id, scan_id, at, field, old_value, new_value) VALUES (?1,NULL,?2,?3,?4,?5)",
                params![asset_id, ts, col, old, val],
            )?;
            n += 1;
        }
        tx.commit()?;
        Ok(n)
    }

    /// Create an asset that wasn't (or can't be) discovered by scanning.
    pub fn create_manual_asset(&self, ip: Option<&str>, mac: Option<&str>, name: Option<&str>, source: &str) -> Result<i64> {
        let ip = ip.map(str::trim).unwrap_or("").to_string();
        if !ip.is_empty() && ip.parse::<std::net::IpAddr>().is_err() {
            anyhow::bail!("'{ip}' is not an IP address");
        }
        let mac = match mac.map(str::trim).filter(|m| !m.is_empty()) {
            Some(m) => Some(crate::scanner::arp::normalize_mac(m).ok_or_else(|| anyhow::anyhow!("'{m}' is not a MAC address"))?),
            None => None,
        };
        let name = name.map(str::trim).filter(|n| !n.is_empty());
        if ip.is_empty() && mac.is_none() && name.is_none() {
            anyhow::bail!("give at least an IP, MAC or name");
        }
        let ip_num: i64 = match ip.parse::<std::net::IpAddr>() {
            Ok(std::net::IpAddr::V4(v4)) => u32::from(v4) as i64,
            _ => 0,
        };
        let vendor = mac.as_deref().and_then(crate::scanner::oui::lookup);
        let id = {
            let conn = self.lock();
            let ts = now();
            conn.execute(
                "INSERT INTO assets (ip, ip_num, mac, vendor, name_override, status, source, first_seen, last_seen) \
                 VALUES (?1, ?2, ?3, ?4, ?5, 'unknown', ?6, ?7, ?7)",
                params![ip, ip_num, mac, vendor, name, source, ts],
            )?;
            let id = conn.last_insert_rowid();
            conn.execute(
                "INSERT INTO changes (asset_id, scan_id, at, field, old_value, new_value) VALUES (?1,NULL,?2,'discovered',NULL,?3)",
                params![id, ts, format!("added ({source})")],
            )?;
            id
        };
        self.reassign_sites()?;
        Ok(id)
    }

    // ---------------------------------------------------------------- custom fields

    pub fn custom_fields(&self) -> Result<Vec<CustomField>> {
        let conn = self.lock();
        let mut st = conn.prepare(
            "SELECT f.id, f.name, f.created_at, (SELECT COUNT(*) FROM asset_custom_values v WHERE v.field_id = f.id) \
             FROM custom_fields f ORDER BY f.name COLLATE NOCASE",
        )?;
        let rows = st.query_map([], |r| Ok(CustomField { id: r.get(0)?, name: r.get(1)?, created_at: r.get(2)?, in_use: r.get(3)? }))?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    pub fn add_custom_field(&self, name: &str) -> Result<i64> {
        let name = validate_custom_field_name(name)?;
        let conn = self.lock();
        conn.execute("INSERT INTO custom_fields (name, created_at) VALUES (?1, ?2)", params![name, now()])
            .map_err(|e| if e.to_string().contains("UNIQUE") { anyhow::anyhow!("custom field '{name}' already exists") } else { e.into() })?;
        Ok(conn.last_insert_rowid())
    }

    pub fn delete_custom_field(&self, id: i64) -> Result<()> {
        self.lock().execute("DELETE FROM custom_fields WHERE id = ?1", [id])?;
        Ok(())
    }

    /// (field name, value) pairs set on an asset.
    pub fn asset_custom_values(&self, asset_id: i64) -> Result<Vec<(String, String)>> {
        let conn = self.lock();
        let mut st = conn.prepare(
            "SELECT f.name, v.value FROM asset_custom_values v JOIN custom_fields f ON f.id = v.field_id \
             WHERE v.asset_id = ?1 ORDER BY f.name COLLATE NOCASE",
        )?;
        let rows = st.query_map([asset_id], |r| Ok((r.get(0)?, r.get(1)?)))?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    /// All custom values keyed by asset id (for exports).
    pub fn all_custom_values(&self) -> Result<std::collections::HashMap<i64, std::collections::HashMap<String, String>>> {
        let conn = self.lock();
        let mut st = conn.prepare(
            "SELECT v.asset_id, f.name, v.value FROM asset_custom_values v JOIN custom_fields f ON f.id = v.field_id",
        )?;
        let mut out: std::collections::HashMap<i64, std::collections::HashMap<String, String>> = Default::default();
        let rows = st.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?)))?;
        for row in rows {
            let (id, k, v) = row?;
            out.entry(id).or_default().insert(k, v);
        }
        Ok(out)
    }

    /// Set (Some) or clear (None) a custom value by field name; logs the change. Returns true if changed.
    pub fn set_custom_value(&self, asset_id: i64, field: &str, value: Option<&str>) -> Result<bool> {
        let conn = self.lock();
        let (fid, fname): (i64, String) = conn
            .query_row("SELECT id, name FROM custom_fields WHERE name = ?1 COLLATE NOCASE", [field.trim()], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()?
            .ok_or_else(|| anyhow::anyhow!("no custom field '{field}'"))?;
        let old: Option<String> = conn
            .query_row("SELECT value FROM asset_custom_values WHERE asset_id=?1 AND field_id=?2", params![asset_id, fid], |r| r.get(0))
            .optional()?;
        let value = value.map(str::trim).filter(|v| !v.is_empty());
        if let Some(v) = value {
            if v.chars().count() > 500 {
                anyhow::bail!("value too long (max 500 characters)");
            }
        }
        if old.as_deref() == value {
            return Ok(false);
        }
        match value {
            Some(v) => conn.execute(
                "INSERT INTO asset_custom_values (asset_id, field_id, value) VALUES (?1,?2,?3) \
                 ON CONFLICT(asset_id, field_id) DO UPDATE SET value = excluded.value",
                params![asset_id, fid, v],
            )?,
            None => conn.execute("DELETE FROM asset_custom_values WHERE asset_id=?1 AND field_id=?2", params![asset_id, fid])?,
        };
        conn.execute(
            "INSERT INTO changes (asset_id, scan_id, at, field, old_value, new_value) VALUES (?1,NULL,?2,?3,?4,?5)",
            params![asset_id, now(), format!("custom: {fname}"), old, value],
        )?;
        Ok(true)
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Site {
    pub id: i64,
    pub name: String,
    pub description: String,
    /// Normalised, comma-separated CIDRs.
    pub subnets: String,
    pub created_at: String,
    pub asset_count: i64,
    pub online: i64,
}
