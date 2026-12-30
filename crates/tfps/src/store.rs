//! Durable storage in SQLite.
//!
//! **One file. No server, no daemon, no credentials, no port.** That is genuine zero
//! configuration — the 2023 TFPS had a plaintext MySQL password in six places of its
//! generated `.cfg`.
//!
//! And the operator **can open it and see what the system learned**:
//!
//! ```sh
//! sqlite3 /var/lib/tfps/tfps.db "select * from block_log order by ts desc limit 20"
//! ```
//!
//! In a product that is silent by design, being able to audit the state is what separates
//! "I trust this" from "I have no idea whether it works".
//!
//! **This is durable storage, not the hot path** (`SPEC.md` §10). The working set lives in
//! memory; only the boot load and the periodic checkpoint happen here. Querying SQL per
//! INVITE would be a write bottleneck at the wholesale target.
//!
//! The split of state matters: **perimeter** state dies with the process and rebuilds in
//! minutes from traffic — consistent with fail-open by not pinning the eBPF program. The
//! **behavioural** state, 45 to 90 days of it, is what has to survive.

use std::net::Ipv4Addr;
use std::path::Path;

use rusqlite::{params, Connection};
use tfps_core::country;
use tfps_core::engine::{Engine, PeerAnomalyRecord};

use crate::drops::DropRow;

pub const DEFAULT_PATH: &str = "/var/lib/tfps/tfps.db";

/// Schema version. An incompatible change recreates the *learned* tables rather than
/// corrupting — losing a baseline is recoverable in days; reading a bitmap with the wrong
/// semantics is not. Three tables survive a bump because traffic cannot rebuild them:
/// `block_log` (the audit record), `apiban_ip` (a feed behind a forward-only cursor) and
/// `drop_log` (what blocked sources kept sending, which the kernel discarded). See
/// `migrate()` for what that means when their own columns change.
const SCHEMA: i64 = 1;

/// How long a source's learned state is kept after it was last seen. The baseline is a
/// 45–90 day construct; a source silent for longer starts fresh rather than resurrecting
/// a stale country set and rate.
pub const PEER_RETENTION_SECS: u32 = 90 * 24 * 3600;

/// A source's learned state, as stored — for the control tool.
pub struct SourceRow {
    pub peer: String,
    pub seen: Vec<u8>,
    pub n_countries: u32,
    pub rate_a: f64,
    pub last_seen: u32,
}

impl SourceRow {
    /// The countries this source has been seen to call, as labels.
    pub fn countries(&self) -> Vec<&'static str> {
        match blob_to_words(&self.seen) {
            Some(bits) => country::decode_bitmap(bits, [0; 4]),
            None => Vec::new(),
        }
    }
}

/// One audit row.
pub struct BlockRow {
    pub ts: u32,
    pub ip: String,
    pub reason: String,
    pub detail: String,
}

/// How an operator narrows a source search.
pub struct SourceFilter<'a> {
    pub peer: Option<&'a str>,
    /// Only sources that have called this country (ISO label, case-insensitive).
    pub country: Option<&'a str>,
    pub limit: usize,
}

impl Default for SourceFilter<'_> {
    fn default() -> Self {
        Self {
            peer: None,
            country: None,
            limit: 50,
        }
    }
}

impl SourceFilter<'_> {
    fn matches(&self, r: &SourceRow) -> bool {
        if self.peer.is_some_and(|p| r.peer != p) {
            return false;
        }
        if let Some(c) = self.country {
            if !r.countries().iter().any(|x| x.eq_ignore_ascii_case(c)) {
                return false;
            }
        }
        true
    }
}

pub struct Store {
    conn: Connection,
}

impl Store {
    pub fn open(path: &Path) -> Result<Self, String> {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        if let Some(dir) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            // 0700: the database holds customer IPs, countries called and block history.
            // Only a directory we create is tightened; chmod-ing an existing shared parent
            // (/tmp, /var/lib) could break other users and is the unit's job.
            if !dir.exists() {
                let mut builder = std::fs::DirBuilder::new();
                builder.recursive(true).mode(0o700);
                builder
                    .create(dir)
                    .map_err(|e| format!("creating {}: {e}", dir.display()))?;
            }
        }
        let conn =
            Connection::open(path).map_err(|e| format!("opening {}: {e}", path.display()))?;
        // Even an existing database is tightened: the default umask creates it 0644.
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("securing {}: {e}", path.display()))?;

        // WAL: concurrent reads while the checkpoint writes, and fewer fsyncs.
        // `synchronous=NORMAL` is WAL's usual companion — losing the last few seconds to a
        // power cut costs seconds of learning, not the database.
        conn.pragma_update(None, "journal_mode", "WAL")
            .map_err(|e| format!("WAL: {e}"))?;
        conn.pragma_update(None, "synchronous", "NORMAL")
            .map_err(|e| format!("synchronous: {e}"))?;
        // Deleted peer/block rows must not remain recoverable from free pages.
        conn.pragma_update(None, "secure_delete", "ON")
            .map_err(|e| format!("secure_delete: {e}"))?;

        let me = Self { conn };
        me.migrate()?;
        Ok(me)
    }

    fn migrate(&self) -> Result<(), String> {
        let found: i64 = self
            .conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap_or(0);
        if found != 0 && found != SCHEMA {
            // Incompatible schema: start over. See the note on `SCHEMA`.
            //
            // `block_log` is deliberately NOT on this list, and neither are
            // `apiban_ip` and `drop_log`. The note on `SCHEMA` is about *learned* state, which
            // rebuilds itself from traffic in days; an audit log rebuilds itself
            // never. It is the operator's only record of what this system
            // decided, which `SPEC.md` §12 requires them to be able to
            // reconstruct, and on a host seeing a dozen new sources a day it is
            // weeks of evidence. Dropping it to add a column elsewhere would
            // destroy more than the change was worth.
            //
            // The consequence for a future schema version: a change to
            // `block_log`'s own columns has to be an ALTER guarded by a presence
            // check, because `CREATE TABLE IF NOT EXISTS` will not add one to a
            // table that survived.
            for t in [
                "peer_anomaly",
                "known_peer",
                "known_account",
                "pair",
                "peer_country",
                "meta",
            ] {
                let _ = self.conn.execute(&format!("DROP TABLE IF EXISTS {t}"), []);
            }
        }
        self.conn
            .execute_batch(
                "CREATE TABLE IF NOT EXISTS meta (
                     k TEXT PRIMARY KEY,
                     v TEXT NOT NULL
                 );
                 CREATE TABLE IF NOT EXISTS peer_anomaly (
                     peer        TEXT    PRIMARY KEY,
                     seen        BLOB    NOT NULL,   -- 32 bytes: the 256-bit country set
                     n_countries INTEGER NOT NULL,
                     rate_a      REAL    NOT NULL,
                     rate_b      REAL    NOT NULL,
                     last_seen   INTEGER NOT NULL DEFAULT 0
                 );
                 -- Audit: every block records why, in human-readable form.
                 -- `SPEC.md` §12 requires the operator to be able to reconstruct it.
                 CREATE TABLE IF NOT EXISTS block_log (
                     ts     INTEGER NOT NULL,
                     ip     TEXT    NOT NULL,
                     reason TEXT    NOT NULL,
                     detail TEXT    NOT NULL
                 );
                 CREATE INDEX IF NOT EXISTS block_log_ts ON block_log (ts);
                 -- The APIBAN feed, kept because it cannot rebuild itself from traffic.
                 -- Perimeter state normally dies with the process and is relearned in
                 -- minutes (`SPEC.md` 10); this is the exception, since the feed is
                 -- consumed through a forward-only cursor. Losing it would mean the
                 -- integration silently protects nothing after a restart.
                 -- Registered peers that authenticated — known-good, never banned even by
                 -- the APIBAN feed re-applied at boot. This is what protects a customer on a
                 -- dynamic IP; it must persist so a restart does not knock them off.
                 CREATE TABLE IF NOT EXISTS known_peer (
                     ip        TEXT    PRIMARY KEY,
                     last_auth INTEGER NOT NULL
                 );
                 -- Which accounts registered from which address, as a hash of the account, so
                 -- an office is not taken for a scanner when it reconnects after a reboot.
                 CREATE TABLE IF NOT EXISTS known_account (
                     ip        TEXT    NOT NULL,
                     account   INTEGER NOT NULL,
                     last_auth INTEGER NOT NULL,
                     PRIMARY KEY (ip, account)
                 ) WITHOUT ROWID;
                 CREATE TABLE IF NOT EXISTS apiban_ip (
                     ip TEXT PRIMARY KEY,
                     ts INTEGER NOT NULL
                 );
                 -- What a blocked source kept sending after its block, per source: the
                 -- XDP program reports its drops on a ring buffer and the daemon flushes
                 -- this at checkpoint. `drops` is the kernel's exact count; `events` is
                 -- the sample it reported. Kept off the drop list like block_log: it is
                 -- evidence about blocks, and the kernel discards the traffic it would
                 -- be relearned from.
                 CREATE TABLE IF NOT EXISTS drop_log (
                     ip         TEXT    PRIMARY KEY,
                     first_ts   INTEGER NOT NULL,
                     last_ts    INTEGER NOT NULL,
                     drops      INTEGER NOT NULL,
                     events     INTEGER NOT NULL,
                     last_port  INTEGER NOT NULL,
                     last_len   INTEGER NOT NULL,
                     last_proto INTEGER NOT NULL,
                     last_line  TEXT    NOT NULL
                 );
                 CREATE INDEX IF NOT EXISTS drop_log_last ON drop_log (last_ts);",
            )
            .map_err(|e| format!("creating schema: {e}"))?;
        self.conn
            .pragma_update(None, "user_version", SCHEMA)
            .map_err(|e| format!("user_version: {e}"))
    }

    /// The instant learning began, written on the first run.
    ///
    /// **This is what makes learning mode mean anything.** Without persisting it, every
    /// restart would reset the 30 days and the countdown would promise something a
    /// `systemctl restart` erases.
    pub fn learning_started(&self, default_now: u32) -> Result<u32, String> {
        // Three ways to have no usable value, and only one of them is quiet by right:
        // no row is a first boot. A read that fails or a value that is not a
        // timestamp both restart the window -- the safe direction, but a silent
        // restart is exactly what `SPEC.md` 12 forbids, so each says what it found.
        match self
            .conn
            .query_row("SELECT v FROM meta WHERE k = 'learning_started'", [], |r| {
                r.get::<_, String>(0)
            }) {
            Ok(v) => match v.parse() {
                Ok(t) => return Ok(t),
                Err(_) => {
                    self.meta_set("learning_started", &default_now.to_string())?;
                    return Err(format!(
                        "learning_started held {v:?}, not a timestamp; the window restarts now"
                    ));
                }
            },
            Err(rusqlite::Error::QueryReturnedNoRows) => {}
            Err(e) => return Err(format!("reading learning_started: {e}")),
        }
        // First boot: record it. The caller still gets a usable answer if the write
        // fails, and is told that it will not survive a restart.
        self.meta_set("learning_started", &default_now.to_string())?;
        Ok(default_now)
    }

    /// Records addresses from the feed, so they can be re-applied after a restart.
    pub fn apiban_add(&mut self, ips: &[Ipv4Addr], ts: u32) -> Result<(), String> {
        let tx = self
            .conn
            .transaction()
            .map_err(|e| format!("transaction: {e}"))?;
        {
            let mut ins = tx
                .prepare_cached("INSERT OR REPLACE INTO apiban_ip (ip, ts) VALUES (?1, ?2)")
                .map_err(|e| format!("preparing apiban_ip: {e}"))?;
            for ip in ips {
                ins.execute(params![ip.to_string(), ts])
                    .map_err(|e| format!("writing apiban_ip: {e}"))?;
            }
        }
        tx.commit().map_err(|e| format!("commit: {e}"))
    }

    /// The feed addresses still worth applying. `since` bounds how stale an entry may be —
    /// APIBAN is a rolling list of hotspots, not a permanent verdict on an address.
    pub fn apiban_since(&self, since: u32) -> Result<Vec<Ipv4Addr>, String> {
        let mut st = self
            .conn
            .prepare("SELECT ip FROM apiban_ip WHERE ts >= ?1")
            .map_err(|e| format!("reading apiban_ip: {e}"))?;
        let rows = st
            .query_map(params![since], |r| r.get::<_, String>(0))
            .map_err(|e| format!("iterating apiban_ip: {e}"))?;
        Ok(rows.flatten().filter_map(|s| s.parse().ok()).collect())
    }

    /// Persists the known-good registered peers.
    pub fn save_known_peers(
        &mut self,
        peers: impl Iterator<Item = (std::net::Ipv4Addr, u32)>,
    ) -> Result<(), String> {
        let tx = self
            .conn
            .transaction()
            .map_err(|e| format!("transaction: {e}"))?;
        {
            let mut ins = tx
                .prepare_cached("INSERT OR REPLACE INTO known_peer (ip, last_auth) VALUES (?1, ?2)")
                .map_err(|e| format!("preparing known_peer: {e}"))?;
            for (ip, ts) in peers {
                ins.execute(params![ip.to_string(), ts])
                    .map_err(|e| format!("writing known_peer: {e}"))?;
            }
        }
        tx.commit().map_err(|e| format!("commit: {e}"))
    }

    /// Loads the known-good peers newer than `since`, as (ip, last_auth).
    pub fn known_peers_since(&self, since: u32) -> Result<Vec<(std::net::Ipv4Addr, u32)>, String> {
        let mut st = self
            .conn
            .prepare("SELECT ip, last_auth FROM known_peer WHERE last_auth >= ?1")
            .map_err(|e| format!("reading known_peer: {e}"))?;
        let rows = st
            .query_map(params![since], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, u32>(1)?))
            })
            .map_err(|e| format!("iterating known_peer: {e}"))?;
        Ok(rows
            .flatten()
            .filter_map(|(ip, ts)| ip.parse().ok().map(|ip| (ip, ts)))
            .collect())
    }

    /// Drops known peers that have not authenticated within the retention window.
    pub fn known_peers_prune(&self, older_than: u32) -> usize {
        self.conn
            .execute(
                "DELETE FROM known_peer WHERE last_auth < ?1",
                params![older_than],
            )
            .unwrap_or(0)
    }

    /// Persists accounts that registered, as (ip, account hash, last_auth).
    pub fn save_known_accounts(
        &mut self,
        accounts: impl Iterator<Item = (std::net::Ipv4Addr, u64, u32)>,
    ) -> Result<(), String> {
        let tx = self
            .conn
            .transaction()
            .map_err(|e| format!("transaction: {e}"))?;
        {
            let mut ins = tx
                .prepare_cached(
                    "INSERT OR REPLACE INTO known_account (ip, account, last_auth)
                     VALUES (?1, ?2, ?3)",
                )
                .map_err(|e| format!("preparing known_account: {e}"))?;
            for (ip, account, ts) in accounts {
                // SQLite integers are signed; the cast keeps every bit.
                ins.execute(params![ip.to_string(), account as i64, ts])
                    .map_err(|e| format!("writing known_account: {e}"))?;
            }
        }
        tx.commit().map_err(|e| format!("commit: {e}"))
    }

    /// Loads the accounts that registered since `since`.
    pub fn known_accounts_since(
        &self,
        since: u32,
    ) -> Result<Vec<(std::net::Ipv4Addr, u64, u32)>, String> {
        let mut st = self
            .conn
            .prepare("SELECT ip, account, last_auth FROM known_account WHERE last_auth >= ?1")
            .map_err(|e| format!("reading known_account: {e}"))?;
        let rows = st
            .query_map(params![since], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, u32>(2)?,
                ))
            })
            .map_err(|e| format!("iterating known_account: {e}"))?;
        Ok(rows
            .flatten()
            .filter_map(|(ip, a, ts)| ip.parse().ok().map(|ip| (ip, a as u64, ts)))
            .collect())
    }

    /// Drops accounts that have not registered within the retention window.
    pub fn known_accounts_prune(&self, older_than: u32) -> usize {
        self.conn
            .execute(
                "DELETE FROM known_account WHERE last_auth < ?1",
                params![older_than],
            )
            .unwrap_or(0)
    }

    /// Drops learned sources that have not been heard from within the retention window.
    pub fn peer_anomaly_prune(&self, older_than: u32) -> usize {
        self.conn
            .execute(
                "DELETE FROM peer_anomaly WHERE last_seen < ?1",
                params![older_than],
            )
            .unwrap_or(0)
    }

    /// Every address currently on the APIBAN feed, for attributing a block to it.
    pub fn apiban_all(&self) -> Result<std::collections::HashSet<String>, String> {
        let mut st = self
            .conn
            .prepare("SELECT ip FROM apiban_ip")
            .map_err(|e| format!("reading apiban_ip: {e}"))?;
        let rows = st
            .query_map([], |r| r.get::<_, String>(0))
            .map_err(|e| format!("iterating apiban_ip: {e}"))?;
        Ok(rows.flatten().collect())
    }

    /// Drops feed entries older than the retention window.
    pub fn apiban_prune(&self, older_than: u32) -> usize {
        self.conn
            .execute("DELETE FROM apiban_ip WHERE ts < ?1", params![older_than])
            .unwrap_or(0)
    }

    /// Reads a small named value. Used for anything that has to survive a restart but is
    /// not learning state — the APIBAN resume point, for instance.
    pub fn meta_get(&self, key: &str) -> Option<String> {
        self.conn
            .query_row("SELECT v FROM meta WHERE k = ?1", params![key], |r| {
                r.get(0)
            })
            .ok()
    }

    /// Writes one.
    ///
    /// Failure is not fatal — the caller carries on — but it is not silent
    /// either, which is a different claim and the one this used to get wrong.
    /// What a lost write costs depends on the key: the APIBAN cursor costs a
    /// refetch of the feed from the start (bandwidth, not correctness), and
    /// `learning_started` restarts the learning window on the next boot. Whoever
    /// calls this is the only thing that knows the key, so it is the only thing
    /// that can print it.
    pub fn meta_set(&self, key: &str, value: &str) -> Result<(), String> {
        self.conn
            .execute(
                "INSERT OR REPLACE INTO meta (k, v) VALUES (?1, ?2)",
                params![key, value],
            )
            .map(|_| ())
            .map_err(|e| format!("writing meta.{key}: {e}"))
    }

    /// Records one block, durably.
    ///
    /// A failed audit write must never stop the block it describes — that part
    /// was always right — but "not fatal" is not "not worth mentioning". This is
    /// a tool that is quiet by design, so what it writes down is the only
    /// evidence it works, and an audit table losing rows to a failure nobody
    /// prints is a record with holes that read as "nothing happened".
    /// `SPEC.md` §12 already says it: silence is an alarm.
    pub fn log_block(
        &self,
        ts: u32,
        ip: Ipv4Addr,
        reason: &str,
        detail: &str,
    ) -> Result<(), String> {
        self.conn
            .execute(
                "INSERT INTO block_log (ts, ip, reason, detail) VALUES (?1, ?2, ?3, ?4)",
                params![ts, ip.to_string(), reason, detail],
            )
            .map(|_| ())
            .map_err(|e| format!("writing block_log for {ip}: {e}"))
    }

    /// Records a batch of blocks in one transaction.
    pub fn log_blocks(&mut self, rows: &[crate::audit::BlockRow]) -> Result<(), String> {
        let fail = |e: rusqlite::Error| format!("writing {} block_log rows: {e}", rows.len());
        let tx = self.conn.transaction().map_err(fail)?;
        {
            let mut st = tx
                .prepare_cached(
                    "INSERT INTO block_log (ts, ip, reason, detail) VALUES (?1, ?2, ?3, ?4)",
                )
                .map_err(fail)?;
            for r in rows {
                st.execute(params![r.ts, r.ip.to_string(), r.reason, r.detail])
                    .map_err(fail)?;
            }
        }
        tx.commit().map_err(fail)
    }

    /// Keeps the `max` most recently dropped sources, for the same reason as `cap_log`.
    pub fn cap_drops(&self, max: u32) -> usize {
        self.conn
            .execute(
                "DELETE FROM drop_log WHERE ip IN \
                 (SELECT ip FROM drop_log ORDER BY last_ts DESC LIMIT -1 OFFSET ?1)",
                params![max],
            )
            .unwrap_or(0)
    }

    /// Keeps the newest `max` audit rows. Age alone does not bound a table that a flood of
    /// spoofed sources can write to.
    pub fn cap_log(&self, max: u32) -> usize {
        self.conn
            .execute(
                "DELETE FROM block_log WHERE rowid <= (SELECT MAX(rowid) FROM block_log) - ?1",
                params![max],
            )
            .unwrap_or(0)
    }

    /// Deletes old audit rows. Without this the file grows forever — which is what
    /// produced the 477 MB `/var/log/opensips.log` that `fail2ban` scans line by line.
    pub fn prune_log(&self, older_than: u32) -> usize {
        self.conn
            .execute("DELETE FROM block_log WHERE ts < ?1", params![older_than])
            .unwrap_or(0)
    }

    /// Adds what the daemon saw dropped since its last checkpoint, per source.
    ///
    /// The rows are deltas and the table adds them, so a source seen across two
    /// checkpoints — or two daemon lifetimes, since the kernel's count restarts with the
    /// process — counts every packet once. The first sighting is kept; everything
    /// "last" is replaced.
    ///
    /// Returns an error rather than swallowing one: a lost row here is a blocked
    /// source whose behaviour reads as "nothing happened", which is the blindness the
    /// ring buffer exists to remove.
    pub fn record_drops(&self, rows: &[DropRow]) -> Result<(), String> {
        let clamp = |n: u64| i64::try_from(n).unwrap_or(i64::MAX);
        for r in rows {
            self.conn
                .execute(
                    "INSERT INTO drop_log
                         (ip, first_ts, last_ts, drops, events, last_port, last_len,
                          last_proto, last_line)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
                     ON CONFLICT(ip) DO UPDATE SET
                         drops      = drops + excluded.drops,
                         events     = events + excluded.events,
                         last_ts    = excluded.last_ts,
                         last_port  = excluded.last_port,
                         last_len   = excluded.last_len,
                         last_proto = excluded.last_proto,
                         last_line  = excluded.last_line",
                    params![
                        r.ip,
                        r.first_ts,
                        r.last_ts,
                        clamp(r.drops),
                        clamp(r.events),
                        r.last_port,
                        r.last_len,
                        r.last_proto,
                        r.last_line
                    ],
                )
                .map(|_| ())
                .map_err(|e| format!("recording drops from {}: {e}", r.ip))?;
        }
        Ok(())
    }

    /// The dropped sources, most dropped first — what `tfps_ctl dropped` shows.
    pub fn dropped(&self, limit: usize, ip: Option<&str>) -> Result<Vec<DropRow>, String> {
        let (sql, args): (&str, Vec<String>) = match ip {
            Some(v) => (
                "SELECT ip, first_ts, last_ts, drops, events, last_port, last_len,
                        last_proto, last_line
                 FROM drop_log WHERE ip = ?1 ORDER BY drops DESC, ip LIMIT ?2",
                vec![v.to_string(), limit.to_string()],
            ),
            None => (
                "SELECT ip, first_ts, last_ts, drops, events, last_port, last_len,
                        last_proto, last_line
                 FROM drop_log ORDER BY drops DESC, ip LIMIT ?1",
                vec![limit.to_string()],
            ),
        };
        let mut st = self
            .conn
            .prepare(sql)
            .map_err(|e| format!("reading drop_log: {e}"))?;
        let rows = st
            .query_map(rusqlite::params_from_iter(args), |r| {
                let drops: i64 = r.get(3)?;
                let events: i64 = r.get(4)?;
                Ok(DropRow {
                    ip: r.get(0)?,
                    first_ts: r.get(1)?,
                    last_ts: r.get(2)?,
                    drops: u64::try_from(drops).unwrap_or(0),
                    events: u64::try_from(events).unwrap_or(0),
                    last_port: r.get(5)?,
                    last_len: r.get(6)?,
                    last_proto: r.get(7)?,
                    last_line: r.get(8)?,
                })
            })
            .map_err(|e| format!("iterating drop_log: {e}"))?;
        Ok(rows.flatten().collect())
    }

    /// Forgets sources not seen dropping since `older_than`. Same window as the block
    /// log, since the two are read together.
    pub fn drops_prune(&self, older_than: u32) -> usize {
        self.conn
            .execute(
                "DELETE FROM drop_log WHERE last_ts < ?1",
                params![older_than],
            )
            .unwrap_or(0)
    }

    /// Opens the database **read-only**, for the control tool.
    ///
    /// Read-only on purpose: `tfps_ctl` inspecting state must not be able to corrupt what
    /// the daemon is writing, and WAL lets it read while a checkpoint is in flight.
    pub fn open_readonly(path: &Path) -> Result<Self, String> {
        use rusqlite::OpenFlags;
        let conn = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI,
        )
        .map_err(|e| format!("opening {} read-only: {e}", path.display()))?;
        Ok(Self { conn })
    }

    /// Learned pairs, filtered the way an operator searches: by peer, by A-number
    /// substring, or by a country the pair has called.
    pub fn find_sources(&self, f: &SourceFilter<'_>) -> Result<Vec<SourceRow>, String> {
        let mut st = self
            .conn
            .prepare(
                "SELECT peer, seen, n_countries, rate_a, last_seen FROM peer_anomaly
                 ORDER BY last_seen DESC",
            )
            .map_err(|e| format!("reading peer_anomaly: {e}"))?;
        let rows = st
            .query_map([], |r| {
                Ok(SourceRow {
                    peer: r.get(0)?,
                    seen: r.get::<_, Vec<u8>>(1)?,
                    n_countries: r.get(2)?,
                    rate_a: r.get(3)?,
                    last_seen: r.get(4)?,
                })
            })
            .map_err(|e| format!("iterating peer_anomaly: {e}"))?;
        Ok(rows
            .flatten()
            .filter(|r| f.matches(r))
            .take(f.limit)
            .collect())
    }

    /// Sources by distinct-country breadth, and when last heard from.
    pub fn peers(&self) -> Result<Vec<(String, u32, u32)>, String> {
        let mut st = self
            .conn
            .prepare(
                "SELECT peer, n_countries, last_seen FROM peer_anomaly
                 ORDER BY n_countries DESC",
            )
            .map_err(|e| format!("reading peers: {e}"))?;
        let rows = st
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .map_err(|e| format!("iterating peers: {e}"))?;
        Ok(rows.flatten().collect())
    }

    /// The countries a source has been seen to call. The new model tracks membership, not
    /// per-country counts, so this lists the set rather than frequencies.
    pub fn peer_countries(&self, peer: &str) -> Result<Vec<&'static str>, String> {
        let row = self
            .conn
            .query_row(
                "SELECT seen FROM peer_anomaly WHERE peer = ?1",
                params![peer],
                |r| r.get::<_, Vec<u8>>(0),
            )
            .map_err(|e| format!("reading peer_anomaly: {e}"))?;
        Ok(match blob_to_words(&row) {
            Some(bits) => country::decode_bitmap(bits, [0; 4]),
            None => Vec::new(),
        })
    }

    /// The block audit log, newest first.
    pub fn blocks(&self, limit: usize, ip: Option<&str>) -> Result<Vec<BlockRow>, String> {
        let (sql, args): (&str, Vec<String>) = match ip {
            Some(v) => (
                "SELECT ts, ip, reason, detail FROM block_log WHERE ip = ?1
                 ORDER BY ts DESC LIMIT ?2",
                vec![v.to_string(), limit.to_string()],
            ),
            None => (
                "SELECT ts, ip, reason, detail FROM block_log ORDER BY ts DESC LIMIT ?1",
                vec![limit.to_string()],
            ),
        };
        let mut st = self
            .conn
            .prepare(sql)
            .map_err(|e| format!("reading block_log: {e}"))?;
        let rows = st
            .query_map(rusqlite::params_from_iter(args), |r| {
                Ok(BlockRow {
                    ts: r.get(0)?,
                    ip: r.get(1)?,
                    reason: r.get(2)?,
                    detail: r.get(3)?,
                })
            })
            .map_err(|e| format!("iterating block_log: {e}"))?;
        Ok(rows.flatten().collect())
    }

    /// How many blocks happened since `ts`, grouped by reason. The shape of what the
    /// perimeter is actually catching, which one line of the periodic report cannot show.
    pub fn blocks_by_reason(&self, since: u32) -> Result<Vec<(String, u32)>, String> {
        let mut st = self
            .conn
            .prepare(
                "SELECT reason, COUNT(*) FROM block_log WHERE ts >= ?1
                 GROUP BY reason ORDER BY COUNT(*) DESC",
            )
            .map_err(|e| format!("reading block_log: {e}"))?;
        let rows = st
            .query_map(params![since], |r| Ok((r.get(0)?, r.get(1)?)))
            .map_err(|e| format!("iterating block_log: {e}"))?;
        Ok(rows.flatten().collect())
    }

    /// Breadth of the baseline: the widest single-source country count, and the total
    /// across sources. (The per-country call frequencies of the old model are gone.)
    pub fn country_spread(&self) -> Result<(u32, u32), String> {
        self.conn
            .query_row(
                "SELECT COALESCE(MAX(n_countries), 0), COALESCE(SUM(n_countries), 0) \
                 FROM peer_anomaly",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .map_err(|e| format!("reading peer_anomaly: {e}"))
    }

    /// Totals for the status line: pairs, peers, and the newest thing the file knows about
    /// — which is how stale the snapshot is.
    pub fn totals(&self) -> Result<(u32, u32, u32), String> {
        self.conn
            .query_row(
                "SELECT COUNT(*), COUNT(*), COALESCE(MAX(last_seen), 0) FROM peer_anomaly",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .map_err(|e| format!("reading totals: {e}"))
    }

    /// Forgets learned state for a peer, or for one pair of it.
    ///
    /// **Only meaningful with the daemon stopped.** A running process holds the working set
    /// in memory and would write it straight back at the next checkpoint, so the caller has
    /// to establish that before offering this.
    pub fn forget(&self, peer: &str, _a_number: Option<&str>) -> Result<usize, String> {
        self.conn
            .execute("DELETE FROM peer_anomaly WHERE peer = ?1", params![peer])
            .map_err(|e| format!("deleting: {e}"))
    }

    /// Writes the learning state. Called at checkpoint time, never per packet.
    pub fn checkpoint(&mut self, engine: &Engine) -> Result<(usize, usize), String> {
        let now = self.now_stamp();
        let tx = self
            .conn
            .transaction()
            .map_err(|e| format!("transaction: {e}"))?;
        let mut sources = 0usize;
        {
            let mut ins = tx
                .prepare_cached(
                    "INSERT OR REPLACE INTO peer_anomaly
                     (peer, seen, n_countries, rate_a, rate_b, last_seen)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                )
                .map_err(|e| format!("preparing peer_anomaly: {e}"))?;
            for r in engine.export_anomaly() {
                ins.execute(params![
                    r.peer.to_string(),
                    words_to_blob(&r.seen_countries),
                    r.n_countries,
                    r.rate_a,
                    r.rate_b,
                    now
                ])
                .map_err(|e| format!("writing peer_anomaly: {e}"))?;
                sources += 1;
            }
        }
        tx.commit().map_err(|e| format!("commit: {e}"))?;
        Ok((sources, 0))
    }

    /// A wall-clock stamp for `last_seen`. The core is clockless, so reading the clock here
    /// at checkpoint time (never on the packet path) is harmless.
    fn now_stamp(&self) -> u32 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as u32)
            .unwrap_or(0)
    }

    /// Loads the state at boot. An error here is **not fatal** — the system restarts
    /// learning, which is bad but recoverable; refusing to start would be worse.
    pub fn load_into(&self, engine: &mut Engine) -> Result<(usize, usize), String> {
        let mut sources = 0usize;
        // A source silent beyond the retention window is not a baseline any more. Filtering
        // here also stops a long offline database from filling the peer ceiling at boot.
        let cutoff = self.now_stamp().saturating_sub(PEER_RETENTION_SECS);
        let mut st = self
            .conn
            .prepare("SELECT peer, seen, n_countries, rate_a, rate_b FROM peer_anomaly WHERE last_seen >= ?1")
            .map_err(|e| format!("reading peer_anomaly: {e}"))?;
        let rows = st
            .query_map(params![cutoff], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, Vec<u8>>(1)?,
                    r.get::<_, u32>(2)?,
                    r.get::<_, f64>(3)?,
                    r.get::<_, f64>(4)?,
                ))
            })
            .map_err(|e| format!("iterating peer_anomaly: {e}"))?;
        for row in rows.flatten() {
            let (peer, seen, n_countries, rate_a, rate_b) = row;
            let (Ok(peer), Some(seen_countries)) = (peer.parse::<Ipv4Addr>(), blob_to_words(&seen))
            else {
                continue; // corrupt row: skip one, do not lose the whole database
            };
            engine.import_anomaly(PeerAnomalyRecord {
                peer,
                seen_countries,
                n_countries,
                rate_a,
                rate_b,
            });
            sources += 1;
        }
        Ok((sources, 0))
    }
}

/// The bitmap as 32 little-endian bytes. An explicit format so the file is readable by
/// other tools and does not depend on the byte order of the machine that wrote it.
fn words_to_blob(w: &[u64; 4]) -> Vec<u8> {
    w.iter().flat_map(|x| x.to_le_bytes()).collect()
}

fn blob_to_words(b: &[u8]) -> Option<[u64; 4]> {
    if b.len() != 32 {
        return None;
    }
    let mut out = [0u64; 4];
    for (i, chunk) in b.as_chunks::<8>().0.iter().enumerate() {
        out[i] = u64::from_le_bytes(*chunk);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tfps_core::dialplan::DialPlan;
    use tfps_core::engine::Mode;
    use tfps_core::novelty::Timestamp;

    fn tmp() -> std::path::PathBuf {
        let n: u32 = std::process::id();
        std::env::temp_dir().join(format!(
            "tfps-test-{n}-{:?}.db",
            std::thread::current().id()
        ))
    }

    fn invite(from: &str, dialed: &str) -> Vec<u8> {
        format!("INVITE sip:{dialed}@pbx SIP/2.0\r\nFrom: <sip:{from}@pbx>;tag=t\r\n\r\n")
            .into_bytes()
    }

    #[test]
    fn the_apiban_list_survives_a_restart_and_ages_out() {
        // The feed is consumed through a forward-only cursor, so what it already gave us
        // cannot be fetched again. Losing it on restart would leave the integration
        // looking healthy while protecting nothing.
        let dir = std::env::temp_dir().join(format!("tfps-apiban-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("t.db");
        let day = 86_400u32;
        let now = 100 * day;
        {
            let mut s = Store::open(&path).unwrap();
            s.apiban_add(&[Ipv4Addr::new(45, 134, 144, 130)], now - 2 * day)
                .unwrap();
            s.apiban_add(&[Ipv4Addr::new(185, 243, 5, 75)], now - 30 * day)
                .unwrap();
        }
        let s = Store::open(&path).unwrap();
        let fresh = s.apiban_since(now - 7 * day).unwrap();
        assert_eq!(
            fresh,
            vec![Ipv4Addr::new(45, 134, 144, 130)],
            "stale entries stay out"
        );
        assert_eq!(
            s.apiban_since(0).unwrap().len(),
            2,
            "but they are still on file"
        );
        assert_eq!(s.apiban_prune(now - 7 * day), 1);
        assert_eq!(
            s.apiban_since(0).unwrap().len(),
            1,
            "pruning removed the old one"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_database_file_is_private() {
        use std::os::unix::fs::PermissionsExt;
        let path = tmp().with_extension("perms.db");
        let _ = std::fs::remove_file(&path);
        let s = Store::open(&path).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "the learned state is not world-readable");
        drop(s);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn meta_survives_a_reopen() {
        // The APIBAN resume point lives here. Losing it means refetching the whole feed on
        // every restart, which is what this replaced.
        let dir = std::env::temp_dir().join(format!("tfps-meta-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("t.db");
        {
            let s = Store::open(&path).unwrap();
            assert_eq!(s.meta_get("apiban_id"), None, "absent before it is written");
            s.meta_set("apiban_id", "1698425647").unwrap();
        }
        let s = Store::open(&path).unwrap();
        assert_eq!(s.meta_get("apiban_id").as_deref(), Some("1698425647"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_learned_state_survives_a_restart() {
        // The property that makes learning mode meaningful: without it a
        // `systemctl restart` would silently erase 30 days of baseline.
        let path = tmp();
        let _ = std::fs::remove_file(&path);
        let peer = Ipv4Addr::new(10, 0, 0, 5);
        let t = Timestamp(1_800_000_000);

        let mut e1 = Engine::new(DialPlan::new(["00"]), Mode::Active).with_behavioural();
        e1.observe(peer, &invite("200", "00551199998888"), t);
        e1.observe(peer, &invite("200", "00351912345678"), t);

        let mut s = Store::open(&path).unwrap();
        let (sources, _) = s.checkpoint(&e1).unwrap();
        assert_eq!(sources, 1, "one source persisted");

        // A second checkpoint with no new traffic writes nothing: the checkpoint is
        // incremental, so a quiet interval is not a database write burst.
        e1.clear_anomaly_dirty();
        assert_eq!(s.checkpoint(&e1).unwrap().0, 0, "nothing dirty");
        e1.observe(peer, &invite("200", "00551199998888"), t);
        assert_eq!(s.checkpoint(&e1).unwrap().0, 1, "one source changed");

        // A fresh process, memory wiped.
        let mut e2 = Engine::new(DialPlan::new(["00"]), Mode::Active).with_behavioural();
        let s2 = Store::open(&path).unwrap();
        s2.load_into(&mut e2).unwrap();

        // What was already known stays known — it does not become novel again.
        let dec = e2.observe(peer, &invite("200", "00551199998888"), t);
        assert_eq!(
            dec,
            tfps_core::engine::Decision::Pass {
                country: "BR",
                novel: false
            },
            "Brazil was already known before the restart"
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_source_silent_past_retention_is_pruned_and_not_loaded() {
        let path = tmp().with_extension("retention.db");
        let _ = std::fs::remove_file(&path);
        let s = Store::open(&path).unwrap();
        s.conn
            .execute(
                "INSERT INTO peer_anomaly (peer, seen, n_countries, rate_a, rate_b, last_seen)
                 VALUES ('10.0.0.9', ?1, 3, 0.5, 0.25, 100)",
                params![vec![0u8; 32]],
            )
            .unwrap();
        assert_eq!(count(&s, "peer_anomaly"), 1);

        let mut e = Engine::new(DialPlan::new(["00"]), Mode::Active).with_behavioural();
        let (loaded, _) = s.load_into(&mut e).unwrap();
        assert_eq!(loaded, 0, "a stale baseline is not resurrected at boot");

        assert_eq!(s.peer_anomaly_prune(1_000), 1);
        assert_eq!(count(&s, "peer_anomaly"), 0);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn the_learning_start_does_not_reset_on_every_boot() {
        let path = tmp().with_extension("learn.db");
        let _ = std::fs::remove_file(&path);
        let s = Store::open(&path).unwrap();
        let first = s.learning_started(1000).unwrap();
        assert_eq!(first, 1000);
        // A "restart" later, with the clock much further along.
        let s2 = Store::open(&path).unwrap();
        assert_eq!(
            s2.learning_started(9_999_999).unwrap(),
            1000,
            "restarting must not push the end of learning further out"
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn the_audit_log_writes_and_prunes() {
        let path = tmp().with_extension("log.db");
        let _ = std::fs::remove_file(&path);
        let s = Store::open(&path).unwrap();
        s.log_block(100, Ipv4Addr::new(1, 2, 3, 4), "user-agent", "pplsip")
            .unwrap();
        s.log_block(200, Ipv4Addr::new(5, 6, 7, 8), "injection", "'")
            .unwrap();
        assert_eq!(s.prune_log(150), 1, "only the oldest one goes");
        let remaining: i64 = s
            .conn
            .query_row("SELECT count(*) FROM block_log", [], |r| r.get(0))
            .unwrap();
        assert_eq!(remaining, 1);
        let _ = std::fs::remove_file(&path);
    }

    /// A version bump must not take the audit log with it.
    ///
    /// The migration recreates tables on an incompatible change, and the note on
    /// `SCHEMA` justifies that well: losing a baseline is recoverable in days,
    /// reading a bitmap with the wrong semantics is not. That reasoning is true
    /// of learned state and false of an audit log. `block_log` cannot be
    /// relearned from traffic at all — it is the operator's only record of what
    /// this system decided, and `SPEC.md` §12 requires them to be able to
    /// reconstruct it. `apiban_ip` is already exempt from the drop list for a
    /// weaker version of the same reason.
    #[test]
    fn a_schema_change_keeps_the_audit_log_and_still_discards_learned_state() {
        let path = tmp().with_extension("migrate.db");
        let _ = std::fs::remove_file(&path);
        {
            let s = Store::open(&path).unwrap();
            s.log_block(100, Ipv4Addr::new(203, 0, 113, 7), "user-agent", "friendly")
                .unwrap();
            s.conn
                .execute(
                    "INSERT INTO peer_anomaly (peer, seen, n_countries, rate_a, rate_b, last_seen)
                     VALUES ('10.0.0.9', ?1, 3, 0.5, 0.25, 100)",
                    params![vec![0u8; 32]],
                )
                .unwrap();
            // The fixture is only worth anything if both rows are really there
            // before the upgrade; otherwise "gone afterwards" proves nothing.
            assert_eq!(
                count(&s, "block_log"),
                1,
                "fixture: the audit row was written"
            );
            assert_eq!(
                count(&s, "peer_anomaly"),
                1,
                "fixture: learned state was written"
            );
            // A version this build does not recognise. The next open is an upgrade.
            s.conn
                .pragma_update(None, "user_version", SCHEMA + 1)
                .unwrap();
        }

        let s = Store::open(&path).unwrap();
        assert_eq!(
            count(&s, "block_log"),
            1,
            "the audit log cannot be relearned from traffic, so an upgrade must not drop it"
        );
        // NEGATIVE CONTROL. Learned state is still discarded on an incompatible
        // change — that is the behaviour the drop list exists for, and widening
        // the exemption to everything would be a different bug.
        assert_eq!(
            count(&s, "peer_anomaly"),
            0,
            "learned state is still discarded across an incompatible schema change"
        );
        let _ = std::fs::remove_file(&path);
    }

    /// Counting the row is not enough: a corpus you cannot read is not a corpus.
    #[test]
    fn the_surviving_audit_row_is_still_legible() {
        let path = tmp().with_extension("migrate-content.db");
        let _ = std::fs::remove_file(&path);
        {
            let s = Store::open(&path).unwrap();
            s.log_block(100, Ipv4Addr::new(203, 0, 113, 7), "user-agent", "friendly")
                .unwrap();
            s.conn
                .pragma_update(None, "user_version", SCHEMA + 1)
                .unwrap();
        }
        let s = Store::open(&path).unwrap();
        let rows = s.blocks(10, None).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].ts, 100);
        assert_eq!(rows[0].ip, "203.0.113.7");
        assert_eq!(rows[0].reason, "user-agent");
        assert_eq!(rows[0].detail, "friendly");
        let _ = std::fs::remove_file(&path);
    }

    /// Opening twice more must not lose it either: an upgrade that is not
    /// idempotent looks fine on the run that performs it and empty afterwards.
    #[test]
    fn the_audit_log_survives_every_later_open() {
        let path = tmp().with_extension("migrate-idem.db");
        let _ = std::fs::remove_file(&path);
        {
            let s = Store::open(&path).unwrap();
            s.log_block(100, Ipv4Addr::new(203, 0, 113, 7), "user-agent", "friendly")
                .unwrap();
            s.conn
                .pragma_update(None, "user_version", SCHEMA + 1)
                .unwrap();
        }
        for open in 1..=3 {
            let s = Store::open(&path).unwrap();
            assert_eq!(count(&s, "block_log"), 1, "gone after open #{open}");
        }
        let _ = std::fs::remove_file(&path);
    }

    fn count(s: &Store, table: &str) -> i64 {
        s.conn
            .query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))
            .unwrap()
    }

    /// A store whose audit table is gone, to drive the failure path.
    ///
    /// The real failures are a full disk, a revoked permission or a corrupt
    /// page, none of which a unit test can arrange. Dropping the table produces
    /// the same thing the caller sees — `execute` returning `Err` — which is the
    /// part of the behaviour under test.
    fn store_without(path: &std::path::Path, table: &str) -> Store {
        let s = Store::open(path).unwrap();
        s.conn
            .execute(&format!("DROP TABLE {table}"), [])
            .expect("fixture: the table was there to drop");
        s
    }

    // THE DEFECT, half one. `log_block` discarded its own failure, justified as
    // "best effort: a failed audit write must never stop the block it
    // describes". The first half is right and the second does not follow. This
    // is a tool that is quiet by design, so what it writes down is the only
    // evidence it works; an audit table losing rows to a failure nobody prints
    // is a record with holes that read as "nothing happened". `SPEC.md` §12
    // already says it: silence is an alarm.
    #[test]
    fn a_failed_audit_write_is_reported_not_swallowed() {
        let path = tmp().with_extension("silent-log.db");
        let _ = std::fs::remove_file(&path);
        let s = store_without(&path, "block_log");
        let r = s.log_block(100, Ipv4Addr::new(203, 0, 113, 7), "user-agent", "friendly");
        assert!(
            r.is_err(),
            "a lost audit row must reach the caller, which is the only thing that can print it"
        );
        // Deliberately not `contains("block_log")`: SQLite's own "no such
        // table: block_log" would satisfy that, so the assertion would pass
        // whether or not this code added any context of its own. The address is
        // the part only the caller knows, and the part the operator needs.
        let err = r.unwrap_err();
        assert!(
            err.contains("203.0.113.7"),
            "the error must name the block that went unrecorded, got: {err}"
        );
        let _ = std::fs::remove_file(&path);
    }

    // THE DEFECT, half two. `meta` writes were silent too. The APIBAN cursor
    // lives there, so a lost write means the whole feed is refetched on the
    // next boot -- harmless, but worth a line -- and `learning_started` lives
    // there too, so a lost write restarts the learning window.
    #[test]
    fn a_failed_meta_write_is_reported_not_swallowed() {
        let path = tmp().with_extension("silent-meta.db");
        let _ = std::fs::remove_file(&path);
        let s = store_without(&path, "meta");
        let r = s.meta_set("apiban_id", "1698425647");
        assert!(r.is_err(), "losing the feed cursor cannot be silent");
        // Same reasoning: "no such table: meta" contains "meta". The KEY does
        // not appear in SQLite's message, so this pins the added context.
        let err = r.unwrap_err();
        assert!(
            err.contains("apiban_id"),
            "the error must name the key that was lost, got: {err}"
        );
        let _ = std::fs::remove_file(&path);
    }

    // The same discard, third site: the learning start. Losing it does not lose
    // learning, but it restarts the window on the next boot, which is the exact
    // thing `the_learning_start_does_not_reset_on_every_boot` exists to prevent.
    // A value that is not a timestamp restarts the window, which is the safe
    // direction -- and says so, which is the part that used to be missing.
    #[test]
    fn a_corrupt_learning_start_is_replaced_and_reported() {
        let path = tmp().with_extension("corrupt-learning.db");
        let _ = std::fs::remove_file(&path);
        let s = Store::open(&path).unwrap();
        s.meta_set("learning_started", "yesterday").unwrap();
        let e = s
            .learning_started(1_700_000_000)
            .expect_err("not a timestamp");
        assert!(
            e.contains("yesterday"),
            "the operator sees what was there: {e}"
        );
        assert_eq!(
            s.learning_started(1_800_000_000).unwrap(),
            1_700_000_000,
            "the replacement was written, so the next boot reads it back"
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_failed_learning_start_write_is_reported_not_swallowed() {
        let path = tmp().with_extension("silent-learn.db");
        let _ = std::fs::remove_file(&path);
        let s = store_without(&path, "meta");
        assert!(
            s.learning_started(1000).is_err(),
            "a learning window that will silently restart is worth a line"
        );
        let _ = std::fs::remove_file(&path);
    }

    // NEGATIVE CONTROL. Reporting the failure must not turn a success into one,
    // and the row must still actually be written.
    #[test]
    fn a_successful_write_still_succeeds_and_still_lands() {
        let path = tmp().with_extension("silent-ok.db");
        let _ = std::fs::remove_file(&path);
        let s = Store::open(&path).unwrap();
        assert!(s
            .log_block(100, Ipv4Addr::new(203, 0, 113, 7), "user-agent", "friendly")
            .is_ok());
        assert!(s.meta_set("apiban_id", "1698425647").is_ok());
        assert_eq!(s.learning_started(1000).unwrap(), 1000);
        assert_eq!(s.blocks(10, None).unwrap().len(), 1);
        assert_eq!(s.meta_get("apiban_id").as_deref(), Some("1698425647"));
        let _ = std::fs::remove_file(&path);
    }

    // NEGATIVE CONTROL for the fixture. `store_without` has to produce a store
    // where the OTHER table still works, or the two failure tests above would
    // pass against a database that was broken in some entirely different way.
    #[test]
    fn dropping_one_table_leaves_the_others_working() {
        let path = tmp().with_extension("silent-fixture.db");
        let _ = std::fs::remove_file(&path);
        let s = store_without(&path, "block_log");
        assert!(
            s.meta_set("apiban_id", "1698425647").is_ok(),
            "only block_log is missing; meta must still take a write"
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_corrupt_blob_does_not_break_loading() {
        assert!(blob_to_words(&[0u8; 31]).is_none());
        assert!(blob_to_words(&[]).is_none());
        assert!(blob_to_words(&[0u8; 32]).is_some());
        // Round-trip preserves the value.
        let w = [1u64, 2, 3, 4];
        assert_eq!(blob_to_words(&words_to_blob(&w)), Some(w));
    }

    // ---- What a blocked source kept doing outlives the process ----
    //
    // The ring buffer cannot be driven from here (CAP_BPF, an attached program, a
    // packet from a blocked source). What the daemon does with the events once it
    // has them CAN be: it flushes per-source deltas at checkpoint, and `tfps_ctl
    // dropped` reads the rows back in another process.

    fn fresh(name: &str) -> std::path::PathBuf {
        let path = tmp().with_extension(format!("{name}.db"));
        let _ = std::fs::remove_file(&path);
        path
    }

    fn drop_row(ip: &str, ts: u32, drops: u64, events: u64, line: &str) -> DropRow {
        DropRow {
            ip: ip.into(),
            first_ts: ts,
            last_ts: ts,
            drops,
            events,
            last_port: 5060,
            last_len: 300,
            last_proto: 17,
            last_line: line.into(),
        }
    }

    #[test]
    fn drops_accumulate_across_checkpoints() {
        let path = fresh("drops-accumulate");
        let s = Store::open(&path).unwrap();
        s.record_drops(&[drop_row("198.51.100.7", 100, 7, 1, "OPTIONS sip:a SIP/2.0")])
            .unwrap();
        s.record_drops(&[drop_row(
            "198.51.100.7",
            160,
            5,
            1,
            "REGISTER sip:b SIP/2.0",
        )])
        .unwrap();
        let rows = s.dropped(10, None).unwrap();
        assert_eq!(rows.len(), 1, "one row per source");
        let r = &rows[0];
        assert_eq!(
            (r.drops, r.events),
            (12, 2),
            "checkpoints write deltas; the row is their sum"
        );
        assert_eq!(r.first_ts, 100, "the first sighting is kept");
        assert_eq!(r.last_ts, 160, "the latest sighting wins");
        assert_eq!(r.last_line, "REGISTER sip:b SIP/2.0");
        assert_eq!((r.last_port, r.last_len, r.last_proto), (5060, 300, 17));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn the_drop_log_survives_a_reopen() {
        let path = fresh("drops-reopen");
        {
            let s = Store::open(&path).unwrap();
            s.record_drops(&[drop_row("198.51.100.8", 1, 4, 1, "a")])
                .unwrap();
        }
        let s = Store::open(&path).unwrap();
        let rows = s.dropped(10, None).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].drops, 4);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn dropped_sources_read_back_most_active_first() {
        let path = fresh("drops-order");
        let s = Store::open(&path).unwrap();
        s.record_drops(&[
            drop_row("198.51.100.1", 1, 3, 1, "a"),
            drop_row("198.51.100.2", 1, 10, 1, "b"),
            drop_row("198.51.100.3", 1, 5, 1, "c"),
        ])
        .unwrap();
        let ips: Vec<String> = s
            .dropped(10, None)
            .unwrap()
            .into_iter()
            .map(|r| r.ip)
            .collect();
        assert_eq!(ips, ["198.51.100.2", "198.51.100.3", "198.51.100.1"]);
        assert_eq!(s.dropped(1, None).unwrap().len(), 1, "the limit applies");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn dropped_can_be_narrowed_to_one_source() {
        let path = fresh("drops-one");
        let s = Store::open(&path).unwrap();
        s.record_drops(&[
            drop_row("198.51.100.1", 1, 3, 1, "a"),
            drop_row("198.51.100.2", 1, 10, 1, "b"),
        ])
        .unwrap();
        let rows = s.dropped(10, Some("198.51.100.1")).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].ip, "198.51.100.1");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn an_empty_drop_log_reads_as_empty_and_not_as_an_error() {
        let path = fresh("drops-empty");
        let s = Store::open(&path).unwrap();
        assert!(s.dropped(10, None).unwrap().is_empty());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_failed_drop_write_is_reported_rather_than_swallowed() {
        let path = fresh("drops-broken");
        let s = Store::open(&path).unwrap();
        s.conn.execute_batch("DROP TABLE drop_log;").unwrap();
        assert!(
            s.record_drops(&[drop_row("198.51.100.1", 1, 1, 1, "a")])
                .is_err(),
            "a lost row is a blocked source whose behaviour reads as nothing happened"
        );
        assert!(
            s.dropped(10, None).is_err(),
            "a broken read is an error, not an empty result"
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn drop_rows_prune_by_last_sighting() {
        let path = fresh("drops-prune");
        let s = Store::open(&path).unwrap();
        s.record_drops(&[
            drop_row("198.51.100.1", 100, 1, 1, "a"),
            drop_row("198.51.100.2", 500, 1, 1, "b"),
        ])
        .unwrap();
        assert_eq!(s.drops_prune(200), 1);
        let ips: Vec<String> = s
            .dropped(10, None)
            .unwrap()
            .into_iter()
            .map(|r| r.ip)
            .collect();
        assert_eq!(ips, ["198.51.100.2"]);
        let _ = std::fs::remove_file(&path);
    }

    // The same rule as block_log: this is evidence about blocks, not learned state,
    // and it cannot be relearned from traffic the kernel discards.
    #[test]
    fn a_schema_change_keeps_the_drop_log() {
        let path = fresh("drops-migrate");
        {
            let s = Store::open(&path).unwrap();
            s.record_drops(&[drop_row("198.51.100.9", 1, 6, 1, "a")])
                .unwrap();
            s.conn
                .pragma_update(None, "user_version", SCHEMA + 1)
                .unwrap();
        }
        let s = Store::open(&path).unwrap();
        let rows = s.dropped(10, None).unwrap();
        assert_eq!(
            rows.len(),
            1,
            "what blocked sources did would not survive a version bump"
        );
        assert_eq!(rows[0].drops, 6);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn known_accounts_round_trip_with_every_bit_and_age_out() {
        let path = tmp();
        let _ = std::fs::remove_file(&path);
        let mut s = Store::open(&path).expect("open");
        let ip = std::net::Ipv4Addr::new(203, 0, 113, 50);
        let rows = [(ip, u64::MAX - 1, 100), (ip, 7, 200)];
        s.save_known_accounts(rows.into_iter()).expect("save");
        // Registering again moves the time and adds no row.
        s.save_known_accounts([(ip, 7, 300)].into_iter())
            .expect("save");
        let mut back = s.known_accounts_since(0).expect("load");
        back.sort_by_key(|r| r.2);
        assert_eq!(back, [(ip, u64::MAX - 1, 100), (ip, 7, 300)]);
        assert_eq!(s.known_accounts_since(200).expect("load").len(), 1);
        assert_eq!(s.known_accounts_prune(200), 1);
        assert_eq!(s.known_accounts_since(0).expect("load").len(), 1);
        let _ = std::fs::remove_file(&path);
    }
}
