//! What reaches the block log, and how fast.
//!
//! A verdict from a request alone can be provoked with a spoofed source, so whoever floods
//! chooses how many blocks are placed. Writing one row per block, synchronously, handed that
//! sender the disk and the packet loop. Here rows are batched to one transaction a second
//! and capped per minute; what the cap leaves out is counted, never silent.

use std::net::Ipv4Addr;

/// Rows recorded in any one minute. Far above what real scanners cause.
pub const MAX_ROWS_PER_MINUTE: u32 = 600;

/// Rows the table keeps, whatever their age.
pub const MAX_ROWS: u32 = 500_000;

/// One block, as the audit table stores it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockRow {
    pub ts: u32,
    pub ip: Ipv4Addr,
    pub reason: String,
    pub detail: String,
}

/// Rows waiting to be written.
#[derive(Debug, Default)]
pub struct Pending {
    rows: Vec<BlockRow>,
    minute: u32,
    in_minute: u32,
    last_write: u32,
    skipped: u64,
}

impl Pending {
    pub fn push(&mut self, row: BlockRow) {
        let minute = row.ts / 60;
        if minute != self.minute {
            self.minute = minute;
            self.in_minute = 0;
        }
        if self.in_minute >= MAX_ROWS_PER_MINUTE {
            self.skipped += 1;
            return;
        }
        self.in_minute += 1;
        self.rows.push(row);
    }

    /// The rows to write now. The first after a quiet second goes out at once; after that,
    /// one batch a second.
    pub fn due(&mut self, now: u32) -> Vec<BlockRow> {
        if self.rows.is_empty() || now == self.last_write {
            return Vec::new();
        }
        self.last_write = now;
        std::mem::take(&mut self.rows)
    }

    /// Blocks placed but left out of the log since the last call.
    pub fn take_skipped(&mut self) -> u64 {
        std::mem::take(&mut self.skipped)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(ts: u32) -> BlockRow {
        BlockRow {
            ts,
            ip: Ipv4Addr::new(203, 0, 113, 5),
            reason: "scanner".into(),
            detail: "sipcli".into(),
        }
    }

    #[test]
    fn a_lone_block_is_written_at_once_and_a_burst_in_batches() {
        let mut p = Pending::default();
        p.push(row(100));
        assert_eq!(p.due(100).len(), 1);
        p.push(row(100));
        p.push(row(100));
        assert!(p.due(100).is_empty(), "same second: wait");
        assert_eq!(p.due(101).len(), 2);
        assert!(p.due(102).is_empty());
    }

    #[test]
    fn a_flood_is_capped_and_what_is_left_out_is_counted() {
        let mut p = Pending::default();
        for _ in 0..MAX_ROWS_PER_MINUTE + 50 {
            p.push(row(600));
        }
        assert_eq!(p.due(600).len(), MAX_ROWS_PER_MINUTE as usize);
        assert_eq!(p.take_skipped(), 50);
        assert_eq!(p.take_skipped(), 0);
        p.push(row(660));
        assert_eq!(p.due(660).len(), 1, "the next minute has its own allowance");
    }

    #[test]
    fn the_table_keeps_only_the_newest_rows() {
        let dir = std::env::temp_dir().join(format!("tfps-audit-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut s = crate::store::Store::open(&dir.join("t.db")).unwrap();
        s.log_blocks(&(0..10).map(row).collect::<Vec<_>>()).unwrap();
        assert_eq!(s.cap_log(4), 6);
        assert_eq!(s.cap_log(4), 0);
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
