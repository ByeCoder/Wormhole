//! Compact IPv4 address / range / CIDR list for `transport = "spoof"` and
//! `wormhole spoof-scan`.
//!
//! Stores sorted, merged `[start..=end]` `u32` intervals (like `IPRangeSet` in
//! `ParsaKSH/spoof-tunnel`), so a list of thousands of `/24` networks takes kilobytes of
//! memory while still supporting `O(log N)` round-robin indexing (`nth`) and membership
//! checks (`contains`).

use std::fmt;
use std::net::Ipv4Addr;

/// Sorted, merged inclusive IPv4 ranges (`start <= end`) with prefix sums for `O(log N)`
/// round-robin selection.
#[derive(Clone, PartialEq, Eq)]
pub struct IpPool {
    /// `(start, end, cumulative_before)` in host-order `u32` (`Ipv4Addr::to_bits`).
    ranges: Vec<(u32, u32, u64)>,
    total: u64,
}

impl fmt::Debug for IpPool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IpPool")
            .field("ranges", &self.ranges.len())
            .field("total", &self.total)
            .finish()
    }
}

impl IpPool {
    /// Parses a collection of strings (each of which may contain one or more lines or
    /// comma-separated tokens: single IPv4 `1.2.3.4`, range `1.2.3.1-1.2.3.254`, CIDR
    /// `1.2.3.0/24`, or a `spoof-scan` / `spoof-tunnel tester` result line
    /// `1.2.3.4 10/10 0.0%`).
    pub fn parse_entries<S: AsRef<str>>(
        entries: impl IntoIterator<Item = S>,
    ) -> Result<Self, String> {
        let mut raw: Vec<(u32, u32)> = Vec::new();
        for text in entries {
            for (line_idx, raw_line) in text.as_ref().lines().enumerate() {
                let without_comment = raw_line.split('#').next().unwrap_or("").trim();
                if without_comment.is_empty() {
                    continue;
                }
                for item in without_comment.split(',') {
                    let item = item.trim();
                    if item.is_empty() {
                        continue;
                    }
                    let token = extract_ip_token(item);
                    let (start, end) =
                        parse_token(token).map_err(|e| format!("line {}: {e}", line_idx + 1))?;
                    validate_unicast_range(start, end)
                        .map_err(|e| format!("line {}: {e}", line_idx + 1))?;
                    raw.push((start, end));
                }
            }
        }
        Self::from_raw_ranges(raw)
    }

    /// Builds a pool from explicit single IPv4 addresses.
    pub fn from_addrs(addrs: impl IntoIterator<Item = Ipv4Addr>) -> Result<Self, String> {
        let mut raw = Vec::new();
        for ip in addrs {
            let v = u32::from(ip);
            validate_unicast_range(v, v)?;
            raw.push((v, v));
        }
        Self::from_raw_ranges(raw)
    }

    fn from_raw_ranges(mut raw: Vec<(u32, u32)>) -> Result<Self, String> {
        if raw.is_empty() {
            return Err("spoof IP list is empty".into());
        }
        raw.sort_unstable_by_key(|r| (r.0, r.1));
        let mut merged: Vec<(u32, u32)> = Vec::with_capacity(raw.len());
        for (s, e) in raw {
            if let Some(last) = merged.last_mut() {
                if u64::from(s) <= u64::from(last.1) + 1 {
                    if e > last.1 {
                        last.1 = e;
                    }
                    continue;
                }
            }
            merged.push((s, e));
        }
        let mut total = 0u64;
        let mut ranges = Vec::with_capacity(merged.len());
        for (s, e) in merged {
            let count = u64::from(e) - u64::from(s) + 1;
            ranges.push((s, e, total));
            total += count;
        }
        Ok(Self { ranges, total })
    }

    /// Total number of individual IPv4 addresses in the pool (always >= 1).
    pub fn len(&self) -> u64 {
        self.total
    }

    pub fn is_empty(&self) -> bool {
        self.total == 0
    }

    /// If this pool holds exactly one IPv4 address, returns it (used to attach a tighter
    /// kernel BPF / firewall source match).
    pub fn single(&self) -> Option<Ipv4Addr> {
        (self.total == 1).then(|| Ipv4Addr::from(self.ranges[0].0))
    }

    /// Selects the `(index % len)`-th IPv4 address in `O(log R)` time.
    pub fn nth(&self, index: u64) -> Ipv4Addr {
        let target = index % self.total;
        let pos = self
            .ranges
            .partition_point(|&(_, _, before)| before <= target)
            .saturating_sub(1);
        let (start, _, before) = self.ranges[pos];
        Ipv4Addr::from(start + (target - before) as u32)
    }

    /// Whether `ip` belongs to any range in the pool (`O(log R)`).
    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        let v = u32::from(ip);
        let pos = self.ranges.partition_point(|&(start, _, _)| start <= v);
        if pos == 0 {
            return false;
        }
        let (start, end, _) = self.ranges[pos - 1];
        v >= start && v <= end
    }

    /// Iterates over every individual IPv4 address in the pool in ascending order.
    pub fn iter(&self) -> impl Iterator<Item = Ipv4Addr> + '_ {
        self.ranges
            .iter()
            .flat_map(|&(start, end, _)| (start..=end).map(Ipv4Addr::from))
    }
}

/// Extracts the IP / range / CIDR token from a tester result line such as
/// `"5.6.7.8 10/10 0.0%"` while preserving `"5.6.7.1 - 5.6.7.10"`.
fn extract_ip_token(item: &str) -> &str {
    if item.contains('-') {
        return item;
    }
    let mut fields = item.split_whitespace();
    let first = fields.next().unwrap_or(item);
    if fields.next().is_some() {
        first
    } else {
        item
    }
}

fn parse_token(token: &str) -> Result<(u32, u32), String> {
    if let Some((a, b)) = token.split_once('-') {
        let start = a
            .trim()
            .parse::<Ipv4Addr>()
            .map_err(|_| format!("invalid start IPv4 address in range {token:?}"))?;
        let end = b
            .trim()
            .parse::<Ipv4Addr>()
            .map_err(|_| format!("invalid end IPv4 address in range {token:?}"))?;
        let (s, e) = (u32::from(start), u32::from(end));
        if s > e {
            return Err(format!("range start {start} is greater than end {end}"));
        }
        return Ok((s, e));
    }
    if let Some((addr_str, prefix_str)) = token.split_once('/') {
        let ip = addr_str
            .trim()
            .parse::<Ipv4Addr>()
            .map_err(|_| format!("invalid IPv4 CIDR address in {token:?}"))?;
        let prefix: u8 = prefix_str
            .trim()
            .parse()
            .map_err(|_| format!("invalid CIDR prefix in {token:?}"))?;
        if prefix > 32 {
            return Err(format!("CIDR prefix /{prefix} must be between 0 and 32"));
        }
        if prefix < 8 {
            return Err(format!(
                "CIDR /{prefix} is too wide (use /8 or narrower for spoof ranges)"
            ));
        }
        let bits = u32::from(ip);
        let mask = if prefix == 0 {
            0
        } else {
            u32::MAX << (32 - prefix)
        };
        let net = bits & mask;
        let bcast = net | !mask;
        // For /24 and wider, skip .0 and .255 network/broadcast edges if they would
        // include 0.0.0.0 or 255.255.255.255; keep full CIDR addresses otherwise (matching
        // ParsaKSH/spoof-tunnel's parseCIDRToRange).
        return Ok((net, bcast));
    }
    let ip = token
        .trim()
        .parse::<Ipv4Addr>()
        .map_err(|_| format!("invalid IPv4 address {token:?}"))?;
    let v = u32::from(ip);
    Ok((v, v))
}

fn validate_unicast_range(start: u32, end: u32) -> Result<(), String> {
    // Reject 0.0.0.0/8 (`0x0000_0000..=0x00ff_ffff`), multicast `224.0.0.0/4`
    // (`0xe000_0000..=0xefff_ffff`), and limited broadcast `255.255.255.255`.
    if start <= 0x00ff_ffff {
        return Err(format!(
            "spoof addresses must be ordinary unicast IPv4, not {}",
            Ipv4Addr::from(start)
        ));
    }
    if end == u32::MAX {
        return Err("spoof addresses cannot include 255.255.255.255".into());
    }
    if start <= 0xefff_ffff && end >= 0xe000_0000 {
        return Err("spoof addresses cannot include multicast range 224.0.0.0/4".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_single_ranges_cidrs_and_tester_lines() {
        let input = "\
            # discovered spoof IPs\n\
            5.6.7.8 10/10 0.0%\n\
            5.6.7.10-5.6.7.12, 5.6.7.11-5.6.7.14\n\
            198.51.100.0/30\n";
        let pool = IpPool::parse_entries([input]).unwrap();
        // 5.6.7.8 (1) + 5.6.7.10..=14 (5) + 198.51.100.0..=3 (4) = 10 IPs.
        assert_eq!(pool.len(), 10);
        assert!(pool.contains(Ipv4Addr::new(5, 6, 7, 8)));
        assert!(!pool.contains(Ipv4Addr::new(5, 6, 7, 9)));
        assert!(pool.contains(Ipv4Addr::new(5, 6, 7, 13)));
        assert!(pool.contains(Ipv4Addr::new(198, 51, 100, 3)));
        assert_eq!(pool.nth(0), Ipv4Addr::new(5, 6, 7, 8));
        assert_eq!(pool.nth(1), Ipv4Addr::new(5, 6, 7, 10));
        assert_eq!(pool.nth(6), Ipv4Addr::new(198, 51, 100, 0));
        assert_eq!(pool.nth(10), Ipv4Addr::new(5, 6, 7, 8));
        assert_eq!(pool.single(), None);
    }

    #[test]
    fn single_ip_and_invalid_ranges() {
        let one = IpPool::parse_entries(["9.10.11.12"]).unwrap();
        assert_eq!(one.single(), Some(Ipv4Addr::new(9, 10, 11, 12)));
        assert!(IpPool::parse_entries(["0.0.0.0"]).is_err());
        assert!(IpPool::parse_entries(["224.0.0.1"]).is_err());
        assert!(IpPool::parse_entries(["255.255.255.255"]).is_err());
        assert!(IpPool::parse_entries(["5.6.7.9-5.6.7.2"]).is_err());
    }
}
