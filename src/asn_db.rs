use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::collections::HashMap;
use std::io::Read;
use std::net::IpAddr;

/// Autonomous System number record.
#[derive(Debug, Clone, Serialize, Deserialize, Hash)]
pub struct Record {
    /// Assigned AS number.
    pub as_number: u32,
    /// Country code of network owner.
    pub country: String,
    /// Network owner information.
    pub owner: String,
}

impl PartialEq for Record {
    fn eq(&self, other: &Self) -> bool {
        self.as_number == other.as_number
            && self.country == other.country
            && self.owner == other.owner
    }
}

impl Eq for Record {}

/// The name of a network in its owner's text. The table writes most owners
/// as "HANDLE - Organization": the handle names the network, and is what the
/// published lists and the table's earlier wording hold. A network without a
/// handle of its own is written "AS64500 - Organization", and one of some
/// registries "HANDLE Organization": then the organization, and the whole
/// text.
pub fn network_name(owner: &str) -> &str {
    match owner.split_once(" - ") {
        Some((handle, organization)) => {
            let numbered = handle
                .strip_prefix("AS")
                .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()));
            if numbered {
                organization
            } else {
                handle
            }
        }
        None => owner,
    }
}

impl PartialOrd for Record {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Record {
    fn cmp(&self, other: &Self) -> Ordering {
        match self.as_number.cmp(&other.as_number) {
            Ordering::Equal => match self.country.cmp(&other.country) {
                Ordering::Equal => self.owner.cmp(&other.owner),
                other_ordering => other_ordering,
            },
            other_ordering => other_ordering,
        }
    }
}

/// One range of one address family: its bounds, and which [`Owner`] holds
/// it. `A` is the address as a value whose order is the addresses': a `u32`
/// for IPv4 (12 bytes a range), the 16 octets for IPv6 (36 bytes).
#[derive(Clone, Copy)]
struct Range<A> {
    start: A,
    end: A,
    owner: u32,
}

/// A string of [`Db::names`].
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct Span {
    start: u32,
    len: u32,
}

/// Who holds a range. The data names far fewer holders than ranges (about
/// 80,000 for 460,000 IPv4 ranges), so each distinct (AS number, country,
/// owner) is held once and a range carries its index.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct Owner {
    as_number: u32,
    country: Span,
    owner: Span,
}

/// Where an address is against a range.
enum Position {
    /// Before the range's first address.
    Before,
    /// In the range, held by this [`Owner`].
    Within(u32),
    /// After the range's last address.
    After,
}

impl<A: Ord + Copy> Range<A> {
    fn position(&self, address: A) -> Position {
        if self.start <= address && address <= self.end {
            Position::Within(self.owner)
        } else if address < self.start {
            Position::Before
        } else {
            Position::After
        }
    }
}

/// The ranges of an ASN table, searched by address.
///
/// A process that captures traffic keeps both embedded tables (about 583,000
/// ranges) for its life, so a range is three numbers and the names are held
/// once: no range owns a heap block, and every table is allocated at its
/// exact size.
pub struct Db {
    /// The IPv4 ranges, sorted by first then last address.
    v4: Box<[Range<u32>]>,
    /// The IPv6 ranges, sorted likewise.
    v6: Box<[Range<[u8; 16]>]>,
    owners: Box<[Owner]>,
    /// Every distinct country and owner name, end to end.
    names: Box<str>,
}

/// The names and holders met while a table is read.
#[derive(Default)]
struct Interner {
    names: String,
    spans: HashMap<String, Span>,
    owners: Vec<Owner>,
    owner_ids: HashMap<Owner, u32>,
    /// The holder each AS number was first read with, for the rows that do
    /// not repeat it.
    by_number: HashMap<u32, u32>,
}

impl Interner {
    fn span(&mut self, name: &str) -> Result<Span> {
        if let Some(span) = self.spans.get(name) {
            return Ok(*span);
        }
        let span = Span {
            start: u32::try_from(self.names.len()).context("ASN names exceed 4 GiB")?,
            len: u32::try_from(name.len()).context("ASN name exceeds 4 GiB")?,
        };
        self.names.push_str(name);
        self.spans.insert(name.to_owned(), span);
        Ok(span)
    }

    fn owner(&mut self, as_number: u32, country: &str, owner: &str) -> Result<u32> {
        let owner = Owner {
            as_number,
            country: self.span(country)?,
            owner: self.span(owner)?,
        };
        if let Some(id) = self.owner_ids.get(&owner) {
            return Ok(*id);
        }
        let id = u32::try_from(self.owners.len()).context("Too many distinct ASN owners")?;
        self.owners.push(owner);
        self.owner_ids.insert(owner, id);
        self.by_number.entry(as_number).or_insert(id);
        Ok(id)
    }
}

impl Db {
    /// Loads a database from the ASN data of IPtoASN: first address, last
    /// address, AS number, country, owner. A row without the last two is held
    /// by the country and the owner its AS number was first given with
    /// (`tools/compact_asn.py` writes them once per number).
    pub fn from_tsv(data: impl Read) -> Result<Db> {
        let mut rdr = csv::ReaderBuilder::new()
            .delimiter(b'\t')
            .has_headers(false)
            .flexible(true)
            .quoting(false)
            .from_reader(data);

        let mut v4: Vec<Range<u32>> = Vec::new();
        let mut v6: Vec<Range<[u8; 16]>> = Vec::new();
        let mut interner = Interner::default();

        for result in rdr.records() {
            let record = result.context("Failed to read TSV record")?;
            if record.len() < 3 {
                continue;
            }
            let names = record.get(3).zip(record.get(4));
            if names.is_some_and(|(_, owner)| owner == "Not routed" || owner == "None") {
                continue;
            }

            let range_start = record[0]
                .parse::<IpAddr>()
                .context("Parsing range_start IP")?;
            let range_end = record[1]
                .parse::<IpAddr>()
                .context("Parsing range_end IP")?;
            let as_number = record[2].parse::<u32>().context("Parsing as_number")?;
            let mut held_by = || match names {
                Some((country, owner)) => interner.owner(as_number, country, owner),
                None => interner
                    .by_number
                    .get(&as_number)
                    .copied()
                    .with_context(|| format!("AS{as_number} has no owner before its first use")),
            };

            // Ensure the IP versions match and range is valid
            match (range_start, range_end) {
                (IpAddr::V4(start), IpAddr::V4(end)) if start <= end => {
                    v4.push(Range {
                        start: u32::from(start),
                        end: u32::from(end),
                        owner: held_by()?,
                    });
                }
                (IpAddr::V6(start), IpAddr::V6(end)) if start <= end => {
                    v6.push(Range {
                        start: start.octets(),
                        end: end.octets(),
                        owner: held_by()?,
                    });
                }
                _ => {
                    // Skip records where IP versions don't match or range is invalid
                    continue;
                }
            }
        }

        // Sort the ranges by first then last address. The sort is stable:
        // ranges with the same bounds keep the order of the data.
        v4.sort_by_key(|range| (range.start, range.end));
        v6.sort_by_key(|range| (range.start, range.end));

        Ok(Db {
            v4: v4.into_boxed_slice(),
            v6: v6.into_boxed_slice(),
            owners: interner.owners.into_boxed_slice(),
            names: interner.names.into_boxed_str(),
        })
    }

    /// Performs lookup by an IP address and returns a unified `Record`.
    pub fn lookup(&self, ip: IpAddr) -> Option<Record> {
        // One sequence of ranges in the addresses' order (`IpAddr`'s: every
        // IPv4 address is before every IPv6 one), searched as one: a table
        // read from data of both families answers as a single sorted list
        // of them does.
        let v4_len = self.v4.len();
        let len = v4_len + self.v6.len();
        let owner = match ip {
            IpAddr::V4(ip) => {
                let ip = u32::from(ip);
                Self::search(len, |index| match self.v4.get(index) {
                    Some(range) => range.position(ip),
                    None => Position::Before,
                })
            }
            IpAddr::V6(ip) => {
                let ip = ip.octets();
                Self::search(len, |index| {
                    match index
                        .checked_sub(v4_len)
                        .and_then(|index| self.v6.get(index))
                    {
                        Some(range) => range.position(ip),
                        None => Position::After,
                    }
                })
            }
        }?;
        let owner = self.owners.get(owner as usize)?;
        Some(Record {
            as_number: owner.as_number,
            country: self.name(owner.country)?.to_owned(),
            owner: self.name(owner.owner)?.to_owned(),
        })
    }

    /// The owner of the range an address is in, by binary search over `len`
    /// ranges; `position` says where the address is against the range at an
    /// index.
    fn search(len: usize, position: impl Fn(usize) -> Position) -> Option<u32> {
        let mut low = 0;
        let mut high = len;

        while low < high {
            let mid = (low + high) / 2;
            match position(mid) {
                Position::Within(owner) => return Some(owner),
                Position::Before => high = mid,
                Position::After => low = mid + 1,
            }
        }

        None
    }

    fn name(&self, span: Span) -> Option<&str> {
        let start = span.start as usize;
        self.names.get(start..start + span.len as usize)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::asn_v4_db::ASN_V4_DB;
    use crate::asn_v6_db::ASN_V6_DB;
    use std::io::BufReader;
    use std::net::{Ipv4Addr, Ipv6Addr};

    /// The table as it was held until the ranges were made compact: one row
    /// per range, its bounds as `IpAddr`s, its own copies of the names. The
    /// compact table must answer every lookup as this one does. It reads
    /// whole rows only (see [`written_out`]).
    mod reference {
        use super::super::Record;
        use anyhow::{Context, Result};
        use std::cmp::Ordering;
        use std::io::Read;
        use std::net::IpAddr;

        #[derive(Debug, Clone)]
        struct RecordInternal {
            range_start: IpAddr,
            range_end: IpAddr,
            as_number: u32,
            country: String,
            owner: String,
        }

        impl PartialEq for RecordInternal {
            fn eq(&self, other: &RecordInternal) -> bool {
                self.range_start == other.range_start && self.range_end == other.range_end
            }
        }

        impl Eq for RecordInternal {}

        impl PartialOrd for RecordInternal {
            fn partial_cmp(&self, other: &RecordInternal) -> Option<Ordering> {
                Some(self.cmp(other))
            }
        }

        impl Ord for RecordInternal {
            fn cmp(&self, other: &RecordInternal) -> Ordering {
                match self.range_start.cmp(&other.range_start) {
                    Ordering::Equal => self.range_end.cmp(&other.range_end),
                    other_ordering => other_ordering,
                }
            }
        }

        pub struct Db(Vec<RecordInternal>);

        impl Db {
            pub fn from_tsv(data: impl Read) -> Result<Db> {
                let mut rdr = csv::ReaderBuilder::new()
                    .delimiter(b'\t')
                    .has_headers(false)
                    .quoting(false)
                    .from_reader(data);

                let mut records = Vec::new();

                for result in rdr.records() {
                    let record = result.context("Failed to read TSV record")?;
                    if record.len() < 5 {
                        continue;
                    }
                    let owner = &record[4];
                    if owner == "Not routed" || owner == "None" {
                        continue;
                    }

                    let range_start = record[0]
                        .parse::<IpAddr>()
                        .context("Parsing range_start IP")?;
                    let range_end = record[1]
                        .parse::<IpAddr>()
                        .context("Parsing range_end IP")?;
                    let as_number = record[2].parse::<u32>().context("Parsing as_number")?;
                    let country = record[3].to_owned();
                    let owner = record[4].to_owned();

                    match (range_start, range_end) {
                        (IpAddr::V4(start), IpAddr::V4(end)) if start <= end => {
                            records.push(RecordInternal {
                                range_start: IpAddr::V4(start),
                                range_end: IpAddr::V4(end),
                                as_number,
                                country: country.clone(),
                                owner: owner.clone(),
                            });
                        }
                        (IpAddr::V6(start), IpAddr::V6(end)) if start <= end => {
                            records.push(RecordInternal {
                                range_start: IpAddr::V6(start),
                                range_end: IpAddr::V6(end),
                                as_number,
                                country: country.clone(),
                                owner: owner.clone(),
                            });
                        }
                        _ => continue,
                    }
                }

                records.sort();

                Ok(Db(records))
            }

            pub fn lookup(&self, ip: IpAddr) -> Option<Record> {
                let records = &self.0;
                let mut low = 0;
                let mut high = records.len();

                while low < high {
                    let mid = (low + high) / 2;
                    let rec = &records[mid];

                    if rec.range_start <= ip && ip <= rec.range_end {
                        return Some(Record {
                            as_number: rec.as_number,
                            country: rec.country.clone(),
                            owner: rec.owner.clone(),
                        });
                    } else if ip < rec.range_start {
                        high = mid;
                    } else {
                        low = mid + 1;
                    }
                }

                None
            }

            /// How many ranges the table holds.
            pub fn ranges(&self) -> usize {
                self.0.len()
            }
        }
    }

    /// `tsv` with the country and the owner on every row, as IPtoASN
    /// publishes it: a row without them takes those of the first row of its
    /// AS number.
    fn written_out(tsv: &str) -> String {
        let mut first: HashMap<&str, &str> = HashMap::new();
        let mut out = String::with_capacity(tsv.len() * 2);
        for line in tsv.lines() {
            let mut fields = line.splitn(4, '\t');
            let number = fields.nth(2);
            let names = fields.next();
            out.push_str(line);
            if let (Some(number), Some(names)) = (number, names) {
                first.entry(number).or_insert(names);
            } else if let Some(names) = number.and_then(|number| first.get(number)) {
                out.push('\t');
                out.push_str(names);
            }
            out.push('\n');
        }
        out
    }

    fn before(ip: IpAddr) -> Option<IpAddr> {
        match ip {
            IpAddr::V4(ip) => u32::from(ip)
                .checked_sub(1)
                .map(|ip| IpAddr::V4(Ipv4Addr::from(ip))),
            IpAddr::V6(ip) => u128::from(ip)
                .checked_sub(1)
                .map(|ip| IpAddr::V6(Ipv6Addr::from(ip))),
        }
    }

    fn after(ip: IpAddr) -> Option<IpAddr> {
        match ip {
            IpAddr::V4(ip) => u32::from(ip)
                .checked_add(1)
                .map(|ip| IpAddr::V4(Ipv4Addr::from(ip))),
            IpAddr::V6(ip) => u128::from(ip)
                .checked_add(1)
                .map(|ip| IpAddr::V6(Ipv6Addr::from(ip))),
        }
    }

    /// The ends of both address spaces: beyond every range, and in the other
    /// family's table.
    fn far_addresses() -> [IpAddr; 4] {
        [
            IpAddr::V4(Ipv4Addr::from(0)),
            IpAddr::V4(Ipv4Addr::from(u32::MAX)),
            IpAddr::V6(Ipv6Addr::from(0)),
            IpAddr::V6(Ipv6Addr::from(u128::MAX)),
        ]
    }

    /// Compares the two tables at both bounds of every row of `tsv`, routed
    /// or not, at the address before its first and at the one after its
    /// last. Returns how many lookups were compared and how many found an
    /// owner.
    fn compare_at_every_bound(tsv: &str, compact: &Db, rows: &reference::Db) -> (usize, usize) {
        let mut compared = 0;
        let mut found = 0;
        let mut compare = |address: IpAddr| {
            let expected = rows.lookup(address);
            assert_eq!(compact.lookup(address), expected, "lookup of {address}");
            compared += 1;
            found += usize::from(expected.is_some());
        };
        for line in tsv.lines() {
            let mut fields = line.split('\t');
            let (Some(start), Some(end)) = (fields.next(), fields.next()) else {
                continue;
            };
            let (Ok(start), Ok(end)) = (start.parse::<IpAddr>(), end.parse::<IpAddr>()) else {
                continue;
            };
            compare(start);
            compare(end);
            if let Some(address) = before(start) {
                compare(address);
            }
            if let Some(address) = after(end) {
                compare(address);
            }
        }
        for address in far_addresses() {
            compare(address);
        }
        (compared, found)
    }

    /// Over the embedded data of both families, the compact table returns
    /// what the row table returned at every bound of every range and next to
    /// it.
    #[test]
    fn the_compact_table_answers_as_the_row_table_at_every_bound_of_the_embedded_data() {
        for (tsv, least_compared, least_found) in [
            (ASN_V4_DB, 1_700_000, 900_000),
            (ASN_V6_DB, 450_000, 240_000),
        ] {
            let compact = Db::from_tsv(BufReader::new(tsv.as_bytes())).unwrap();
            let whole = written_out(tsv);
            assert!(whole.len() > tsv.len(), "every row carries its names");
            let rows = reference::Db::from_tsv(BufReader::new(whole.as_bytes())).unwrap();
            assert_eq!(compact.v4.len() + compact.v6.len(), rows.ranges());
            let (compared, found) = compare_at_every_bound(tsv, &compact, &rows);
            assert!(compared >= least_compared, "{compared} lookups compared");
            assert!(found >= least_found, "{found} lookups found an owner");
            assert!(found < compared, "no unrouted address was looked up");
        }
    }

    /// A table of both families whose ranges overlap, nest, repeat and touch
    /// the ends of the address spaces, with rows the loader skips.
    fn mixed_table() -> String {
        let mut tsv = String::from(concat!(
            "10.0.0.0\t10.0.0.255\t1\tAA\tOne\n",
            "10.0.0.0\t10.0.0.255\t2\tBB\tTwo, the bounds of one\n",
            "10.0.0.128\t10.0.1.255\t3\tCC\tThree overlaps one\n",
            "10.0.0.16\t10.0.0.31\t4\tDD\tFour inside one\n",
            "10.0.2.0\t10.0.2.255\t0\tNone\tNot routed\n",
            "10.0.3.0\t10.0.3.255\t1\tAA\tOne\n",
            "0.0.0.0\t0.0.0.255\t5\tEE\tFive\n",
            "255.255.255.0\t255.255.255.255\t6\tFF\tSix\n",
            "2001:db8::\t2001:db8::ffff\t7\tGG\tSeven\n",
            "2001:db8::8000\t2001:db8:1::\t8\tHH\tEight overlaps seven\n",
            "::\t::ffff\t9\tII\tNine\n",
            "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ff00\tffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff\t10\tJJ\tTen\n",
            "10.9.0.9\t10.9.0.0\t11\tKK\tLast before first\n",
            "10.8.0.0\t2001:db8::1\t12\tLL\tTwo families\n",
        ));
        // Ranges that overlap at random, deep enough for the search to take
        // different paths.
        let mut state: u64 = 0x2545_F491_4F6C_DD1D;
        let mut next = |modulus: u64| {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (state >> 33) % modulus
        };
        for row in 0..400u32 {
            let start = 0x1400_0000 + next(0x1_0000) as u32;
            let end = start + next(0x400) as u32;
            tsv.push_str(&format!(
                "{}\t{}\t{}\tZZ\tOwner {}\n",
                Ipv4Addr::from(start),
                Ipv4Addr::from(end),
                100 + row % 7,
                row % 11
            ));
            let start = (0x2001_0db8_00aa_u128 << 80) + u128::from(next(0x1_0000));
            let end = start + u128::from(next(0x400));
            tsv.push_str(&format!(
                "{}\t{}\t{}\tYY\tOwner {}\n",
                Ipv6Addr::from(start),
                Ipv6Addr::from(end),
                200 + row % 5,
                row % 13
            ));
        }
        tsv
    }

    /// The same over a table that is not the embedded data's shape: both
    /// families in one, ranges that overlap, and every address of the block
    /// the random ranges are in.
    #[test]
    fn the_compact_table_answers_as_the_row_table_over_overlapping_ranges_of_both_families() {
        let tsv = mixed_table();
        let compact = Db::from_tsv(BufReader::new(tsv.as_bytes())).unwrap();
        let rows = reference::Db::from_tsv(BufReader::new(tsv.as_bytes())).unwrap();
        assert_eq!(compact.v4.len() + compact.v6.len(), rows.ranges());
        assert!(!compact.v4.is_empty() && !compact.v6.is_empty());
        let (compared, found) = compare_at_every_bound(&tsv, &compact, &rows);
        assert!(compared > 3_000 && found > 2_000, "{compared} {found}");

        for offset in 0..0x1_0800u32 {
            let v4 = IpAddr::V4(Ipv4Addr::from(0x1400_0000 - 0x80 + offset));
            assert_eq!(compact.lookup(v4), rows.lookup(v4), "lookup of {v4}");
            let v6 = IpAddr::V6(Ipv6Addr::from(
                (0x2001_0db8_00aa_u128 << 80) + u128::from(offset),
            ));
            assert_eq!(compact.lookup(v6), rows.lookup(v6), "lookup of {v6}");
        }

        // A known answer, so that two tables that both find nothing do not pass.
        assert_eq!(
            compact.lookup("10.0.3.7".parse().unwrap()),
            Some(Record {
                as_number: 1,
                country: "AA".to_string(),
                owner: "One".to_string(),
            })
        );
        assert_eq!(compact.lookup("10.0.2.7".parse().unwrap()), None);
    }

    /// The names of a network are written once: a row without them is held by
    /// the first holder its AS number was given with, whatever holder a row
    /// in between names, and a number nobody named yet refuses the data. A
    /// quote is a character of the name.
    #[test]
    fn a_row_without_names_is_held_by_the_first_holder_of_its_number() {
        let tsv = concat!(
            "10.0.0.0\t10.0.0.255\t64500\tAA\t\"ONE\" - One, Inc.\n",
            "10.0.1.0\t10.0.1.255\t64501\tBB\tTWO - Two Ltd\n",
            "10.0.2.0\t10.0.2.255\t64500\n",
            "10.0.3.0\t10.0.3.255\t64500\tCC\tONE-ABROAD - One, Inc.\n",
            "10.0.4.0\t10.0.4.255\t64500\n",
        );
        let db = Db::from_tsv(BufReader::new(tsv.as_bytes())).unwrap();
        let owner = |ip: &str| db.lookup(ip.parse().unwrap()).unwrap();
        for ip in ["10.0.0.1", "10.0.2.1", "10.0.4.1"] {
            let record = owner(ip);
            assert_eq!(record.as_number, 64500);
            assert_eq!(
                (record.country.as_str(), record.owner.as_str()),
                ("AA", "\"ONE\" - One, Inc.")
            );
        }
        assert_eq!(owner("10.0.1.1").owner, "TWO - Two Ltd");
        assert_eq!(owner("10.0.3.1").country, "CC");

        let unnamed = "10.0.0.0\t10.0.0.255\t64500\n";
        let error = Db::from_tsv(BufReader::new(unnamed.as_bytes()))
            .err()
            .expect("a number without a holder is refused");
        assert!(error.to_string().contains("AS64500"), "{error}");
    }

    #[test]
    fn the_name_of_a_network_is_its_handle_or_its_organization() {
        for (owner, name) in [
            ("COGENT-174 - Cogent Communications, LLC", "COGENT-174"),
            ("AS268014 - Example Telecom - ME", "Example Telecom - ME"),
            (
                "AKAMAI-ASN1 Akamai International B.V.",
                "AKAMAI-ASN1 Akamai International B.V.",
            ),
            ("AS-ENECOM - Enecom,Inc.", "AS-ENECOM"),
            ("NOTION", "NOTION"),
            ("", ""),
        ] {
            assert_eq!(network_name(owner), name, "{owner}");
        }
    }

    /// Data that does not load fails as before, with the same message.
    #[test]
    fn malformed_data_is_refused_as_before() {
        for tsv in [
            "not-an-address\t10.0.0.255\t1\tAA\tOne\n",
            "10.0.0.0\tnot-an-address\t1\tAA\tOne\n",
            "10.0.0.0\t10.0.0.255\tnot-a-number\tAA\tOne\n",
            // Refused for its number although its families differ.
            "10.0.0.0\t2001:db8::1\tnot-a-number\tAA\tOne\n",
        ] {
            let compact = Db::from_tsv(BufReader::new(tsv.as_bytes()))
                .err()
                .map(|error| error.to_string());
            let rows = reference::Db::from_tsv(BufReader::new(tsv.as_bytes()))
                .err()
                .map(|error| error.to_string());
            assert!(compact.is_some(), "{tsv:?} loaded");
            assert_eq!(compact, rows, "{tsv:?}");
        }
        // An unrouted row is skipped before its addresses are read.
        let unrouted = "not-an-address\t10.0.0.255\t0\tNone\tNot routed\n";
        assert!(Db::from_tsv(BufReader::new(unrouted.as_bytes())).is_ok());
    }

    /// A range is three numbers and owns nothing in the heap, and the names
    /// of the embedded IPv4 data are held once: far fewer holders than
    /// ranges.
    #[test]
    fn a_range_is_three_numbers_and_the_names_are_held_once() {
        assert_eq!(std::mem::size_of::<Range<u32>>(), 12);
        assert_eq!(std::mem::size_of::<Range<[u8; 16]>>(), 36);
        let db = Db::from_tsv(BufReader::new(ASN_V4_DB.as_bytes())).unwrap();
        assert!(db.v4.len() > 400_000, "{} ranges", db.v4.len());
        assert!(
            db.owners.len() * 4 < db.v4.len(),
            "{} holders for {} ranges",
            db.owners.len(),
            db.v4.len()
        );
        assert!(db.names.len() < 4 * 1024 * 1024, "{}", db.names.len());
    }
}
