//! `cpu` of `GET /v4/health`: the CPU time of the kernel the node runs in, read from procfs.
//!
//! The kernel exposes the CPU time of all its processors together, since it booted, in the
//! first line of `/proc/stat`, in clock ticks. The number of clock ticks per second is the
//! entry `AT_CLKTCK` of the auxiliary vector of the process, which the kernel exposes as
//! `/proc/self/auxv`. The crate forbids `unsafe` code, so the node reads the auxiliary vector
//! as a file in the place of `sysconf(_SC_CLK_TCK)` of the C library.
//!
//! The three times are sums over everything the kernel ran since it booted. No value here is
//! a value of one call, of one account or of one key: a call adds to the same sums as every
//! other call, the listener and the kernel itself, and a sum moves in steps of one clock tick.
//!
//! On the platform `nitro` the kernel is the kernel of the enclave, which runs the node and
//! nothing else: the times are the CPU time the vCPUs of the enclave spent. On the platform
//! `local` the kernel is the kernel of the machine the node is a process of, so the times are
//! those of everything that machine runs. A kernel without procfs (a development machine that
//! is not Linux) gives no value: `cpu` of the response is null then.

use std::fs;

/// The CPU time of the kernel since it booted, in milliseconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cpu {
    /// Time in user mode: `user` and `nice` of `/proc/stat`.
    pub user_ms: u64,
    /// Time in kernel mode: `system`, `irq`, `softirq` and `steal` of `/proc/stat`.
    pub system_ms: u64,
    /// Idle time: `idle` and `iowait` of `/proc/stat`.
    pub idle_ms: u64,
}

/// The type of the entry of the auxiliary vector that holds the clock ticks per second.
const AT_CLKTCK: usize = 17;
/// The type of the entry that ends the auxiliary vector.
const AT_NULL: usize = 0;

/// The CPU time of the kernel: the first line of `/proc/stat` at the clock ticks per second
/// of `/proc/self/auxv`. `None` when one of the two cannot be read or parsed.
pub fn read_cpu() -> Option<Cpu> {
    let clk_tck = parse_auxv(&fs::read("/proc/self/auxv").ok()?)?;
    parse_proc_stat(&fs::read_to_string("/proc/stat").ok()?, clk_tck)
}

/// The clock ticks per second of an auxiliary vector: pairs of machine words (the type, then
/// the value) in the byte order of the machine, ended by a pair of type `AT_NULL`. `None` when
/// the vector has no `AT_CLKTCK` entry before its end or the entry holds 0.
pub fn parse_auxv(bytes: &[u8]) -> Option<u64> {
    const WORD: usize = std::mem::size_of::<usize>();
    let (pairs, _) = bytes.as_chunks::<{ 2 * WORD }>();
    for pair in pairs {
        let (kind, value) = pair.split_first_chunk::<WORD>()?;
        let kind = usize::from_ne_bytes(*kind);
        let value = usize::from_ne_bytes(value.try_into().ok()?);
        match kind {
            AT_NULL => return None,
            AT_CLKTCK => return u64::try_from(value).ok().filter(|ticks| *ticks > 0),
            _ => {}
        }
    }
    None
}

/// The CPU time of the first line of `/proc/stat`, `cpu user nice system idle iowait irq
/// softirq steal guest guest_nice` in clock ticks, as milliseconds at `clk_tck` ticks per
/// second. The first four columns are required; a column after them that the kernel does not
/// write counts 0. `None` when the first line does not start with `cpu`, a column is not a
/// number, `clk_tck` is 0, or a conversion overflows.
pub fn parse_proc_stat(text: &str, clk_tck: u64) -> Option<Cpu> {
    if clk_tck == 0 {
        return None;
    }
    let mut columns = text.lines().next()?.split_ascii_whitespace();
    if columns.next()? != "cpu" {
        return None;
    }
    let mut ticks = [0u64; 8];
    for (index, slot) in ticks.iter_mut().enumerate() {
        match columns.next() {
            Some(column) => *slot = column.parse().ok()?,
            None if index < 4 => return None,
            None => break,
        }
    }
    let [user, nice, system, idle, iowait, irq, softirq, steal] = ticks;
    let ms = |parts: [u64; 4]| {
        let sum = parts
            .iter()
            .try_fold(0u64, |sum, part| sum.checked_add(*part))?;
        Some(sum.checked_mul(1000)? / clk_tck)
    };
    Some(Cpu {
        user_ms: ms([user, nice, 0, 0])?,
        system_ms: ms([system, irq, softirq, steal])?,
        idle_ms: ms([idle, iowait, 0, 0])?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROC_STAT: &str = "cpu  4705 150 1120 1048576 230 0 45 8 0 0\n\
                             cpu0 2000 100 600 524288 115 0 20 4 0 0\n\
                             cpu1 2705 50 520 524288 115 0 25 4 0 0\n\
                             intr 123456 0 0 0\n\
                             ctxt 987654\n\
                             btime 1790000000\n";

    /// An auxiliary vector of the pairs `entries`, in the byte order of the machine.
    fn auxv(entries: &[(usize, usize)]) -> Vec<u8> {
        entries
            .iter()
            .flat_map(|(kind, value)| [kind.to_ne_bytes(), value.to_ne_bytes()].concat())
            .collect()
    }

    #[test]
    fn the_cpu_time_is_the_sum_of_the_columns_of_each_mode_in_milliseconds() {
        // At 100 ticks per second one tick is 10 ms.
        assert_eq!(
            parse_proc_stat(PROC_STAT, 100),
            Some(Cpu {
                user_ms: (4705 + 150) * 10,
                system_ms: (1120 + 45 + 8) * 10,
                idle_ms: (1048576 + 230) * 10,
            })
        );
        // At 250 ticks per second one tick is 4 ms, and the division rounds down.
        assert_eq!(
            parse_proc_stat("cpu 7 0 1 2 0 0 0 0 0 0\n", 250),
            Some(Cpu {
                user_ms: 28,
                system_ms: 4,
                idle_ms: 8,
            })
        );
    }

    #[test]
    fn a_line_with_fewer_columns_counts_the_missing_columns_as_zero() {
        // Seven columns: without steal and the two guest columns.
        assert_eq!(
            parse_proc_stat("cpu 10 20 30 40 50 60 70\n", 100),
            Some(Cpu {
                user_ms: 300,
                system_ms: 1600,
                idle_ms: 900,
            })
        );
        // Fewer than four columns is not a cpu line.
        assert_eq!(parse_proc_stat("cpu 10 20 30\n", 100), None);
    }

    #[test]
    fn a_malformed_stat_gives_no_cpu_time() {
        for text in [
            "",
            "intr 123\ncpu 1 2 3 4\n",
            "cpu0 1 2 3 4\n",
            "cpu 1 2 x 4\n",
            "cpu 1 2 -3 4\n",
            "cpu 1 2 3 18446744073709551615\n",
        ] {
            assert_eq!(parse_proc_stat(text, 100), None, "{text:?}");
        }
        assert_eq!(parse_proc_stat(PROC_STAT, 0), None);
    }

    #[test]
    fn the_clock_ticks_are_the_entry_of_the_auxiliary_vector_before_its_end() {
        assert_eq!(
            parse_auxv(&auxv(&[(6, 4096), (AT_CLKTCK, 100), (AT_NULL, 0)])),
            Some(100)
        );
        // An entry behind the end of the vector is not read, and an entry of 0 is none.
        assert_eq!(parse_auxv(&auxv(&[(AT_NULL, 0), (AT_CLKTCK, 100)])), None);
        assert_eq!(parse_auxv(&auxv(&[(AT_CLKTCK, 0), (AT_NULL, 0)])), None);
        assert_eq!(parse_auxv(&[]), None);
    }
}
