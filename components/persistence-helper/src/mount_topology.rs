//! Bounded kernel mount metadata; never configuration contents or a client path.
use crate::sources::SourceFailure;
use std::{
    io::Read,
    os::{
        fd::{AsRawFd, BorrowedFd},
        unix::ffi::OsStrExt,
    },
};

const MAX_TABLE: usize = 1024 * 1024;

pub(crate) fn reject_nested(fd: BorrowedFd<'_>) -> Result<(), SourceFailure> {
    let path = std::fs::read_link(format!("/proc/self/fd/{}", fd.as_raw_fd()))
        .map_err(|_| SourceFailure::Unreadable)?;
    let source = path.as_os_str().as_bytes();
    if source.len() > 4096 || !source.starts_with(b"/") || source.ends_with(b" (deleted)") {
        return Err(SourceFailure::Unsafe);
    }
    let file =
        std::fs::File::open("/proc/self/mountinfo").map_err(|_| SourceFailure::Unreadable)?;
    let mut table = Vec::new();
    file.take(MAX_TABLE as u64 + 1)
        .read_to_end(&mut table)
        .map_err(|_| SourceFailure::Unreadable)?;
    check_table(&table, source)
}

fn decode_path(encoded: &[u8]) -> Result<Vec<u8>, SourceFailure> {
    if encoded.len() > 4096 || !encoded.starts_with(b"/") {
        return Err(SourceFailure::Unreadable);
    }
    let mut decoded = Vec::with_capacity(encoded.len());
    let mut index = 0;
    while index < encoded.len() {
        if encoded[index] != b'\\' {
            decoded.push(encoded[index]);
            index += 1;
            continue;
        }
        let byte = match encoded.get(index..index + 4) {
            Some(b"\\040") => b' ',
            Some(b"\\011") => b'\t',
            Some(b"\\012") => b'\n',
            Some(b"\\134") => b'\\',
            _ => return Err(SourceFailure::Unreadable),
        };
        decoded.push(byte);
        index += 4;
    }
    Ok(decoded)
}

fn check_table(table: &[u8], source: &[u8]) -> Result<(), SourceFailure> {
    if table.is_empty() || table.len() > MAX_TABLE || !table.ends_with(b"\n") {
        return Err(SourceFailure::Unreadable);
    }
    for line in table[..table.len() - 1].split(|byte| *byte == b'\n') {
        if line.is_empty() || line.len() > 16384 {
            return Err(SourceFailure::Unreadable);
        }
        let fields: Vec<_> = line.split(|byte| *byte == b' ').collect();
        let separator = fields
            .iter()
            .position(|field| *field == b"-")
            .ok_or(SourceFailure::Unreadable)?;
        if separator < 6 || fields.len() != separator + 4 || fields.contains(&b"".as_slice()) {
            return Err(SourceFailure::Unreadable);
        }
        for field in &fields[..2] {
            std::str::from_utf8(field)
                .ok()
                .and_then(|number| number.parse::<u64>().ok())
                .ok_or(SourceFailure::Unreadable)?;
        }
        let point = decode_path(fields[4])?;
        if point.len() > source.len() && point.starts_with(source) && point[source.len()] == b'/' {
            return Err(SourceFailure::Unsafe);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn nested_mount_is_rejected_but_similar_prefix_is_not() {
        let table =
            b"1 0 0:1 / / rw - tmpfs tmpfs rw\n2 1 0:2 / /etc/cron.d-other rw - tmpfs tmpfs rw\n";
        assert_eq!(check_table(table, b"/etc/cron.d"), Ok(()));
        let nested =
            b"1 0 0:1 / / rw - tmpfs tmpfs rw\n3 1 0:2 / /etc/cron.d/sub rw - tmpfs tmpfs rw\n";
        assert_eq!(
            check_table(nested, b"/etc/cron.d"),
            Err(SourceFailure::Unsafe)
        );
    }
    #[test]
    fn escaped_kernel_paths_and_malformed_tables_cannot_hide_a_mount() {
        assert_eq!(
            check_table(
                b"2 1 0:2 / /tmp/a\\040b/etc/cron.d/sub rw - tmpfs tmpfs rw\n",
                b"/tmp/a b/etc/cron.d"
            ),
            Err(SourceFailure::Unsafe)
        );
        for malformed in [
            b"".as_slice(),
            b"garbage\n",
            b"1 0 0:1 / /etc/cron.d\\077bad rw - tmpfs tmpfs rw\n",
        ] {
            assert_eq!(
                check_table(malformed, b"/etc/cron.d"),
                Err(SourceFailure::Unreadable)
            );
        }
    }
}
