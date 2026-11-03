//! Independent, bounded pre-exec test oracle. Never used by product collectors.
#![allow(dead_code)] // The parser-only test and native test consume different helpers.

pub fn kernel_device_from_mountinfo(
    fdinfo: &str,
    mounts: &str,
) -> Result<(u32, u32), &'static str> {
    if fdinfo.len() > 8192 || mounts.len() > 1024 * 1024 {
        return Err("oracle input exceeds bound");
    }
    let ids: Vec<_> = fdinfo
        .lines()
        .filter_map(|line| line.strip_prefix("mnt_id:"))
        .collect();
    if ids.len() != 1 {
        return Err("mount ID missing or ambiguous");
    }
    let id: u64 = ids[0].trim().parse().map_err(|_| "invalid mount ID")?;
    if id == 0 {
        return Err("invalid zero mount ID");
    }
    let mut result = None;
    for line in mounts.lines() {
        let fields: Vec<_> = line.split_whitespace().collect();
        if fields.first().and_then(|field| field.parse::<u64>().ok()) != Some(id) {
            continue;
        }
        if result.is_some() || fields.len() < 10 || !fields.contains(&"-") {
            return Err("mount entry malformed or ambiguous");
        }
        let (major, minor) = fields[2]
            .split_once(':')
            .ok_or("missing device delimiter")?;
        let major: u32 = major.parse().map_err(|_| "invalid major")?;
        let minor: u32 = minor.parse().map_err(|_| "invalid minor")?;
        if major > 4095 || minor > 1048575 {
            return Err("device exceeds kernel bounds");
        }
        result = Some((major, minor));
    }
    result.ok_or("no corresponding mount entry")
}

pub fn kernel_device_for_fd(file: &std::fs::File) -> Result<(u32, u32), &'static str> {
    use std::io::Read;
    use std::os::fd::AsRawFd;
    fn bounded_read(path: &str, maximum: u64) -> Result<String, &'static str> {
        let mut text = String::new();
        std::fs::File::open(path)
            .map_err(|_| "cannot open oracle")?
            .take(maximum + 1)
            .read_to_string(&mut text)
            .map_err(|_| "cannot read oracle")?;
        if text.len() as u64 > maximum {
            return Err("oracle exceeds bound");
        }
        Ok(text)
    }
    let info = bounded_read(&format!("/proc/self/fdinfo/{}", file.as_raw_fd()), 8192)?;
    let mounts = bounded_read("/proc/self/mountinfo", 1024 * 1024)?;
    kernel_device_from_mountinfo(&info, &mounts)
}

pub fn magic_for_fd(file: &std::fs::File) -> std::io::Result<u64> {
    use std::os::fd::AsRawFd;
    let mut output = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // File owns the live FD and fstatfs initializes the struct on success.
    if unsafe { libc::fstatfs(file.as_raw_fd(), output.as_mut_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(unsafe { output.assume_init() }.f_type as u64)
}
