//! Prevent configuration bytes from escaping through a piped core handler.
#[derive(Debug)]
pub struct DumpableFailure;

pub fn require_non_dumpable() -> Result<(), DumpableFailure> {
    if unsafe { libc::prctl(libc::PR_GET_DUMPABLE, 0, 0, 0, 0) } != 0 {
        return Err(DumpableFailure);
    }
    Ok(())
}

pub fn disable_core_dumps() -> Result<(), DumpableFailure> {
    if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } != 0 {
        return Err(DumpableFailure);
    }
    require_non_dumpable()
}
