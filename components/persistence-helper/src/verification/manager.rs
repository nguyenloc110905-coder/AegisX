//! Native read-only system-manager queries; no shell, caller unit or PID input.
use super::VerifyError;
use serde::Serialize;
use std::{
    collections::BTreeSet,
    ffi::{CStr, CString, c_char, c_int, c_void},
    ptr,
};

const DEST: &CStr = c"org.freedesktop.systemd1";
const ROOT: &CStr = c"/org/freedesktop/systemd1";
const IFACE: &CStr = c"org.freedesktop.systemd1.Manager";
const UNIT: &CStr = c"org.freedesktop.systemd1.Unit";
const SERVICE: &CStr = c"org.freedesktop.systemd1.Service";

#[link(name = "libsystemd.so.0", kind = "dylib", modifiers = "+verbatim")]
unsafe extern "C" {
    fn sd_bus_open_system(bus: *mut *mut c_void) -> c_int;
    fn sd_bus_close_unref(bus: *mut c_void) -> *mut c_void;
    fn sd_bus_get_fd(bus: *mut c_void) -> c_int;
    fn sd_bus_set_method_call_timeout(bus: *mut c_void, usec: u64) -> c_int;
    fn sd_bus_call_method(
        bus: *mut c_void,
        destination: *const c_char,
        path: *const c_char,
        interface: *const c_char,
        member: *const c_char,
        error: *mut c_void,
        reply: *mut *mut c_void,
        types: *const c_char,
        ...
    ) -> c_int;
    fn sd_bus_get_property(
        bus: *mut c_void,
        destination: *const c_char,
        path: *const c_char,
        interface: *const c_char,
        member: *const c_char,
        error: *mut c_void,
        reply: *mut *mut c_void,
        types: *const c_char,
    ) -> c_int;
    fn sd_bus_message_unref(message: *mut c_void) -> *mut c_void;
    fn sd_bus_message_enter_container(
        message: *mut c_void,
        kind: c_char,
        contents: *const c_char,
    ) -> c_int;
    fn sd_bus_message_exit_container(message: *mut c_void) -> c_int;
    fn sd_bus_message_read(message: *mut c_void, types: *const c_char, ...) -> c_int;
    fn sd_bus_message_read_array(
        message: *mut c_void,
        kind: c_char,
        data: *mut *const c_void,
        size: *mut usize,
    ) -> c_int;
}

fn check(result: c_int) -> Result<c_int, VerifyError> {
    if result < 0 {
        Err(VerifyError("SYSTEM_MANAGER_QUERY"))
    } else {
        Ok(result)
    }
}
struct Message(*mut c_void);
impl Drop for Message {
    fn drop(&mut self) {
        unsafe {
            sd_bus_message_unref(self.0);
        }
    }
}
impl Message {
    fn string(&self, signature: &CStr) -> Result<String, VerifyError> {
        let mut value: *const c_char = ptr::null();
        if check(unsafe { sd_bus_message_read(self.0, signature.as_ptr(), &mut value) })? == 0
            || value.is_null()
        {
            return Err(VerifyError("INVALID_MANAGER_REPLY"));
        }
        let size = unsafe { libc::strnlen(value, 4097) };
        if size > 4096 {
            return Err(VerifyError("MANAGER_REPLY_BOUND"));
        }
        let bytes = unsafe { std::slice::from_raw_parts(value.cast::<u8>(), size) };
        let text = std::str::from_utf8(bytes).map_err(|_| VerifyError("INVALID_MANAGER_REPLY"))?;
        if text.bytes().any(|x| x < 32 || x == 127) {
            return Err(VerifyError("INVALID_MANAGER_REPLY"));
        }
        Ok(text.to_owned())
    }
    fn enter(&self, kind: u8, contents: &CStr) -> Result<c_int, VerifyError> {
        check(unsafe { sd_bus_message_enter_container(self.0, kind as c_char, contents.as_ptr()) })
    }
    fn exit(&self) -> Result<(), VerifyError> {
        check(unsafe { sd_bus_message_exit_container(self.0) }).map(|_| ())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct UnitRecord {
    pub name: String,
    pub fragment: String,
    pub drop_ins: Vec<String>,
    pub main_pid: u32,
    pub invocation: [u8; 16],
    pub cgroup: String,
    pub active: String,
}

fn valid_name(name: &str) -> bool {
    name.len() <= 255
        && name
            .strip_prefix("aegisx-persistence@")
            .and_then(|n| n.strip_suffix(".service"))
            .is_some_and(|instance| {
                !instance.is_empty()
                    && instance
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || b"_.:\\-".contains(&c))
            })
}

pub fn choose_fresh(
    initial: &[UnitRecord],
    current: &[UnitRecord],
) -> Result<UnitRecord, VerifyError> {
    for inventory in [initial, current] {
        if inventory.len() > 256 {
            return Err(VerifyError("UNIT_INVENTORY_BOUND"));
        }
        let mut names = BTreeSet::new();
        for unit in inventory {
            if !valid_name(&unit.name) || !names.insert(unit.name.as_str()) {
                return Err(VerifyError("INVALID_UNIT_INVENTORY"));
            }
            if unit.fragment != "/etc/systemd/system/aegisx-persistence@.service"
                || super::unit_policy::profile_for(&unit.drop_ins).is_err()
            {
                return Err(VerifyError("UNREVIEWED_UNIT_CONFIGURATION"));
            }
        }
    }
    let fresh: Vec<_> = current
        .iter()
        .filter(|u| {
            !initial
                .iter()
                .any(|old| old.name == u.name && old.invocation == u.invocation)
        })
        .collect();
    if fresh.len() != 1 {
        return Err(VerifyError("AMBIGUOUS_OR_MISSING_INVOCATION"));
    }
    let unit = fresh[0];
    if unit.main_pid == 0
        || unit.main_pid > i32::MAX as u32
        || unit.invocation == [0; 16]
        || !matches!(unit.active.as_str(), "active" | "activating")
        || !unit.cgroup.starts_with("/system.slice/")
        || unit.cgroup.len() > 4096
        || unit.cgroup.split('/').skip(1).any(|c| {
            c.is_empty() || c == "." || c == ".." || c.bytes().any(|b| !(32..127).contains(&b))
        })
        || unit.cgroup.rsplit('/').next() != Some(unit.name.as_str())
    {
        return Err(VerifyError("INVALID_SELECTED_INVOCATION"));
    }
    // A second live invocation is not harmless just because it predates READY.
    if current
        .iter()
        .filter(|u| matches!(u.active.as_str(), "active" | "activating") && u.main_pid != 0)
        .count()
        != 1
    {
        return Err(VerifyError("CONCURRENT_INVOCATION"));
    }
    Ok(unit.clone())
}

pub struct Manager(*mut c_void);
impl Drop for Manager {
    fn drop(&mut self) {
        unsafe {
            sd_bus_close_unref(self.0);
        }
    }
}
impl Manager {
    pub fn open() -> Result<Self, VerifyError> {
        let mut raw = ptr::null_mut();
        check(unsafe { sd_bus_open_system(&mut raw) })?;
        let manager = Self(raw);
        check(unsafe { sd_bus_set_method_call_timeout(raw, 1_000_000) })?;
        let fd = manager.fd()?;
        let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
        let mut size = std::mem::size_of_val(&cred) as libc::socklen_t;
        if unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut cred as *mut libc::ucred).cast(),
                &mut size,
            )
        } != 0
            || size as usize != std::mem::size_of_val(&cred)
            || cred.uid != 0
        {
            return Err(VerifyError("UNTRUSTED_SYSTEM_BUS"));
        }
        let mut reply = Message(ptr::null_mut());
        check(unsafe {
            sd_bus_call_method(
                raw,
                c"org.freedesktop.DBus".as_ptr(),
                c"/org/freedesktop/DBus".as_ptr(),
                c"org.freedesktop.DBus".as_ptr(),
                c"GetConnectionUnixProcessID".as_ptr(),
                ptr::null_mut(),
                &mut reply.0,
                c"s".as_ptr(),
                DEST.as_ptr(),
            )
        })?;
        let mut pid = 0_u32;
        if check(unsafe { sd_bus_message_read(reply.0, c"u".as_ptr(), &mut pid) })? != 1 || pid != 1
        {
            return Err(VerifyError("UNTRUSTED_SYSTEM_MANAGER"));
        }
        Ok(manager)
    }
    pub fn fd(&self) -> Result<i32, VerifyError> {
        check(unsafe { sd_bus_get_fd(self.0) })
    }

    fn property(
        &self,
        path: &CStr,
        interface: &CStr,
        name: &CStr,
        kind: &CStr,
    ) -> Result<Message, VerifyError> {
        let mut reply = Message(ptr::null_mut());
        check(unsafe {
            sd_bus_get_property(
                self.0,
                DEST.as_ptr(),
                path.as_ptr(),
                interface.as_ptr(),
                name.as_ptr(),
                ptr::null_mut(),
                &mut reply.0,
                kind.as_ptr(),
            )
        })?;
        Ok(reply)
    }
    fn strings(&self, path: &CStr, name: &CStr) -> Result<Vec<String>, VerifyError> {
        let reply = self.property(path, UNIT, name, c"as")?;
        reply.enter(b'a', c"s")?;
        let mut result = Vec::new();
        loop {
            let mut value: *const c_char = ptr::null();
            let rc = check(unsafe { sd_bus_message_read(reply.0, c"s".as_ptr(), &mut value) })?;
            if rc == 0 {
                break;
            }
            if value.is_null() || result.len() >= 256 {
                return Err(VerifyError("MANAGER_REPLY_BOUND"));
            }
            let len = unsafe { libc::strnlen(value, 4097) };
            if len > 4096 {
                return Err(VerifyError("MANAGER_REPLY_BOUND"));
            }
            result.push(
                unsafe { CStr::from_ptr(value) }
                    .to_str()
                    .map_err(|_| VerifyError("INVALID_MANAGER_REPLY"))?
                    .to_owned(),
            );
        }
        reply.exit()?;
        Ok(result)
    }
    fn get_unit(&self, name: &CStr) -> Result<CString, VerifyError> {
        let mut reply = Message(ptr::null_mut());
        check(unsafe {
            sd_bus_call_method(
                self.0,
                DEST.as_ptr(),
                ROOT.as_ptr(),
                IFACE.as_ptr(),
                c"GetUnit".as_ptr(),
                ptr::null_mut(),
                &mut reply.0,
                c"s".as_ptr(),
                name.as_ptr(),
            )
        })?;
        CString::new(reply.string(c"o")?).map_err(|_| VerifyError("INVALID_MANAGER_REPLY"))
    }
    pub fn check_socket(&self) -> Result<(), VerifyError> {
        let path = self.get_unit(c"aegisx-persistence.socket")?;
        if self
            .property(&path, UNIT, c"FragmentPath", c"s")?
            .string(c"s")?
            != "/etc/systemd/system/aegisx-persistence.socket"
            || !self.strings(&path, c"DropInPaths")?.is_empty()
        {
            return Err(VerifyError("UNREVIEWED_UNIT_CONFIGURATION"));
        }
        Ok(())
    }
    pub fn inventory(&self) -> Result<Vec<UnitRecord>, VerifyError> {
        let mut reply = Message(ptr::null_mut());
        check(unsafe {
            sd_bus_call_method(
                self.0,
                DEST.as_ptr(),
                ROOT.as_ptr(),
                IFACE.as_ptr(),
                c"ListUnitsByPatterns".as_ptr(),
                ptr::null_mut(),
                &mut reply.0,
                c"asas".as_ptr(),
                0_i32,
                1_i32,
                c"aegisx-persistence@*.service".as_ptr(),
            )
        })?;
        reply.enter(b'a', c"(ssssssouso)")?;
        let mut result = Vec::new();
        let mut bytes = 0;
        while reply.enter(b'r', c"ssssssouso")? > 0 {
            if result.len() >= 256 {
                return Err(VerifyError("UNIT_INVENTORY_BOUND"));
            }
            let name = reply.string(c"s")?;
            let mut fields = Vec::new();
            for _ in 0..5 {
                fields.push(reply.string(c"s")?);
            }
            let path = CString::new(reply.string(c"o")?)
                .map_err(|_| VerifyError("INVALID_MANAGER_REPLY"))?;
            let mut job = 0_u32;
            check(unsafe { sd_bus_message_read(reply.0, c"u".as_ptr(), &mut job) })?;
            let job_type = reply.string(c"s")?;
            let job_path = reply.string(c"o")?;
            reply.exit()?;
            bytes += name.len()
                + fields.iter().map(String::len).sum::<usize>()
                + path.as_bytes().len()
                + job_type.len()
                + job_path.len();
            if bytes > 1024 * 1024 {
                return Err(VerifyError("UNIT_INVENTORY_BOUND"));
            }
            let fragment = self
                .property(&path, UNIT, c"FragmentPath", c"s")?
                .string(c"s")?;
            let drop_ins = self.strings(&path, c"DropInPaths")?;
            let main = self.property(&path, SERVICE, c"MainPID", c"u")?;
            let mut main_pid = 0_u32;
            check(unsafe { sd_bus_message_read(main.0, c"u".as_ptr(), &mut main_pid) })?;
            let id = self.property(&path, UNIT, c"InvocationID", c"ay")?;
            let mut pointer: *const c_void = ptr::null();
            let mut length = 0_usize;
            check(unsafe {
                sd_bus_message_read_array(id.0, b'y' as c_char, &mut pointer, &mut length)
            })?;
            if length != 16 || pointer.is_null() {
                return Err(VerifyError("INVALID_INVOCATION_ID"));
            }
            let mut invocation = [0; 16];
            invocation
                .copy_from_slice(unsafe { std::slice::from_raw_parts(pointer.cast::<u8>(), 16) });
            let cgroup = self
                .property(&path, SERVICE, c"ControlGroup", c"s")?
                .string(c"s")?;
            bytes +=
                fragment.len() + cgroup.len() + drop_ins.iter().map(String::len).sum::<usize>();
            if bytes > 1024 * 1024 {
                return Err(VerifyError("UNIT_INVENTORY_BOUND"));
            }
            result.push(UnitRecord {
                name,
                fragment,
                drop_ins,
                main_pid,
                invocation,
                cgroup,
                active: fields[2].clone(),
            });
        }
        reply.exit()?;
        Ok(result)
    }
    pub fn select_fresh(&self, initial: &[UnitRecord]) -> Result<UnitRecord, VerifyError> {
        choose_fresh(initial, &self.inventory()?)
    }

    pub fn effective(
        &self,
        unit: &UnitRecord,
    ) -> Result<super::unit_policy::EffectiveService, VerifyError> {
        let name =
            CString::new(unit.name.as_str()).map_err(|_| VerifyError("INVALID_UNIT_INVENTORY"))?;
        let path = self.get_unit(&name)?;
        let profile = super::unit_policy::profile_for(&unit.drop_ins)?;
        let expected = super::unit_policy::EffectiveService::expected(profile)?;
        let mut values = std::collections::BTreeMap::new();
        for (name, value) in expected.0 {
            let key =
                CString::new(name.as_str()).map_err(|_| VerifyError("INVALID_MANAGER_REPLY"))?;
            let kind = if value.is_string() {
                c"s"
            } else if value.is_boolean() {
                c"b"
            } else if name.ends_with("Signal") {
                c"i"
            } else {
                c"t"
            };
            let reply = self.property(&path, SERVICE, &key, kind)?;
            let actual = match kind.to_bytes() {
                b"s" => serde_json::json!(reply.string(c"s")?),
                b"b" | b"i" => {
                    let mut number = 0_i32;
                    if check(unsafe { sd_bus_message_read(reply.0, kind.as_ptr(), &mut number) })?
                        != 1
                    {
                        return Err(VerifyError("INVALID_MANAGER_REPLY"));
                    }
                    if kind == c"b" {
                        if ![0, 1].contains(&number) {
                            return Err(VerifyError("INVALID_MANAGER_REPLY"));
                        }
                        serde_json::json!(number == 1)
                    } else {
                        serde_json::json!(number)
                    }
                }
                _ => {
                    let mut number = 0_u64;
                    if check(unsafe { sd_bus_message_read(reply.0, c"t".as_ptr(), &mut number) })?
                        != 1
                    {
                        return Err(VerifyError("INVALID_MANAGER_REPLY"));
                    }
                    serde_json::json!(number)
                }
            };
            values.insert(name, actual);
        }
        let effective = super::unit_policy::EffectiveService(values);
        effective.validate(profile)?;
        Ok(effective)
    }
}
