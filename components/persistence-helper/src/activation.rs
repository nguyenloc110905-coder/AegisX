//! Fixed-endpoint activation validation. This is not a sandbox/installer proof.
use std::{
    collections::BTreeMap,
    os::{
        fd::{FromRawFd, RawFd},
        unix::net::UnixListener,
    },
    path::Path,
};

const SOCKET_PATH: &str = "/run/aegisx-persistence/collector.sock";

pub fn systemd_connection(
    authorized_uid: u32,
) -> Result<std::os::unix::net::UnixStream, ActivationFailure> {
    if authorized_uid == 0 {
        return Err(ActivationFailure::InvalidIdentity);
    }
    let environment = std::env::vars_os()
        .filter_map(|(key, value)| Some((key.into_string().ok()?, value.into_string().ok()?)))
        .collect();
    validate_connection_claim(
        unsafe { libc::getpid() },
        unsafe { libc::geteuid() },
        &environment,
    )?;
    clone_connection(3, Path::new(SOCKET_PATH), authorized_uid)
}

fn validate_connection_claim(
    pid: i32,
    uid: u32,
    environment: &BTreeMap<String, String>,
) -> Result<(), ActivationFailure> {
    if pid <= 0 || uid != 0 {
        return Err(ActivationFailure::InvalidIdentity);
    }
    let expected_pid = pid.to_string();
    for (key, expected) in [
        ("LISTEN_PID", expected_pid.as_str()),
        ("LISTEN_FDS", "1"),
        ("LISTEN_FDNAMES", "persistence"),
    ] {
        if environment.get(key).map(String::as_str) != Some(expected) {
            return Err(ActivationFailure::InvalidEnvironment);
        }
    }
    Ok(())
}

fn clone_connection(
    fd: RawFd,
    path: &Path,
    peer_uid: u32,
) -> Result<std::os::unix::net::UnixStream, ActivationFailure> {
    if socket_option::<i32>(fd, libc::SO_TYPE)? != libc::SOCK_STREAM
        || socket_option::<i32>(fd, libc::SO_DOMAIN)? != libc::AF_UNIX
        || socket_option::<i32>(fd, libc::SO_ACCEPTCONN)? != 0
        || socket_option::<libc::ucred>(fd, libc::SO_PEERCRED)?.uid != peer_uid
    {
        return Err(ActivationFailure::InvalidDescriptor);
    }
    let duplicate = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 3) };
    if duplicate < 0 {
        return Err(ActivationFailure::InvalidDescriptor);
    }
    let connection = unsafe { std::os::unix::net::UnixStream::from_raw_fd(duplicate) };
    if connection
        .local_addr()
        .map_err(|_| ActivationFailure::InvalidDescriptor)?
        .as_pathname()
        != Some(path)
        || connection.peer_addr().is_err()
    {
        return Err(ActivationFailure::InvalidDescriptor);
    }
    Ok(connection)
}

#[derive(Debug, PartialEq)]
pub enum ActivationFailure {
    InvalidIdentity,
    InvalidEnvironment,
    InvalidDescriptor,
}

pub fn systemd_listener() -> Result<UnixListener, ActivationFailure> {
    let environment = std::env::vars_os()
        .filter_map(|(key, value)| Some((key.into_string().ok()?, value.into_string().ok()?)))
        .collect();
    validate_claim(
        unsafe { libc::getpid() },
        unsafe { libc::geteuid() },
        &environment,
    )?;
    clone_listener(3, Path::new(SOCKET_PATH), 0)
}

fn validate_claim(
    pid: i32,
    uid: u32,
    environment: &BTreeMap<String, String>,
) -> Result<(), ActivationFailure> {
    // The approved runtime needs a private PID namespace to expose self-FDs
    // without exposing host processes. systemd sets LISTEN_PID=1 in that case.
    // This is one guard only; filesystem/capability checks are separate gates.
    if pid != 1 || uid != 0 {
        return Err(ActivationFailure::InvalidIdentity);
    }
    for (key, expected) in [
        ("LISTEN_PID", "1"),
        ("LISTEN_FDS", "1"),
        ("LISTEN_FDNAMES", "persistence"),
    ] {
        if environment.get(key).map(String::as_str) != Some(expected) {
            return Err(ActivationFailure::InvalidEnvironment);
        }
    }
    Ok(())
}

fn socket_option<T>(fd: RawFd, option: i32) -> Result<T, ActivationFailure> {
    let mut value = std::mem::MaybeUninit::<T>::uninit();
    let mut length = std::mem::size_of::<T>() as libc::socklen_t;
    if unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            option,
            value.as_mut_ptr().cast(),
            &mut length,
        )
    } != 0
        || length as usize != std::mem::size_of::<T>()
    {
        return Err(ActivationFailure::InvalidDescriptor);
    }
    Ok(unsafe { value.assume_init() })
}

fn clone_listener(fd: RawFd, path: &Path, owner: u32) -> Result<UnixListener, ActivationFailure> {
    if socket_option::<i32>(fd, libc::SO_TYPE)? != libc::SOCK_STREAM
        || socket_option::<i32>(fd, libc::SO_DOMAIN)? != libc::AF_UNIX
        || socket_option::<i32>(fd, libc::SO_ACCEPTCONN)? != 1
        || socket_option::<libc::ucred>(fd, libc::SO_PEERCRED)?.uid != owner
    {
        return Err(ActivationFailure::InvalidDescriptor);
    }
    let duplicate = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 3) };
    if duplicate < 0 {
        return Err(ActivationFailure::InvalidDescriptor);
    }
    // Own only the duplicate. The manager's original FD is never stolen/closed.
    let listener = unsafe { UnixListener::from_raw_fd(duplicate) };
    if listener
        .local_addr()
        .map_err(|_| ActivationFailure::InvalidDescriptor)?
        .as_pathname()
        != Some(path)
    {
        return Err(ActivationFailure::InvalidDescriptor);
    }
    Ok(listener)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        net::TcpListener,
        os::{
            fd::AsRawFd,
            unix::net::{UnixDatagram, UnixStream},
        },
    };
    use tempfile::TempDir;

    fn environment() -> BTreeMap<String, String> {
        BTreeMap::from([
            ("LISTEN_PID".into(), "1".into()),
            ("LISTEN_FDS".into(), "1".into()),
            ("LISTEN_FDNAMES".into(), "persistence".into()),
        ])
    }

    #[test]
    fn bootstrap_claim_requires_root_and_the_actual_activation_pid() {
        let mut env = environment();
        env.insert("LISTEN_PID".into(), "1234".into());
        assert_eq!(validate_connection_claim(1234, 0, &env), Ok(()));
        assert_eq!(
            validate_connection_claim(1234, 1000, &env),
            Err(ActivationFailure::InvalidIdentity)
        );
        for (pid, value) in [(1234, "1"), (1234, "01234"), (0, "0"), (-1, "-1")] {
            env.insert("LISTEN_PID".into(), value.into());
            assert!(validate_connection_claim(pid, 0, &env).is_err());
        }
        env.insert("LISTEN_PID".into(), "1234".into());
        for (name, value) in [("LISTEN_FDS", "2"), ("LISTEN_FDNAMES", "other")] {
            let mut wrong = env.clone();
            wrong.insert(name.into(), value.into());
            assert!(validate_connection_claim(1234, 0, &wrong).is_err());
        }
    }

    #[test]
    fn connected_activation_checks_real_endpoint_and_peer_without_stealing_fd() {
        let root = TempDir::new().unwrap();
        let path = root.path().join("socket");
        let listener = UnixListener::bind(&path).unwrap();
        let client = UnixStream::connect(&path).unwrap();
        let (accepted, _) = listener.accept().unwrap();
        let cloned =
            clone_connection(accepted.as_raw_fd(), &path, unsafe { libc::getuid() }).unwrap();
        assert_eq!(
            cloned.local_addr().unwrap().as_pathname(),
            Some(path.as_path())
        );
        assert_ne!(
            unsafe { libc::fcntl(cloned.as_raw_fd(), libc::F_GETFD) } & libc::FD_CLOEXEC,
            0
        );
        assert!(matches!(
            clone_connection(accepted.as_raw_fd(), &path, u32::MAX),
            Err(ActivationFailure::InvalidDescriptor)
        ));
        assert!(matches!(
            clone_connection(accepted.as_raw_fd(), Path::new("/wrong"), unsafe {
                libc::getuid()
            }),
            Err(ActivationFailure::InvalidDescriptor)
        ));
        assert!(clone_connection(client.as_raw_fd(), &path, unsafe { libc::getuid() }).is_err());
        drop(cloned);
        assert!(accepted.peer_addr().is_ok());
    }

    #[test]
    fn listening_or_unnamed_descriptors_cannot_be_used_as_connected_activation() {
        let root = TempDir::new().unwrap();
        let path = root.path().join("socket");
        let listener = UnixListener::bind(&path).unwrap();
        let (unnamed, _peer) = UnixStream::pair().unwrap();
        for fd in [listener.as_raw_fd(), unnamed.as_raw_fd(), -1] {
            assert!(clone_connection(fd, &path, unsafe { libc::getuid() }).is_err());
        }
    }

    #[test]
    fn claim_requires_root_pid_one_and_exact_activation_metadata() {
        let env = environment();
        assert_eq!(validate_claim(1, 0, &env), Ok(()));
        assert_eq!(
            validate_claim(2, 0, &env),
            Err(ActivationFailure::InvalidIdentity)
        );
        assert_eq!(
            validate_claim(1, 1000, &env),
            Err(ActivationFailure::InvalidIdentity)
        );
        for (key, value) in [
            ("LISTEN_PID", "2"),
            ("LISTEN_PID", "01"),
            ("LISTEN_FDS", "2"),
            ("LISTEN_FDNAMES", "other"),
            ("LISTEN_FDNAMES", "persistence:other"),
        ] {
            let mut bad = env.clone();
            bad.insert(key.into(), value.into());
            assert_eq!(
                validate_claim(1, 0, &bad),
                Err(ActivationFailure::InvalidEnvironment)
            );
        }
        for key in ["LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES"] {
            let mut bad = env.clone();
            bad.remove(key);
            assert_eq!(
                validate_claim(1, 0, &bad),
                Err(ActivationFailure::InvalidEnvironment)
            );
        }
    }

    #[test]
    fn real_listener_is_duplicated_without_stealing_the_original() {
        let directory = TempDir::new().unwrap();
        let path = directory.path().join("socket");
        let original = UnixListener::bind(&path).unwrap();
        let cloned =
            clone_listener(original.as_raw_fd(), &path, unsafe { libc::getuid() }).unwrap();
        assert_eq!(
            cloned.local_addr().unwrap().as_pathname(),
            Some(path.as_path())
        );
        drop(cloned);
        assert!(original.local_addr().is_ok());
    }

    #[test]
    fn a_claim_cannot_bypass_kernel_creator_uid_or_endpoint_checks() {
        let directory = TempDir::new().unwrap();
        let path = directory.path().join("socket");
        let listener = UnixListener::bind(&path).unwrap();
        assert!(matches!(
            clone_listener(listener.as_raw_fd(), &path, u32::MAX),
            Err(ActivationFailure::InvalidDescriptor)
        ));
        assert!(matches!(
            clone_listener(listener.as_raw_fd(), Path::new("/wrong"), unsafe {
                libc::getuid()
            }),
            Err(ActivationFailure::InvalidDescriptor)
        ));
    }

    #[test]
    fn connections_datagrams_and_external_listeners_are_not_activation_listeners() {
        let (stream, _peer) = UnixStream::pair().unwrap();
        let datagram = UnixDatagram::unbound().unwrap();
        let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
        for fd in [
            stream.as_raw_fd(),
            datagram.as_raw_fd(),
            tcp.as_raw_fd(),
            -1,
        ] {
            assert!(matches!(
                clone_listener(fd, Path::new(SOCKET_PATH), unsafe { libc::getuid() }),
                Err(ActivationFailure::InvalidDescriptor)
            ));
        }
    }
}
