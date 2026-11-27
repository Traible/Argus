//! What the service does for its account: every fixed operation, or only the
//! read-only ones behind hardware readings (`Scope::Sensors`).
//!
//! The choice is made in the elevated helper when the service is installed,
//! repaired or rescoped, and kept in `scope` in the protected folder beside
//! `owner.sid`; only Administrators and SYSTEM can change it. No file is the
//! full scope, which every installation before this record had. A record that
//! is there but cannot be trusted or read limits the service to sensors.

use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::protocol::Operation;
use crate::util::{Result, io};

pub(crate) const SCOPE_FILE: &str = "scope";
const SENSORS: &str = "sensors";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Scope {
    /// Every operation of the protocol, as before scopes existed.
    #[default]
    Full,
    /// Hardware and activity readings only: sensors, disk details and
    /// counters, per-process network bytes, and restoring the system task
    /// manager. Nothing that changes a process, a service or a connection,
    /// and no handle scan, which would list other accounts' open files.
    Sensors,
}

impl Scope {
    /// The value an elevated helper argument names, if any.
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "full" => Some(Self::Full),
            SENSORS => Some(Self::Sensors),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::Sensors => SENSORS,
        }
    }

    pub fn permits(self, operation: &Operation) -> bool {
        match self {
            Self::Full => true,
            Self::Sensors => matches!(
                operation,
                Operation::Ping
                    | Operation::SensorSnapshot {}
                    | Operation::DiskSnapshot {}
                    | Operation::DiskDetails { .. }
                    | Operation::NetworkSnapshot
                    // Only ever puts Windows's own task manager back.
                    | Operation::RestoreTaskManager
            ),
        }
    }
}

/// The scope recorded in `dir`. `pin` opens the record as
/// `security::protect_present` does; the caller holds the folder.
pub(crate) fn read(dir: &Path, pin: &dyn Fn(&Path) -> Result<crate::util::Handle>) -> Scope {
    let path = dir.join(SCOPE_FILE);
    let _guard = match pin(&path) {
        Ok(guard) => guard,
        Err(2 | 3) => return Scope::Full,
        Err(code) => return refused("service scope record unsafe", code),
    };
    match parse_record(&path) {
        Ok(scope) => scope,
        Err(code) => refused("service scope record unreadable", code),
    }
}

fn parse_record(path: &Path) -> Result<Scope> {
    if fs::metadata(path).map_err(io)?.len() > 16 {
        return Err(87);
    }
    match fs::read_to_string(path).map_err(io)?.as_str() {
        SENSORS => Ok(Scope::Sensors),
        _ => Err(13),
    }
}

fn refused(stage: &'static str, code: u32) -> Scope {
    argus_core::diagnostics::warn(stage, argus_core::diagnostics::code(code));
    Scope::Sensors
}

/// Records `scope` in the pinned folder `dir`, replacing what was there.
/// The sensors record replaces an older one in a single rename: a failure
/// leaves the record before it, never no record, which would be the full
/// scope.
pub(crate) fn write(dir: &Path, scope: Scope) -> Result<()> {
    use std::io::Write;
    let path = dir.join(SCOPE_FILE);
    if scope == Scope::Full {
        return crate::install::remove_file(&path);
    }
    let staged = dir.join(STAGED);
    crate::install::remove_file(&staged)?;
    let written = crate::install::new_protected_file(&staged).and_then(|mut file| {
        file.write_all(SENSORS.as_bytes())
            .and_then(|_| file.sync_all())
            .map_err(io)
    });
    let result = written.and_then(|()| {
        crate::util::file_stage(
            "service scope record rename",
            &path,
            crate::layout::rename(&staged, &path),
        )
    });
    if result.is_err() {
        let _ = crate::install::remove_file(&staged);
    }
    result
}

/// The files of a scope record, for removals that delete by name.
pub(crate) const FILES: [&str; 2] = [SCOPE_FILE, STAGED];
const STAGED: &str = "scope.new";

#[cfg(test)]
mod tests {
    use super::*;
    use argus_core::actions::Priority;

    fn open(path: &Path) -> Result<crate::util::Handle> {
        if path.exists() {
            Ok(crate::util::Handle(
                windows::Win32::Foundation::HANDLE::default(),
            ))
        } else {
            Err(2)
        }
    }

    #[test]
    fn sensors_scope_permits_only_readings_and_the_task_manager_restore() {
        let permitted = [
            Operation::Ping,
            Operation::SensorSnapshot {},
            Operation::DiskSnapshot {},
            Operation::DiskDetails { index: 0 },
            Operation::NetworkSnapshot,
            Operation::RestoreTaskManager,
        ];
        let refused = [
            Operation::FindHandles {
                paths: vec![r"C:\a".into()],
            },
            Operation::ApplyRule {
                pid: 1234,
                create_time: 1,
                priority: Some(Priority::Idle),
                efficiency: None,
            },
            Operation::Terminate {
                pid: 1234,
                create_time: 1,
            },
            Operation::Suspend {
                pid: 1234,
                create_time: 1,
                suspend: true,
            },
            Operation::DeleteService { name: "x".into() },
            Operation::CloseConnection {
                local_address: "192.0.2.1".into(),
                local_port: 1,
                remote_address: "192.0.2.2".into(),
                remote_port: 2,
            },
        ];
        for operation in &permitted {
            assert!(Scope::Sensors.permits(operation), "{operation:?}");
            assert!(Scope::Full.permits(operation), "{operation:?}");
        }
        for operation in &refused {
            assert!(!Scope::Sensors.permits(operation), "{operation:?}");
            assert!(Scope::Full.permits(operation), "{operation:?}");
        }
    }

    struct Folder(std::path::PathBuf);
    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn a_missing_record_is_full_and_an_untrusted_one_limits_to_sensors() {
        let folder = Folder(
            std::env::temp_dir().join(format!("argus-scope-{}", crate::taskmgr::id().unwrap())),
        );
        fs::create_dir(&folder.0).unwrap();
        let dir = folder.0.as_path();
        assert_eq!(read(dir, &open), Scope::Full);

        fs::write(dir.join(SCOPE_FILE), SENSORS).unwrap();
        assert_eq!(read(dir, &open), Scope::Sensors);

        for content in ["full", "", "sensors\n", "Sensors", "sensors and more text"] {
            fs::write(dir.join(SCOPE_FILE), content).unwrap();
            assert_eq!(read(dir, &open), Scope::Sensors, "{content:?}");
        }

        // A record that fails the ownership and permission check is not read.
        let unsafe_pin = |_: &Path| -> Result<crate::util::Handle> { Err(5) };
        assert_eq!(read(dir, &unsafe_pin), Scope::Sensors);
    }

    #[test]
    fn helper_arguments_name_a_scope_exactly() {
        assert_eq!(Scope::parse("full"), Some(Scope::Full));
        assert_eq!(Scope::parse("sensors"), Some(Scope::Sensors));
        for text in ["", "Full", "sensor", "all"] {
            assert_eq!(Scope::parse(text), None, "{text}");
        }
        for scope in [Scope::Full, Scope::Sensors] {
            assert_eq!(Scope::parse(scope.name()), Some(scope));
        }
    }
}
