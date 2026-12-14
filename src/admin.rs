//! Talking to a line's admin interface: one client over both lines, its
//! answers in line-free shapes, and a failed call as a kind.
//!
//! An [`AdminError`]'s text is the client error's `Display`, the text apps
//! wrapped in their own messages before this module existed, so those
//! messages read the same.

use crate::client::ZomeErrorKind;
use crate::Line;

/// A provisioned cell, as 39-byte DNA hash and agent key (the same bytes on
/// both lines).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CellRef {
    pub role: String,
    pub dna_hash: Vec<u8>,
    pub agent_key: Vec<u8>,
}

/// An installed app, line-free.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppSummary {
    pub app_id: String,
    pub enabled: bool,
    /// 39 bytes.
    pub agent_key: Vec<u8>,
    /// Provisioned cells only (cloned and stem cells are left out).
    pub cells: Vec<CellRef>,
}

impl AppSummary {
    /// The app's first provisioned cell.
    pub fn first_cell(&self) -> Option<&CellRef> {
        self.cells.first()
    }
}

/// A failed admin call.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{detail}")]
pub struct AdminError {
    /// What was asked (`"connect"`, `"list_apps"`, `"enable_app"`, ...).
    pub op: &'static str,
    pub kind: ZomeErrorKind,
    /// The client error's `Display`.
    pub detail: String,
}

/// For apps whose functions still return `Result<_, String>`.
impl From<AdminError> for String {
    fn from(e: AdminError) -> String {
        e.to_string()
    }
}

/// Where an installed app stands on rebuilding its key's chain from the
/// network.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RestoreState {
    NotInstalled,
    /// The conductor is asking peers for the chain; it retries by itself (no
    /// peer yet, too few that agree on the chain's head, a gap).
    Restoring,
    /// The chain is written and the app is not enabled yet (also: an app
    /// that is installed and disabled for any other reason).
    Restored,
    Enabled,
    /// The network holds a validated warrant against the key: its chain can
    /// never be restored. The app must be uninstalled.
    Unrecoverable(String),
}

/// One hApp bundle to install under `app_id` for `agent_key` (39 bytes).
pub struct InstallRequest<'a> {
    pub app_id: &'a str,
    pub bundle: &'a std::path::Path,
    pub agent_key: &'a [u8],
    /// A network seed of the app's own (a per-person network); None keeps
    /// the bundle's.
    pub network_seed: Option<&'a str>,
    /// Optional per-role install settings (role name → settings). None keeps
    /// the bundle's own settings (usually none). See [`RoleInstall`].
    pub roles_settings: Option<&'a std::collections::HashMap<String, RoleInstall>>,
}

/// Per-role install settings, line-free: the input side of
/// [`InstallRequest::roles_settings`]. Every field is optional; a `None` field
/// leaves the bundle's own value in place. Bytes are handed to the conductor
/// unchanged (it treats them as opaque).
///
/// The admin client maps this onto each line's own
/// `RoleSettings::Provisioned`, so a caller never has to name a Holochain type
/// and the same call works on both lines.
#[derive(Clone, Debug, Default)]
pub struct RoleInstall {
    /// Raw membrane proof bytes (an opaque onboarding credential). Treat as
    /// sensitive: never log the bytes.
    pub membrane_proof: Option<Vec<u8>>,
    /// Raw init-properties bytes (app-defined, opaque to the conductor; read
    /// back in `init` via `get_init_properties`).
    pub init_properties: Option<Vec<u8>>,
    /// DNA modifier overrides for this role.
    pub modifiers: Option<RoleModifiers>,
}

/// DNA modifier overrides for one role, line-free.
#[derive(Clone, Debug, Default)]
pub struct RoleModifiers {
    /// Overrides the DNA's network seed.
    pub network_seed: Option<String>,
    /// Raw properties bytes: the `SerializedBytes` form of the DNA's
    /// properties value.
    pub properties: Option<Vec<u8>>,
}

/// Build the 0.7 line's `roles_settings` map from line-free [`RoleInstall`]s.
/// `None` (no settings) keeps the bundle's own settings.
#[cfg(feature = "line-07")]
fn roles_settings_07(
    roles: Option<&std::collections::HashMap<String, RoleInstall>>,
) -> Result<Option<crate::v07::holochain_types::prelude::RoleSettingsMap>, AdminError> {
    use crate::v07::holochain_types::prelude::{
        DnaModifiersOpt, InitProperties, MembraneProof, RoleName, RoleSettings, RoleSettingsMap,
        SerializedBytes, UnsafeBytes, YamlProperties,
    };
    let Some(roles) = roles else { return Ok(None) };
    let mut map = RoleSettingsMap::new();
    for (role, install) in roles {
        // `MembraneProof` is `Arc<SerializedBytes>`; raw bytes go in via
        // `UnsafeBytes` (there is no `From<Vec<u8>>` on `SerializedBytes`).
        let membrane_proof: Option<MembraneProof> = install
            .membrane_proof
            .as_ref()
            .map(|bytes| std::sync::Arc::new(UnsafeBytes::from(bytes.clone()).into()));
        // `InitProperties` is a `SerializedBytes` newtype; same raw-bytes path.
        let init_properties = install
            .init_properties
            .as_ref()
            .map(|bytes| InitProperties(UnsafeBytes::from(bytes.clone()).into()));
        let modifiers = match &install.modifiers {
            None => None,
            Some(m) => {
                let properties = match &m.properties {
                    None => None,
                    Some(bytes) => {
                        // Raw bytes → `SerializedBytes` → `YamlProperties`
                        // (the `SerializedBytes` step is explicit: `UnsafeBytes`
                        // also converts to `Vec<u8>`, so `.into()` is ambiguous).
                        let sb = SerializedBytes::from(UnsafeBytes::from(bytes.clone()));
                        Some(YamlProperties::try_from(sb).map_err(|e| AdminError {
                            op: "install_app",
                            kind: ZomeErrorKind::Other,
                            detail: format!(
                                "role '{role}': properties are not valid YamlProperties: {e}"
                            ),
                        })?)
                    }
                };
                Some(DnaModifiersOpt { network_seed: m.network_seed.clone(), properties })
            }
        };
        map.insert(
            RoleName::from(role.clone()),
            RoleSettings::Provisioned { membrane_proof, modifiers, init_properties },
        );
    }
    Ok(Some(map))
}

/// The 0.6 line's `RoleSettings::Provisioned` has no `init_properties` field.
#[cfg(feature = "line-06")]
fn roles_settings_06(
    roles: Option<&std::collections::HashMap<String, RoleInstall>>,
) -> Result<Option<crate::v06::holochain_types::prelude::RoleSettingsMap>, AdminError> {
    use crate::v06::holochain_types::prelude::{
        DnaModifiersOpt, MembraneProof, RoleName, RoleSettings, RoleSettingsMap, SerializedBytes,
        UnsafeBytes, YamlProperties,
    };
    let Some(roles) = roles else { return Ok(None) };
    let mut map = RoleSettingsMap::new();
    for (role, install) in roles {
        let membrane_proof: Option<MembraneProof> = install
            .membrane_proof
            .as_ref()
            .map(|bytes| std::sync::Arc::new(UnsafeBytes::from(bytes.clone()).into()));
        let modifiers = match &install.modifiers {
            None => None,
            Some(m) => {
                let properties = match &m.properties {
                    None => None,
                    Some(bytes) => {
                        let sb = SerializedBytes::from(UnsafeBytes::from(bytes.clone()));
                        Some(YamlProperties::try_from(sb).map_err(|e| AdminError {
                            op: "install_app",
                            kind: ZomeErrorKind::Other,
                            detail: format!(
                                "role '{role}': properties are not valid YamlProperties: {e}"
                            ),
                        })?)
                    }
                };
                Some(DnaModifiersOpt { network_seed: m.network_seed.clone(), properties })
            }
        };
        map.insert(
            RoleName::from(role.clone()),
            RoleSettings::Provisioned { membrane_proof, modifiers },
        );
    }
    Ok(Some(map))
}

#[cfg(all(test, feature = "line-07"))]
mod roles_settings_tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn no_settings_means_no_roles_settings() {
        assert!(roles_settings_07(None).expect("ok").is_none());
    }

    #[test]
    fn membrane_proof_bytes_are_passed_through_unencoded() {
        let mut roles = HashMap::new();
        roles.insert(
            "flowsta_identity".to_string(),
            RoleInstall {
                membrane_proof: Some(vec![0u8, 1, 2, 253, 254, 255]),
                ..Default::default()
            },
        );
        let settings = roles_settings_07(Some(&roles)).expect("ok").expect("roles settings");
        assert_eq!(settings.len(), 1);
        let role = settings
            .get(&crate::v07::holochain_types::prelude::RoleName::from(
                "flowsta_identity".to_string(),
            ))
            .expect("role present");
        match role {
            crate::v07::holochain_types::prelude::RoleSettings::Provisioned {
                membrane_proof, ..
            } => {
                let proof = membrane_proof.as_ref().expect("proof present");
                // The bytes must survive the mapping unchanged (no base64/hex).
                assert_eq!(proof.as_ref().bytes().as_slice(), &[0u8, 1, 2, 253, 254, 255]);
            }
            _ => panic!("expected Provisioned"),
        }
    }

    #[test]
    fn init_properties_and_modifiers_pass_through() {
        let mut roles = HashMap::new();
        roles.insert(
            "unyt".to_string(),
            RoleInstall {
                init_properties: Some(vec![1, 2, 3]),
                modifiers: Some(RoleModifiers {
                    network_seed: Some("alliance-x".into()),
                    properties: None,
                }),
                ..Default::default()
            },
        );
        let settings = roles_settings_07(Some(&roles)).expect("ok").expect("roles settings");
        let role = settings
            .get(&crate::v07::holochain_types::prelude::RoleName::from("unyt".to_string()))
            .expect("role present");
        match role {
            crate::v07::holochain_types::prelude::RoleSettings::Provisioned {
                init_properties,
                modifiers,
                ..
            } => {
                let init = init_properties.as_ref().expect("init properties present");
                assert_eq!(init.0.bytes().as_slice(), &[1, 2, 3]);
                let modifiers = modifiers.as_ref().expect("modifiers present");
                assert_eq!(modifiers.network_seed.as_deref(), Some("alliance-x"));
            }
            _ => panic!("expected Provisioned"),
        }
    }
}

/// What a resilient install or enable needs to recover from a websocket the
/// conductor reset mid-call: where to reconnect, and the conductor process,
/// so a conductor that died is noticed at once instead of waited on.
pub struct Recovery<'a> {
    pub admin_port: u16,
    pub origin: &'a str,
    pub conductor: &'a mut crate::process::SidecarChild,
}

/// How long to wait for a cell to answer, and what to re-enable between
/// tries (a conductor can list an app as enabled while its cells are still
/// starting, and can disable them again on a restart).
pub struct ReadyWait<'a> {
    pub attempts: u32,
    pub gap: std::time::Duration,
    pub reenable: &'a [String],
    /// Prefix for the "not ready yet" log lines.
    pub label: &'a str,
}

/// A signing credential grant, as each line's client hands it back.
pub enum Grant {
    #[cfg(feature = "line-06")]
    V06(crate::v06::holochain_client::SigningCredentials),
    #[cfg(feature = "line-07")]
    V07(crate::v07::holochain_client::SigningCredentials),
}

/// Wait until a 0.6 cell answers. Prefer [`AdminClient::wait_ready_with`]
/// and [`crate::client::AppClient::cell_runs`], which write nothing. The
/// probe here authorizes a signing grant on
/// it (the one signal that the cells truly run; the listed status is not),
/// retried while the conductor says the cell is not running. The grant
/// is a chain write, so it is handed back for the caller to keep as the
/// session's grant, with the attempt it took.
#[cfg(feature = "line-06")]
pub async fn wait_cell_ready_06(
    ws: &crate::v06::holochain_client::AdminWebsocket,
    cell_id: &crate::v06::holochain_types::prelude::CellId,
    w: &ReadyWait<'_>,
) -> Result<(crate::v06::holochain_client::SigningCredentials, u32), AdminError> {
    use crate::v06::holochain_client::AuthorizeSigningCredentialsPayload;
    let mut attempt = 0;
    loop {
        attempt += 1;
        match ws.authorize_signing_credentials(AuthorizeSigningCredentialsPayload { cell_id: cell_id.clone(), functions: None }).await {
            Ok(creds) => return Ok((creds, attempt)),
            Err(e) => {
                let e = err_06("authorize_signing_credentials", e);
                if e.kind != ZomeErrorKind::CellNotRunning || attempt >= w.attempts {
                    return Err(e);
                }
                log::info!("{} cells not ready yet (attempt {}/{}), waiting {} s", w.label, attempt, w.attempts, w.gap.as_secs());
                tokio::time::sleep(w.gap).await;
                for id in w.reenable {
                    let _ = ws.enable_app(id.clone()).await;
                }
            }
        }
    }
}

/// Wait until a 0.7 cell answers: [`wait_cell_ready_06`] on the 0.7 line.
#[cfg(feature = "line-07")]
pub async fn wait_cell_ready_07(
    ws: &crate::v07::holochain_client::AdminWebsocket,
    cell_id: &crate::v07::holochain_types::prelude::CellId,
    w: &ReadyWait<'_>,
) -> Result<(crate::v07::holochain_client::SigningCredentials, u32), AdminError> {
    use crate::v07::holochain_client::AuthorizeSigningCredentialsPayload;
    let mut attempt = 0;
    loop {
        attempt += 1;
        match ws.authorize_signing_credentials(AuthorizeSigningCredentialsPayload { cell_id: cell_id.clone(), functions: None }).await {
            Ok(creds) => return Ok((creds, attempt)),
            Err(e) => {
                let e = err_07("authorize_signing_credentials", e);
                if e.kind != ZomeErrorKind::CellNotRunning || attempt >= w.attempts {
                    return Err(e);
                }
                log::info!("{} cells not ready yet (attempt {}/{}), waiting {} s", w.label, attempt, w.attempts, w.gap.as_secs());
                tokio::time::sleep(w.gap).await;
                for id in w.reenable {
                    let _ = ws.enable_app(id.clone()).await;
                }
            }
        }
    }
}

/// Wait until `probe` succeeds, retrying while it says the cell is not
/// running: up to `w.attempts`, `w.gap` apart, running `reenable` for each
/// of `w.reenable` between tries (a conductor can list an app as enabled
/// while its cells still start, and disable them again on a restart). Any
/// other error ends the wait. Returns the attempt it took.
///
/// The probe is the app's own call and should only read: unlike
/// [`AdminClient::wait_cell_ready`], whose signing grant is a chain write,
/// this costs nothing per cell, which matters for an app with many cells.
pub async fn wait_ready_by<P, PF, R, RF>(w: &ReadyWait<'_>, mut probe: P, mut reenable: R) -> Result<u32, crate::client::ZomeCallError>
where
    P: FnMut() -> PF,
    PF: std::future::Future<Output = Result<(), crate::client::ZomeCallError>>,
    R: FnMut(String) -> RF,
    RF: std::future::Future<Output = ()>,
{
    let mut attempt = 0;
    loop {
        attempt += 1;
        match probe().await {
            Ok(()) => return Ok(attempt),
            Err(e) if e.kind == ZomeErrorKind::CellNotRunning && attempt < w.attempts => {
                log::info!("{} cells not ready yet (attempt {}/{}), waiting {} s", w.label, attempt, w.attempts, w.gap.as_secs());
                tokio::time::sleep(w.gap).await;
                for id in w.reenable {
                    reenable(id.clone()).await;
                }
            }
            Err(e) => return Err(e),
        }
    }
}

impl AdminClient {
    /// [`wait_ready_by`] with this line's re-enable: `probe` is the app's own
    /// read-only call on the cell (a zome call on its interface).
    pub async fn wait_ready_with<P, PF>(&self, w: &ReadyWait<'_>, probe: P) -> Result<u32, crate::client::ZomeCallError>
    where
        P: FnMut() -> PF,
        PF: std::future::Future<Output = Result<(), crate::client::ZomeCallError>>,
    {
        wait_ready_by(w, probe, |id| async move {
            let _ = self.enable(&id).await;
        })
        .await
    }
}

/// What a recovery tries again.
enum Retry<'r> {
    Install(&'r InstallRequest<'r>),
    Enable(&'r str),
}

/// A coordinator zome to hot-swap: `name`, depending on `name` + `_integrity`.
pub struct CoordinatorZome<'a> {
    pub name: &'a str,
    pub wasm: Vec<u8>,
}

/// An admin websocket on one of the two lines.
pub enum AdminClient {
    #[cfg(feature = "line-06")]
    V06(crate::v06::holochain_client::AdminWebsocket),
    #[cfg(feature = "line-07")]
    V07(crate::v07::holochain_client::AdminWebsocket),
}

#[cfg(feature = "line-06")]
fn err_06(op: &'static str, e: crate::v06::holochain_client::ConductorApiError) -> AdminError {
    AdminError { op, kind: crate::client::kind_06(&e), detail: e.to_string() }
}

#[cfg(feature = "line-07")]
fn err_07(op: &'static str, e: crate::v07::holochain_client::ConductorApiError) -> AdminError {
    AdminError { op, kind: crate::client::kind_07(&e), detail: e.to_string() }
}

impl AdminClient {
    /// Connect to `localhost:<port>` as `origin` (the conductor accepts only
    /// the origins its config names).
    pub async fn connect(line: Line, port: u16, origin: &str) -> Result<Self, AdminError> {
        let addr = format!("localhost:{port}");
        match line {
            #[cfg(feature = "line-06")]
            Line::V06 => crate::v06::holochain_client::AdminWebsocket::connect(addr, Some(origin.to_string()))
                .await
                .map(AdminClient::V06)
                .map_err(|e| err_06("connect", e)),
            #[cfg(feature = "line-07")]
            Line::V07 => crate::v07::holochain_client::AdminWebsocket::connect(addr, Some(origin.to_string()))
                .await
                .map(AdminClient::V07)
                .map_err(|e| err_07("connect", e)),
            #[allow(unreachable_patterns)]
            other => Err(AdminError { op: "connect", kind: ZomeErrorKind::Other, detail: crate::Error::LineNotCompiled(other).to_string() }),
        }
    }

    pub fn line(&self) -> Line {
        match self {
            #[cfg(feature = "line-06")]
            AdminClient::V06(_) => Line::V06,
            #[cfg(feature = "line-07")]
            AdminClient::V07(_) => Line::V07,
        }
    }

    /// The 0.6 websocket, for calls this client does not wrap.
    #[cfg(feature = "line-06")]
    pub fn as_v06(&self) -> Option<&crate::v06::holochain_client::AdminWebsocket> {
        match self {
            AdminClient::V06(ws) => Some(ws),
            #[allow(unreachable_patterns)]
            _ => None,
        }
    }

    /// The 0.7 websocket, for calls this client does not wrap.
    #[cfg(feature = "line-07")]
    pub fn as_v07(&self) -> Option<&crate::v07::holochain_client::AdminWebsocket> {
        match self {
            AdminClient::V07(ws) => Some(ws),
            #[allow(unreachable_patterns)]
            _ => None,
        }
    }

    /// Wait until `probe` answers, on either line ([`wait_cell_ready_06`]).
    pub async fn wait_cell_ready(&self, probe: &CellRef, w: &ReadyWait<'_>) -> Result<(Grant, u32), AdminError> {
        match self {
            #[cfg(feature = "line-06")]
            AdminClient::V06(ws) => {
                use crate::v06::holochain_types::prelude::{AgentPubKey, CellId, DnaHash};
                let cell = CellId::new(DnaHash::from_raw_39(probe.dna_hash.clone()), AgentPubKey::from_raw_39(probe.agent_key.clone()));
                wait_cell_ready_06(ws, &cell, w).await.map(|(g, n)| (Grant::V06(g), n))
            }
            #[cfg(feature = "line-07")]
            AdminClient::V07(ws) => {
                use crate::v07::holochain_types::prelude::{AgentPubKey, CellId, DnaHash};
                let cell = CellId::new(DnaHash::from_raw_39(probe.dna_hash.clone()), AgentPubKey::from_raw_39(probe.agent_key.clone()));
                wait_cell_ready_07(ws, &cell, w).await.map(|(g, n)| (Grant::V07(g), n))
            }
        }
    }

    /// Install one bundle. Not enabled yet: see [`AdminClient::enable`].
    pub async fn install(&self, req: &InstallRequest<'_>) -> Result<(), AdminError> {
        match self {
            #[cfg(feature = "line-06")]
            AdminClient::V06(ws) => {
                use crate::v06::holochain_client::InstallAppPayload;
                use crate::v06::holochain_types::{app::AppBundleSource, prelude::AgentPubKey};
                ws.install_app(InstallAppPayload {
                    source: AppBundleSource::Path(req.bundle.to_path_buf()),
                    agent_key: Some(AgentPubKey::from_raw_39(req.agent_key.to_vec())),
                    installed_app_id: Some(req.app_id.to_string()),
                    network_seed: req.network_seed.map(str::to_string),
                    roles_settings: roles_settings_06(req.roles_settings)?,
                    ignore_genesis_failure: false,
                })
                .await
                .map(|_| ())
                .map_err(|e| err_06("install_app", e))
            }
            #[cfg(feature = "line-07")]
            AdminClient::V07(ws) => {
                use crate::v07::holochain_client::InstallAppPayload;
                use crate::v07::holochain_types::{app::AppBundleSource, prelude::AgentPubKey};
                ws.install_app(InstallAppPayload {
                    source: AppBundleSource::Path(req.bundle.to_path_buf()),
                    agent_key: Some(AgentPubKey::from_raw_39(req.agent_key.to_vec())),
                    installed_app_id: Some(req.app_id.to_string()),
                    network_seed: req.network_seed.map(str::to_string),
                    roles_settings: roles_settings_07(req.roles_settings)?,
                    ignore_genesis_failure: false,
                    restore_from_dht: false,
                })
                .await
                .map(|_| ())
                .map_err(|e| err_07("install_app", e))
            }
        }
    }

    /// Install one bundle for an agent key that already has a chain on the
    /// network (a key brought to a new device): the conductor rebuilds that
    /// chain from peers instead of starting a second one under the key, and
    /// the app waits in [`RestoreState::Restoring`] until it has. See
    /// [`crate::restore`]. The 0.7 line only: on 0.6 a second device of a
    /// key starts its own chain and nothing is restored.
    pub async fn install_restoring(&self, req: &InstallRequest<'_>) -> Result<(), AdminError> {
        match self {
            #[cfg(feature = "line-06")]
            AdminClient::V06(_) => Err(AdminError { op: "install_app", kind: ZomeErrorKind::Other, detail: "a chain is restored from the network on the 0.7 line only".into() }),
            #[cfg(feature = "line-07")]
            AdminClient::V07(ws) => {
                use crate::v07::holochain_client::InstallAppPayload;
                use crate::v07::holochain_types::{app::AppBundleSource, prelude::AgentPubKey};
                ws.install_app(InstallAppPayload {
                    source: AppBundleSource::Path(req.bundle.to_path_buf()),
                    agent_key: Some(AgentPubKey::from_raw_39(req.agent_key.to_vec())),
                    installed_app_id: Some(req.app_id.to_string()),
                    network_seed: req.network_seed.map(str::to_string),
                    roles_settings: roles_settings_07(req.roles_settings)?,
                    ignore_genesis_failure: false,
                    restore_from_dht: true,
                })
                .await
                .map(|_| ())
                .map_err(|e| err_07("install_app", e))
            }
        }
    }

    /// Where an app stands on a restore ([`AdminClient::install_restoring`]).
    pub async fn restore_state(&self, app_id: &str) -> Result<RestoreState, AdminError> {
        match self {
            #[cfg(feature = "line-06")]
            AdminClient::V06(ws) => {
                use crate::v06::holochain_types::app::AppStatus;
                let apps = ws.list_apps(None).await.map_err(|e| err_06("list_apps", e))?;
                Ok(match apps.iter().find(|a| a.installed_app_id == app_id).map(|a| &a.status) {
                    None => RestoreState::NotInstalled,
                    Some(AppStatus::Enabled) => RestoreState::Enabled,
                    Some(_) => RestoreState::Restored,
                })
            }
            #[cfg(feature = "line-07")]
            AdminClient::V07(ws) => {
                use crate::v07::holochain_types::app::AppStatus;
                let apps = ws.list_apps(None).await.map_err(|e| err_07("list_apps", e))?;
                Ok(match apps.iter().find(|a| a.installed_app_id == app_id).map(|a| &a.status) {
                    None => RestoreState::NotInstalled,
                    Some(AppStatus::Enabled) => RestoreState::Enabled,
                    Some(AppStatus::AwaitingRestore) => RestoreState::Restoring,
                    Some(AppStatus::Unrecoverable(_, reason)) => RestoreState::Unrecoverable(format!("{reason:?}")),
                    Some(_) => RestoreState::Restored,
                })
            }
        }
    }

    /// The highest action seq of a cell's chain as this conductor holds it;
    /// `None` for a chain with nothing in it. Reads the cell's state, also
    /// while its app is not enabled.
    pub async fn chain_head(&self, cell: &CellRef) -> Result<Option<u32>, AdminError> {
        match self {
            #[cfg(feature = "line-06")]
            AdminClient::V06(ws) => {
                use crate::v06::holochain_types::prelude::{AgentPubKey, CellId, DnaHash};
                let cell_id = CellId::new(DnaHash::from_raw_39(cell.dna_hash.clone()), AgentPubKey::from_raw_39(cell.agent_key.clone()));
                let dump = ws.dump_full_state(cell_id, None).await.map_err(|e| err_06("dump_full_state", e))?;
                Ok(dump.source_chain_dump.records.iter().map(|r| r.action.action_seq()).max())
            }
            #[cfg(feature = "line-07")]
            AdminClient::V07(ws) => {
                use crate::v07::holochain_types::prelude::{AgentPubKey, CellId, DnaHash};
                let cell_id = CellId::new(DnaHash::from_raw_39(cell.dna_hash.clone()), AgentPubKey::from_raw_39(cell.agent_key.clone()));
                let dump = ws.dump_full_state(cell_id, None, None).await.map_err(|e| err_07("dump_full_state", e))?;
                Ok(dump.source_chain_dump.records.iter().map(|r| r.action.action_seq()).max())
            }
        }
    }

    /// Install, surviving a websocket the conductor reset mid-call. A first
    /// install of a sizeable hApp compiles its wasm long enough for the
    /// conductor to reset the admin request (Windows 10054, `ConnectionClosed`)
    /// while the conductor stays up and the compiled wasm is cached; so on a
    /// failure: reconnect, check whether the install went through, try again,
    /// every 3 s for up to 30 s, and stop at once if the conductor exited.
    pub async fn install_resilient(&mut self, req: &InstallRequest<'_>, rec: Recovery<'_>) -> Result<(), AdminError> {
        if self.install(req).await.is_ok() {
            return Ok(());
        }
        log::warn!("[install] {} initial install_app failed - reconnecting and polling for status", req.app_id);
        self.recover("install_app", req.app_id, rec, Retry::Install(req)).await
    }

    /// Enable, surviving a websocket reset mid-call (a first enable compiles
    /// wasm too): the same recovery as [`AdminClient::install_resilient`],
    /// done once the app reads as enabled.
    pub async fn enable_resilient(&mut self, app_id: &str, rec: Recovery<'_>) -> Result<(), AdminError> {
        if self.enable(app_id).await.is_ok() {
            return Ok(());
        }
        log::warn!("[enable] {} initial enable_app failed - reconnecting and polling for status", app_id);
        self.recover("enable_app", app_id, rec, Retry::Enable(app_id)).await
    }

    async fn recover(&mut self, op: &'static str, app_id: &str, rec: Recovery<'_>, what: Retry<'_>) -> Result<(), AdminError> {
        let need_enabled = matches!(what, Retry::Enable(_));
        let tag = if need_enabled { "enable" } else { "install" };
        let line = self.line();
        let started = std::time::Instant::now();
        // 30 s is plenty for a healthy conductor's slow wasm compile; a
        // conductor that died will not recover by waiting (its owner starts a
        // fresh one that warm-starts on what is on disk).
        let deadline = started + std::time::Duration::from_secs(30);
        let mut attempts: u32 = 0;
        while std::time::Instant::now() < deadline {
            attempts += 1;
            tokio::time::sleep(std::time::Duration::from_secs(3)).await;
            if let Ok(Some(status)) = rec.conductor.try_wait() {
                return Err(AdminError {
                    op,
                    kind: ZomeErrorKind::ConnectionRefused,
                    detail: format!("{op}({app_id}) bailing: conductor process exited (status {status}) after {}ms", started.elapsed().as_millis()),
                });
            }
            match AdminClient::connect(line, rec.admin_port, rec.origin).await {
                Ok(c) => *self = c,
                Err(e) => {
                    log::warn!("[{tag}] {app_id} reconnect attempt {attempts} failed: {e}");
                    continue;
                }
            }
            // Did it go through server-side despite the lost response?
            match self.list_apps().await {
                Ok(apps) if apps.iter().any(|a| a.app_id == app_id && (!need_enabled || a.enabled)) => {
                    log::info!("[{tag}] {app_id} confirmed after {}ms ({attempts} attempts)", started.elapsed().as_millis());
                    return Ok(());
                }
                Ok(_) => match match &what {
                    Retry::Install(req) => self.install(req).await,
                    Retry::Enable(id) => self.enable(id).await,
                } {
                    Ok(()) => {
                        log::info!("[{tag}] {app_id} retry succeeded after {}ms ({attempts} attempts)", started.elapsed().as_millis());
                        return Ok(());
                    }
                    Err(e) => log::warn!("[{tag}] {app_id} retry attempt {attempts} failed: {e} - continuing to poll"),
                },
                Err(e) => log::warn!("[{tag}] {app_id} list_apps attempt {attempts} failed: {e} - continuing to poll"),
            }
        }
        Err(AdminError {
            op,
            kind: ZomeErrorKind::NoAnswer,
            detail: format!("{op}({app_id}) gave up after {}s ({attempts} attempts)", started.elapsed().as_secs()),
        })
    }

    /// Every installed app.
    pub async fn list_apps(&self) -> Result<Vec<AppSummary>, AdminError> {
        match self {
            #[cfg(feature = "line-06")]
            AdminClient::V06(ws) => {
                use crate::v06::holochain_client::CellInfo;
                use crate::v06::holochain_types::app::AppStatus;
                let apps = ws.list_apps(None).await.map_err(|e| err_06("list_apps", e))?;
                Ok(apps
                    .into_iter()
                    .map(|a| AppSummary {
                        enabled: matches!(a.status, AppStatus::Enabled),
                        agent_key: a.agent_pub_key.get_raw_39().to_vec(),
                        cells: a
                            .cell_info
                            .iter()
                            .flat_map(|(role, cells)| {
                                cells.iter().filter_map(move |c| match c {
                                    CellInfo::Provisioned(p) => Some(CellRef {
                                        role: role.to_string(),
                                        dna_hash: p.cell_id.dna_hash().get_raw_39().to_vec(),
                                        agent_key: p.cell_id.agent_pubkey().get_raw_39().to_vec(),
                                    }),
                                    _ => None,
                                })
                            })
                            .collect(),
                        app_id: a.installed_app_id,
                    })
                    .collect())
            }
            #[cfg(feature = "line-07")]
            AdminClient::V07(ws) => {
                use crate::v07::holochain_client::CellInfo;
                use crate::v07::holochain_types::app::AppStatus;
                let apps = ws.list_apps(None).await.map_err(|e| err_07("list_apps", e))?;
                Ok(apps
                    .into_iter()
                    .map(|a| AppSummary {
                        enabled: matches!(a.status, AppStatus::Enabled),
                        agent_key: a.agent_pub_key.get_raw_39().to_vec(),
                        cells: a
                            .cell_info
                            .iter()
                            .flat_map(|(role, cells)| {
                                cells.iter().filter_map(move |c| match c {
                                    CellInfo::Provisioned(p) => Some(CellRef {
                                        role: role.to_string(),
                                        dna_hash: p.cell_id.dna_hash().get_raw_39().to_vec(),
                                        agent_key: p.cell_id.agent_pubkey().get_raw_39().to_vec(),
                                    }),
                                    _ => None,
                                })
                            })
                            .collect(),
                        app_id: a.installed_app_id,
                    })
                    .collect())
            }
        }
    }

    /// The cells of every enabled app, cloned cells included: the spaces this
    /// conductor gossips in and the agents it runs there.
    pub async fn running_cells(&self) -> Result<Vec<CellRef>, AdminError> {
        match self {
            #[cfg(feature = "line-06")]
            AdminClient::V06(ws) => {
                use crate::v06::holochain_client::{AppStatusFilter, CellInfo};
                let apps = ws.list_apps(Some(AppStatusFilter::Enabled)).await.map_err(|e| err_06("list_apps", e))?;
                let mut cells = Vec::new();
                for app in &apps {
                    for (role, infos) in app.cell_info.iter() {
                        for info in infos {
                            let id = match info {
                                CellInfo::Provisioned(c) => &c.cell_id,
                                CellInfo::Cloned(c) => &c.cell_id,
                                _ => continue,
                            };
                            cells.push(CellRef { role: role.to_string(), dna_hash: id.dna_hash().get_raw_39().to_vec(), agent_key: id.agent_pubkey().get_raw_39().to_vec() });
                        }
                    }
                }
                Ok(cells)
            }
            #[cfg(feature = "line-07")]
            AdminClient::V07(ws) => {
                use crate::v07::holochain_client::{AppStatusFilter, CellInfo};
                let apps = ws.list_apps(Some(AppStatusFilter::Enabled)).await.map_err(|e| err_07("list_apps", e))?;
                let mut cells = Vec::new();
                for app in &apps {
                    for (role, infos) in app.cell_info.iter() {
                        for info in infos {
                            let id = match info {
                                CellInfo::Provisioned(c) => &c.cell_id,
                                CellInfo::Cloned(c) => &c.cell_id,
                                _ => continue,
                            };
                            cells.push(CellRef { role: role.to_string(), dna_hash: id.dna_hash().get_raw_39().to_vec(), agent_key: id.agent_pubkey().get_raw_39().to_vec() });
                        }
                    }
                }
                Ok(cells)
            }
        }
    }

    /// The conductor's agent-info notes (its own and its peers'), as raw
    /// signed strings.
    pub async fn agent_info(&self) -> Result<Vec<String>, AdminError> {
        match self {
            #[cfg(feature = "line-06")]
            AdminClient::V06(ws) => ws.agent_info(None).await.map_err(|e| err_06("agent_info", e)),
            #[cfg(feature = "line-07")]
            AdminClient::V07(ws) => ws.agent_info(None).await.map_err(|e| err_07("agent_info", e)),
        }
    }

    /// Hand the conductor agent-info notes it did not have.
    pub async fn add_agent_info(&self, infos: Vec<String>) -> Result<(), AdminError> {
        match self {
            #[cfg(feature = "line-06")]
            AdminClient::V06(ws) => ws.add_agent_info(infos).await.map_err(|e| err_06("add_agent_info", e)),
            #[cfg(feature = "line-07")]
            AdminClient::V07(ws) => ws.add_agent_info(infos).await.map_err(|e| err_07("add_agent_info", e)),
        }
    }

    pub async fn enable(&self, app_id: &str) -> Result<(), AdminError> {
        match self {
            #[cfg(feature = "line-06")]
            AdminClient::V06(ws) => ws.enable_app(app_id.to_string()).await.map(|_| ()).map_err(|e| err_06("enable_app", e)),
            #[cfg(feature = "line-07")]
            AdminClient::V07(ws) => ws.enable_app(app_id.to_string()).await.map(|_| ()).map_err(|e| err_07("enable_app", e)),
        }
    }

    /// Disable an app: reversible, nothing deleted.
    pub async fn disable(&self, app_id: &str) -> Result<(), AdminError> {
        match self {
            #[cfg(feature = "line-06")]
            AdminClient::V06(ws) => ws.disable_app(app_id.to_string()).await.map(|_| ()).map_err(|e| err_06("disable_app", e)),
            #[cfg(feature = "line-07")]
            AdminClient::V07(ws) => ws.disable_app(app_id.to_string()).await.map(|_| ()).map_err(|e| err_07("disable_app", e)),
        }
    }

    /// Uninstall an app of this line's own: one whose id starts with
    /// `own_prefix`, the prefix the app gives that line's apps. Anything
    /// else is refused before the conductor is asked, so a cleanup written
    /// for one line can never remove another line's apps (or another
    /// kind of app) by a loose match. Irreversible: the cell's data goes.
    pub async fn uninstall(&self, app_id: &str, own_prefix: &str) -> Result<(), AdminError> {
        if !owns(app_id, own_prefix) {
            return Err(AdminError { op: "uninstall_app", kind: ZomeErrorKind::Other, detail: format!("{app_id} is not one of this line's apps ({own_prefix}*): not uninstalled") });
        }
        match self {
            #[cfg(feature = "line-06")]
            AdminClient::V06(ws) => ws.uninstall_app(app_id.to_string(), false).await.map(|_| ()).map_err(|e| err_06("uninstall_app", e)),
            #[cfg(feature = "line-07")]
            AdminClient::V07(ws) => ws.uninstall_app(app_id.to_string(), false).await.map(|_| ()).map_err(|e| err_07("uninstall_app", e)),
        }
    }

    /// Attach an app interface on a free port, answering `origin` only.
    pub async fn attach_app_interface(&self, origin: &str) -> Result<u16, AdminError> {
        match self {
            #[cfg(feature = "line-06")]
            AdminClient::V06(ws) => {
                use crate::v06::holochain_client::AllowedOrigins;
                ws.attach_app_interface(0, None, AllowedOrigins::Origins([origin.to_string()].into_iter().collect()), None)
                    .await
                    .map_err(|e| err_06("attach_app_interface", e))
            }
            #[cfg(feature = "line-07")]
            AdminClient::V07(ws) => {
                use crate::v07::holochain_client::AllowedOrigins;
                ws.attach_app_interface(0, None, AllowedOrigins::Origins([origin.to_string()].into_iter().collect()), None)
                    .await
                    .map_err(|e| err_07("attach_app_interface", e))
            }
        }
    }

    /// Hot-swap a cell's coordinator zome. The bundle holds one zome, `name`,
    /// at `<name>_coordinator.wasm`, depending on `<name>_integrity`. Cheap
    /// and idempotent: apps apply it on every start rather than trusting a
    /// marker.
    pub async fn update_coordinators(&self, cell: &CellRef, zome: CoordinatorZome<'_>) -> Result<(), AdminError> {
        let bad = |what: String| AdminError { op: "update_coordinators", kind: ZomeErrorKind::Other, detail: what };
        let path = format!("{}_coordinator.wasm", zome.name);
        let integrity = format!("{}_integrity", zome.name);
        match self {
            #[cfg(feature = "line-06")]
            AdminClient::V06(ws) => {
                use crate::v06::holochain_types::prelude::{
                    AgentPubKey, CellId, CoordinatorBundle, CoordinatorManifest, CoordinatorSource, DnaHash, UpdateCoordinatorsPayload, ZomeDependency, ZomeManifest,
                };
                let manifest_zome = ZomeManifest { name: zome.name.into(), hash: None, path, dependencies: Some(vec![ZomeDependency { name: integrity.as_str().into() }]) };
                let resource_id = manifest_zome.resource_id();
                let bundle = crate::v06::mr_bundle::Bundle::new(CoordinatorManifest { zomes: vec![manifest_zome] }, [(resource_id, zome.wasm.into())])
                    .map_err(|e| bad(format!("coordinator bundle: {e}")))?;
                let cell_id = CellId::new(DnaHash::from_raw_39(cell.dna_hash.clone()), AgentPubKey::from_raw_39(cell.agent_key.clone()));
                ws.update_coordinators(UpdateCoordinatorsPayload { cell_id, source: CoordinatorSource::Bundle(Box::new(CoordinatorBundle::from(bundle))) })
                    .await
                    .map_err(|e| err_06("update_coordinators", e))
            }
            #[cfg(feature = "line-07")]
            AdminClient::V07(ws) => {
                use crate::v07::holochain_types::prelude::{
                    AgentPubKey, CellId, CoordinatorBundle, CoordinatorManifest, CoordinatorSource, DnaHash, UpdateCoordinatorsPayload, ZomeDependency, ZomeManifest,
                };
                let manifest_zome = ZomeManifest { name: zome.name.into(), hash: None, path, dependencies: Some(vec![ZomeDependency { name: integrity.as_str().into() }]) };
                let resource_id = manifest_zome.resource_id();
                let bundle = crate::v07::mr_bundle::Bundle::new(CoordinatorManifest { zomes: vec![manifest_zome] }, [(resource_id, zome.wasm.into())])
                    .map_err(|e| bad(format!("coordinator bundle (0.7): {e}")))?;
                let cell_id = CellId::new(DnaHash::from_raw_39(cell.dna_hash.clone()), AgentPubKey::from_raw_39(cell.agent_key.clone()));
                ws.update_coordinators(UpdateCoordinatorsPayload { cell_id, source: CoordinatorSource::Bundle(Box::new(CoordinatorBundle::from(bundle))) })
                    .await
                    .map_err(|e| err_07("update_coordinators", e))
            }
        }
    }
}

/// What signs an app connection's calls.
pub enum Signing<'a> {
    /// The agent's own key, in the line's key store. A cell always takes
    /// calls from its own agent, so nothing is written to the chain and no
    /// secret is kept by the app: connect as often as needed. The key store
    /// must be the one the conductor uses, unlocked.
    KeyStore { url: &'a str, passphrase: &'a str },
    /// A signing grant ([`AdminClient::authorize_signing`]). Each grant is
    /// one write to the cell's chain, which then has to reach the network.
    Grant(Grant),
}

/// A signer for `cells` that signs with each cell's own agent key in the
/// 0.6 line's key store ([`Signing::KeyStore`]), for an app that opens its
/// own `AppWebsocket`.
#[cfg(feature = "line-06")]
pub async fn key_store_signer_06(url: &str, passphrase: &str, cells: &[CellRef]) -> Result<std::sync::Arc<crate::v06::holochain_client::LairAgentSigner>, AdminError> {
    use crate::v06::holochain_types::prelude::{AgentPubKey, CellId, DnaHash};
    let lair = crate::keystore::v06::connect(url, passphrase, KEY_STORE_CONNECT)
        .await
        .map_err(|e| AdminError { op: "key_store_signer", kind: ZomeErrorKind::Other, detail: e.to_string() })?;
    let mut signer = crate::v06::holochain_client::LairAgentSigner::new(std::sync::Arc::new(lair));
    for c in cells {
        let agent = AgentPubKey::from_raw_39(c.agent_key.clone());
        signer.add_credentials(CellId::new(DnaHash::from_raw_39(c.dna_hash.clone()), agent.clone()), agent);
    }
    Ok(std::sync::Arc::new(signer))
}

/// [`key_store_signer_06`] on the 0.7 line.
#[cfg(feature = "line-07")]
pub async fn key_store_signer_07(url: &str, passphrase: &str, cells: &[CellRef]) -> Result<std::sync::Arc<crate::v07::holochain_client::LairAgentSigner>, AdminError> {
    use crate::v07::holochain_types::prelude::{AgentPubKey, CellId, DnaHash};
    let lair = crate::keystore::v07::connect(url, passphrase, KEY_STORE_CONNECT)
        .await
        .map_err(|e| AdminError { op: "key_store_signer", kind: ZomeErrorKind::Other, detail: e.to_string() })?;
    let mut signer = crate::v07::holochain_client::LairAgentSigner::new(std::sync::Arc::new(lair));
    for c in cells {
        let agent = AgentPubKey::from_raw_39(c.agent_key.clone());
        signer.add_credentials(CellId::new(DnaHash::from_raw_39(c.dna_hash.clone()), agent.clone()), agent);
    }
    Ok(std::sync::Arc::new(signer))
}

/// How long a signer waits for the key store to take its connection.
const KEY_STORE_CONNECT: std::time::Duration = std::time::Duration::from_secs(30);

/// What [`AdminClient::connect_app`] needs.
pub struct AppConnect<'a> {
    pub app_port: u16,
    /// The origin the conductor's interfaces accept (the start's).
    pub origin: &'a str,
    pub app_id: &'a str,
    /// The cell whose calls are signed ([`AdminClient::app_cell`]).
    pub cell: &'a CellRef,
    /// What signs the cell's calls.
    pub signing: Signing<'a>,
    /// How long one call may take. The client's default is 60 s; a first
    /// call that compiles wasm, or a long network read, needs more.
    pub request_timeout: std::time::Duration,
}

fn not_found(op: &'static str, detail: String) -> AdminError {
    AdminError { op, kind: ZomeErrorKind::Other, detail }
}

impl AdminClient {
    /// The provisioned cell of `app_id` whose role name starts with
    /// `role_prefix`.
    pub async fn app_cell(&self, app_id: &str, role_prefix: &str) -> Result<CellRef, AdminError> {
        let apps = self.list_apps().await?;
        let app = apps
            .iter()
            .find(|a| a.app_id == app_id)
            .ok_or_else(|| not_found("app_cell", format!("{app_id} is not installed on the {} line", self.line())))?;
        app.cells
            .iter()
            .find(|c| c.role.starts_with(role_prefix))
            .cloned()
            .ok_or_else(|| not_found("app_cell", format!("no {role_prefix} cell in {app_id} ({})", self.line())))
    }

    /// One signing grant on `cell`. Prefer [`Signing::KeyStore`], which
    /// needs none. A grant is a write to the cell's chain:
    /// keep it (for the session, or across sessions) rather than asking for
    /// a new one on every connect, and ask for it one caller at a time per
    /// cell. Two grants at once, or a grant beside another write on the
    /// chain (the cell's first call runs its `init`), race for the chain's
    /// head and one fails with "source chain head has moved"; the others
    /// wait for the first and take its grant.
    pub async fn authorize_signing(&self, cell: &CellRef) -> Result<Grant, AdminError> {
        match self {
            #[cfg(feature = "line-06")]
            AdminClient::V06(ws) => {
                use crate::v06::holochain_client::AuthorizeSigningCredentialsPayload;
                use crate::v06::holochain_types::prelude::{AgentPubKey, CellId, DnaHash};
                let cell_id = CellId::new(DnaHash::from_raw_39(cell.dna_hash.clone()), AgentPubKey::from_raw_39(cell.agent_key.clone()));
                ws.authorize_signing_credentials(AuthorizeSigningCredentialsPayload { cell_id, functions: None })
                    .await
                    .map(Grant::V06)
                    .map_err(|e| err_06("authorize_signing_credentials", e))
            }
            #[cfg(feature = "line-07")]
            AdminClient::V07(ws) => {
                use crate::v07::holochain_client::AuthorizeSigningCredentialsPayload;
                use crate::v07::holochain_types::prelude::{AgentPubKey, CellId, DnaHash};
                let cell_id = CellId::new(DnaHash::from_raw_39(cell.dna_hash.clone()), AgentPubKey::from_raw_39(cell.agent_key.clone()));
                ws.authorize_signing_credentials(AuthorizeSigningCredentialsPayload { cell_id, functions: None })
                    .await
                    .map(Grant::V07)
                    .map_err(|e| err_07("authorize_signing_credentials", e))
            }
        }
    }

    /// Connect to an installed app's interface on this line: a token issued
    /// here, calls signed as `c.signing` says. A grant must be this line's.
    pub async fn connect_app(&self, c: AppConnect<'_>) -> Result<crate::client::AppClient, AdminError> {
        let url = format!("localhost:{}", c.app_port);
        match (self, c.signing) {
            #[cfg(feature = "line-06")]
            (AdminClient::V06(ws), Signing::KeyStore { url: store, passphrase }) => {
                use crate::v06::holochain_client::{AppWebsocket, IssueAppAuthenticationTokenPayload, WebsocketConfig};
                let signer = key_store_signer_06(store, passphrase, std::slice::from_ref(c.cell)).await?;
                let issued = ws
                    .issue_app_auth_token(IssueAppAuthenticationTokenPayload::for_installed_app_id(c.app_id.to_string()))
                    .await
                    .map_err(|e| err_06("issue_app_auth_token", e))?;
                let mut config = WebsocketConfig::CLIENT_DEFAULT;
                config.default_request_timeout = c.request_timeout;
                AppWebsocket::connect_with_config(url, std::sync::Arc::new(config), issued.token, signer, Some(c.origin.to_string()))
                    .await
                    .map(crate::client::AppClient::V06)
                    .map_err(|e| err_06("connect_app", e))
            }
            #[cfg(feature = "line-07")]
            (AdminClient::V07(ws), Signing::KeyStore { url: store, passphrase }) => {
                use crate::v07::holochain_client::{AppWebsocket, IssueAppAuthenticationTokenPayload, WebsocketConfig};
                let signer = key_store_signer_07(store, passphrase, std::slice::from_ref(c.cell)).await?;
                let issued = ws
                    .issue_app_auth_token(IssueAppAuthenticationTokenPayload::for_installed_app_id(c.app_id.to_string()))
                    .await
                    .map_err(|e| err_07("issue_app_auth_token", e))?;
                let mut config = WebsocketConfig::CLIENT_DEFAULT;
                config.default_request_timeout = c.request_timeout;
                AppWebsocket::connect_with_config(url, std::sync::Arc::new(config), issued.token, signer, Some(c.origin.to_string()))
                    .await
                    .map(crate::client::AppClient::V07)
                    .map_err(|e| err_07("connect_app", e))
            }
            #[cfg(feature = "line-06")]
            (AdminClient::V06(ws), Signing::Grant(Grant::V06(credentials))) => {
                use crate::v06::holochain_client::{AppWebsocket, ClientAgentSigner, IssueAppAuthenticationTokenPayload, WebsocketConfig};
                use crate::v06::holochain_types::prelude::{AgentPubKey, CellId, DnaHash};
                let issued = ws
                    .issue_app_auth_token(IssueAppAuthenticationTokenPayload::for_installed_app_id(c.app_id.to_string()))
                    .await
                    .map_err(|e| err_06("issue_app_auth_token", e))?;
                let signer = ClientAgentSigner::default();
                signer.add_credentials(CellId::new(DnaHash::from_raw_39(c.cell.dna_hash.clone()), AgentPubKey::from_raw_39(c.cell.agent_key.clone())), credentials);
                let mut config = WebsocketConfig::CLIENT_DEFAULT;
                config.default_request_timeout = c.request_timeout;
                AppWebsocket::connect_with_config(url, std::sync::Arc::new(config), issued.token, signer.into(), Some(c.origin.to_string()))
                    .await
                    .map(crate::client::AppClient::V06)
                    .map_err(|e| err_06("connect_app", e))
            }
            #[cfg(feature = "line-07")]
            (AdminClient::V07(ws), Signing::Grant(Grant::V07(credentials))) => {
                use crate::v07::holochain_client::{AppWebsocket, ClientAgentSigner, IssueAppAuthenticationTokenPayload, WebsocketConfig};
                use crate::v07::holochain_types::prelude::{AgentPubKey, CellId, DnaHash};
                let issued = ws
                    .issue_app_auth_token(IssueAppAuthenticationTokenPayload::for_installed_app_id(c.app_id.to_string()))
                    .await
                    .map_err(|e| err_07("issue_app_auth_token", e))?;
                let signer = ClientAgentSigner::default();
                signer.add_credentials(CellId::new(DnaHash::from_raw_39(c.cell.dna_hash.clone()), AgentPubKey::from_raw_39(c.cell.agent_key.clone())), credentials);
                let mut config = WebsocketConfig::CLIENT_DEFAULT;
                config.default_request_timeout = c.request_timeout;
                AppWebsocket::connect_with_config(url, std::sync::Arc::new(config), issued.token, signer.into(), Some(c.origin.to_string()))
                    .await
                    .map(crate::client::AppClient::V07)
                    .map_err(|e| err_07("connect_app", e))
            }
            #[allow(unreachable_patterns)]
            _ => Err(AdminError {
                op: "connect_app",
                kind: ZomeErrorKind::Other,
                detail: format!("the grant is for another line than {}", self.line()),
            }),
        }
    }
}

/// Whether `app_id` is one of the apps under `own_prefix` (never all apps:
/// an empty prefix owns nothing).
fn owns(app_id: &str, own_prefix: &str) -> bool {
    !own_prefix.is_empty() && app_id.starts_with(own_prefix)
}

#[cfg(test)]
mod uninstall_guard_tests {
    #[test]
    fn a_line_uninstalls_only_its_own_apps() {
        assert!(super::owns("transcript_v2_local-1", "transcript_v2_"));
        assert!(!super::owns("transcript_v1_local-1", "transcript_v2_"), "another line's app");
        assert!(!super::owns("flowsta_private_v2_1", "transcript_v2_"), "another kind of app");
        assert!(!super::owns("transcript_v2_local-1", ""), "an empty prefix owns nothing");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn not_running() -> crate::client::ZomeCallError {
        crate::client::ZomeCallError { fn_name: "read".into(), kind: ZomeErrorKind::CellNotRunning, detail: "CellNotRunning".into() }
    }

    #[tokio::test]
    async fn a_read_probe_is_retried_while_the_cell_starts_and_nothing_else() {
        use std::sync::atomic::{AtomicU32, Ordering};
        use std::sync::Mutex;
        let apps = ["transcript_ai1".to_string()];
        let w = ReadyWait { attempts: 5, gap: std::time::Duration::from_millis(1), reenable: &apps, label: "test" };

        // Not running twice, then ready: three attempts, each gap re-enables.
        let calls = AtomicU32::new(0);
        let reenabled = Mutex::new(Vec::new());
        let n = wait_ready_by(
            &w,
            || {
                let n = calls.fetch_add(1, Ordering::SeqCst);
                async move { if n < 2 { Err(not_running()) } else { Ok(()) } }
            },
            |id| {
                reenabled.lock().unwrap().push(id);
                async {}
            },
        )
        .await
        .unwrap();
        assert_eq!(n, 3);
        assert_eq!(*reenabled.lock().unwrap(), ["transcript_ai1", "transcript_ai1"]);

        // Never ready: gives up after the attempts, with the last error.
        let e = wait_ready_by(&w, || async { Err(not_running()) }, |_| async {}).await.unwrap_err();
        assert_eq!(e.kind, ZomeErrorKind::CellNotRunning);

        // Any other error ends the wait at once.
        let calls = AtomicU32::new(0);
        let e = wait_ready_by(
            &w,
            || {
                calls.fetch_add(1, Ordering::SeqCst);
                async { Err(crate::client::ZomeCallError { fn_name: "read".into(), kind: ZomeErrorKind::Unauthorized, detail: "no".into() }) }
            },
            |_| async {},
        )
        .await
        .unwrap_err();
        assert_eq!(e.kind, ZomeErrorKind::Unauthorized);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn the_text_is_the_clients_display() {
        let e = AdminError { op: "list_apps", kind: ZomeErrorKind::ConnectionClosed, detail: "Websocket error: Close(\"x\")".into() };
        assert_eq!(e.to_string(), "Websocket error: Close(\"x\")");
        assert_eq!(String::from(e), "Websocket error: Close(\"x\")");
    }

    #[cfg(all(feature = "line-06", feature = "line-07"))]
    #[test]
    fn a_closed_port_is_refused() {
        // Nothing listens on port 1: the connect fails with a kind the
        // caller can act on (a conductor that is not there), not text.
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        for line in [Line::V06, Line::V07] {
            let r = rt.block_on(AdminClient::connect(line, 1, "flowsta-test"));
            let e = r.err().expect("nothing listens on port 1");
            assert_eq!(e.op, "connect");
            assert!(matches!(e.kind, ZomeErrorKind::ConnectionRefused | ZomeErrorKind::ConnectionClosed), "{line:?}: {e:?}");
        }
    }
}
