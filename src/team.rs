//! One network per team.
//!
//! An app that works in teams runs one network for each team: the same
//! hApp bundle, installed once per team under the team's own network
//! seed, so only the team's members can join it. Flowsta Vault gives the
//! seed to a member's app (a team's space: its seed, its key and its
//! generation); this module installs and finds the networks.
//!
//! A team's space moves when the team moves home, as it does after someone
//! is removed: the generation goes up and the seed is new. Each
//! generation is its own installed app, so the earlier one stays readable
//! while the app carries what the team keeps into the new one, and is then
//! switched off or uninstalled by the app.

use crate::admin::{AdminClient, AdminError, InstallRequest};
use crate::client::ZomeErrorKind;
use sha2::{Digest, Sha256};

/// A team's network for one generation of its space, as installed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TeamNetwork {
    /// The installed app's id.
    pub app_id: String,
    /// The team's tag: see [`team_tag`].
    pub tag: String,
    /// Which generation of the team's space it runs on.
    pub generation: u32,
    pub enabled: bool,
}

/// What to install for a team.
pub struct TeamInstall<'a> {
    /// The prefix the app gives this line's apps, as for [`AdminClient::uninstall`].
    pub own_prefix: &'a str,
    /// The team's id.
    pub team: &'a str,
    /// The generation of the team's space.
    pub generation: u32,
    /// The space's network seed: 64 hex characters.
    pub network_seed: &'a str,
    pub bundle: &'a std::path::Path,
    /// The person's agent key in the app (39 bytes).
    pub agent_key: &'a [u8],
}

/// A short, stable name for a team inside an installed app's id: 16 hex
/// characters made from the team's id. The id itself stays out of file
/// names and logs.
pub fn team_tag(team: &str) -> String {
    let mut hash = Sha256::new();
    hash.update(b"flowsta.team-network.v1\0");
    hash.update(team.as_bytes());
    hex::encode(&hash.finalize()[..8])
}

/// The id a team's network is installed under: `<prefix>team-<tag>-g<generation>`.
pub fn team_app_id(own_prefix: &str, team: &str, generation: u32) -> String {
    format!("{own_prefix}team-{}-g{generation}", team_tag(team))
}

/// The tag and generation in an installed app's id, when it is a team's
/// network under this prefix.
pub fn team_of_app_id(own_prefix: &str, app_id: &str) -> Option<(String, u32)> {
    if own_prefix.is_empty() {
        return None;
    }
    let (tag, generation) = app_id.strip_prefix(own_prefix)?.strip_prefix("team-")?.split_once("-g")?;
    let plain = tag.len() == 16 && tag.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    // No sign, no leading zero: one id per generation.
    let whole = !generation.is_empty() && generation.bytes().all(|b| b.is_ascii_digit()) && (generation == "0" || !generation.starts_with('0'));
    (plain && whole).then(|| generation.parse().ok().map(|g| (tag.to_string(), g))).flatten()
}

fn refused(detail: String) -> AdminError {
    AdminError { op: "install_team", kind: ZomeErrorKind::Other, detail }
}

impl AdminClient {
    /// Installs and enables a team's network for one generation of its
    /// space, or enables the one already there. Returns its installed id.
    /// Never touches another generation: see [`AdminClient::team_networks`].
    pub async fn install_team(&self, team: &TeamInstall<'_>) -> Result<String, AdminError> {
        if team.own_prefix.is_empty() || team.team.is_empty() {
            return Err(refused("a team's network needs the app's prefix and the team's id".into()));
        }
        // A seed that is not the Vault's would start a network open to whoever guesses it.
        if team.network_seed.len() != 64 || !team.network_seed.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
            return Err(refused("a team's network seed is 64 hex characters, as Flowsta Vault gives it".into()));
        }
        let app_id = team_app_id(team.own_prefix, team.team, team.generation);
        if !self.list_apps().await?.iter().any(|app| app.app_id == app_id) {
            self.install(&InstallRequest { app_id: &app_id, bundle: team.bundle, agent_key: team.agent_key, network_seed: Some(team.network_seed) }).await?;
        }
        self.enable(&app_id).await?;
        Ok(app_id)
    }

    /// Every team's network installed under this prefix, each generation
    /// by itself, in the order of tag then generation. For one team, keep
    /// those whose `tag` is [`team_tag`] of its id.
    pub async fn team_networks(&self, own_prefix: &str) -> Result<Vec<TeamNetwork>, AdminError> {
        let mut found: Vec<TeamNetwork> = self
            .list_apps()
            .await?
            .into_iter()
            .filter_map(|app| team_of_app_id(own_prefix, &app.app_id).map(|(tag, generation)| TeamNetwork { app_id: app.app_id, tag, generation, enabled: app.enabled }))
            .collect();
        found.sort_by(|a, b| (&a.tag, a.generation).cmp(&(&b.tag, b.generation)));
        Ok(found)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_teams_network_has_one_id_per_generation_and_the_id_reads_back() {
        let id = team_app_id("polls_", "uhCkkTeamOne", 3);
        assert_eq!(id, format!("polls_team-{}-g3", team_tag("uhCkkTeamOne")));
        assert_eq!(team_of_app_id("polls_", &id), Some((team_tag("uhCkkTeamOne"), 3)));
        // Another team, another generation: another id. The team's id is not in it.
        assert_ne!(team_app_id("polls_", "uhCkkTeamTwo", 3), id);
        assert_ne!(team_app_id("polls_", "uhCkkTeamOne", 4), id);
        assert!(!id.contains("uhCkk"));
        assert_eq!(team_tag("uhCkkTeamOne").len(), 16);
    }

    #[test]
    fn only_a_teams_network_under_this_prefix_is_read_as_one() {
        let tag = team_tag("t");
        for not_one in [
            format!("other_team-{tag}-g1"),
            "polls_main".to_string(),
            format!("polls_team-{tag}"),
            format!("polls_team-{tag}-g"),
            format!("polls_team-{tag}-g01"),
            format!("polls_team-{tag}-g+1"),
            format!("polls_team-{tag}-g1-x"),
            format!("polls_team-{}-g1", &tag[..15]),
            format!("polls_team-{}-g1", tag.to_uppercase()),
        ] {
            assert_eq!(team_of_app_id("polls_", &not_one), None, "{not_one}");
        }
        assert_eq!(team_of_app_id("", &format!("team-{tag}-g1")), None, "no prefix owns nothing");
        assert_eq!(team_of_app_id("polls_", &format!("polls_team-{tag}-g0")), Some((tag, 0)));
    }
}
