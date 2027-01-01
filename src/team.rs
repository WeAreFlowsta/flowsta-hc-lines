//! One network per team.
//!
//! An app that works in teams runs one network for each team: the same
//! hApp bundle, installed once per team under the team's own network
//! seed, so only the team's members can join it. Flowsta Vault gives the
//! seed to a member's app (a team's space: its seed, its key and its
//! generation); this module installs and finds the networks.
//!
//! A team's space moves when the team moves home, as it does after someone
//! is removed: the generation goes up and the seed is new. Each space is
//! its own installed app, so the earlier one stays readable while the app
//! carries what the team keeps into the new one, and is then switched off
//! or uninstalled by the app. Two spaces can carry one number (two people
//! changed the team at one moment, and one of the two homes lost its
//! place), so a space goes by its name, and the number is for showing and
//! for the order.
//!
//! The network is told which space it is for, as [`TeamProperties`]: its
//! rules can then refuse what was made for another team, and everything
//! made in it can name where it was made.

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
    /// The space's own name, as Flowsta Vault gives it. Empty for a network
    /// installed before spaces had names: no space a Vault gives is that one.
    pub space: String,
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
    /// The space's own name: 32 hex characters.
    pub space: &'a str,
    /// The space's network seed: 64 hex characters.
    pub network_seed: &'a str,
    /// The role of the bundle that holds what the team makes: its rules are
    /// told which space they run in.
    pub role: &'a str,
    pub bundle: &'a std::path::Path,
    /// The person's agent key in the app (39 bytes).
    pub agent_key: &'a [u8],
}

/// What a team's network is told about itself. Its rules read it with
/// `dna_info()?.modifiers.properties`. It is part of the network: every
/// member's app has to give the same, and the order of the fields counts.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct TeamProperties {
    /// The team's mark ([`team_mark`]): the same in every space the team
    /// has had, so what is taken along from an earlier one can be held to
    /// this team.
    pub team: String,
    /// The space's own name.
    pub space: String,
    /// The generation of the team's space.
    pub generation: u32,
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

/// What stands for a team inside its networks: 64 hex characters made from
/// the team's id. Longer than [`team_tag`], which only has to keep the
/// networks on one device apart: nobody can make two teams with one mark.
pub fn team_mark(team: &str) -> String {
    let mut hash = Sha256::new();
    hash.update(b"flowsta.team-mark.v1\0");
    hash.update(team.as_bytes());
    hex::encode(hash.finalize())
}

/// A space's name as Flowsta Vault gives it.
fn a_space(name: &str) -> bool {
    name.len() == 32 && plain_hex(name)
}

fn plain_hex(s: &str) -> bool {
    s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// The id a team's network is installed under:
/// `<prefix>team-<tag>-g<generation>-<space>`.
pub fn team_app_id(own_prefix: &str, team: &str, generation: u32, space: &str) -> String {
    format!("{own_prefix}team-{}-g{generation}-{space}", team_tag(team))
}

/// The tag, the generation and the space's name in an installed app's id,
/// when it is a team's network under this prefix. An id from before spaces
/// had names gives an empty one.
pub fn team_of_app_id(own_prefix: &str, app_id: &str) -> Option<(String, u32, String)> {
    if own_prefix.is_empty() {
        return None;
    }
    let (tag, rest) = app_id.strip_prefix(own_prefix)?.strip_prefix("team-")?.split_once("-g")?;
    let (generation, space) = match rest.split_once('-') {
        Some((generation, space)) if a_space(space) => (generation, space),
        Some(_) => return None,
        None => (rest, ""),
    };
    // No sign, no leading zero: one id per generation.
    let whole = !generation.is_empty() && generation.bytes().all(|b| b.is_ascii_digit()) && (generation == "0" || !generation.starts_with('0'));
    if tag.len() != 16 || !plain_hex(tag) || !whole {
        return None;
    }
    Some((tag.to_string(), generation.parse().ok()?, space.to_string()))
}

fn refused(detail: String) -> AdminError {
    AdminError { op: "install_team", kind: ZomeErrorKind::Other, detail }
}

impl AdminClient {
    /// Installs and enables a team's network for one of its spaces, or
    /// enables the one already there. Returns its installed id. Never
    /// touches another space's: see [`AdminClient::team_networks`].
    pub async fn install_team(&self, team: &TeamInstall<'_>) -> Result<String, AdminError> {
        if team.own_prefix.is_empty() || team.team.is_empty() {
            return Err(refused("a team's network needs the app's prefix and the team's id".into()));
        }
        // A seed that is not the Vault's would start a network open to whoever guesses it.
        if team.network_seed.len() != 64 || !plain_hex(team.network_seed) {
            return Err(refused("a team's network seed is 64 hex characters, as Flowsta Vault gives it".into()));
        }
        // Without its name the network could not say which space it is, and
        // would not be the one the other members are in.
        if !a_space(team.space) {
            return Err(refused("a team's space has a name of 32 hex characters; a Flowsta Vault that gives none has to be updated".into()));
        }
        let app_id = team_app_id(team.own_prefix, team.team, team.generation, team.space);
        if !self.list_apps().await?.iter().any(|app| app.app_id == app_id) {
            let properties = TeamProperties { team: team_mark(team.team), space: team.space.to_string(), generation: team.generation };
            self.install_with_properties(&InstallRequest { app_id: &app_id, bundle: team.bundle, agent_key: team.agent_key, network_seed: Some(team.network_seed) }, team.role, &properties).await?;
        }
        self.enable(&app_id).await?;
        Ok(app_id)
    }

    /// Every team's network installed under this prefix, each space
    /// by itself, in the order of tag then generation. For one team, keep
    /// those whose `tag` is [`team_tag`] of its id.
    pub async fn team_networks(&self, own_prefix: &str) -> Result<Vec<TeamNetwork>, AdminError> {
        let mut found: Vec<TeamNetwork> = self
            .list_apps()
            .await?
            .into_iter()
            .filter_map(|app| team_of_app_id(own_prefix, &app.app_id).map(|(tag, generation, space)| TeamNetwork { app_id: app.app_id, tag, generation, space, enabled: app.enabled }))
            .collect();
        found.sort_by(|a, b| (&a.tag, a.generation, &a.space).cmp(&(&b.tag, b.generation, &b.space)));
        Ok(found)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ONE: &str = "00112233445566778899aabbccddeeff";
    const TWO: &str = "ffeeddccbbaa99887766554433221100";

    #[test]
    fn a_teams_network_has_one_id_per_space_and_the_id_reads_back() {
        let id = team_app_id("polls_", "uhCkkTeamOne", 3, ONE);
        assert_eq!(id, format!("polls_team-{}-g3-{ONE}", team_tag("uhCkkTeamOne")));
        assert_eq!(team_of_app_id("polls_", &id), Some((team_tag("uhCkkTeamOne"), 3, ONE.to_string())));
        // Another team, another generation, another space of the same number:
        // another id. The team's id is not in it.
        assert_ne!(team_app_id("polls_", "uhCkkTeamTwo", 3, ONE), id);
        assert_ne!(team_app_id("polls_", "uhCkkTeamOne", 4, ONE), id);
        assert_ne!(team_app_id("polls_", "uhCkkTeamOne", 3, TWO), id);
        assert!(!id.contains("uhCkk"));
        assert_eq!(team_tag("uhCkkTeamOne").len(), 16);
    }

    #[test]
    fn only_a_teams_network_under_this_prefix_is_read_as_one() {
        let tag = team_tag("t");
        for not_one in [
            format!("other_team-{tag}-g1-{ONE}"),
            "polls_main".to_string(),
            format!("polls_team-{tag}"),
            format!("polls_team-{tag}-g"),
            format!("polls_team-{tag}-g-{ONE}"),
            format!("polls_team-{tag}-g01-{ONE}"),
            format!("polls_team-{tag}-g+1-{ONE}"),
            format!("polls_team-{tag}-g1-"),
            format!("polls_team-{tag}-g1-x"),
            format!("polls_team-{tag}-g1-{}", &ONE[1..]),
            format!("polls_team-{tag}-g1-{}", TWO.to_uppercase()),
            format!("polls_team-{tag}-g1-{ONE}-{ONE}"),
            format!("polls_team-{}-g1-{ONE}", &tag[..15]),
            format!("polls_team-{}-g1-{ONE}", "ABCDEF0123456789"),
        ] {
            assert_eq!(team_of_app_id("polls_", &not_one), None, "{not_one}");
        }
        assert_eq!(team_of_app_id("", &format!("team-{tag}-g1-{ONE}")), None, "no prefix owns nothing");
        assert_eq!(team_of_app_id("polls_", &format!("polls_team-{tag}-g0-{ONE}")), Some((tag.clone(), 0, ONE.to_string())));
        // One from before spaces had names is still found, so an app can switch it off.
        assert_eq!(team_of_app_id("polls_", &format!("polls_team-{tag}-g2")), Some((tag, 2, String::new())));
    }

    /// What every copy of an app gives a team's network has to stay the same
    /// bytes, or the members are in two networks.
    #[test]
    fn what_a_network_is_told_keeps_its_form() {
        let mark = team_mark("uhCkkTeamOne");
        assert_eq!(mark, "cd85b055c80316708a693fa3c959e1e9f7f59ceb03731f505b460f4ef6fc654d");
        let told = serde_json::to_string(&TeamProperties { team: mark.clone(), space: ONE.into(), generation: 3 }).unwrap();
        assert_eq!(told, format!("{{\"team\":\"{mark}\",\"space\":\"{ONE}\",\"generation\":3}}"));
    }
}
