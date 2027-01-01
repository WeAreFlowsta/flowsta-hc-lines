# flowsta-hc-lines

Run Holochain inside a desktop app: start a conductor and key store, keep them running, stop them cleanly, and, when Holochain moves on, run two lines side by side and move a person's data from the old line to the new one.

How-tos: [docs.flowsta.com/sdk/hc-lines](https://docs.flowsta.com/sdk/hc-lines).

A Holochain *line* is a series of releases that share a network and data format: 0.6.x is one line, 0.7.x the next. Moving between lines is a breaking change. Your app's conductor and key store change version, your DNAs get new hashes and therefore new networks, and a person's own data sits in a cell the new conductor cannot open. This library holds the pieces an app needs to get through that without putting anyone's data at risk:

- run the old line's conductor and key store beside the new one, on one machine, under one app;
- copy the person's own records from the old line to the new one, idempotently, resuming after a crash;
- keep writing to both lines while another of the person's devices is still on the older app;
- retire the old line from local facts once nothing needs it;
- keep a verified copy of each line's conductor (a *kit*) in the app's data folder, so the next move runs from disk.

## Status

**Before 1.0.** This machinery moved [Flowsta Vault](https://flowsta.com/vault)'s users from Holochain 0.6.1 to 0.7.1 in Vault 1.7.0. Since Vault 1.8.0 the Vault runs both its lines on this library, and [ProofPoll](https://github.com/WeAreFlowsta/ProofPoll) runs its conductors on it since 0.6.0. The public interface still changes; expect breaking changes until 1.0, so depend on it from git and pin a commit.

## Install

```toml
[dependencies]
flowsta-hc-lines = { git = "https://github.com/WeAreFlowsta/flowsta-hc-lines", rev = "<commit>", default-features = false, features = ["line-07"] }
```

A new app needs `line-07` only. Both lines are on by default, for apps that already have people on 0.6.

## Lines are features

Each line is a Cargo feature that pins the exact client crate versions its conductor needs:

| Feature | Conductor | `holochain_client` | `holochain_types` | `lair_keystore_api` | `mr_bundle` |
|---|---|---|---|---|---|
| `line-06` | 0.6.1 | =0.8.1 | =0.6.1 | =0.6.3 | =0.6.1 |
| `line-07` | 0.7.1 | =0.9.1 | =0.7.1 | =0.7.1 | =0.7.1 |

Use those crates through the library's re-exports (`flowsta_hc_lines::v06::holochain_client`, `flowsta_hc_lines::v07::lair_keystore_api`, ...) rather than declaring them in your own `Cargo.toml`: two declarations of one crate at different versions cannot resolve. An app compiles at most two lines, the current one and the one before it.

## One network per team

An app that works in Flowsta teams runs one network for each team: the same bundle, installed once per team under the team's own network seed, so only the team's members can join it. Flowsta Vault gives a member's app the seed (a team's space, from `flowsta-vault-client`'s `teams::space` or `getFlowstaTeamSpace` in `@flowsta/holochain`); the `team` module installs and finds the networks:

```rust
use flowsta_hc_lines::team::{team_tag, TeamInstall};

let app_id = admin.install_team(&TeamInstall {
    own_prefix: "polls_",
    team: &space.team,
    generation: space.generation,
    space: &space.space,
    network_seed: &space.network_seed,
    role: "polls",
    bundle: &happ_path,
    agent_key: &agent_key,
}).await?;

// Every team network this app has installed, each space by itself.
let mine = admin.team_networks("polls_").await?;
let this_team: Vec<_> = mine.iter().filter(|n| n.tag == team_tag(&space.team)).collect();
```

A team's space moves when the team moves home, as it does after someone is removed: the generation goes up and the seed is new. Each space is its own installed app, so the earlier one stays readable while your app carries what the team keeps into the new one; your app then switches the earlier one off (`disable`) or removes it (`uninstall`).

The network is told which space it runs in, as properties of the role you name: `{ team, space, generation }` (`team::TeamProperties`; `team` is a mark made from the team's id, the same in every space the team has had). Your integrity zome reads them with `dna_info()?.modifiers.properties`, and can then have everything that is made name where it was made, and refuse what was made for another team. The properties are part of the network, as its seed is.

## Toolchain

The 0.7 client crates need Rust 1.93 or later; this repository pins 1.99.1 in `rust-toolchain.toml`.

## License

MIT. See [LICENSE](LICENSE).
