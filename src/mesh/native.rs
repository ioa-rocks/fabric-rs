//! Supervise the device's enabled circles under one device lock.
//! Losing a secondary membership stops only its own services.
use super::{Options, drive};
use crate::{overlay::Link, state::State};
use anyhow::{Result, ensure};
use futures::{StreamExt, stream::FuturesUnordered};
use std::collections::HashSet;
use std::path::Path;

pub async fn up(root: &Path, options: Options) -> Result<()> {
    let input = root.join("node");
    ensure!(!input.join("retired").try_exists()?, "circle is retired");
    let _device = crate::state::lock_device(&input)?;
    let store = root.join("store");
    let mut secondary = FuturesUnordered::new();
    let mut suffixes = HashSet::new();
    let mut home_link = None;
    let mut home_subnet = None;
    let mut circles = crate::circle::selection::held(root)?;
    circles[1..].sort_by_key(|c| c.tun_slot.unwrap_or(0));
    for held in circles {
        if held.retired {
            continue;
        }
        let (state, _) = State::open(&held.root.join("node"))?;
        let label = (held.label != "home").then_some(held.label.as_str());
        let mut link = Link::configured(&state, label)?;
        if let Some(candidate) = &link
            && state.dns != "off"
            && !options.no_dns
            && !suffixes.insert(candidate.suffix.clone())
        {
            eprintln!(
                "Circle {}: duplicate DNS suffix .{}, skipping overlay",
                held.label, candidate.suffix
            );
            link = None;
        }
        if label.is_none() {
            home_subnet = state.subnet();
            home_link = link;
            continue;
        }
        if let Some(link) = &mut link {
            link.secondary(held.did, &store, home_subnet);
        }
        // One swarm per circle. Never copy home bootstrap pins, relay
        // settings or operator privileges across the circle boundary.
        let local = Options {
            no_tun: options.no_tun,
            no_dns: options.no_dns,
            no_vault: options.no_vault,
            ..Default::default()
        };
        secondary.push(async move {
            let result = drive(
                &held.root.join("node"),
                &held.root.join("store"),
                local,
                true,
                link,
            )
            .await;
            (held.label, result)
        });
    }
    let home = drive(&input, &store, options, true, home_link);
    tokio::pin!(home);
    loop {
        tokio::select! {
            biased;
            result = &mut home => return result,
            Some((label, result)) = secondary.next(), if !secondary.is_empty() => {
                if let Err(e) = result {
                    eprintln!("Circle {label} stopped: {e:#}");
                }
            }
        }
    }
}
