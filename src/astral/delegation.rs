//! A provider can authorize one key to issue publish-only children for one
//! board incarnation. Neither link conveys ordinary subject permissions.
use crate::{
    authority::{Chain, Resource},
    mesh::ledger::Ledger,
};
use anyhow::{Result, ensure};

fn check_name(subject: &str, journal: &str) -> Result<()> {
    ensure!(
        journal.len() == 32 && journal.bytes().all(|b| b.is_ascii_hexdigit()),
        "expected the journal ID from board-read"
    );
    ensure!(
        subject.starts_with("subject:")
            && subject.len() > 8
            && !subject.starts_with("subject:queues/_reply/")
            && !subject.contains('*')
            && !subject.chars().any(char::is_control),
        "expected one exact board subject"
    );
    Ok(())
}

pub(crate) fn board_resource(owner: &str, subject: &str, journal: &str) -> Result<Resource> {
    check_name(subject, journal)?;
    Ok(Resource {
        sub: owner.into(),
        kind: "board".into(),
        name: format!("{journal}/{subject}"),
    })
}

pub(crate) struct Scope<'a> {
    pub subject: &'a str,
    pub journal: &'a str,
    pub manager: bool,
    resource: &'a str,
}

impl<'a> Scope<'a> {
    // A verified chain already enforces signatures, attenuation and time
    // intersection. This protocol accepts only these two shapes, including
    // for callers that construct their own credentials without our CLI.
    pub fn parse(chain: &'a Chain) -> Option<Self> {
        let (parent, manager) = match chain.links.as_slice() {
            [parent] => (parent, true),
            [parent, child] if child.terms.del == 0 => (parent, false),
            _ => return None,
        };
        let [resource] = parent.terms.res.as_slice() else {
            return None;
        };
        if parent.terms.del != 1 || resource.kind != "board" {
            return None;
        }
        let (journal, subject) = resource.name.split_once('/')?;
        check_name(subject, journal).ok()?;
        for link in &chain.links {
            let terms = &link.terms;
            let [r] = terms.res.as_slice() else {
                return None;
            };
            if terms.v != 2
                || terms.verbs != ["publish"]
                || terms.meta.is_some()
                || r.kind != "board"
                || r.sub != terms.sub
                || r.name != resource.name
            {
                return None;
            }
        }
        Some(Self {
            subject,
            journal,
            manager,
            resource: &resource.name,
        })
    }

    pub fn check(&self, chain: &Chain, ledger: &Ledger, did: &str, now: u64) -> Result<()> {
        ledger.authorize(chain, did, "board", self.resource, "publish", now)
    }

    pub fn permits(&self, op: &str, subject: &str) -> bool {
        self.subject == subject
            && matches!(
                (self.manager, op),
                (true, "board-withdraw") | (false, "append")
            )
    }
}
