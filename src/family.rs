//! Process ancestry is tracked only while a rule opts in to inheritance.
use crate::{
    config::{Config, Identity, Rule, leaf},
    mark,
    win::{self, Process},
};
use anyhow::Result;
use std::{collections::HashMap, sync::Arc};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
struct Instance {
    pid: u32,
    born: u64,
}
impl From<&Process> for Instance {
    fn from(p: &Process) -> Self {
        Self {
            pid: p.pid,
            born: p.created,
        }
    }
}

impl Instance {
    fn accepts(self, parent: &Process) -> bool {
        parent.exit_time().is_some_and(|end| {
            mark::parent_valid(parent.pid, self.pid, parent.created, self.born, end)
        })
    }
}

pub struct Match<'a> {
    pub rule: &'a Rule,
    pub origin: u32,
}

// The first eligible rule wins, including an explicit DSCP 0. A non-recursive
// rule on an intermediate process affects only that process.
enum Step<'a> {
    Stop,
    Use(&'a Rule),
    Next,
}
fn step<'a>(config: &'a Config, id: &Identity, ancestor: bool) -> Result<Step<'a>> {
    let direct = config.select(id)?;
    let blocked = leaf(&id.path).eq_ignore_ascii_case("svchost.exe") || id.services.len() > 1;
    Ok(
        match mark::inheritance(
            direct.is_some(),
            direct.is_some_and(|r| r.include_children),
            ancestor,
            blocked,
        ) {
            1 => Step::Use(direct.expect("direct rule")),
            2 => Step::Next,
            _ => Step::Stop,
        },
    )
}

#[derive(Default)]
pub struct Family {
    pub live: HashMap<u32, Arc<Process>>,
    parents: HashMap<Instance, Instance>,
    retired: HashMap<Instance, Identity>,
}
impl Family {
    fn identity(&self, key: Instance) -> Option<&Identity> {
        self.live
            .get(&key.pid)
            .filter(|p| p.created == key.born)
            .map(|p| &p.id)
            .or_else(|| self.retired.get(&key))
    }

    // Keep only ancestors still referenced by a living descendant. Never
    // retain a dead process handle or use its PID alone as evidence.
    pub fn link(&mut self, rows: &[(u32, u32, String)], old: &Family) {
        for &(pid, ppid, _) in rows {
            let Some(child) = self.live.get(&pid) else {
                continue;
            };
            let key = Instance::from(child.as_ref());
            let candidate = self.live.get(&ppid).or_else(|| old.live.get(&ppid));
            let parent = candidate
                .filter(|p| key.accepts(p))
                .map(|p| Instance::from(p.as_ref()))
                .or_else(|| old.parents.get(&key).copied().filter(|p| p.pid == ppid));
            let Some(mut parent) = parent else { continue };
            self.parents.insert(key, parent);
            // An intermediate launcher can exit while its worker stays alive.
            while self.identity(parent).is_none() {
                let Some(id) = old.identity(parent) else {
                    break;
                };
                self.retired.insert(parent, id.clone());
                let Some(&next) = old.parents.get(&parent) else {
                    break;
                };
                self.parents.insert(parent, next);
                parent = next;
            }
        }
    }

    fn walk<'a>(
        &self,
        config: &'a Config,
        mut key: Instance,
        mut ancestor: bool,
    ) -> Result<Option<Match<'a>>> {
        // Each edge strictly decreases the creation time. No recursion or depth cap.
        while let Some(id) = self.identity(key) {
            match step(config, id, ancestor)? {
                Step::Use(rule) => {
                    return Ok(Some(Match {
                        rule,
                        origin: key.pid,
                    }));
                }
                Step::Stop => break,
                Step::Next => (),
            }
            let Some(&parent) = self.parents.get(&key) else {
                break;
            };
            key = parent;
            ancestor = true;
        }
        Ok(None)
    }

    pub fn select<'a>(&self, config: &'a Config, process: &Process) -> Result<Option<Match<'a>>> {
        self.walk(config, process.into(), false)
    }

    // A packet can arrive between service scans. Inspect just its ancestry
    // until it joins the previous snapshot, applying the same precedence.
    pub fn first_packet(
        &self,
        config: &Config,
        process: &Process,
        mut services: HashMap<u32, Vec<String>>,
        apps: bool,
    ) -> Option<u8> {
        match step(config, &process.id, false).ok()? {
            Step::Use(r) => return Some(r.dscp),
            Step::Stop => return None,
            Step::Next => (),
        }
        let rows = win::processes().ok()?;
        let mut key = Instance::from(process);
        loop {
            let &(_, ppid, _) = rows.iter().find(|(pid, _, _)| *pid == key.pid)?;
            if let Some(parent) = self.live.get(&ppid).filter(|p| key.accepts(p)) {
                return Some(
                    self.walk(config, parent.as_ref().into(), true)
                        .ok()??
                        .rule
                        .dscp,
                );
            }
            if ppid <= 4 || ppid == key.pid {
                return None;
            }
            let parent =
                Process::inspect(ppid, services.remove(&ppid).unwrap_or_default(), apps).ok()?;
            if !key.accepts(&parent) {
                return None;
            }
            match step(config, &parent.id, true).ok()? {
                Step::Use(r) => return Some(r.dscp),
                Step::Stop => return None,
                Step::Next => key = (&parent).into(),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Kind;
    use std::process::{Command, Stdio};

    fn instance(pid: u32) -> Instance {
        Instance {
            pid,
            born: u64::from(pid),
        }
    }

    #[test]
    fn every_child_and_grandchild_precedence_combination() {
        // 0 = no rule, 1 = direct only, 2 = direct and recursive.
        let mut tree = Family::default();
        for pid in 10..=13 {
            tree.retired.insert(
                instance(pid),
                Identity {
                    path: format!("app{pid}.exe"),
                    ..Default::default()
                },
            );
            if pid > 10 {
                tree.parents.insert(instance(pid), instance(pid - 1));
            }
        }
        for mut mask in 0..81 {
            let mut cfg = Config::empty();
            let mut inherited = None;
            for pid in 10..=13 {
                let mode = mask % 3;
                mask /= 3;
                let own = if mode == 0 {
                    None
                } else {
                    let value = (13 - pid) as u8;
                    cfg.set(
                        Kind::Exe,
                        format!("app{pid}.exe"),
                        value,
                        None,
                        Some(mode == 2),
                    )
                    .unwrap();
                    Some((pid, value))
                };
                let actual = tree
                    .walk(&cfg, instance(pid), false)
                    .unwrap()
                    .map(|hit| (hit.origin, hit.rule.dscp));
                assert_eq!(actual, own.or(inherited));
                if mode == 2 {
                    inherited = own;
                }
            }
        }
    }

    #[test]
    fn packaged_launcher_only_passes_its_winning_rule_to_descendants() -> Result<()> {
        let mut tree = Family::default();
        tree.retired.insert(
            instance(10),
            Identity {
                path: "DemoRoot.exe".into(),
                appid: Some("Example_123!Play".into()),
                package: Some("Example_123".into()),
                ..Default::default()
            },
        );
        tree.retired.insert(
            instance(11),
            Identity {
                path: "DemoPlayer.exe".into(),
                ..Default::default()
            },
        );
        let mut cfg = Config::empty();
        cfg.set(Kind::Package, "Example_123".into(), 2, None, Some(true))?;
        assert!(tree.walk(&cfg, instance(11), false)?.is_none());
        tree.parents.insert(instance(11), instance(10));
        assert_eq!(tree.walk(&cfg, instance(11), false)?.unwrap().rule.dscp, 2);
        cfg.set(Kind::Appid, "Example_123!Play".into(), 4, None, None)?;
        assert!(tree.walk(&cfg, instance(11), false)?.is_none());
        cfg.set(Kind::Appid, "Example_123!Play".into(), 4, None, Some(true))?;
        assert_eq!(tree.walk(&cfg, instance(11), false)?.unwrap().rule.dscp, 4);
        cfg.set(Kind::Exe, "demoplayer.exe".into(), 0, None, None)?;
        assert_eq!(tree.walk(&cfg, instance(11), false)?.unwrap().rule.dscp, 0);
        Ok(())
    }

    #[test]
    fn package_and_service_rules_respect_shared_host_guard() {
        let mut tree = Family::default();
        let mut c = Config::empty();
        for pid in 10..=12 {
            let mut id = Identity {
                path: format!("app{pid}.exe"),
                ..Default::default()
            };
            if pid == 10 {
                id.package = Some("Example_123".into());
            }
            if pid == 11 {
                id.path = "svchost.exe".into();
                id.services.push("ExampleSvc".into());
            }
            tree.retired.insert(instance(pid), id);
            if pid > 10 {
                tree.parents.insert(instance(pid), instance(pid - 1));
            }
        }
        c.set(Kind::Package, "Example_123".into(), 2, None, Some(true))
            .unwrap();
        assert!(tree.walk(&c, instance(12), false).unwrap().is_none());
        c.set(Kind::Service, "ExampleSvc".into(), 4, None, Some(true))
            .unwrap();
        assert_eq!(
            tree.walk(&c, instance(12), false)
                .unwrap()
                .unwrap()
                .rule
                .dscp,
            4
        );
        tree.retired
            .get_mut(&instance(11))
            .unwrap()
            .services
            .push("Other".into());
        assert!(tree.walk(&c, instance(12), false).is_err());
        c.set(Kind::Exe, "app12.exe".into(), 0, None, None).unwrap();
        assert_eq!(
            tree.walk(&c, instance(12), false)
                .unwrap()
                .unwrap()
                .rule
                .dscp,
            0
        );
    }

    #[test]
    fn rejects_reused_parent_pid() {
        assert!(mark::parent_valid(88, 99, 10, 20, 0));
        assert!(mark::parent_valid(88, 99, 10, 20, 21));
        assert!(!mark::parent_valid(88, 99, 10, 20, 19));
        assert!(!mark::parent_valid(88, 99, 21, 20, 0));
        assert!(!mark::parent_valid(88, 99, 20, 20, 0));
        assert!(!mark::parent_valid(88, 88, 10, 20, 0));
    }

    #[test]
    fn real_child_matches_before_scan_and_keeps_observed_lineage() -> Result<()> {
        let mut cmd = Command::new("cmd.exe");
        cmd.args(["/d", "/q"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null());
        let mut child = cmd.spawn()?;
        let mut old = Family::default();
        let mut cfg = Config::empty();
        let pid = std::process::id();
        let parent = Process::inspect(pid, Vec::new(), false)?;
        cfg.set(Kind::Exe, parent.id.path.clone(), 2, None, Some(true))?;
        old.live.insert(pid, Arc::new(parent));
        let p = Arc::new(Process::inspect(child.id(), Vec::new(), false)?);
        assert_eq!(old.first_packet(&cfg, &p, HashMap::new(), false), Some(2));
        let rows = win::processes()?;
        let mut next = Family::default();
        next.live.insert(p.pid, p.clone());
        next.link(&rows, &old);
        assert_eq!(next.select(&cfg, &p)?.unwrap().origin, pid);
        cfg.set(Kind::Exe, p.id.path.clone(), 0, None, None)?;
        assert_eq!(old.first_packet(&cfg, &p, HashMap::new(), false), Some(0));
        assert_eq!(next.select(&cfg, &p)?.unwrap().rule.dscp, 0);
        cfg.remove(Kind::Exe, &p.id.path)?;
        drop(child.stdin.take());
        child.wait()?;
        assert!(p.exit_time().is_some_and(|end| end >= p.created));
        assert!(!p.live());
        Ok(())
    }

    #[test]
    fn exited_parent_is_retained_only_while_referenced() -> Result<()> {
        // Inject the relationship but read both lifetimes from Windows.
        let mut cmd = Command::new("cmd.exe");
        cmd.args(["/d", "/q"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null());
        let mut parent = cmd.spawn()?;
        let pid = parent.id();
        let mut old = Family::default();
        old.live.insert(
            pid,
            Arc::new(Process::inspect(pid, vec!["ExampleSvc".into()], false)?),
        );
        std::thread::sleep(std::time::Duration::from_millis(25));
        let mut worker = cmd.spawn()?;
        let p = Arc::new(Process::inspect(worker.id(), Vec::new(), false)?);
        let rows = [(p.pid, pid, p.id.path.clone())];
        parent.wait()?;
        let mut cfg = Config::empty();
        cfg.set(Kind::Service, "ExampleSvc".into(), 2, None, Some(true))?;
        for expected in [2, 4] {
            let mut next = Family::default();
            next.live.insert(p.pid, p.clone());
            next.link(&rows, &old);
            drop(old);
            assert_eq!(next.select(&cfg, &p)?.unwrap().rule.dscp, expected);
            cfg.set(Kind::Service, "ExampleSvc".into(), 4, None, None)?;
            old = next;
        }
        cfg.remove(Kind::Service, "ExampleSvc")?;
        assert!(old.select(&cfg, &p)?.is_none());
        worker.wait()?;
        let mut next = Family::default();
        next.link(&[], &old);
        assert!(next.retired.is_empty() && next.parents.is_empty());
        Ok(())
    }
}
