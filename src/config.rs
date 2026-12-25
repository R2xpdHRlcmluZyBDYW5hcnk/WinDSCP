use anyhow::{Result, bail, ensure};
use clap::ValueEnum;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::Path;

#[cfg(test)]
pub fn fixture(name: &str) -> String {
    std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(name)).unwrap()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Deserialize, Serialize, ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Exe,
    Service,
    Appid,
    Package,
}
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    pub kind: Kind,
    pub target: String,
    pub dscp: u8,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub include_children: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub version: u8,
    pub rules: Vec<Rule>,
}
#[derive(Default, Clone)]
pub struct Identity {
    pub path: String,
    pub services: Vec<String>,
    pub appid: Option<String>,
    pub package: Option<String>,
}

pub fn key(s: &str) -> String {
    s.replace('/', "\\").to_lowercase()
}
pub fn leaf(s: &str) -> &str {
    s.rsplit(['\\', '/']).next().unwrap_or_default()
}

impl Rule {
    pub fn same(&self, kind: Kind, target: &str) -> bool {
        if self.kind != kind {
            return false;
        }
        // Avoid allocating normalized strings on each visit to a common ancestor.
        if self.target.is_ascii()
            && target.is_ascii()
            && !self.target.contains('/')
            && !target.contains('/')
        {
            return self.target.eq_ignore_ascii_case(target);
        }
        key(&self.target) == key(target)
    }
    fn validate(&self) -> Result<()> {
        let t = self.target.as_str();
        ensure!(self.dscp <= 63, "DSCP must be 0..63");
        ensure!(
            !self.name.contains(char::is_control) && self.name.len() <= 256,
            "invalid name"
        );
        ensure!(
            !t.is_empty()
                && t.trim() == t
                && !t.contains(char::is_control)
                && !t.contains(['*', '?', '"', '|', '<', '>']),
            "invalid target {t:?}"
        );
        match self.kind {
            Kind::Exe => {
                let filename = leaf(t);
                ensure!(
                    filename.len() > 4 && filename.to_ascii_lowercase().ends_with(".exe"),
                    "expected .exe: {t}"
                );
                ensure!(
                    !filename.eq_ignore_ascii_case("svchost.exe"),
                    "use a service name instead of svchost.exe"
                );
                if t.contains(['\\', '/', ':']) {
                    let p = Path::new(t);
                    ensure!(
                        p.is_absolute()
                            && !t.split(['\\', '/']).any(|s| matches!(s, "." | ".."))
                            && !t.starts_with(r"\\.\")
                            && !t[2..].contains(':'),
                        "expected absolute Windows path: {t}"
                    );
                }
            }
            Kind::Service => ensure!(
                !t.contains(['\\', '/']) && t.len() <= 256,
                "use a service short name"
            ),
            Kind::Appid => ensure!(
                t.split_once('!')
                    .is_some_and(|(a, b)| !a.is_empty() && !b.is_empty() && !b.contains('!'))
                    && !t.contains(['\\', '/', ' ']),
                "expected AUMID: PackageFamilyName!ApplicationId"
            ),
            Kind::Package => ensure!(
                t.contains('_') && !t.contains(['\\', '/', '!', ' ']),
                "expected PackageFamilyName"
            ),
        }
        Ok(())
    }
}

impl Config {
    pub fn empty() -> Self {
        Self {
            version: 1,
            rules: Vec::new(),
        }
    }
    pub fn parse(s: &str) -> Result<Self> {
        let cfg: Self = toml::from_str(s.trim_start_matches('\u{feff}'))?;
        cfg.validate()?;
        Ok(cfg)
    }
    pub fn validate(&self) -> Result<()> {
        ensure!(self.version == 1, "unsupported config version");
        let mut keys = HashSet::new();
        for r in &self.rules {
            r.validate()?;
            ensure!(
                keys.insert((r.kind, key(&r.target))),
                "duplicate rule: {}",
                r.target
            );
        }
        Ok(())
    }
    pub fn set(
        &mut self,
        kind: Kind,
        target: String,
        dscp: u8,
        name: Option<String>,
        include_children: Option<bool>,
    ) -> Result<()> {
        if let Some(r) = self.rules.iter_mut().find(|r| r.same(kind, &target)) {
            r.dscp = dscp;
            if let Some(include) = include_children {
                r.include_children = include;
            }
            if let Some(n) = name {
                r.name = n;
            }
        } else {
            self.rules.push(Rule {
                kind,
                target,
                dscp,
                name: name.unwrap_or_default(),
                include_children: include_children.unwrap_or(false),
            });
        }
        self.validate()
    }
    pub fn remove(&mut self, kind: Kind, target: &str) -> Result<()> {
        let n = self.rules.len();
        self.rules.retain(|r| !r.same(kind, target));
        ensure!(n != self.rules.len(), "rule does not exist");
        Ok(())
    }
    // More specific identities win independently of the order in the file.
    pub fn select(&self, id: &Identity) -> Result<Option<&Rule>> {
        let match_kind = |kind, value: &str| self.rules.iter().find(|r| r.same(kind, value));
        let file = leaf(&id.path);
        let service = id
            .services
            .iter()
            .find_map(|s| match_kind(Kind::Service, s));
        let app = id.appid.as_deref().and_then(|s| match_kind(Kind::Appid, s));
        let package = id
            .package
            .as_deref()
            .and_then(|s| match_kind(Kind::Package, s));
        let path = match_kind(Kind::Exe, &id.path);
        let name = match_kind(Kind::Exe, file);
        let winner = crate::mark::select(
            service.is_some(),
            id.services.len(),
            file.eq_ignore_ascii_case("svchost.exe"),
            app.is_some(),
            package.is_some(),
            path.is_some(),
            name.is_some(),
        );
        if let Some(rule) = service
            && winner != 0
        {
            bail!("shared service host, skipped {}", rule.target);
        }
        Ok([service, app, package, path, name, None][winner])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn source_roundtrip() {
        let c = Config::parse(&fixture("sample.toml")).unwrap();
        let defaults = Config::parse(&fixture("default.toml")).unwrap();
        assert_eq!(c, defaults);
        assert_eq!(c, Config::parse(&toml::to_string(&c).unwrap()).unwrap());
    }
    #[test]
    fn update_defaults_require_a_single_selected_service() {
        for file in ["default.toml", "sample.toml"] {
            let c = Config::parse(&fixture(file)).unwrap();
            assert_eq!(c.rules.len(), 4);
            assert!(
                c.rules
                    .iter()
                    .all(|r| r.kind == Kind::Service && r.dscp == 2)
            );
            let mut names: Vec<_> = c.rules.iter().map(|r| r.target.as_str()).collect();
            names.push("Other");
            // Enumerate the 32 possible sets of services hosted by one svchost.
            for mask in 0u32..32 {
                let id = Identity {
                    path: r"C:\Windows\System32\svchost.exe".into(),
                    services: names
                        .iter()
                        .enumerate()
                        .filter(|(i, _)| mask & (1 << i) != 0)
                        .map(|(_, &s)| s.to_string())
                        .collect(),
                    ..Default::default()
                };
                let result = c.select(&id);
                if mask & 15 == 0 {
                    assert!(result.unwrap().is_none());
                } else if mask.count_ones() == 1 {
                    let rule = result.unwrap().unwrap();
                    assert_eq!(rule.kind, Kind::Service);
                    assert_eq!(rule.target, id.services[0]);
                    assert_eq!(rule.dscp, 2);
                } else {
                    assert!(result.is_err(), "shared host: {mask:05b}");
                }
            }
        }
    }
    #[test]
    fn exhaustive_precedence() {
        let id = Identity {
            path: r"C:\Games\App.exe".into(),
            services: vec!["Example".into()],
            appid: Some("Example_123!Main".into()),
            package: Some("Example_123".into()),
        };
        let candidates = [
            (Kind::Exe, "app.exe"),
            (Kind::Exe, "c:/games/app.exe"),
            (Kind::Package, "Example_123"),
            (Kind::Appid, "Example_123!Main"),
            (Kind::Service, "Example"),
        ];
        for subset in 0_u32..32 {
            let mut c = Config::empty();
            for (i, (k, t)) in candidates.iter().enumerate() {
                if subset & (1 << i) != 0 {
                    c.set(*k, t.to_string(), i as u8, None, None).unwrap();
                }
            }
            let expected = (0..5).rev().find(|i| subset & (1 << i) != 0);
            for _ in 0..2 {
                assert_eq!(c.select(&id).unwrap().map(|r| r.dscp), expected);
                c.rules.reverse();
            }
        }
    }
    #[test]
    fn validation_and_shared_host() {
        for n in 0..=255 {
            assert_eq!(
                Config::empty()
                    .set(Kind::Exe, "x.exe".into(), n, None, None)
                    .is_ok(),
                n <= 63
            );
        }
        for bad in [
            "svchost.exe",
            r"C:\Windows\System32\SvChOsT.Exe",
            "foo/x.exe",
            "C:app.exe",
            "*.exe",
            "foo",
            "",
        ] {
            assert!(
                Config::empty()
                    .set(Kind::Exe, bad.into(), 2, None, None)
                    .is_err()
            );
        }
        let mut c = Config::empty();
        c.set(Kind::Service, "TestSvc".into(), 2, None, None)
            .unwrap();
        let mut i = Identity {
            path: r"C:\Windows\System32\svchost.exe".into(),
            ..Default::default()
        };
        assert!(c.select(&i).unwrap().is_none());
        i.services.push("testsvc".into());
        assert_eq!(c.select(&i).unwrap().unwrap().dscp, 2);
        i.services.push("Other".into());
        assert!(c.select(&i).is_err());
        c.remove(Kind::Service, "TESTSVC").unwrap();
        assert!(c.rules.is_empty());
    }
    #[test]
    fn inheritance_defaults_and_updates() {
        let mut c = Config::parse(&fixture("default.toml")).unwrap();
        assert!(c.rules.iter().all(|rule| !rule.include_children));
        assert!(!toml::to_string(&c).unwrap().contains("include_children"));
        c.set(Kind::Exe, "example.exe".into(), 2, None, Some(true))
            .unwrap();
        c.set(Kind::Exe, "EXAMPLE.exe".into(), 4, None, None)
            .unwrap();
        let saved = toml::to_string_pretty(&c).unwrap();
        assert!(saved.contains("include_children = true"));
        assert_eq!(Config::parse(&saved).unwrap(), c);
        assert!(Config::parse(&saved.replace("= true", "= 1")).is_err());
        assert!(
            !Config::parse(&saved.replace("= true", "= false"))
                .unwrap()
                .rules
                .last()
                .unwrap()
                .include_children
        );
        c.set(Kind::Exe, "example.exe".into(), 4, None, Some(false))
            .unwrap();
        assert!(!c.rules.last().unwrap().include_children);
    }
    #[test]
    fn duplicate_and_updates() {
        let mut c = Config::empty();
        c.set(Kind::Exe, "UP.EXE".into(), 2, None, None).unwrap();
        c.set(Kind::Exe, "up.exe".into(), 4, None, None).unwrap();
        assert_eq!(c.rules.len(), 1);
        assert_eq!(c.rules[0].dscp, 4);
        c.rules.push(c.rules[0].clone());
        assert!(c.validate().is_err());
        assert!(Config::parse("version = 1\nrule = []").is_err());
    }
}
