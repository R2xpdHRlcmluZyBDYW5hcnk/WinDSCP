mod config;
mod divert;
mod elevate;
mod engine;
mod mark;
mod owners;
mod packet;
mod store;
mod win;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use config::{Config, Kind};
use std::{fs, path::PathBuf};
use store::{CONFIG, STATUS};

#[derive(Parser)]
#[command(
    version,
    about = "Set outbound Windows DSCP by executable, service or Store identity"
)]
struct Args {
    #[arg(long, hide = true)]
    elevated: bool,
    #[command(subcommand)]
    command: Cmd,
}
#[derive(Subcommand)]
enum Cmd {
    /// Display the machine-wide configuration path
    Path,
    /// Validate a TOML file without applying it
    Check { file: Option<PathBuf> },
    /// List configured rules
    List,
    /// Show the latest service snapshot and per-PID errors
    Status,
    /// Show path, service names, AUMID and package family for a running process
    Inspect { pid: u32 },
    /// Add or change one rule, e.g. set exe example.exe 2
    Set {
        kind: Kind,
        target: String,
        dscp: u8,
        #[arg(long)]
        name: Option<String>,
    },
    /// Remove one rule by exact kind and target
    Remove { kind: Kind, target: String },
    /// Replace all windscp rules with a validated TOML file
    Apply { file: PathBuf },
    /// Replace all windscp rules with sample.toml next to the executable
    ImportSample,
    #[command(hide = true)]
    RunService,
}

fn sample_config() -> Result<Config> {
    let path = std::env::current_exe()?.with_file_name("sample.toml");
    Config::parse(&store::read(&path)?)
}

fn main() -> Result<()> {
    let args = Args::parse();
    let mut command = args.command;
    if matches!(
        command,
        Cmd::Apply { .. } | Cmd::Set { .. } | Cmd::Remove { .. } | Cmd::ImportSample
    ) && !elevate::admin()
    {
        anyhow::ensure!(
            !args.elevated,
            "elevation did not return an administrator token"
        );
        // Validate before requesting consent. The elevated writer validates again under its lock.
        let dir = store::installed()?;
        match &command {
            Cmd::Apply { file } => {
                Config::parse(&store::read(file)?)?;
            }
            Cmd::ImportSample => {
                sample_config()?;
            }
            Cmd::Set {
                kind,
                target,
                dscp,
                name,
            } => Config::parse(&store::read(&dir.join(CONFIG))?)?.set(
                *kind,
                target.clone(),
                *dscp,
                name.clone(),
            )?,
            Cmd::Remove { kind, target } => {
                Config::parse(&store::read(&dir.join(CONFIG))?)?.remove(*kind, target)?
            }
            _ => (),
        }
        elevate::run()?;
        println!("Updated {}", dir.join(CONFIG).display());
        command = Cmd::Status;
    }
    match command {
        Cmd::RunService => engine::dispatch()?,
        Cmd::Path => println!("{}", store::root()?.join(CONFIG).display()),
        Cmd::Check { file } => {
            let path = match file {
                Some(f) => f,
                None => store::installed()?.join(CONFIG),
            };
            let c = Config::parse(&store::read(&path)?)?;
            println!("OK: {} rules", c.rules.len());
        }
        Cmd::List => {
            let c = Config::parse(&store::read(&store::installed()?.join(CONFIG))?)?;
            println!("DSCP\tKind\tTarget\tName");
            for r in c.rules {
                println!("{}\t{:?}\t{}\t{}", r.dscp, r.kind, r.target, r.name);
            }
        }
        Cmd::Status => {
            let dir = store::installed()?;
            let state = engine::state();
            println!("SCM: {state}");
            let f = dir.join(STATUS);
            let age = fs::metadata(&f)?
                .modified()?
                .elapsed()
                .unwrap_or_default()
                .as_secs();
            if age > 15 || state != "Running" {
                eprintln!("Last snapshot may be stale ({age}s old).");
            }
            print!("{}", store::read(&f)?);
        }
        Cmd::Inspect { pid } => {
            let mut services = win::services()?;
            let p = win::Process::inspect(pid, services.remove(&pid).unwrap_or_default(), true)
                .context("cannot inspect PID")?;
            println!(
                "PID: {pid}\nPath: {}\nService: {}\nAppID: {}\nPackage: {}",
                p.id.path,
                p.id.services.join(", "),
                p.id.appid.as_deref().unwrap_or("-"),
                p.id.package.as_deref().unwrap_or("-")
            );
        }
        Cmd::Set {
            kind,
            target,
            dscp,
            name,
        } => store::update(None, |c| c.set(kind, target, dscp, name))?,
        Cmd::Remove { kind, target } => store::update(None, |c| c.remove(kind, &target))?,
        Cmd::Apply { file } => {
            store::update(Some(Config::parse(&store::read(&file)?)?), |_| Ok(()))?
        }
        Cmd::ImportSample => store::update(Some(sample_config()?), |_| Ok(()))?,
    }
    Ok(())
}
