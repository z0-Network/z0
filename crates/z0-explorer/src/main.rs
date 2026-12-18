//! z0-explorer: serve the block explorer page and its read-only JSON API.

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use clap::Parser;
use z0_explorer::{serve, Explorer, NodeFactory};
use z0_wallet::{HttpNode, NodeRpc};
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(name = "z0-explorer", version, about = "z0 block explorer: public chain data only")]
struct Cli {
    /// Listen address.
    #[arg(long, default_value = "127.0.0.1:9950")]
    listen: String,
    /// z0d RPC URL.
    #[arg(long, default_value = "http://127.0.0.1:9930")]
    node: String,
    /// z0d RPC token file (kept in this process, never sent to browsers).
    #[arg(long, default_value = "z0-data/rpc-token")]
    token_file: PathBuf,
    /// History store for charts and 24 hour figures (a JSON lines file of public block data).
    /// Without it the history lives in memory and restarts with the process.
    #[arg(long)]
    history_file: Option<PathBuf>,
    /// The pools listed on the pool share pages and their payouts (docs/explorer.md).
    #[arg(long)]
    pool_share: Option<PathBuf>,
    /// Status file of scripts/pool-share.sh --status-out, instead of `status_file` in the config.
    #[arg(long)]
    pool_status: Option<PathBuf>,
    /// Treasury balances file of scripts/treasury-balances.py --json, read again on every
    /// request. Balances older than two hours are not shown.
    #[arg(long)]
    treasury_balances: Option<PathBuf>,
    /// Operator settings (explorer.toml, docs/explorer.md): site name, links, social preview,
    /// parent chain explorers and labels. A missing file keeps the defaults.
    #[arg(long, default_value = "explorer.toml")]
    config: PathBuf,
    /// Pool names for the block lists: {"pools": [{"name": "...", "address": "z01..."}]}, the
    /// payout address short or long. A block paying another address shows as Solo.
    #[arg(long)]
    pool_names: Option<PathBuf>,
}

/// A page waits at most this long for one answer of the node.
const NODE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);

fn main() -> ExitCode {
    let cli = Cli::parse();
    let token = match std::fs::read_to_string(&cli.token_file) {
        Ok(t) => Zeroizing::new(t.trim().to_string()),
        Err(e) => {
            eprintln!("z0-explorer: cannot read {}: {e}", cli.token_file.display());
            return ExitCode::FAILURE;
        }
    };
    match z0_explorer::config::Settings::load(&cli.config) {
        Ok(s) => z0_explorer::config::install(s),
        Err(e) => {
            eprintln!("z0-explorer: {e}");
            return ExitCode::FAILURE;
        }
    }
    let url = cli.node.clone();
    let factory: NodeFactory = Arc::new(move || Box::new(HttpNode::new(&url, &token).with_call_timeout(NODE_TIMEOUT)) as Box<dyn NodeRpc>);
    eprintln!("z0-explorer: http://{} (node {})", cli.listen, cli.node);
    let history = match &cli.history_file {
        Some(path) => match z0_explorer::history::History::open(path) {
            Ok(h) => h,
            Err(e) => {
                eprintln!("z0-explorer: cannot open {}: {e}", path.display());
                return ExitCode::FAILURE;
            }
        },
        None => z0_explorer::history::History::memory(),
    };
    let mut explorer = Explorer::with_history(factory, history);
    if let Some(path) = &cli.pool_names {
        match std::fs::read_to_string(path).map_err(|e| e.to_string()).and_then(|t| z0_explorer::parse_pool_names(&t)) {
            Ok(names) => explorer = explorer.with_pool_names(names),
            Err(e) => {
                eprintln!("z0-explorer: {}: {e}", path.display());
                return ExitCode::FAILURE;
            }
        }
    }
    if let Some(path) = cli.treasury_balances {
        explorer = explorer.with_treasury_balances(path);
    }
    if let Some(path) = &cli.pool_share {
        match std::fs::read_to_string(path).map_err(|e| e.to_string()).and_then(|t| z0_explorer::pools::Config::parse(&t)) {
            Ok(mut c) => {
                if let Some(s) = &cli.pool_status {
                    c.status_file = Some(s.clone());
                } else if let Some(s) = c.status_file.take() {
                    c.status_file = Some(path.parent().unwrap_or(std::path::Path::new(".")).join(s));
                }
                explorer = explorer.with_pool_share(c)
            }
            Err(e) => {
                eprintln!("z0-explorer: {}: {e}", path.display());
                return ExitCode::FAILURE;
            }
        }
    }
    match serve(Arc::new(explorer), &cli.listen) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("z0-explorer: {e}");
            ExitCode::FAILURE
        }
    }
}
