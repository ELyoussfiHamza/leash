mod assets;
mod demo;

use anyhow::{anyhow, Context, Result};
use assets::serve_embedded_ui;
use clap::{Parser, Subcommand};
use demo::{run_demo, DemoOptions};
use leash_core::{export_session_html, EventStore, LeashConfig, DEFAULT_LEASH_YAML};
use leash_proxy::{build_router, wrap_stdio_command, AppState};
use std::path::PathBuf;
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;

#[derive(Parser, Debug)]
#[command(
    name = "leash",
    version,
    about = "LEASH — Local-first zero-trust transparent proxy, circuit breaker & flight recorder for AI agent swarms"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Start the LEASH transparent proxy and embedded Mission Control UI
    Start {
        /// Path to leash.yaml configuration file
        #[arg(short, long)]
        config: Option<PathBuf>,

        /// Bind address (strictly loopback by default to prevent DNS rebinding)
        #[arg(long)]
        bind: Option<String>,

        /// Override hard USD budget cap per session run
        #[arg(long)]
        budget: Option<f64>,

        /// Path to SQLite WAL flight recorder database (default: ~/.leash/leash.db)
        #[arg(long)]
        db: Option<PathBuf>,

        /// Override upstream MCP Streamable HTTP server URL
        #[arg(long)]
        mcp_upstream: Option<String>,
    },

    /// Wrap a stdio MCP server process and enforce policy/DLP/loop protection on stdin/stdout
    Wrap {
        /// Path to leash.yaml configuration file
        #[arg(short, long)]
        config: Option<PathBuf>,

        /// Session identifier for SQLite flight recorder
        #[arg(long)]
        session_id: Option<String>,

        /// Path to SQLite WAL flight recorder database
        #[arg(long)]
        db: Option<PathBuf>,

        /// Child MCP server command and arguments (use after `--`)
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<String>,
    },

    /// Export a recorded session as a zero-dependency interactive HTML Flight Recorder replay
    Replay {
        /// Session ID to export (pass "latest" to export the most recent session)
        session_id: String,

        /// Destination HTML file path
        #[arg(short, long)]
        export: PathBuf,

        /// Path to SQLite WAL flight recorder database
        #[arg(long)]
        db: Option<PathBuf>,
    },

    /// Generate a default leash.yaml policy configuration file in the current directory
    Init {
        /// Output path for the generated leash.yaml
        #[arg(short, long, default_value = "leash.yaml")]
        output: PathBuf,

        /// Overwrite existing file if present
        #[arg(short, long)]
        force: bool,
    },

    /// Launch the built-in deterministic Rogue Agent Simulator with live Mission Control UI
    Demo {
        /// Bind address for the demo proxy and UI
        #[arg(long, default_value = "127.0.0.1:4242")]
        bind: String,

        /// Hard USD budget cap for the demo simulation
        #[arg(long, default_value_t = 1.50)]
        budget: f64,

        /// Path to SQLite WAL flight recorder database
        #[arg(long)]
        db: Option<PathBuf>,

        /// Delay in milliseconds between simulated rogue agent steps
        #[arg(long, default_value_t = 800)]
        delay_ms: u64,

        /// Initial delay in milliseconds before the rogue agent begins sending traffic
        #[arg(long, default_value_t = 2000)]
        start_delay_ms: u64,

        /// Automatically resolve the `rm -rf` HITL intercept via REST API (useful for CI/smoke tests)
        #[arg(long)]
        auto_resolve: bool,

        /// Exit automatically once the demo finishes instead of keeping the UI server alive
        #[arg(long)]
        exit_after_demo: bool,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    // Log to stderr so `leash wrap` keeps stdout 100% clean for JSON-RPC 2.0 MCP traffic!
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .init();

    let cli = Cli::parse();

    match cli.command {
        Commands::Start {
            config,
            bind,
            budget,
            db,
            mcp_upstream,
        } => {
            let mut cfg = load_config(config)?;
            if let Some(b) = bind {
                cfg.server.bind_addr = b;
            }
            if let Some(max_cost) = budget {
                cfg.budget.max_cost_per_run = max_cost;
            }
            if let Some(db_path) = db {
                cfg.database_path = Some(db_path);
            }
            if let Some(mcp) = mcp_upstream {
                cfg.upstreams.mcp = mcp;
            }

            let origin_http = format!("http://{}", cfg.server.bind_addr);
            if !cfg.server.allowed_origins.contains(&origin_http) {
                cfg.server.allowed_origins.push(origin_http);
            }

            let db_path = cfg.resolved_db_path();
            let store = EventStore::open(&db_path)?;
            let state = AppState::new(cfg.clone(), store)?;
            let router = build_router(state).fallback(serve_embedded_ui);

            let listener = TcpListener::bind(&cfg.server.bind_addr)
                .await
                .with_context(|| format!("failed to bind to {}", cfg.server.bind_addr))?;

            eprintln!(
                "LEASH proxy + Mission Control UI listening on http://{}",
                cfg.server.bind_addr
            );
            eprintln!("  Anthropic proxy : http://{}/v1/anthropic", cfg.server.bind_addr);
            eprintln!("  OpenAI proxy    : http://{}/v1/openai", cfg.server.bind_addr);
            eprintln!("  Gemini proxy    : http://{}/v1/gemini", cfg.server.bind_addr);
            eprintln!("  MCP HTTP proxy  : http://{}/mcp", cfg.server.bind_addr);
            eprintln!("  Flight Recorder : {}", db_path.display());

            axum::serve(listener, router).await?;
        }

        Commands::Wrap {
            config,
            session_id,
            db,
            command,
        } => {
            let mut cfg = load_config(config)?;
            if let Some(db_path) = db {
                cfg.database_path = Some(db_path);
            }
            let db_path = cfg.resolved_db_path();
            let store = EventStore::open(&db_path)?;
            let state = AppState::new(cfg, store)?;
            let sid = session_id.unwrap_or_else(|| {
                format!("stdio-{}", &uuid::Uuid::new_v4().simple().to_string()[..8])
            });
            let program = &command[0];
            let args = &command[1..];
            let code = wrap_stdio_command(state, sid, program, args).await?;
            if code != 0 {
                std::process::exit(code);
            }
        }

        Commands::Replay {
            session_id,
            export,
            db,
        } => {
            let mut cfg = LeashConfig::default();
            if let Some(db_path) = db {
                cfg.database_path = Some(db_path);
            }
            let db_path = cfg.resolved_db_path();
            let store = EventStore::open(&db_path)?;

            let target_id = if session_id.eq_ignore_ascii_case("latest") {
                let sessions = store.list_sessions(1).await?;
                sessions
                    .first()
                    .map(|s| s.id.clone())
                    .ok_or_else(|| anyhow!("no sessions recorded in {}", db_path.display()))?
            } else {
                session_id
            };

            let session = store
                .get_session(target_id.clone())
                .await?
                .ok_or_else(|| anyhow!("session '{}' not found in {}", target_id, db_path.display()))?;
            let events = store.get_session_events(target_id.clone()).await?;
            let html = export_session_html(&session, &events);

            if let Some(parent) = export.parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent)?;
                }
            }
            std::fs::write(&export, html)
                .with_context(|| format!("failed to write replay HTML to {}", export.display()))?;

            println!(
                "Exported LEASH Flight Recorder replay for session '{}' ({} events) -> {}",
                target_id,
                events.len(),
                export.display()
            );
        }

        Commands::Init { output, force } => {
            if output.exists() && !force {
                return Err(anyhow!(
                    "{} already exists (pass --force to overwrite)",
                    output.display()
                ));
            }
            std::fs::write(&output, DEFAULT_LEASH_YAML)
                .with_context(|| format!("failed to write {}", output.display()))?;
            println!("Initialized default LEASH policy config at {}", output.display());
        }

        Commands::Demo {
            bind,
            budget,
            db,
            delay_ms,
            start_delay_ms,
            auto_resolve,
            exit_after_demo,
        } => {
            run_demo(DemoOptions {
                bind,
                budget,
                db,
                delay_ms,
                start_delay_ms,
                auto_resolve,
                exit_after_demo,
            })
            .await?;
        }
    }

    Ok(())
}

fn load_config(path: Option<PathBuf>) -> Result<LeashConfig> {
    if let Some(p) = path {
        return LeashConfig::load_from_path(&p);
    }
    let local = PathBuf::from("leash.yaml");
    if local.exists() {
        return LeashConfig::load_from_path(&local);
    }
    Ok(LeashConfig::default())
}
