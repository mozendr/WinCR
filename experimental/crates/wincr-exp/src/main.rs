use anyhow::Result;
use clap::{Parser, Subcommand};
use exp_cuda_cr::{
    run_cuda_hibernation_and_delta_pipeline, run_cuda_shared_weight_fork_pipeline,
};
use exp_gui_cr::run_win32_gui_resurrection_and_fork_pipeline;
use exp_postcopy::run_1gib_postcopy_lazy_migration_pipeline;
use exp_reloc_cr::run_base_shifted_substrate_relocation_pipeline;
use exp_rewind::run_time_travel_watchpoint_bisect_pipeline;
use exp_socket_handoff::{
    run_crash_surviving_zero_io_socket_escrow, run_direct_unproxied_iocp_tcb_handoff,
};
use serde_json::json;
use std::path::PathBuf;
use wincr_exp::run_combined_cuda_speculative_tcp_synthesis;

#[derive(Parser)]
#[command(name = "wincr-exp")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    CudaHibernate {
        #[arg(long)]
        work_dir: Option<PathBuf>,
    },
    CudaFork {
        #[arg(long, default_value_t = 4)]
        branches: usize,
        #[arg(long)]
        work_dir: Option<PathBuf>,
    },
    TcpHandoff {
        #[arg(long)]
        work_dir: Option<PathBuf>,
    },
    TcpEscrow {
        #[arg(long)]
        work_dir: Option<PathBuf>,
    },
    #[command(alias = "postcopy-1gib")]
    Postcopy1gib {
        #[arg(long)]
        work_dir: Option<PathBuf>,
    },
    RewindBisect {
        #[arg(long)]
        work_dir: Option<PathBuf>,
    },
    GuiFork {
        #[arg(long)]
        work_dir: Option<PathBuf>,
    },
    RelocUnwind {
        #[arg(long)]
        work_dir: Option<PathBuf>,
    },
    CombinedPipeline {
        #[arg(long)]
        work_dir: Option<PathBuf>,
    },
    RunAll {
        #[arg(long)]
        work_dir: Option<PathBuf>,
    },
}

fn with_dir<F>(opt: Option<PathBuf>, f: F) -> Result<()>
where
    F: FnOnce(&std::path::Path) -> Result<serde_json::Value>,
{
    match opt {
        Some(dir) => {
            std::fs::create_dir_all(&dir)?;
            let v = f(&dir)?;
            println!("{}", serde_json::to_string_pretty(&v)?);
            Ok(())
        }
        None => {
            let tmp = tempfile::tempdir()?;
            let v = f(tmp.path())?;
            println!("{}", serde_json::to_string_pretty(&v)?);
            Ok(())
        }
    }
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::CudaHibernate { work_dir } => with_dir(work_dir, |d| {
            Ok(serde_json::to_value(run_cuda_hibernation_and_delta_pipeline(d)?)?)
        }),
        Cmd::CudaFork { branches, work_dir } => with_dir(work_dir, |d| {
            Ok(serde_json::to_value(run_cuda_shared_weight_fork_pipeline(
                d, branches,
            )?)?)
        }),
        Cmd::TcpHandoff { work_dir } => with_dir(work_dir, |d| {
            Ok(serde_json::to_value(run_direct_unproxied_iocp_tcb_handoff(d)?)?)
        }),
        Cmd::TcpEscrow { work_dir } => with_dir(work_dir, |d| {
            Ok(serde_json::to_value(run_crash_surviving_zero_io_socket_escrow(d)?)?)
        }),
        Cmd::Postcopy1gib { work_dir } => with_dir(work_dir, |d| {
            Ok(serde_json::to_value(run_1gib_postcopy_lazy_migration_pipeline(d)?)?)
        }),
        Cmd::RewindBisect { work_dir } => with_dir(work_dir, |d| {
            Ok(serde_json::to_value(run_time_travel_watchpoint_bisect_pipeline(d)?)?)
        }),
        Cmd::GuiFork { work_dir } => with_dir(work_dir, |d| {
            Ok(serde_json::to_value(run_win32_gui_resurrection_and_fork_pipeline(
                d,
            )?)?)
        }),
        Cmd::RelocUnwind { work_dir } => with_dir(work_dir, |d| {
            Ok(serde_json::to_value(run_base_shifted_substrate_relocation_pipeline(
                d,
            )?)?)
        }),
        Cmd::CombinedPipeline { work_dir } => with_dir(work_dir, |d| {
            Ok(serde_json::to_value(run_combined_cuda_speculative_tcp_synthesis(
                d,
            )?)?)
        }),
        Cmd::RunAll { work_dir } => with_dir(work_dir, |d| {
            let cuda_hib = run_cuda_hibernation_and_delta_pipeline(&d.join("01_cuda_hib"))?;
            let cuda_fork = run_cuda_shared_weight_fork_pipeline(&d.join("02_cuda_fork"), 4)?;
            let tcp_direct = run_direct_unproxied_iocp_tcb_handoff(&d.join("03_tcp_direct"))?;
            let tcp_escrow = run_crash_surviving_zero_io_socket_escrow(&d.join("04_tcp_escrow"))?;
            let postcopy = run_1gib_postcopy_lazy_migration_pipeline(&d.join("05_postcopy"))?;
            let rewind = run_time_travel_watchpoint_bisect_pipeline(&d.join("06_rewind"))?;
            let gui = run_win32_gui_resurrection_and_fork_pipeline(&d.join("07_gui"))?;
            let reloc = run_base_shifted_substrate_relocation_pipeline(&d.join("08_reloc"))?;
            let flagship = run_combined_cuda_speculative_tcp_synthesis(&d.join("09_flagship"))?;

            Ok(json!({
                "cuda_hibernation_and_delta": cuda_hib,
                "cuda_shared_kmt_fork": cuda_fork,
                "tcp_direct_tcb_handoff": tcp_direct,
                "tcp_zero_io_escrow": tcp_escrow,
                "postcopy_dual_view_1gib": postcopy,
                "rewind_watchpoint_bisect": rewind,
                "win32_gui_resurrection_and_fork": gui,
                "base_shifted_pdata_relocation": reloc,
                "flagship_cuda_speculative_tcp_synthesis": flagship,
            }))
        }),
    }
}
